## put: Transport §2.3, against the real filesystem and the built executable.
##
## * put_is_atomic_under_concurrent_publishers — many ``test-certificates
##   put`` PROCESSES publish overlapping sets (the same name signed and
##   unsigned, and distinct names) at once, while this process keeps reading
##   the store: no reader ever sees a partial or foreign file, every
##   publisher succeeds, no temporary file is left behind, and the signed
##   copy is what remains under the shared name.
## * system_put_refuses_to_follow_a_planted_symlink — a symbolic link
##   planted at each level below a system partition makes ``put --system``
##   fail without writing through it; a link planted at the final name is
##   replaced, never followed.
## * The replacement rules, ``put -``, owner-only permissions on a created
##   user root, and the records ``put`` refuses.
## * a_created_user_store_is_owner_only_under_any_umask — ``put`` runs in a
##   child process under umask ``0377``, ``0277``, ``0077`` and ``0022``
##   (``0377`` takes the owner's write and search away too): twice into a
##   new user root, so the second put reopens the writer lock the first
##   created. Each succeeds, and what it created is ``0700`` (directories)
##   and ``0600`` (records and the lock), while an existing root keeps the
##   mode its owner gave it. The umask is set in a child because it is
##   process-wide, and this suite runs publishers concurrently with itself.
##
## No mocks.

import std/[osproc, sequtils, sets, strtabs, tables, unittest]
when not defined(windows):
  import std/streams # The publishers' stderr is read on POSIX only.
import ./helpers
import test_certificates

when not defined(windows):
  import std/posix except Time

  proc flock(fd, operation: cint): cint {.importc, header: "<sys/file.h>".}

const ContentX = "git-tree-sha1:1111111111111111111111111111111111111111"

proc spawnPut(files: seq[string], env: seq[(string, string)]): Process =
  var e = newStringTable(modeCaseSensitive)
  for k, v in envPairs():
    e[k] = v
  for (k, v) in env:
    e[k] = v
  # On Windows an anonymous pipe holds 4 KiB, which the publishers' output
  # outgrows while this test polls them without reading it: they would block
  # on a full pipe forever. There they write to this test's own streams.
  let options: set[ProcessOption] =
    when defined(windows):
      {poParentStreams}
    else:
      {}
  startProcess(cliBinary(), args = @["put"] & files, env = e, options = options)

proc modeOf(path: string): int =
  when defined(windows):
    0
  else:
    var st: Stat
    doAssert lstat(path.cstring, st) == 0
    int(st.st_mode) and 0o777

suite "put":
  test "put_is_atomic_under_concurrent_publishers":
    let dir = scratchDir()
    defer:
      cleanup(dir)
    let root = dir / "store"
    # The inputs: one name published both unsigned and signed, and distinct
    # names; padded so a partial write would be easy to observe.
    var inputs: seq[string]
    var allowed = initTable[string, HashSet[string]]() # file name -> acceptable contents
    # The signed record and the same record without its signature block
    # (key_id kept) share a name (Transport §2.3).
    let signedBase = certificateText(ContentX, signed = true)
    let unsignedX =
      signedBase.split("\n[certificate.signature]")[0] & "\n# " & repeat('u', 20000) &
      "\n"
    let signedX = signedBase & "# " & repeat('s', 20000) & "\n"
    for text in [unsignedX, signedX]:
      inputs.add text
    for i in 0 ..< 8:
      inputs.add certificateText(ContentX, targets = @["t-" & $i]) & "# " &
        repeat(char(ord('a') + i), 30000) & "\n"
    var files: seq[string]
    for i, text in inputs:
      let f = dir / ("input-" & $i & ".toml")
      writeFile(f, text)
      files.add f
      let name = relativeOf(text).extractFilename
      allowed.mgetOrPut(name, initHashSet[string]()).incl text
    check allowed.len == 9 # the signed and unsigned copies share a name

    var processes: seq[Process]
    for p in 0 ..< 16:
      # Each publisher puts every input, in its own rotation, three times over.
      var mine: seq[string]
      for round in 0 ..< 3:
        for k in 0 ..< files.len:
          mine.add files[(k + p + round) mod files.len]
      processes.add spawnPut(mine, storeEnv(root))

    # Read the store while they run.
    let contentDir =
      root / "v1" / "git-tree-sha1" / "1111111111111111111111111111111111111111"
    var reads = 0
    var foreign: seq[string]
    while processes.anyIt(it.running):
      if dirExists(contentDir):
        for kind, path in walkDir(contentDir):
          let name = path.extractFilename
          if not isRecordName(name):
            continue
          var bytes: string
          try:
            bytes = readFile(path)
          except IOError:
            continue # replaced between listing and opening: fine
          inc reads
          if name notin allowed or bytes notin allowed[name]:
            foreign.add name & " (" & $bytes.len & " bytes)"
    for p in processes:
      let code = p.waitForExit()
      when not defined(windows):
        if code != 0:
          checkpoint p.errorStream.readAll()
      check code == 0
      p.close()
    check foreign.len == 0
    checkpoint "reads during publication: " & $reads
    check reads > 0

    # Final state: every name holds a complete input; the shared name holds
    # the signed copy; no temporary file survives.
    var names: seq[string]
    for kind, path in walkDir(contentDir):
      let name = path.extractFilename
      check not name.startsWith(".")
      names.add name
      check readFile(path) in allowed[name]
    check names.len == 9
    check readFile(contentDir / relativeOf(signedX).extractFilename) == signedX

  test "a relay waits for a concurrent signer before inspecting an unsigned copy":
    when not defined(windows):
      let dir = scratchDir()
      defer:
        cleanup(dir)
      let vectors = pinnedVectors()
      defer:
        cleanup(vectors.parentDir)
      let good = readFile(vectors / "store" / "signed" / "certificate.toml")
      let unsigned = good.split("\n[certificate.signature]")[0] & "\n"
      let bad = good.replace("value = \"", "value = \"AAAA")
      # Precreate the lock so unfixed writers reach the behavioral control.
      let prepared =
        posix.open((dir / ".write-lock").cstring, O_RDWR or O_CREAT, Mode(0o600))
      require prepared >= 0
      discard posix.close(prepared)
      var contender: cint = -1
      var inspectedLock = false
      defer:
        if contender >= 0:
          discard posix.close(contender)
      let first = putCertificate(
        dir,
        unsigned,
        beforeRename = proc(attempt: int) =
          inspectedLock = true
          # Separate open file descriptions contend even in one process.
          contender = posix.open((dir / ".write-lock").cstring, O_RDWR)
          require contender >= 0
          let acquired = flock(contender, 2 or 4) # LOCK_EX | LOCK_NB
          let lockError = errno
          check acquired == -1
          check lockError == EWOULDBLOCK or lockError == EAGAIN
          if acquired == 0:
            discard flock(contender, 8) # Let the negative control finish cleanly.
        ,
      )
      check first.ok
      check inspectedLock
      # Returning from put must also release its lock.
      check flock(contender, 2 or 4) == 0
      check flock(contender, 8) == 0
      # Act as another conforming signer, holding the same persistent lock
      # and replacing its unsigned copy while the relay is waiting.
      let fd = posix.open((dir / ".write-lock").cstring, O_RDWR or O_CREAT, Mode(0o600))
      require fd >= 0
      require flock(fd, 2) == 0
      defer:
        discard posix.close(fd)
      let input = dir / "incoming"
      writeFile(input, bad)
      let child = spawnPut(@[input], storeEnv(dir))
      defer:
        child.close()
      sleep(100)
      check child.running # The unfixed relay completes without honoring the lock.
      let temporary = dir / "signer-temporary"
      writeFile(temporary, good)
      moveFile(temporary, first.path)
      check flock(fd, 8) == 0 # LOCK_UN
      check child.waitForExit() == 0
      check readFile(first.path) == good

  test "negative control: the same reader catches a writer that is not atomic":
    # Without this, the test above could pass because its reader never
    # managed to look at a file mid-write. A writer that truncates and
    # rewrites in place (what `cat > final` does) must be caught by the same
    # read-and-compare loop.
    when defined(windows):
      # POSIX only: the non-atomic writer is `/bin/sh` running `cat > target`.
      skip()
    else:
      let dir = scratchDir()
      defer:
        cleanup(dir)
      let source = dir / "source"
      let target = dir / "target"
      let content = repeat("0123456789abcdef", 1 shl 18) # 4 MiB: several write(2)s
      writeFile(source, content)
      writeFile(target, content)
      let writer = startProcess(
        "/bin/sh",
        args = [
          "-c", "i=0; while [ $i -lt 400 ]; do cat \"$1\" > \"$2\"; i=$((i+1)); done",
          "sh", source, target,
        ],
        options = {},
      )
      var torn = 0
      while writer.running:
        try:
          if readFile(target) != content:
            inc torn
        except IOError:
          discard
      discard writer.waitForExit()
      writer.close()
      checkpoint "torn reads observed: " & $torn
      check torn > 0

  test "a signed copy replaces an unsigned one; an unsigned copy keeps what is there":
    let dir = scratchDir()
    defer:
      cleanup(dir)
    let root = dir / "store"
    let unsigned = certificateText(ContentX, signed = false)
    let emptyBlock = certificateText(ContentX, emptyBlock = true)
    let signed = certificateText(ContentX, signed = true)
    # `unsigned` and `emptyBlock` share a name (Canonical-Payload §6);
    # `signed` carries key_id, so its payload and name differ.
    check relativeOf(unsigned) == relativeOf(emptyBlock)
    check relativeOf(unsigned) != relativeOf(signed)
    var r = putCertificate(root, unsigned)
    check r.ok and not r.kept
    r = putCertificate(root, emptyBlock)
    check r.ok and r.kept
    check readFile(r.path) == unsigned
    # The same claim, signed: here the signed record without its block, and
    # the signed record itself, which must replace it.
    let noBlock = signed.split("\n[certificate.signature]")[0] & "\n"
    check relativeOf(noBlock) == relativeOf(signed)
    r = putCertificate(root, noBlock)
    check r.ok and not r.kept
    r = putCertificate(root, signed)
    check r.ok and not r.kept and r.signed
    check readFile(r.path) == signed
    r = putCertificate(root, noBlock)
    check r.ok and r.kept
    check readFile(r.path) == signed

  test "a relay preserves an existing signed copy when a different signature arrives":
    let dir = scratchDir()
    let vectors = pinnedVectors()
    defer:
      cleanup(dir)
      cleanup(vectors.parentDir)
    let good = readFile(vectors / "store" / "signed" / "certificate.toml")
    # Keep every signed payload byte, changing only the excluded signature.
    let bad = good.replace("value = \"", "value = \"AAAA")
    check bad != good
    check relativeOf(good) == relativeOf(bad)
    let first = runCliProcess(["put", "-"], storeEnv(dir), input = good)
    check first.exitCode == 0
    let second = runCliProcess(["put", "-"], storeEnv(dir), input = bad)
    check second.exitCode == 0
    check readFile(first.output.strip()) == good
    let kept = putCertificate(dir, bad)
    check kept.ok and kept.kept
    check readFile(kept.path) == good

  test "a relay reports malformed and misnamed stored records without replacing them":
    let dir = scratchDir()
    defer:
      cleanup(dir)
    let text = certificateText(ContentX, signed = true)
    let path = dir / toNative(relativeOf(text))
    createDir(path.parentDir)
    for old in ["malformed", certificateText(ContentX, targets = @["other"])]:
      writeFile(path, old)
      let put = putCertificate(dir, text)
      check not put.ok
      check put.problem.len > 0
      check readFile(path) == old
    when not defined(windows):
      # Permission denial must remain an error even for an unsigned relay;
      # it cannot establish what copy exists without reading the record.
      require geteuid() != 0 # This control needs an unprivileged test account.
      writeFile(path, text)
      setFilePermissions(path, {})
      try:
        let unsigned = text.split("\n[certificate.signature]")[0] & "\n"
        for incoming in [text, unsigned]:
          let put = putCertificate(dir, incoming)
          check not put.ok
          check "could not inspect" in put.problem
          check modeOf(path) == 0
      finally:
        setFilePermissions(path, {fpUserRead, fpUserWrite})
      check readFile(path) == text
      check modeOf(path) == 0o600

  test "put - reads a certificate from standard input; owner-only on a created user root":
    let dir = scratchDir()
    defer:
      cleanup(dir)
    let root = dir / "deep" / "store"
    let text = certificateText(ContentX)
    let run = runCliProcess(["put", "-"], storeEnv(root), input = text)
    check run.exitCode == 0
    check run.output == root / toNative(relativeOf(text)) & "\n"
    check readFile(run.output.strip()) == text
    when not defined(windows):
      check modeOf(root) == 0o700
      check modeOf(root / "v1") == 0o700
      check modeOf(run.output.strip()) == 0o600

  test "a_created_user_store_is_owner_only_under_any_umask":
    # Transport §2.3 step 1: newly created user-store directories, the root
    # included, are 0700 and new records 0600 on POSIX. Conformance §5 row
    # "a newly created user root" asks for owner-only access, and only
    # explicit modes on what was created can give that whatever the umask.
    # Windows has no umask: its user root's access comes from the owner
    # and the inherited ACL (windows_owner), not from creation mode bits.
    when not defined(windows):
      let first = certificateText(ContentX)
      let second =
        certificateText("git-tree-sha1:2222222222222222222222222222222222222222")
      proc putUnder(mask, root, text: string): CliRun =
        let run = runProcess(
          "sh",
          ["-c", "umask " & mask & "; exec \"$0\" put -", cliBinary()],
          getCurrentDir(),
          storeEnv(root),
          text,
        )
        CliRun(exitCode: run.exitCode, output: run.stdout, errors: run.stderr)

      for mask in ["0377", "0277", "0077", "0022"]:
        let dir = scratchDir()
        defer:
          cleanup(dir)
        let root = dir / "store" # its parent exists: the root is created
        for text in [first, second]:
          let run = putUnder(mask, root, text)
          checkpoint "umask " & mask & ": " & run.errors
          check run.exitCode == 0
          let record = root / relativeOf(text)
          check run.output.strip() == record
          check readFile(record) == text
          check modeOf(record) == 0o600
          let parts = relativeOf(text).split('/') # v1, algorithm, digest, file
          var level = root
          check modeOf(level) == 0o700
          for part in parts[0 .. 2]:
            level = level / part
            check modeOf(level) == 0o700
        check modeOf(root / ".write-lock") == 0o600
        # The lock and the records are the only regular files, and no
        # temporary file is left behind.
        var files: seq[string]
        for path in walkDirRec(root, relative = true):
          files.add path
        check files.len == 3

      # An existing root keeps its configured permissions (Transport §2.3);
      # only what put creates below it is owner-only.
      block:
        let dir = scratchDir()
        defer:
          cleanup(dir)
        let root = dir / "store"
        createDir(root)
        setFilePermissions(
          root, {fpUserRead, fpUserWrite, fpUserExec, fpGroupRead, fpGroupExec}
        )
        let run = putUnder("0277", root, first)
        checkpoint run.errors
        check run.exitCode == 0
        check modeOf(root) == 0o750
        check modeOf(root / "v1") == 0o700
        check modeOf(root / relativeOf(first)) == 0o600
    else:
      skip()

  test "a content directory past 248 characters is created under a deep root":
    # Windows: CreateDirectoryW refuses a plain path past 248 characters
    # (MAX_PATH less room for an 8.3 name). A SHA-256 content directory is
    # the root plus 84 characters, so under a root of about 165 characters or
    # more `put` could not create it, although the record inside it is
    # written in the extended-length form. The root is sized so the content
    # directory lands well past that limit while the root itself (and its
    # missing parent) stays under it; on POSIX the same layout must simply
    # work. The second put keeps the stored copy and touches its directory,
    # which must not fail at that length either.
    let dir = scratchDir()
    defer:
      cleanup(dir)
    let digest = repeat('5', 64)
    let id = "git-tree-sha256:" & digest
    const rootTarget = 200 # its content directory is 284 characters
    let padLen = rootTarget - dir.len - len("/nest/")
    require padLen >= 1 # the scratch directory leaves room for the layout
    let root = dir / "nest" / repeat('q', padLen)
    let text = certificateText(id)
    let run = runCliProcess(["put", "-"], storeEnv(root), input = text)
    checkpoint run.errors
    check run.exitCode == 0
    let stored = run.output.strip()
    check stored == root / toNative(relativeOf(text))
    let contentDir = stored.parentDir
    checkpoint "content directory: " & $contentDir.len & " characters"
    require contentDir.len > 248
    check readFile(extendedPath(stored)) == text
    let again = putCertificate(root, text)
    checkpoint again.problem
    check again.ok and again.kept

  test "records that cannot be named are refused, and nothing is written":
    let dir = scratchDir()
    defer:
      cleanup(dir)
    let root = dir / "store"
    let good = certificateText(ContentX)
    for (label, text) in [
      ("malformed content", good.replace(ContentX, "git-tree-sha1:ABC")),
      ("no content", good.replace("content = \"" & ContentX & "\"\n", "")),
      (
        "earlier draft",
        good.replace(
          "content = \"" & ContentX & "\"\n", "commit = \"abc\"\nclean = true\n"
        ),
      ),
      ("unknown schema", good.replace("test-certificate.v1", "test-certificate.v2")),
      ("no targets", good.replace("targets = [\"t-unit\"]", "targets = []")),
      ("not TOML", "schema = \n"),
      (
        "half a signature",
        good & "\n[certificate.signature]\nalgorithm = \"ed25519\"\nvalue = \"\"\n",
      ),
      ("a path-like algorithm", good.replace(ContentX, "../x:" & repeat('a', 40))),
      # Names Windows would not store as spelled: a device, a trailing dot.
      ("a device-name algorithm", good.replace(ContentX, "Nul.x:" & repeat('a', 40))),
      ("a trailing-dot algorithm", good.replace(ContentX, "algo.:" & repeat('a', 40))),
    ]:
      let r = putCertificate(root, text)
      checkpoint label & ": " & r.problem
      check not r.ok
      check r.problem.len > 0
    check not dirExists(root / "v1")
    # Through the executable: one bad file among good ones fails the run,
    # and the good ones are still written.
    writeFile(dir / "good.toml", good)
    writeFile(dir / "bad.toml", "nonsense")
    let run =
      runCliProcess(["put", dir / "good.toml", dir / "bad.toml"], storeEnv(root))
    check run.exitCode == 1
    check run.output.strip() == root / toNative(relativeOf(good))
    check "bad.toml" in run.errors

  test "a record scoped with a path Standard 3.2.1 refuses cannot be named":
    # Standard §3.2.1: no empty, `.` or `..` component and no backslash, as
    # well as no leading `/` or `./` and no trailing `/`. A producer refuses
    # to issue such a record and a verifier treats it as decidably invalid
    # (Verification §4.1, §7), never normalising the path: so it has no
    # name, and `put` stores nothing. Neighbouring valid paths keep it
    # refused (one bad path spoils the scope); a valid scope is stored.
    let dir = scratchDir()
    echo "scope path refusals: store in ", dir
    let root = dir / "store"
    let good = certificateText(ContentX)
    let vcs = "[certificate.vcs]\nrepo = \"example\"\n"
    for bad in [
      "a/../b", "./b", "a/./b", "a//b", "a\\\\b", "b/", "/b", "", ".", "..", "a/.",
      "a/..", "../a",
    ]:
      let text = good.replace(vcs, vcs & "paths = [\"" & bad & "\", \"b\"]\n")
      check text != good
      let parsed = parseCertificate(text)
      require parsed.ok
      let r = putCertificate(root, text)
      checkpoint bad & ": " & r.problem
      check not r.ok
      check not storeNameOf(parsed.certificate).ok
    check not dirExists(root / "v1")
    let scoped = good.replace(vcs, vcs & "paths = [\"a/b\", \"b\"]\n")
    let stored = putCertificate(root, scoped)
    check stored.ok

  test "system_put_refuses_to_follow_a_planted_symlink":
    when defined(windows):
      # Windows: --system is refused outright, never attempted.
      let dir = scratchDir()
      defer:
        cleanup(dir)
      let run = runCliProcess(
        ["put", "--system", myAccount(), "-"],
        storeEnv(dir / "u", dir / "s"),
        input = certificateText(ContentX),
      )
      check run.exitCode == 1
      check "not supported" in run.errors
    else:
      let account = recipientAccount()
      let text = certificateText(ContentX)
      let relative = relativeOf(text)
      let parts = relative.split('/') # v1, algorithm, digest, file
      proc freshPartition(dir: string): string =
        result = dir / "system" / account
        createDir(result)
        setFilePermissions(
          result,
          {
            fpUserRead, fpUserWrite, fpUserExec, fpGroupRead, fpGroupExec, fpOthersRead,
            fpOthersExec,
          },
        )

      # Success first: the partition's permission bits carry down.
      block:
        let dir = scratchDir()
        defer:
          cleanup(dir)
        let partition = freshPartition(dir)
        let run = runCliProcess(
          ["put", "--system", account, "-"],
          storeEnv(dir / "user", dir / "system"),
          input = text,
        )
        checkpoint run.errors
        check run.exitCode == 0
        check run.output.strip() == partition / relative
        check modeOf(partition / "v1") == 0o755
        check modeOf(partition / relative) == 0o644
        check not dirExists(dir / "user") # the user root is not touched

      # The same under a restrictive umask: what is created still takes the
      # partition's bits, or the user could not read their own partition.
      block:
        let dir = scratchDir()
        defer:
          cleanup(dir)
        let partition = freshPartition(dir)
        let run = runProcess(
          "sh",
          ["-c", "umask 077; exec \"$0\" put --system \"$1\" -", cliBinary(), account],
          getCurrentDir(),
          storeEnv(dir / "user", dir / "system"),
          text,
        )
        checkpoint run.stderr
        check run.exitCode == 0
        check modeOf(partition / "v1") == 0o755
        check modeOf(partition / parts[0] / parts[1] / parts[2]) == 0o755
        check modeOf(partition / relative) == 0o644

      # A link planted in place of each directory below the partition.
      for depth in 1 .. 3:
        let dir = scratchDir()
        defer:
          cleanup(dir)
        let partition = freshPartition(dir)
        let elsewhere = dir / "elsewhere"
        createDir(elsewhere)
        var parent = partition
        for k in 0 ..< depth - 1:
          parent = parent / parts[k]
          createDir(parent)
        createSymlink(elsewhere, parent / parts[depth - 1])
        let run = runCliProcess(
          ["put", "--system", account, "-"],
          storeEnv(dir / "user", dir / "system"),
          input = text,
        )
        checkpoint "depth " & $depth & ": " & run.errors
        check run.exitCode == 1
        check "symbolic link" in run.errors
        check toSeq(walkDirRec(elsewhere)).len == 0

      # A link at the final name cannot be inspected safely and is preserved.
      for signed in [false, true]:
        let dir = scratchDir()
        defer:
          cleanup(dir)
        let partition = freshPartition(dir)
        let victim = dir / "victim.txt"
        writeFile(victim, "victim")
        let doc = certificateText(ContentX, signed = signed)
        let path = partition / relativeOf(doc)
        createDir(path.parentDir)
        createSymlink(victim, path)
        let run = runCliProcess(
          ["put", "--system", account, "-"],
          storeEnv(dir / "user", dir / "system"),
          input = doc,
        )
        check run.exitCode == 1
        check "not a regular file" in run.errors
        check readFile(victim) == "victim"
        check symlinkExists(path)

      # The partition itself as a link, and a missing partition.
      block:
        let dir = scratchDir()
        defer:
          cleanup(dir)
        createDir(dir / "system")
        createDir(dir / "elsewhere")
        createSymlink(dir / "elsewhere", dir / "system" / account)
        var run = runCliProcess(
          ["put", "--system", account, "-"],
          storeEnv(dir / "user", dir / "system"),
          input = text,
        )
        check run.exitCode == 1
        check "symbolic link" in run.errors
        check toSeq(walkDirRec(dir / "elsewhere")).len == 0
        run = runCliProcess(
          ["put", "--system", "4242424", "-"],
          storeEnv(dir / "user", dir / "system"),
          input = text,
        )
        check run.exitCode == 1
        check "does not exist" in run.errors
        run = runCliProcess(
          ["put", "--system", "../x", "-"],
          storeEnv(dir / "user", dir / "system"),
          input = text,
        )
        check run.exitCode == 1
        check "numeric uid" in run.errors

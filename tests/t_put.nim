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
## * a foreign user root is refused without privilege: ``/tmp``, owned by
##   root, sticky and world-writable, gets no lock, no layout and no record.
## * an existing user root its owner made ``0500`` is never written, and
##   keeps its mode.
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
          # A test's body is top-level code, so the variables it declares are
          # globals, and a callback reading one is not inferred gcsafe. It runs on
          # this thread only, which the cast states.
          {.cast(gcsafe).}:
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
    # The unsigned form of ``text`` keeps its ``key_id``, so it shares the
    # name. A relay delivering it cannot establish the stored copy either: it
    # must report the file, not keep it as if it were a copy of the record.
    let unsigned = text.split("\n[certificate.signature]")[0] & "\n"
    check relativeOf(unsigned) == relativeOf(text)
    for old in ["malformed", certificateText(ContentX, targets = @["other"])]:
      for incoming in [text, unsigned]:
        writeFile(path, old)
        let put = putCertificate(dir, incoming)
        checkpoint put.problem
        check not put.ok
        check put.problem.len > 0
        check readFile(path) == old
      # The signing writer refuses the unsigned input before it looks at
      # the stored file (Tooling §5), and leaves the file as it is.
      let signer = putOwnSignedCertificate(dir, unsigned)
      checkpoint signer.problem
      check not signer.ok
      check signer.problem.len > 0
      check readFile(path) == old
    when not defined(windows):
      # Permission denial must remain an error even for an unsigned relay;
      # it cannot establish what copy exists without reading the record.
      require geteuid() != 0 # This control needs an unprivileged test account.
      writeFile(path, text)
      setFilePermissions(path, {})
      try:
        for incoming in [text, unsigned]:
          let put = putCertificate(dir, incoming)
          check not put.ok
          check "could not inspect" in put.problem
          check modeOf(path) == 0
      finally:
        setFilePermissions(path, {fpUserRead, fpUserWrite})
      check readFile(path) == text
      check modeOf(path) == 0o600

  test "a foreign user root is refused without privilege, before the writer lock":
    # Transport §2.3: an existing user root must be owned by the writer's
    # effective account, checked before any mutation, the writer lock
    # included, and refused even when the writer can write it. ``/tmp`` is
    # such a root for any account but root's: owned by root, sticky and
    # world-writable. No privilege is needed, unlike t_permissions' fixture,
    # which gives a directory to another account.
    #
    # The record's content id is new on every run, so its path proves the
    # refusal even when an earlier faulty build has left ``/tmp/v1`` or
    # ``/tmp/.write-lock`` behind; their existence is compared, not assumed.
    when defined(windows):
      echo "    SKIP: Windows has no root-owned world-writable directory to use as the root"
      skip()
    else:
      let root = "/tmp"
      var st: Stat
      let usable =
        geteuid() != 0 and stat(root.cstring, st) == 0 and st.st_uid != geteuid() and
        (int(st.st_mode) and 0o1002) == 0o1002
      if not usable:
        echo "    SKIP: /tmp is not a sticky, world-writable directory owned by another account here"
        skip()
      else:
        let digest = (
          toHex(getCurrentProcessId().int64, 8) & toHex(getTime().toUnix, 16) &
          toHex(getTime().nanosecond.int64, 16)
        ).toLowerAscii
        let id = "git-tree-sha1:" & digest
        let lockExisted = fileExists(root / ".write-lock")
        let layoutExisted = dirExists(root / "v1")
        let unsigned = certificateText(id)
        let signed = certificateText(id, signed = true)
        let relay = putCertificate(root, unsigned)
        checkpoint relay.problem
        check not relay.ok
        check "owned by uid" in relay.problem
        let signer = putOwnSignedCertificate(root, signed)
        checkpoint signer.problem
        check not signer.ok
        check "owned by uid" in signer.problem
        check fileExists(root / ".write-lock") == lockExisted
        check dirExists(root / "v1") == layoutExisted
        check not dirExists(root / toNative(relativeDirOf(unsigned)))
        check not dirExists(root / toNative(relativeDirOf(signed)))

  test "an existing user root the owner made read-only is never written":
    # The owner gave the root 0500. Transport §2.3 keeps an existing root's
    # mode, so put must fail without repairing it, and leave no writer lock,
    # no layout directory and no record behind.
    when defined(windows):
      echo "    SKIP: POSIX mode bits; a Windows root's access comes from its ACL"
      skip()
    else:
      if geteuid() == 0:
        echo "    SKIP: root writes into a 0500 directory"
        skip()
      else:
        let dir = scratchDir()
        defer:
          setFilePermissions(dir / "store", {fpUserRead, fpUserWrite, fpUserExec})
          cleanup(dir)
        let root = dir / "store"
        createDir(root)
        setFilePermissions(root, {fpUserRead, fpUserExec})
        let relay = putCertificate(root, certificateText(ContentX))
        checkpoint relay.problem
        check not relay.ok
        check relay.problem.len > 0
        let signer =
          putOwnSignedCertificate(root, certificateText(ContentX, signed = true))
        checkpoint signer.problem
        check not signer.ok
        check signer.problem.len > 0
        check modeOf(root) == 0o500
        check toSeq(walkDir(root)).len == 0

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

# ---------------------------------------------------------------------------
# The two writers of Transport §2.3, on the same cases: ``putCertificate``
# (``put``, a relay) and ``putOwnSignedCertificate`` (Tooling §5, the signing
# writer). The standard has no store-writing vector group (its store/ group
# is store paths), so the cases are this table, and both writers run every
# row. A file owned by another account needs a second account, and is the
# row t_permissions adds.
# ---------------------------------------------------------------------------

type
  Writer = enum
    relayPut = "put"
    ownSigned = "putOwnSignedCertificate"

  Outcome = enum
    written ## Succeeds, and the name now holds the input.
    kept ## Succeeds, and the name keeps what it held.
    refused ## Fails, and the name keeps what it held.

  WriterExpect = tuple[outcome: Outcome, problem: string]
    ## ``problem``: a part of the refusal's text.

  WriterCase = object
    name: string
    existing: proc(path, dir: string) {.closure.}
      ## Leaves something under the record's name; nil: nothing is there.
    input: string
    put, own: WriterExpect

proc deliver(writer: Writer, root, input: string): PutResult =
  case writer
  of relayPut:
    putCertificate(root, input)
  of ownSigned:
    putOwnSignedCertificate(root, input)

proc describeName(path: string): string =
  ## What is under ``path``, precisely enough to tell a kept file (same
  ## inode, same bytes) from a replaced one, even when it cannot be read.
  when defined(windows):
    if symlinkExists(path):
      "link -> " & expandSymlink(path)
    elif dirExists(path):
      "directory"
    elif fileExists(path):
      "file: " & readFile(path)
    else:
      "nothing"
  else:
    var st: Stat
    if lstat(path.cstring, st) != 0:
      return "nothing"
    if S_ISLNK(st.st_mode):
      let target = expandSymlink(path)
      return "link -> " & target & " (" & readFile(target) & ")"
    if S_ISDIR(st.st_mode):
      return "directory, inode " & $st.st_ino
    result =
      "file, inode " & $st.st_ino & ", mode " & toOct(int(st.st_mode) and 0o777, 3)
    try:
      result.add ": " & readFile(path)
    except IOError:
      result.add ", unreadable"

let signedOne = certificateText(ContentX, signed = true)
  ## Signed, with ``key_id``; the other rows share its name.
let signedTwo = signedOne.replace("value = \"c2lnbmF0dXJl\"", "value = \"b3RoZXI=\"")
  ## Another signature over the same payload.
let unsignedOne = signedOne.split("\n[certificate.signature]")[0] & "\n"
  ## The same payload with no signature block.
let emptyBlockOne =
  unsignedOne & "\n[certificate.signature]\nalgorithm = \"\"\nvalue = \"\"\n"
  ## The same payload with an empty block: unsigned (Canonical-Payload §6).

proc writerCases(): seq[WriterCase] =
  proc file(text: string): proc(path, dir: string) {.closure.} =
    result = proc(path, dir: string) =
      createDir(path.parentDir)
      writeFile(path, text)

  proc directoryAt(path, dir: string) =
    createDir(path)

  when not defined(windows):
    proc linkAt(path, dir: string) =
      createDir(path.parentDir)
      writeFile(dir / "victim", "victim")
      createSymlink(dir / "victim", path)

    proc unreadableAt(path, dir: string) =
      createDir(path.parentDir)
      writeFile(path, signedTwo)
      setFilePermissions(path, {})

  result = @[
    WriterCase(
      name: "signed over a signed copy",
      existing: file(signedOne),
      input: signedTwo,
      put: (kept, ""),
      own: (written, ""),
    ),
    WriterCase(
      name: "unsigned over a signed copy",
      existing: file(signedOne),
      input: unsignedOne,
      put: (kept, ""),
      own: (refused, "not signed"),
    ),
    WriterCase(
      name: "unsigned into an empty name",
      existing: nil,
      input: unsignedOne,
      put: (written, ""),
      own: (refused, "not signed"),
    ),
    WriterCase(
      name: "an empty signature block into an empty name",
      existing: nil,
      input: emptyBlockOne,
      put: (written, ""),
      own: (refused, "not signed"),
    ),
    WriterCase(
      name: "signed over an unsigned copy",
      existing: file(unsignedOne),
      input: signedOne,
      put: (written, ""),
      own: (written, ""),
    ),
    WriterCase(
      name: "signed over an unparseable file",
      existing: file("not a certificate\x00\xff\n"),
      input: signedOne,
      put: (refused, "malformed"),
      own: (written, ""),
    ),
    WriterCase(
      name: "signed over another payload under the name",
      existing: file(certificateText(ContentX, targets = @["t-other"], signed = true)),
      input: signedOne,
      put: (refused, "does not match its store name"),
      own: (written, ""),
    ),
    WriterCase(
      name: "signed over a directory at the name",
      existing: directoryAt,
      input: signedOne,
      put: (refused, "not a regular file"),
      own: (refused, "not a regular file"),
    ),
  ]
  when not defined(windows):
    # Windows: creating a symbolic link needs a privilege the test account
    # may not hold. As root a mode-000 file is still readable.
    result.add WriterCase(
      name: "signed over a symbolic link at the name",
      existing: linkAt,
      input: signedOne,
      put: (refused, "not a regular file"),
      own: (refused, "not a regular file"),
    )
    if geteuid() != 0:
      result.add WriterCase(
        name: "signed over an unreadable copy",
        existing: unreadableAt,
        input: signedOne,
        put: (refused, "could not inspect the existing certificate"),
        own: (written, ""),
      )

suite "the two writers":
  test "put_and_the_signing_writer_on_the_same_cases":
    for row in writerCases():
      for writer in Writer:
        let dir = scratchDir()
        defer:
          cleanup(dir)
        let root = dir / "store"
        let path = root / toNative(relativeOf(signedOne))
        if row.input != unsignedOne and row.input != emptyBlockOne:
          doAssert relativeOf(row.input) == relativeOf(signedOne)
        if row.existing != nil:
          row.existing(path, dir)
        let before = describeName(path)
        let expect =
          case writer
          of relayPut: row.put
          of ownSigned: row.own
        let got = deliver(writer, root, row.input)
        checkpoint "row=\"" & row.name & "\" writer=" & $writer & " expected=" &
          $expect.outcome & " ok=" & $got.ok & " kept=" & $got.kept & " problem=" &
          got.problem
        case expect.outcome
        of written:
          check got.ok
          check not got.kept
          check got.path == path
          check readFile(path) == row.input
          when not defined(windows):
            check modeOf(path) == 0o600
        of kept:
          check got.ok
          check got.kept
          check describeName(path) == before
        of refused:
          check not got.ok
          check expect.problem in got.problem
          check describeName(path) == before
          if row.existing == nil:
            check not dirExists(root) # refused before the store was touched
        if dirExists(path.parentDir):
          for kind, entry in walkDir(path.parentDir):
            check not entry.extractFilename.startsWith(".") # no temporary left

  test "two_writers_at_once_are_serialized_and_no_signed_copy_is_lost":
    # The signing writer holds the lock, its record written but not yet
    # renamed, while a second writer, put or the signing writer, delivers
    # another signature for the same name. The second must wait for the
    # lock, then decide on what the first published: put keeps it, the
    # signing writer replaces it with its own. The waiting writer is a
    # forked child, started before the first writer opens the lock so it
    # inherits no descriptor of it.
    when defined(windows):
      # POSIX only: the waiting writer is a fork()ed library call, and
      # putOwnSignedCertificate has no command to run as a process.
      skip()
    else:
      for waiting in Writer:
        let dir = scratchDir()
        defer:
          cleanup(dir)
        let root = dir / "store"
        var go: array[2, cint]
        require pipe(go) == 0
        let pid = fork()
        require pid >= 0
        if pid == 0:
          discard posix.close(go[1])
          var signal: char
          discard posix.read(go[0], addr signal, 1)
          let r = deliver(waiting, root, signedTwo)
          exitnow(
            if not r.ok:
              1
            elif r.kept:
              3
            else:
              0
          )
        discard posix.close(go[0])
        var waited = false
        let first = putOwnSignedCertificate(
          root,
          signedOne,
          beforeRename = proc(attempt: int) =
            {.cast(gcsafe).}:
              var signal = 'g'
              discard posix.write(go[1], addr signal, 1)
              sleep(200)
              var status: cint
              waited = waitpid(pid, status, WNOHANG) == 0,
        )
        discard posix.close(go[1])
        var status: cint
        require waitpid(pid, status, 0) == pid
        let code =
          if WIFEXITED(status):
            int(WEXITSTATUS(status))
          else:
            -1
        let final = readFile(first.path)
        checkpoint "row=\"two writers at once\" waiting=" & $waiting & " exit=" & $code
        check first.ok
        check waited # the second writer was still waiting on the lock
        case waiting
        of relayPut:
          check code == 3 # kept
          check final == signedOne
        of ownSigned:
          check code == 0 # replaced
          check final == signedTwo
        check parseCertificate(final).certificate.isSigned

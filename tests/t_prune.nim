## prune: Transport §2.5, against a real store, a real git repository and
## the built executable.
##
## * prune_keeps_newest_and_head_tree
## * prune_protects_the_scopes_the_repository_declares — Tooling §3.1
## * prune_renames_aside_so_a_retrying_writer_survives — a writer and a
##   pruner interleaved at the points that matter, using the library's test
##   seams (``PutStepHook``, ``PruneStepHook``) to CHOOSE the interleaving.
##   Both parties are the real code operating on the real filesystem; the
##   seams only decide when each runs, which a test of a race needs and
##   cannot get reliably from scheduling.
## * a_directory_recreated_at_the_same_path_is_retried_into — moved aside
##   and recreated at the same path before the writer's rename: the writer
##   tells the new directory from the one it wrote into and retries once.
## * a_prune_between_finding_and_judging_the_stored_copy_costs_one_retry —
##   for both writers, a prune at the ``beforeInspect`` seam: the writer
##   retries once into a recreated directory instead of reporting the file
##   it can no longer read.
## * a_removal_in_progress_cannot_reach_the_writers_retry — the same two
##   parties in lockstep, the pruner on a thread: the prune chooses the
##   directory, the writer's first attempt writes into it, the prune detaches
##   it, and the writer's retry writes its temporary file while that removal
##   is still in progress. Only then does the removal finish. A pruner that
##   detached the directory but deleted by its old path would delete the
##   retry's directory.
## * a_prune_racing_publishes_loses_no_record — the race itself, sampled: a
##   ``keep 0`` pruner runs flat out in a child process while this process
##   publishes into a directory it makes old before every write, for about
##   three seconds. Every publish succeeds, retrying at most once, and
##   neither this process, reading the record after each publish, nor the
##   pruner, reading it between prunes, sees anything but the whole record.
##   A record may be gone when the call returns: a prune that chose its
##   directory while it was old can detach it after the write (Transport
##   §2.5, "any file in the store may disappear at any time"), so that is
##   counted and printed, not failed.
##
## No mocks.

import std/[algorithm, osproc, sequtils, streams, strtabs, unittest]
import ./helpers
import test_certificates
import test_certificates/directory_identity # internal: not exported by the package

const
  RaceRootVariable = "T_PRUNE_RACE_ROOT"
    ## Set in the child this suite starts as the racing pruner.
  RaceStopVariable = "T_PRUNE_RACE_STOP" ## The file whose creation stops it.
  RaceRecordVariable = "T_PRUNE_RACE_RECORD" ## The record it reads.
  RaceExpectedVariable = "T_PRUNE_RACE_EXPECTED" ## A copy of the record's bytes.

if existsEnv(RaceRootVariable):
  # The racing pruner: prune with keep 0 until told to stop, reading the
  # record between prunes. A read can fail (the record is between a prune
  # and the next write); a read that succeeds must return the whole record.
  let root = getEnv(RaceRootVariable)
  let stop = getEnv(RaceStopVariable)
  let record = getEnv(RaceRecordVariable)
  let expected = readFile(getEnv(RaceExpectedVariable))
  var rounds, removed, errors, partial = 0
  while not fileExists(stop):
    let pruned = pruneRoot(root, keep = 0)
    inc rounds
    removed += pruned.removed.len
    errors += pruned.errors.len
    try:
      if readFile(record) != expected:
        inc partial
    except IOError, OSError:
      discard
  echo "rounds=", rounds, " removed=", removed, " errors=", errors, " partial=", partial
  quit(if partial == 0: 0 else: 1)

# The lockstep case's two parties talk over these, each wait bounded so a
# broken interleaving fails the case instead of hanging the suite.
var toPruner, toWriter, lockstepLog: Channel[string]

proc awaitMessage(channel: var Channel[string]): string =
  let deadline = getTime() + initDuration(seconds = 20)
  while getTime() < deadline:
    let (ok, message) = channel.tryRecv()
    if ok:
      return message
    sleep(1)
  "timed out"

proc lockstepPruner(root: string) {.thread.} =
  {.cast(gcsafe).}:
    let pruned = pruneRoot(
      root,
      keep = 0,
      onStep = proc(stage: PruneStage, relative: string) =
        {.cast(gcsafe).}:
          lockstepLog.send $stage & " " & relative
          toWriter.send $stage
          discard toPruner.awaitMessage(),
    )
    lockstepLog.send "prune finished: removed " & $pruned.removed.len & ", errors " &
      $pruned.errors.len &
      (if pruned.errors.len > 0: ": " & pruned.errors.join("; ")
      else: "")
    toWriter.send "finished"

proc contentDirs(root: string): seq[string] =
  ## ``v1/<algorithm>/<digest>`` of every content directory, sorted.
  for algorithmKind, algorithmPath in walkDir(root / "v1"):
    for kind, path in walkDir(algorithmPath):
      if kind == pcDir and not path.extractFilename.startsWith("."):
        result.add "v1/" & algorithmPath.extractFilename & "/" & path.extractFilename
  result.sort()

proc dotNames(root: string): seq[string] =
  for algorithmKind, algorithmPath in walkDir(root / "v1"):
    for kind, path in walkDir(algorithmPath):
      if path.extractFilename.startsWith("."):
        result.add path

proc idOf(i: int): string =
  "git-tree-sha1:" & align($i, 40, '0')

suite "prune":
  test "prune_keeps_newest_and_head_tree":
    let dir = scratchDir()
    defer:
      cleanup(dir)
    let store = dir / "store"
    let repo = newRepo()
    defer:
      cleanup(repo)
    writeFile(repo / "f", "f\n")
    commitAll(repo)
    let head = "git-tree-sha1:" & gitIn(repo, ["rev-parse", "HEAD^{tree}"]).strip()

    # 25 content directories, newest first by index; the HEAD^{tree} one is
    # the OLDEST of all, and one beyond the newest 20 is being written into.
    var ids: seq[string]
    for i in 0 ..< 25:
      ids.add idOf(i)
    ids.add head
    var dirsByAge: seq[string]
    for i, id in ids:
      let path = putCertificate(store, certificateText(id)).path
      dirsByAge.add path.parentDir
    let busy = dirsByAge[22]
    writeFile(busy / ("." & repeat('9', 64) & ".toml.tmp-1-1-1"), "partial")
    for i, d in dirsByAge:
      ageTree(d, 1000 + i * 10)
    # A leftover of an interrupted prune: deleted, never counted.
    let leftover = store / "v1" / "git-tree-sha1" / (".abc" & RemovalMarker & "1-1")
    createDir(leftover / "nested")
    writeFile(leftover / "nested" / "x.toml", "x")

    let run = runCliProcess(
      ["prune", "--keep", "20"], storeEnv(store, dir / "system"), cwd = repo
    )
    checkpoint run.errors
    check run.exitCode == 0
    var removed = run.output.strip().splitLines()
    removed.sort()
    # Indexes 20..24 are beyond the newest 20; 22 is busy; HEAD's is kept.
    var expectedRemoved: seq[string]
    for i in [20, 21, 23, 24]:
      expectedRemoved.add "v1/git-tree-sha1/" & idOf(i).split(':')[1]
    expectedRemoved.sort()
    check removed == expectedRemoved
    var kept: seq[string]
    for i in 0 ..< 20:
      kept.add "v1/git-tree-sha1/" & idOf(i).split(':')[1]
    kept.add "v1/git-tree-sha1/" & idOf(22).split(':')[1]
    kept.add "v1/git-tree-sha1/" & head.split(':')[1]
    kept.sort()
    check contentDirs(store) == kept
    check dotNames(store).len == 0
    check "keeping the content of HEAD^{tree}: " & head in run.errors
    check "is being written into" in run.errors

    # Outside a repository nothing is protected; the default keeps 20.
    let outside = runCliProcess(["prune"], storeEnv(store, dir / "system"), cwd = dir)
    check outside.exitCode == 0
    let left = contentDirs(store)
    check left.len == 21 # 20 newest + the busy one
    check ("v1/git-tree-sha1/" & head.split(':')[1]) notin left

    # Usage errors.
    for args in [@["--keep", "-1"], @["--keep", "x"], @["--keep"], @["--what"]]:
      check runCliProcess(@["prune"] & args, storeEnv(store, dir / "system")).exitCode ==
        2

  test "prune protects the committed manifest even with zero retention":
    let dir = scratchDir()
    defer:
      cleanup(dir)
    let repo = newRepo()
    defer:
      cleanup(repo)
    writeFile(repo / "f", "committed\n")
    commitAll(repo)
    let manifest = computeContentId(repo, commitState("HEAD"), caManifestV1Sha256)
    require manifest.outcome == coComputed
    let stored = putCertificate(dir / "store", certificateText(manifest.id))
    require stored.ok
    ageTree(stored.path.parentDir, 1000)
    let run =
      runCliProcess(["prune", "--keep", "0"], storeEnv(dir / "store"), cwd = repo)
    checkpoint run.errors
    check run.exitCode == 0
    check fileExists(stored.path)
    check run.output.len == 0

  test "declared HEAD scopes protect both algorithms but not their subsets or dirty states":
    for format in ["sha1", "sha256"]:
      let dir = scratchDir()
      defer:
        cleanup(dir)
      let repo = newRepo(format)
      defer:
        cleanup(repo)
      for name in ["src", "lib", "tests", "--literal", "other"]:
        writeFile(repo / name, name & " committed\n")
      commitAll(repo)
      let scopes = @[@["src", "lib"], @["tests"], @["--literal"]]
      var expected: seq[string]
      var paths: seq[string]
      for scope in @[newSeq[string]()] & scopes:
        let normalized = scope
        for manifest in [false, true]:
          let id =
            if manifest:
              computeContentId(
                repo, commitState("HEAD"), caManifestV1Sha256, normalized
              )
            else:
              computeContentId(repo, commitState("HEAD"), normalized)
          require id.outcome == coComputed
          let stored = putCertificate(dir / "store", certificateText(id.id))
          require stored.ok
          paths.add stored.path
          expected.add relativeDirOf(certificateText(id.id))
      # Undeclared subsets do not become scopes, and modified state does not
      # substitute for the content actually committed at HEAD.
      var removed: seq[string]
      for scope in [@["src"], @["lib"], @["other"]]:
        let id = computeContentId(repo, commitState("HEAD"), scope)
        require id.outcome == coComputed
        let stored = putCertificate(dir / "store", certificateText(id.id))
        require stored.ok
        removed.add stored.path
      writeFile(repo / "src", "staged\n")
      discard gitIn(repo, ["add", "src"])
      writeFile(repo / "src", "working tree\n")
      let indexBefore = readFile(repo / ".git" / "index")
      for state in [stagedState(), worktreeState()]:
        let id = computeContentId(repo, state)
        require id.outcome == coComputed
        let stored = putCertificate(dir / "store", certificateText(id.id))
        require stored.ok
        removed.add stored.path
      for path in paths & removed:
        ageTree(path.parentDir, 1000)
      let run = runCliProcess(
        [
          "prune", "--keep", "0", "--paths", "src", "lib", "--paths", "tests",
          "--paths", "--", "--literal",
        ],
        storeEnv(dir / "store"),
        cwd = repo,
      )
      checkpoint run.errors
      check run.exitCode == 0
      for path in paths:
        check fileExists(path)
      for path in removed:
        check not fileExists(path)
      expected.sort()
      check contentDirs(dir / "store") == expected
      check readFile(repo / ".git" / "index") == indexBefore
      check readFile(repo / "src") == "working tree\n"

  test "prune_protects_the_scopes_the_repository_declares":
    # Tooling §2 and §3.1, Transport §2.5: a scope the repository declares in
    # git configuration is protected as a `--paths` group is, in both
    # algorithms and from HEAD's tree; an undeclared scope (here a subset of
    # a declared one) is not; and an invalid declaration aborts pruning
    # before anything, leftovers included, is removed.
    for format in ["sha1", "sha256"]:
      let dir = scratchDir()
      defer:
        cleanup(dir)
      let repo = newRepo(format)
      defer:
        cleanup(repo)
      createDir(repo / "src")
      for name in ["src/a b", "lib", "docs"]:
        writeFile(repo / name, name & " committed\n")
      commitAll(repo)
      discard gitIn(repo, ["config", "--add", "testCertificatesScope.code.path", "src"])
      discard gitIn(repo, ["config", "--add", "testCertificatesScope.code.path", "lib"])
      var kept, removed: seq[string]
      proc store(scope: seq[string], manifest: bool): string =
        let id =
          if manifest:
            computeContentId(repo, commitState("HEAD"), caManifestV1Sha256, scope)
          else:
            computeContentId(repo, commitState("HEAD"), scope)
        require id.outcome == coComputed
        let stored = putCertificate(dir / "store", certificateText(id.id))
        require stored.ok
        ageTree(stored.path.parentDir, 1000)
        stored.path

      for manifest in [false, true]:
        kept.add store(@[], manifest)
        kept.add store(@["src", "lib"], manifest)
        removed.add store(@["src"], manifest)
        removed.add store(@["docs"], manifest)

      # Invalid: a misspelt key beside the valid one. Nothing goes, not
      # even an interrupted prune's leftover.
      discard gitIn(repo, ["config", "testCertificatesScope.code.paths", "docs"])
      let leftover = dir / "store" / "v1" / ("git-tree-" & format) / ".leftover"
      createDir(leftover)
      let refused =
        runCliProcess(["prune", "--keep", "0"], storeEnv(dir / "store"), cwd = repo)
      checkpoint refused.errors
      check refused.exitCode == 1
      check "invalid scope declaration" in refused.errors
      check "testcertificatesscope.code.paths" in refused.errors
      for path in kept & removed:
        check fileExists(path)
      check dirExists(leftover)

      discard gitIn(repo, ["config", "--unset", "testCertificatesScope.code.paths"])
      let run =
        runCliProcess(["prune", "--keep", "0"], storeEnv(dir / "store"), cwd = repo)
      checkpoint run.errors
      check run.exitCode == 0
      for path in kept:
        check fileExists(path)
      for path in removed:
        check not fileExists(path)
      check not dirExists(leftover)

      # The library call agrees, and a scope given both ways counts once.
      let both = pruneProtection(repo, @[@["lib", "src"]])
      check both.ok
      check both.ids.len == 4
      check both.ids == pruneProtection(repo).ids

  test "bare repositories protect HEAD, and failed protection never prunes":
    let dir = scratchDir()
    defer:
      cleanup(dir)
    let repo = newRepo()
    defer:
      cleanup(repo)
    writeFile(repo / "f", "committed\n")
    commitAll(repo)
    let bare = dir / "bare.git"
    discard gitIn(dir, ["clone", "--bare", "-q", repo, bare])
    let native = computeContentId(repo, commitState("HEAD"))
    let manifest = computeContentId(repo, commitState("HEAD"), caManifestV1Sha256)
    var paths: seq[string]
    for id in [native.id, manifest.id]:
      let stored = putCertificate(dir / "store", certificateText(id))
      require stored.ok
      paths.add stored.path
      ageTree(stored.path.parentDir, 1000)
    let run =
      runCliProcess(["prune", "--keep", "0"], storeEnv(dir / "store"), cwd = bare)
    checkpoint run.errors
    check run.exitCode == 0
    for path in paths:
      check fileExists(path)
    let leftover =
      dir / "store" / "v1" / "git-tree-sha1" / (".old" & RemovalMarker & "1")
    createDir(leftover)
    writeFile(leftover / "partial", "keep on refusal")
    for args in [@["--paths"], @["--paths", "../bad"], @["--paths", "f", "--paths"]]:
      check runCliProcess(
        @["prune", "--keep", "0"] & args, storeEnv(dir / "store"), cwd = repo
      ).exitCode == 2
      for path in paths:
        check fileExists(path)
      check dirExists(leftover)
    let outside = runCliProcess(
      ["prune", "--keep", "0", "--paths", "f"], storeEnv(dir / "store"), cwd = dir
    )
    check outside.exitCode == 1
    check dirExists(leftover)
    let unborn = newRepo()
    defer:
      cleanup(unborn)
    let requested = runCliProcess(
      ["prune", "--keep", "0", "--paths", "f"], storeEnv(dir / "store"), cwd = unborn
    )
    check requested.exitCode == 1
    for path in paths:
      check fileExists(path)
    check dirExists(leftover)
    let noHead = headContentIds(unborn)
    check noHead.ok
    check noHead.ids.len == 0
    when not defined(windows):
      let account = recipientAccount()
      let partition = dir / "system" / account
      createDir(partition)
      var systemPaths: seq[string]
      for id in [native.id, manifest.id]:
        let stored = putCertificate(partition, certificateText(id), system = true)
        checkpoint stored.problem
        require stored.ok
        systemPaths.add stored.path
        ageTree(stored.path.parentDir, 1000)
      let systemRun = runCliProcess(
        ["prune", "--keep", "0", "--system", account],
        storeEnv(dir / "store", dir / "system"),
        cwd = repo,
      )
      checkpoint systemRun.errors
      check systemRun.exitCode == 0
      for path in systemPaths:
        check fileExists(path)
    # Break a real committed blob: native HEAD still resolves, but manifest
    # computation fails. No content or interrupted-prune leftover may go.
    let blob = gitIn(repo, ["rev-parse", "HEAD:f"]).strip()
    removeFile(repo / ".git" / "objects" / blob[0 .. 1] / blob[2 ..^ 1])
    let broken =
      runCliProcess(["prune", "--keep", "0"], storeEnv(dir / "store"), cwd = repo)
    checkpoint broken.errors
    check broken.exitCode == 1
    for path in paths:
      check fileExists(path)
    check dirExists(leftover)

  test "damaged repository discovery refuses before deleting contents or leftovers":
    let dir = scratchDir()
    defer:
      cleanup(dir)
    let repo = newRepo()
    defer:
      cleanup(repo)
    writeFile(repo / "f", "committed\n")
    commitAll(repo)
    let bare = dir / "bare.git"
    discard gitIn(dir, ["clone", "--bare", "-q", repo, bare])
    let stored = putCertificate(dir / "store", certificateText(idOf(73)))
    require stored.ok
    ageTree(stored.path.parentDir, 1000)
    let leftover =
      dir / "store" / "v1" / "git-tree-sha1" / (".old" & RemovalMarker & "1")
    createDir(leftover)
    writeFile(leftover / "partial", "retain on refusal")
    for repository in [repo, bare]:
      let head = (if repository == repo: repo / ".git" else: bare) / "HEAD"
      let original = readFile(head)
      for missing in [false, true]:
        if missing:
          removeFile(head)
        else:
          writeFile(head, "damaged\n")
        createDir(repository / "subdirectory")
        for cwd in [repository, repository / "subdirectory"]:
          let run =
            runCliProcess(["prune", "--keep", "0"], storeEnv(dir / "store"), cwd = cwd)
          checkpoint run.errors
          check run.exitCode == 1
          check fileExists(stored.path)
          check dirExists(leftover)
        writeFile(head, original)
    check not headContentIds(dir / "missing").ok
    let noGit = runCliProcess(
      ["prune", "--keep", "0"],
      storeEnv(dir / "store") & @[("PATH", dir / "no-executables")],
      cwd = repo,
    )
    checkpoint noGit.errors
    check noGit.exitCode == 1
    check fileExists(stored.path)
    check dirExists(leftover)

  test "prune --system prunes a partition its owner holds, and refuses a link":
    when defined(windows):
      # POSIX only: `prune --system` is unsupported on Windows
      # (docs/users/README.md).
      skip()
    else:
      let dir = scratchDir()
      defer:
        cleanup(dir)
      let account = recipientAccount()
      let partition = dir / "system" / account
      createDir(partition)
      for i in 0 ..< 3:
        let p = putCertificate(partition, certificateText(idOf(i)), system = true)
        check p.ok
        ageTree(p.path.parentDir, 1000 + i)
      var run = runCliProcess(
        ["prune", "--system", account, "--keep", "1"],
        storeEnv(dir / "u", dir / "system"),
        cwd = dir,
      )
      check run.exitCode == 0
      check contentDirs(partition).len == 1
      # A partition replaced by a link is refused.
      moveDir(partition, dir / "real")
      createSymlink(dir / "real", partition)
      run = runCliProcess(
        ["prune", "--system", account, "--keep", "0"],
        storeEnv(dir / "u", dir / "system"),
        cwd = dir,
      )
      check run.exitCode == 1
      check "symbolic link" in run.errors
      check contentDirs(dir / "real").len == 1

  test "prune_renames_aside_so_a_retrying_writer_survives":
    let dir = scratchDir()
    defer:
      cleanup(dir)
    let store = dir / "store"
    let id = idOf(7)
    let first = certificateText(id, targets = @["first"])
    let retrying = certificateText(id, targets = @["retrying"])
    let contentDir = store / toNative(relativeOf(first)).parentDir
    var observedDetached = false
    var retryingProcess: Process
    let retryPath = store / toNative(relativeOf(retrying))
    let incoming = dir / "retrying.toml"
    writeFile(incoming, retrying)
    defer:
      if retryingProcess != nil:
        retryingProcess.close()
    # The clock the prune's being-written guards compare with, far enough
    # ahead that the writer's fresh directory and temporary file do not
    # protect it: this test is about what happens when a prune DOES choose a
    # directory a writer is in, which the guards only make unlikely.
    let later = getTime() + initDuration(hours = 2)

    let hook: PutStepHook = proc(attempt: int) =
      {.cast(gcsafe).}:
        if attempt != 0:
          return
        # The writer has created the directory and flushed its temporary
        # file; now a prune runs to completion.
        let pruned = pruneRoot(
          store,
          keep = 0,
          now = later,
          onStep = proc(stage: PruneStage, relative: string) =
            {.cast(gcsafe).}:
              if stage == psDetached:
                # One atomic step has taken the directory out of the store: its
                # path is gone, the renamed tree holds the writer's temporary file.
                observedDetached = true
                check not dirExists(contentDir)
                let aside = dotNames(store)
                check aside.len == 1
                check toSeq(walkDir(aside[0])).len == 1
                # Another writer starts while the old directory is detached.
                # It waits on the first writer's root lock. A synchronous call
                # here would deadlock: serialized writers cannot interleave in
                # the old test's way, but pruning still can detach the directory.
                var env = newStringTable(modeCaseSensitive)
                for key, value in envPairs():
                  env[key] = value
                env["TEST_CERTIFICATES_DIR"] = store
                retryingProcess = startProcess(
                  cliBinary(), args = @["put", incoming], env = env, options = {}
                )
          ,
        )
        check pruned.removed == @[relativeDirOf(first)]
        check pruned.errors.len == 0

    let r = putCertificate(store, first, beforeRename = hook)
    check observedDetached
    # The queued writer succeeds after the interrupted writer releases its
    # lock. Neither the detached tree's deletion nor the retry removes it.
    require retryingProcess != nil
    check retryingProcess.waitForExit() == 0
    check fileExists(retryPath)
    check readFile(retryPath) == retrying
    # The interrupted writer noticed (its temporary file vanished with the
    # tree), recreated the directory and retried once.
    check r.ok
    check r.retried
    check readFile(r.path) == first
    check dotNames(store).len == 0
    check toSeq(walkDir(contentDir)).len == 2

  test "a writer whose directory is renamed aside under it retries into the store":
    # The other half of the race: the directory is renamed aside AFTER the
    # writer opened it and before its rename, and not yet deleted. The rename
    # then lands in the renamed-aside tree; the writer must notice that the
    # path no longer leads to the directory it wrote into, and retry.
    let dir = scratchDir()
    defer:
      cleanup(dir)
    let store = dir / "store"
    let text = certificateText(idOf(8))
    let contentDir = store / toNative(relativeOf(text)).parentDir
    let aside = contentDir.parentDir / (".x" & RemovalMarker & "test")
    let hook: PutStepHook = proc(attempt: int) =
      {.cast(gcsafe).}:
        if attempt == 0:
          moveDir(contentDir, aside)
    let r = putCertificate(store, text, beforeRename = hook)
    check r.ok
    check r.retried
    check readFile(r.path) == text
    check r.path.parentDir == contentDir
    # The leftover is any pruner's to delete, and is not counted.
    let pruned = pruneRoot(store, keep = 0, now = getTime())
    check pruned.leftovers == @[aside]
    check pruned.removed.len == 0 # the fresh directory is being written into
    check not dirExists(aside)

  test "a_directory_recreated_at_the_same_path_is_retried_into":
    # The race above, one step further: after the prune moved the directory
    # aside, another producer recreated it at the same path before this
    # writer's rename. The path exists again, so only the directory's
    # identity (POSIX) or the writer's vanished temporary file (Windows)
    # shows that the write went, or would go, into the tree that left the
    # store. The writer must retry once, into the new directory
    # (Transport §2.5).
    let dir = scratchDir()
    defer:
      cleanup(dir)
    let store = dir / "store"
    let text = certificateText(idOf(11))
    let contentDir = store / toNative(relativeOf(text)).parentDir
    let aside = contentDir.parentDir / (".x" & RemovalMarker & "recreated")
    var attempts: seq[int]
    let hook: PutStepHook = proc(attempt: int) =
      {.cast(gcsafe).}:
        attempts.add attempt
        if attempt == 0:
          moveDir(contentDir, aside)
          createDir(contentDir)
          setFilePermissions(contentDir, {fpUserRead, fpUserWrite, fpUserExec})
    let r = putCertificate(store, text, beforeRename = hook)
    checkpoint r.problem
    check attempts == @[0, 1]
    check r.ok
    check r.retried
    check r.path.parentDir == contentDir
    check readFile(r.path) == text
    # The first attempt's file went with the moved tree: one entry, a record
    # on POSIX (renamed into the tree it held) or the temporary file on
    # Windows. Either way a leftover any prune deletes.
    check toSeq(walkDir(aside)).len == 1
    let pruned = pruneRoot(store, keep = 0, now = getTime())
    check pruned.leftovers == @[aside]
    check not dirExists(aside)
    check readFile(r.path) == text

  test "a_prune_between_finding_and_judging_the_stored_copy_costs_one_retry":
    # A writer finds a file under the record's name; before it judges that
    # file (a relay reads it, the signing writer checks its owner), a prune
    # takes the directory: renamed aside and deleted. The judgement is then
    # about nothing the store holds, so it costs the one retry of
    # Transport §2.5, into a directory the retry recreates, as every other
    # loss of the directory does. Sampled by
    # a_prune_racing_publishes_loses_no_record; here it is pinned.
    for signer in [false, true]:
      let dir = scratchDir()
      defer:
        cleanup(dir)
      let store = dir / "store"
      let text = certificateText(idOf(12), signed = true)
      require putOwnSignedCertificate(store, text).ok
      var attempts: seq[int]
      var removed: seq[string]
      let hook: PutStepHook = proc(attempt: int) =
        {.cast(gcsafe).}:
          attempts.add attempt
          if attempt == 0:
            # A clock two hours ahead, so the prune does not see the
            # directory as being written into.
            removed = pruneRoot(
              store, keep = 0, now = getTime() + initDuration(hours = 2)
            ).removed
      let r =
        if signer:
          putOwnSignedCertificate(store, text, beforeInspect = hook)
        else:
          putCertificate(store, text, beforeInspect = hook)
      checkpoint (if signer: "signer: " else: "relay: ") & r.problem
      check removed == @[relativeDirOf(text)]
      # Attempt 1 finds nothing under the name: the hook is not called again.
      check attempts == @[0]
      check r.ok
      check r.retried
      check not r.kept
      check readFile(r.path) == text
      check dotNames(store).len == 0

  test "the_windows_writer_retries_by_directory_identity":
    # The Windows writer has no descriptor to hold its directory by, so it
    # compares the directory's identity when the attempt began with what is
    # at the path after the rename, after a keep and after a failed rename.
    # The decision is pure, so it is checked here on every platform; the
    # writer itself runs only on Windows.
    let written = "7:4096"
    check not directoryLeftStore(written, written) # still the store's
    check directoryLeftStore(written, "") # moved aside, nothing at the path
    check directoryLeftStore(written, "7:8192") # recreated at the same path
    check directoryLeftStore(written, "8:4096") # another volume's directory
    # An identity unreadable at the start decides nothing.
    check not directoryLeftStore("", "")
    check not directoryLeftStore("", written)

  test "a content directory whose records pass MAX_PATH is removed whole":
    # Windows: the directory renamed aside for removal fits under MAX_PATH
    # (260) while the record inside it does not. Removing the tree by the
    # directory's own (short) path built the record's path in the plain form,
    # which Windows cannot resolve, and `removeFile` reported that as success:
    # the directory was left behind, non-empty, and the prune failed. The root
    # is sized so the renamed-aside directory lands well inside that window;
    # on POSIX the same layout must simply be pruned.
    let dir = scratchDir()
    defer:
      cleanup(dir)
    let digest = repeat('7', 64)
    let id = "git-tree-sha256:" & digest
    const asideTarget = 205 # within [190, 240): fits; its record (+70) does not
    let suffix = removalName(digest).len # the renamed-aside name's length
    let rootLen = asideTarget - suffix - len("/v1/git-tree-sha256/")
    let padLen = rootLen - dir.len - 1
    if padLen < 1:
      # The layout is placed from the caller's temporary directory; a long
      # one (TMPDIR under a deep scratch path) leaves no room to put the
      # renamed-aside directory inside the window. That is the caller's
      # environment, not a fault of the prune.
      echo "    SKIP: the temporary directory '" & dir & "' is " & $dir.len &
        " characters, too long to place the renamed-aside directory at " & $asideTarget &
        "; run with a shorter TMPDIR (TEMP on Windows)"
      skip()
    else:
      let root = dir / repeat('p', padLen)
      let stored = putCertificate(root, certificateText(id))
      require stored.ok
      let asideLen = stored.path.parentDir.parentDir.len + 1 + suffix
      checkpoint "renamed-aside directory: " & $asideLen & " characters"
      require asideLen in 195 ..< 230
      require asideLen + 1 + stored.path.extractFilename.len >= 260
      ageTree(stored.path.parentDir, 1000)
      let run = runCliProcess(["prune", "--keep", "0"], storeEnv(root), cwd = dir)
      checkpoint run.errors
      check run.exitCode == 0
      check run.output.strip() == "v1/git-tree-sha256/" & digest
      check contentDirs(root).len == 0
      check dotNames(root).len == 0

  test "a_removal_in_progress_cannot_reach_the_writers_retry":
    let dir = scratchDir()
    defer:
      cleanup(dir)
    let store = dir / "store"
    let text = certificateText(idOf(9), signed = true)
    let relativeDir = relativeDirOf(text)
    # Published, then made old: nothing protects it from the prune.
    let first = putOwnSignedCertificate(store, text)
    require first.ok
    ageTree(store / toNative(relativeDir), 86400)
    toPruner.open()
    toWriter.open()
    lockstepLog.open()
    defer:
      toPruner.close()
      toWriter.close()
      lockstepLog.close()
    var pruner: Thread[string]
    # The standard library's thread wrapper has a bare ``except``; its
    # deprecation warning is the library's, not this file's.
    {.push warning[BareExcept]: off.}
    createThread(pruner, lockstepPruner, store)
    {.pop.}
    # The prune has chosen the directory, and waits.
    check toWriter.awaitMessage() == $psChosen
    # The signing writer replaces the stored copy, so every attempt writes a
    # temporary file and renames it.
    let hook: PutStepHook = proc(attempt: int) =
      {.cast(gcsafe).}:
        lockstepLog.send "writer attempt " & $attempt & " before rename"
        toPruner.send "go"
        discard toWriter.awaitMessage()
    let written = putOwnSignedCertificate(store, text, beforeRename = hook)
    toPruner.send "go" # if the writer stopped early, let the prune finish
    joinThread(pruner)
    var log: seq[string]
    while true:
      let (ok, entry) = lockstepLog.tryRecv()
      if not ok:
        break
      log.add entry
    checkpoint log.join("\n") & "\nproblem: " & written.problem
    check log ==
      @[
        $psChosen & " " & relativeDir,
        "writer attempt 0 before rename",
        $psDetached & " " & relativeDir,
        "writer attempt 1 before rename",
        "prune finished: removed 1, errors 0",
      ]
    check written.ok
    check written.retried
    check readFile(written.path) == text
    # The record and the lock, and nothing else: no temporary file, nothing
    # left aside.
    var files: seq[string]
    for path in walkDirRec(store, relative = true):
      files.add path.replace('\\', '/')
    files.sort()
    check files == @[".write-lock", written.relative]
    check dotNames(store).len == 0

  test "a_prune_racing_publishes_loses_no_record":
    let dir = scratchDir()
    defer:
      cleanup(dir)
    let store = dir / "store"
    let text = certificateText(idOf(10), signed = true)
    let record = store / toNative(relativeOf(text))
    let contentDir = record.parentDir
    let expected = dir / "expected.toml"
    writeFile(expected, text)
    let stop = dir / "stop"
    var env = newStringTable(modeCaseSensitive)
    for key, value in envPairs():
      env[key] = value
    env[RaceRootVariable] = store
    env[RaceStopVariable] = stop
    env[RaceRecordVariable] = record
    env[RaceExpectedVariable] = expected
    let pruner =
      startProcess(getAppFilename(), args = [], env = env, options = {poStdErrToStdOut})
    defer:
      pruner.close()
    var writes, failures, partial, vanished, retries = 0
    let deadline = getTime() + initDuration(seconds = 3)
    while getTime() < deadline:
      # Old, so the pruner may take it while this write is under way.
      if dirExists(contentDir):
        try:
          setLastModificationTime(contentDir, getTime() - initDuration(days = 1))
        except OSError:
          discard
      # Alternately as the signing writer, which renames a new file into
      # place every time, and as a relay, which keeps the stored signed copy.
      let r =
        if writes mod 2 == 0:
          putOwnSignedCertificate(store, text)
        else:
          putCertificate(store, text)
      inc writes
      if r.retried:
        inc retries
      if not r.ok:
        inc failures
        checkpoint "write " & $writes & " failed: " & r.problem
        continue
      # The record may already be gone: a prune that chose the directory
      # while it was old, before this write, can still detach it after the
      # write returned (Transport §2.5: any file may disappear at any time).
      # What is there is the whole record.
      try:
        if readFile(record) != text:
          inc partial
      except IOError:
        inc vanished
    writeFile(stop, "")
    let output = pruner.outputStream.readAll()
    let pruned = pruner.waitForExit()
    checkpoint output
    echo "    prune race: ",
      output.strip(),
      "; writes=",
      writes,
      " retried=",
      retries,
      " gone after the write=",
      vanished
    check failures == 0
    check partial == 0
    check pruned == 0
    # A pruner that never took the directory raced nothing, and the case
    # would pass without testing anything.
    var removedByPruner = 0
    for field in output.strip().splitWhitespace():
      if field.startsWith("removed="):
        removedByPruner = parseInt(field["removed=".len .. ^1])
    check removedByPruner > 0

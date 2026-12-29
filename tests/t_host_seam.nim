## The content-id host seam (``content_state.ContentIdHost``): a caller that
## runs git through its own process host, reads files through its own file
## access, or words refusals its own way, gets exactly the answers the
## default host gives, and the library never runs git or touches a file
## behind the host's back. Real repositories: an ordinary one, sparse
## checkouts, a blobless partial clone.
##
## * library_host_seam_records_every_git_call — a recording host wrapping
##   ``defaultGitRunner`` answers what the default host answers, every
##   command reaches it (``PATH`` holds no git while it runs, so a command
##   spawned behind its back fails), the recipe's settings are in every
##   recorded command, a host that refuses every command fails the
##   computation with an error, and a host that fails only ``cat-file``
##   fails the manifest with git's message.
## * library_host_seam_routes_the_recipes_file_access — the index copy, its
##   date and the temporary directory go through ``ContentIdFiles``; a
##   failing file operation is a reported failure, never an exception; the
##   temporary directory is removed after a computed, a refused and a failed
##   computation alike.
## * library_host_seam_rewords_refusals
## * library_host_seam_covers_prune_protection — ``pruneProtection`` (what
##   ``prune`` keeps) runs every command through the host, over a repository
##   that declares a scope, and a host that refuses every command makes it
##   fail, so a prune would remove nothing.
##
## The hosts here are not mocks of git or of the filesystem: each wraps the
## default runner or file access, which run the real git and the real
## filesystem. Only the refusing and failing hosts answer by themselves,
## because answering wrongly is what they test.

import std/[os, strutils, unittest]
import ./helpers
import test_certificates
import test_certificates/git

type Recorder = ref object
  calls: seq[GitInvocation]

proc recordingHost(recorder: Recorder, gitExe: string): ContentIdHost =
  ## A host that runs every command with ``gitExe`` and records it.
  let inner = defaultGitRunner(gitExe)
  ContentIdHost(
    runGit: proc(call: GitInvocation): GitRun =
      recorder.calls.add call
      inner(call)
  )

proc sparseRepo(mode: openArray[string]): string =
  ## ``in/a.txt`` and ``out/b.txt`` committed, then a sparse checkout of
  ## ``in/`` (``out/b.txt`` absent and marked skip-worktree).
  result = newRepo()
  createDir(result / "in")
  createDir(result / "out")
  writeFile(result / "in" / "a.txt", "a\n")
  writeFile(result / "out" / "b.txt", "b\n")
  commitAll(result, "base")
  discard gitIn(result, @["sparse-checkout", "set"] & @mode)

proc partialClone(): string =
  ## A blobless clone whose index was read from HEAD and whose promisor
  ## points nowhere: computing an id must not need a missing blob.
  let scratch = scratchDir("tcert-seam-partial-")
  let source = scratch / "source"
  createDir(source)
  discard gitIn(source, ["init", "-q"])
  createDir(source / "src")
  writeFile(source / "src" / "a.c", "int a;\n")
  writeFile(source / "README", "partial\n")
  commitAll(source, "base")
  discard gitIn(source, ["config", "uploadpack.allowFilter", "true"])
  result = scratch / "repo"
  discard gitIn(
    scratch,
    ["clone", "-q", "--no-checkout", "--filter=blob:none", "file://" & source, result],
  )
  discard
    gitIn(result, ["remote", "set-url", "origin", "file://" & scratch / "unreachable"])
  doAssert gitWith(result, ["read-tree", "HEAD"], [NoLazyFetch]).exitCode == 0

type Case = object
  label, repo: string
  state: ContentState
  algorithm: ContentAlgorithm
  native: bool ## The repository's own algorithm (the overload without one).
  scope: seq[string]

proc compute(c: Case, host: ContentIdHost): ComputedContentId =
  if c.native:
    computeContentId(c.repo, c.state, c.scope, host)
  else:
    computeContentId(c.repo, c.state, c.algorithm, c.scope, host)

proc cases(): seq[Case] =
  let plain = newRepo()
  createDir(plain / "src")
  writeFile(plain / "src" / "a.c", "int a;\n")
  writeFile(plain / "README", "plain\n")
  commitAll(plain, "base")
  writeFile(plain / "src" / "a.c", "int a = 1;\n") # a worktree change
  echo "ordinary repository in ", plain
  let sparse = sparseRepo(["--cone", "--sparse-index", "in"])
  echo "sparse checkout in ", sparse
  let partial = partialClone()
  echo "partial clone in ", partial
  for (label, repo) in [("ordinary", plain), ("sparse", sparse), ("partial", partial)]:
    for state in [commitState("HEAD"), stagedState(), worktreeState()]:
      if repo == partial and state.kind == skWorktree:
        continue # its working tree is empty: every file is deleted
      for scope in [newSeq[string](), @["src"], @["in"]]:
        result.add Case(
          label: label, repo: repo, state: state, native: true, scope: scope
        )
        for algorithm in [caGitTreeSha1, caManifestV1Sha256]:
          if algorithm == caManifestV1Sha256 and repo == partial:
            continue # a manifest reads every blob, which the clone lacks
          result.add Case(
            label: label, repo: repo, state: state, algorithm: algorithm, scope: scope
          )

proc describe(c: Case): string =
  c.label & " " & $c.state.kind & " " & (if c.native: "native" else: $c.algorithm) &
    " scope=" & c.scope.join(",")

proc envHas(call: GitInvocation, name: string): bool =
  for (k, _) in call.env:
    if k == name:
      return true
  false

suite "content-id host seam":
  test "library_host_seam_records_every_git_call":
    let gitExe = findExe("git")
    require gitExe.len > 0
    let all = cases()
    var expected: seq[ComputedContentId]
    for c in all:
      expected.add compute(c, ContentIdHost())
    # The default host computed ids and refused the sparse working tree.
    var computedAny, refusedAny = false
    for e in expected:
      computedAny = computedAny or e.outcome == coComputed
      refusedAny = refusedAny or e.outcome == coNoContentId
    check computedAny
    check refusedAny

    # (1), (2): with no git on PATH, only the host can run one; a command the
    # library spawned itself would fail and change the answer.
    let recorder = Recorder()
    let host = recordingHost(recorder, gitExe)
    let noGit = scratchDir("tcert-seam-nogit-")
    let savedPath = getEnv("PATH")
    putEnv("PATH", noGit)
    var answers: seq[ComputedContentId]
    var protection: HeadContentIds
    try:
      for c in all:
        answers.add compute(c, host)
      protection = headContentIds(all[0].repo, @[@["src"]], host)
    finally:
      putEnv("PATH", savedPath)
    for i, c in all:
      checkpoint describe(c)
      check answers[i] == expected[i]
    check protection.ok
    check protection == headContentIds(all[0].repo, @[@["src"]])

    # (3): the recipe's settings are in the commands the host was given.
    check recorder.calls.len > 0
    var indexCalls, writeTrees = 0
    for call in recorder.calls:
      checkpoint call.args.join(" ")
      check call.envHas("GIT_OPTIONAL_LOCKS")
      check call.envHas("GIT_GLOB_PATHSPECS")
      if call.envHas("GIT_INDEX_FILE"):
        inc indexCalls
        check call.args.len > 6
        check call.args[0 .. 5] ==
          @[
            "-c", "core.splitIndex=false", "-c", "core.fsmonitor=false", "-c",
            "sparse.expectFilesOutsideOfPatterns=true",
          ]
      if "write-tree" in call.args:
        inc writeTrees
        check "--missing-ok" in call.args
    check indexCalls > 0
    check writeTrees > 0

    # A host that runs nothing: every computation fails, with an error.
    let refusing = ContentIdHost(
      runGit: proc(call: GitInvocation): GitRun =
        GitRun(started: false, failure: "this host runs no git")
    )
    for c in all:
      checkpoint describe(c)
      let refused = compute(c, refusing)
      check refused.outcome == coFailed
      check "this host runs no git" in refused.problem
    check not headContentIds(all[0].repo, host = refusing).ok

    # A host that fails only `cat-file`: the manifest, which reads every
    # blob, fails with git's own message, never with the digest of a blob
    # it did not read. The git-tree ids, which read no blob, still compute.
    let planted = "fatal: planted failure reading a blob"
    let inner = defaultGitRunner(gitExe)
    let noBlobs = ContentIdHost(
      runGit: proc(call: GitInvocation): GitRun =
        {.cast(gcsafe).}:
          if "cat-file" in call.args:
            GitRun(started: true, exitCode: 128, stderr: planted & "\n")
          else:
            inner(call)
    )
    for c in all:
      if c.native or c.algorithm != caManifestV1Sha256 or c.label != "ordinary" or
          c.scope == @["in"]: # no blob in scope, so nothing to read
        continue
      checkpoint describe(c)
      let unread = compute(c, noBlobs)
      check unread.outcome == coFailed
      check unread.id == ""
      check planted in unread.problem
    let tree = computeContentId(all[0].repo, worktreeState(), host = noBlobs)
    check tree.outcome == coComputed
    check tree == computeContentId(all[0].repo, worktreeState())

  test "library_host_seam_routes_the_recipes_file_access":
    let repo = newRepo()
    writeFile(repo / "a.txt", "a\n")
    commitAll(repo, "base")
    writeFile(repo / "a.txt", "a, changed\n")
    echo "file access in ", repo
    var operations: seq[string]
    let std = defaultContentIdFiles()
    var files = ContentIdFiles() # symlinkExists left nil: the default is used
    files.createTempDir = proc(prefix, suffix: string): string =
      {.cast(gcsafe).}:
        result = std.createTempDir(prefix, suffix)
        operations.add "createTempDir " & result
    files.removeDir = proc(path: string) =
      {.cast(gcsafe).}:
        operations.add "removeDir " & path
        std.removeDir(path)
    files.fileExists = proc(path: string): bool =
      {.cast(gcsafe).}:
        operations.add "fileExists " & path
        std.fileExists(path)
    files.dirExists = proc(path: string): bool =
      {.cast(gcsafe).}:
        operations.add "dirExists " & path
        std.dirExists(path)
    files.copyFile = proc(source, dest: string) =
      {.cast(gcsafe).}:
        operations.add "copyFile " & source & " " & dest
        std.copyFile(source, dest)
    files.setModificationTime = proc(path: string, unixSeconds: int64) =
      {.cast(gcsafe).}:
        operations.add "setModificationTime " & path & " " & $unixSeconds
        std.setModificationTime(path, unixSeconds)
    let host = ContentIdHost(files: files)
    let computed = computeContentId(repo, worktreeState(), host = host)
    check computed == computeContentId(repo, worktreeState())
    check computed.outcome == coComputed
    checkpoint operations.join("\n")
    require operations.len == 5
    let scratch = operations[0].split(' ', 1)[1]
    let index = scratch / "index"
    check operations[1].startsWith("fileExists ")
    check operations[1].endsWith(DirSep & "index")
    check operations[2 .. 4] ==
      @[
        "copyFile " & operations[1].split(' ', 1)[1] & " " & index,
        "setModificationTime " & index & " " & $StatDistrustTime,
        "removeDir " & scratch,
      ]

    check not dirExists(scratch)

    # A refused computation (Content-Id §3) removes its temporary directory.
    discard gitIn(repo, ["update-index", "--assume-unchanged", "a.txt"])
    operations.setLen 0
    let refused = computeContentId(repo, worktreeState(), host = host)
    check refused.outcome == coNoContentId
    checkpoint operations.join("\n")
    require operations.len > 0 and operations[0].startsWith("createTempDir ")
    let refusedScratch = operations[0].split(' ', 1)[1]
    check operations[^1] == "removeDir " & refusedScratch
    check not dirExists(refusedScratch)
    discard gitIn(repo, ["update-index", "--no-assume-unchanged", "a.txt"])

    # A file operation that fails is the computation's failure, reported,
    # and its temporary directory is removed all the same.
    files.copyFile = proc(source, dest: string) =
      raise newException(IOError, "this host copies nothing")
    operations.setLen 0
    let failing =
      computeContentId(repo, worktreeState(), host = ContentIdHost(files: files))
    check failing.outcome == coFailed
    check "this host copies nothing" in failing.problem
    checkpoint operations.join("\n")
    require operations.len > 0 and operations[0].startsWith("createTempDir ")
    let failedScratch = operations[0].split(' ', 1)[1]
    check operations[^1] == "removeDir " & failedScratch
    check not dirExists(failedScratch)

    # Outside a repository, the metadata probes go through the host too.
    let outside = scratchDir("tcert-seam-outside-")
    operations.setLen 0
    check headContentIds(outside, host = host) == headContentIds(outside)
    check ("fileExists " & outside / ".git") in operations
    check ("dirExists " & outside / "objects") in operations

  test "library_host_seam_rewords_refusals":
    let repo = sparseRepo(["--cone", "in"])
    let refused = computeContentId(repo, worktreeState())
    require refused.outcome == coNoContentId
    require refused.refusals.len == 1
    check refusalMessage(ContentIdHost(), refused.refusals[0]) ==
      $ncSkipWorktree & ": out/b.txt"
    var host = ContentIdHost()
    host.refusalTexts[ncSkipWorktree] = "outside the checked-out part"
    check refusalMessage(host, refused.refusals[0]) ==
      "outside the checked-out part: out/b.txt"
    let report = find(
      StoreRoots(),
      FindQuery(byContent: false, repository: repo, state: worktreeState(), host: host),
    )
    checkpoint report.problems.join("\n")
    check report.computed.refusals == refused.refusals
    var found = false
    for p in report.problems:
      found = found or "; outside the checked-out part: out/b.txt" in p
    check found

  test "library_host_seam_covers_prune_protection":
    let gitExe = findExe("git")
    require gitExe.len > 0
    let repo = newRepo()
    createDir(repo / "src")
    createDir(repo / "lib")
    writeFile(repo / "src" / "a.c", "int a;\n")
    writeFile(repo / "lib" / "b.c", "int b;\n")
    writeFile(repo / "README", "prune\n")
    commitAll(repo, "base")
    discard gitIn(repo, ["config", "testCertificatesScope.code.path", "src"])
    echo "prune protection in ", repo
    let expected = pruneProtection(repo, @[@["lib"]])
    require expected.ok
    # HEAD's tree unscoped, in `lib` and in the declared `src`, in both
    # algorithms: six distinct ids.
    check expected.ids.len == 6

    # With no git on PATH, only the host can run one.
    let recorder = Recorder()
    let host = recordingHost(recorder, gitExe)
    let noGit = scratchDir("tcert-seam-nogit-")
    let savedPath = getEnv("PATH")
    putEnv("PATH", noGit)
    var answer: HeadContentIds
    try:
      answer = pruneProtection(repo, @[@["lib"]], host)
    finally:
      putEnv("PATH", savedPath)
    checkpoint answer.problem
    check answer == expected
    var readDeclaration = false
    for call in recorder.calls:
      readDeclaration = readDeclaration or "--get-regexp" in call.args
    check readDeclaration

    # A host that runs nothing: no protection, so a prune removes nothing.
    let refusing = ContentIdHost(
      runGit: proc(call: GitInvocation): GitRun =
        GitRun(started: false, failure: "this host runs no git")
    )
    let refused = pruneProtection(repo, @[@["lib"]], refusing)
    check not refused.ok
    check "this host runs no git" in refused.problem

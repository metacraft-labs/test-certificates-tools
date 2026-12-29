## find: Transport §2.4 and §5, Content-Id §4.1 and §5, Tooling §2 — against
## real git repositories, a real store and the built executable.
##
## * find_unions_user_and_system_roots
## * find_staged_and_worktree_compute_the_content_id_without_touching_the_index
## * a_partially_staged_file_has_its_staged_and_its_working_tree_content
## * worktree_id_of_a_sparse_checkout_refuses_absent_files_in_scope
## * worktree_id_refuses_a_file_written_back_outside_the_sparse_checkout
## * staged_id_of_a_partial_clone_needs_no_missing_blob
## * staged_id_of_a_sparse_checkout_is_the_tree_the_commit_records
## * a_scoped_id_computed_from_a_subdirectory_equals_the_top_level_one
## * a_repository_with_no_index_has_the_empty_tree_and_gets_no_index
## * the working-tree id reads content, not stat data (racy git) — with and
##   without a split index
## * scope_paths_are_literal_whatever_they_look_like
## * a_sha256_repository_computes_git_tree_sha256_and_refuses_sha1
## * a_split_index_is_neither_modified_nor_added_to
## * a_filesystem_monitor_is_not_trusted_for_content
## * a_modified_nested_repository_has_no_working_tree_id
## * find_reports_none_found_apart_from_uncomputable — also: the library
##   refuses an empty or option-like revision, and an unmerged refusal
##   leaves the user's index byte-identical.
## * find_distinguishes_completed_empty_searches_and_unresolved_roots
## * find_distinguishes_unreadable_roots_from_empty_searches
##
## Permission cases remove read access on each root and its content directory,
## restore it before asserting, and require a non-root POSIX user. Both root
## orders run against the real built binary; neither root may hide the other.
##
## Expected content ids are derived independently of the code under test
## wherever that is possible: with ordinary porcelain in a COPY of the
## repository (``git add -u``, ``git rm --cached``, ``git write-tree``), or in
## a fresh repository holding only the in-scope files. No mocks.

import std/[algorithm, sequtils, unittest]
import ./helpers
import test_certificates

when not defined(windows):
  import std/posix except Time

proc putAt(root, text: string): string =
  let r = putCertificate(root, text)
  doAssert r.ok, r.problem
  r.path

proc treeOfFreshRepo(files: openArray[(string, string)]): string =
  ## The tree id of a fresh repository holding exactly ``files``.
  let repo = newRepo()
  defer:
    cleanup(repo)
  for (path, content) in files:
    createDir((repo / path).parentDir)
    writeFile(repo / path, content)
  discard gitIn(repo, ["add", "-A"])
  gitIn(repo, ["write-tree"]).strip()

proc copyRepo(repo: string): string =
  ## A full copy (working tree and .git) for independent derivations.
  result = scratchDir("tcert-copy-")
  removeDir(result)
  copyDirWithPermissions(repo, result)

const SparseCheckouts = [
  # The three ways `git sparse-checkout set` builds a sparse checkout, each
  # leaving `out/` outside the patterns: non-cone patterns, cone mode, and
  # cone mode with a sparse index (where `out/` is one directory entry
  # until something expands the index). git-sparse-checkout(1).
  @["--no-cone", "/in/"],
  @["--cone", "in"],
  @["--cone", "--sparse-index", "in"],
]

proc sparseRepo(mode: seq[string]): string =
  ## A repository committing ``in/a.txt`` and ``out/b.txt``, then made a
  ## real sparse checkout of ``in/`` by ``git sparse-checkout set <mode>``.
  ## The sparse checkout removes ``out/b.txt`` from the working tree and
  ## marks its index entry skip-worktree.
  result = newRepo()
  createDir(result / "in")
  createDir(result / "out")
  writeFile(result / "in" / "a.txt", "a\n")
  writeFile(result / "out" / "b.txt", "b\n")
  commitAll(result, "base")
  discard gitIn(result, @["sparse-checkout", "set"] & mode)

suite "find":
  test "find_unions_user_and_system_roots":
    let dir = scratchDir()
    defer:
      cleanup(dir)
    let account = myAccount()
    let user = dir / "user"
    let partition = dir / "system" / account
    createDir(partition)
    let content = "git-tree-sha1:2222222222222222222222222222222222222222"
    let signed = certificateText(content, signed = true)
    let noBlock = signed.split("\n[certificate.signature]")[0] & "\n"
    let both = certificateText(content, targets = @["t-both"])
    let systemOnly = certificateText(content, targets = @["t-system"])
    # The same name in both roots, differing copies: the user root holds the
    # record without its signature, the system root the signed one.
    let userNoBlock = putAt(user, noBlock)
    let systemSigned = putAt(partition, signed)
    check userNoBlock.extractFilename == systemSigned.extractFilename
    # The same name in both roots, byte-identical: one candidate.
    let userBoth = putAt(user, both)
    let systemBoth = putAt(partition, both)
    let systemOnlyPath = putAt(partition, systemOnly)
    let contentDir = userBoth.parentDir
    # A record whose own content is not its directory's: reported, ignored.
    let other =
      certificateText("git-tree-sha1:3333333333333333333333333333333333333333")
    writeFile(contentDir / (repeat('e', 64) & ".toml"), other)
    # A file that does not parse: still a candidate, with a note.
    let garbled = contentDir / (repeat('f', 64) & ".toml")
    writeFile(garbled, "not a certificate")
    # Never records: a temporary name and a non-.toml file.
    writeFile(contentDir / ".x.toml.tmp-1", both)
    writeFile(contentDir / "README", both)

    var run =
      runCliProcess(["find", "--content", content], storeEnv(user, dir / "system"))
    check run.exitCode == 0
    var listed = run.output.strip().splitLines()
    listed.sort()
    var expected = @[userNoBlock, systemSigned, userBoth, systemOnlyPath, garbled]
    expected.sort()
    check listed == expected
    check systemBoth notin listed
    check ("searched user root " & user & ": " & contentDir & " [listed]") in run.errors
    check ("searched system root " & partition & ": ") in run.errors
    check ("skipped " & systemBoth & ": byte-identical") in run.errors
    check "is not the id of the directory" in run.errors
    check "does not parse as a certificate" in run.errors

    # The library reports the same, with the signedness of each copy.
    let report = findById(
      resolveRoots(
        hostPlatform(),
        proc(n: string): string =
          # A test's body is top-level code, so the variables it declares are
          # globals, and a callback reading one is not inferred gcsafe. It runs on
          # this thread only, which the cast states.
          {.cast(gcsafe).}:
            (
              if n == "TEST_CERTIFICATES_DIR": user
              elif n == "TEST_CERTIFICATES_SYSTEM_DIR": dir / "system"
              else: ""
            ),
        account,
      ),
      content,
    )
    check report.candidates.len == 5
    check report.candidates.filterIt(it.path == systemSigned)[0].signed
    check not report.candidates.filterIt(it.path == userNoBlock)[0].signed

    # An unreadable system root is reported, and the user root still searched.
    when not defined(windows):
      if geteuid() == 0:
        fatal "this test must not run as root: root reads a mode-000 directory"
      setFilePermissions(partition, {})
      run =
        runCliProcess(["find", "--content", content], storeEnv(user, dir / "system"))
      setFilePermissions(partition, {fpUserRead, fpUserWrite, fpUserExec})
      check run.exitCode == 0
      check "[unreadable]" in run.errors
      listed = run.output.strip().splitLines()
      listed.sort()
      expected = @[userNoBlock, userBoth, garbled]
      expected.sort()
      check listed == expected
      # Unreadable below the root: the intermediate directory, not "absent".
      setFilePermissions(partition / "v1", {})
      run =
        runCliProcess(["find", "--content", content], storeEnv(user, dir / "system"))
      setFilePermissions(partition / "v1", {fpUserRead, fpUserWrite, fpUserExec})
      check run.exitCode == 0
      check "[unreadable]" in run.errors
      check "[absent]" notin run.errors

  test "find_staged_and_worktree_compute_the_content_id_without_touching_the_index":
    let dir = scratchDir()
    defer:
      cleanup(dir)
    let store = dir / "store"
    let repo = newRepo()
    defer:
      cleanup(repo)
    for (path, content) in [
      ("a.txt", "a\n"),
      ("src/b.txt", "b\n"),
      ("d.txt", "d\n"),
      ("lit[A]/x", "star\n"),
      ("litA/x", "plain\n"),
      ("other/y", "y\n"),
    ]:
      createDir((repo / path).parentDir)
      writeFile(repo / path, content)
    commitAll(repo, "base")
    # Staged: a modified file and a new file. Unstaged: a modification and a
    # deletion. Untracked: a file that must not count.
    writeFile(repo / "a.txt", "a staged\n")
    writeFile(repo / "c.txt", "new\n")
    discard gitIn(repo, ["add", "a.txt", "c.txt"])
    writeFile(repo / "src/b.txt", "b unstaged\n")
    removeFile(repo / "d.txt")
    writeFile(repo / "untracked.txt", "u\n")

    let indexPath = repo / ".git" / "index"
    let indexBytes = readFile(indexPath)
    let indexMtime = getLastModificationTime(indexPath)

    # Independent derivations, in copies of the repository.
    let stagedCopy = copyRepo(repo)
    defer:
      cleanup(stagedCopy)
    let stagedTree = gitIn(stagedCopy, ["write-tree"]).strip()
    let worktreeCopy = copyRepo(repo)
    defer:
      cleanup(worktreeCopy)
    discard gitIn(worktreeCopy, ["add", "-u"])
    let worktreeTree = gitIn(worktreeCopy, ["write-tree"]).strip()
    discard gitIn(worktreeCopy, ["rm", "-r", "-q", "--cached", "--", ".", ":!src"])
    let scopedTree = gitIn(worktreeCopy, ["write-tree"]).strip()
    let headTreeId = gitIn(repo, ["rev-parse", "HEAD^{tree}"]).strip()
    check stagedTree != worktreeTree
    check worktreeTree != headTreeId

    let stagedCert = putAt(
      store, certificateText("git-tree-sha1:" & stagedTree, targets = @["staged"])
    )
    let worktreeCert = putAt(
      store, certificateText("git-tree-sha1:" & worktreeTree, targets = @["worktree"])
    )
    let scopedCert = putAt(
      store, certificateText("git-tree-sha1:" & scopedTree, targets = @["scoped"])
    )
    let headCert =
      putAt(store, certificateText("git-tree-sha1:" & headTreeId, targets = @["head"]))
    let env = storeEnv(store, dir / "nosystem")

    var run = runCliProcess(["find", "--staged"], env, cwd = repo)
    check run.exitCode == 0
    check run.output == stagedCert & "\n"
    run = runCliProcess(["find", "--worktree"], env, cwd = repo / "src")
      # from a subdirectory
    check run.exitCode == 0
    check run.output == worktreeCert & "\n"
    check (
      "content id: git-tree-sha1:" & worktreeTree & " (computed from the working tree)"
    ) in run.errors
    run = runCliProcess(["find", "--worktree", "--paths", "src"], env, cwd = repo)
    check run.exitCode == 0
    check run.output == scopedCert & "\n"
    run = runCliProcess(["find", "--commit", "HEAD"], env, cwd = repo)
    check run.exitCode == 0
    check run.output == headCert & "\n"

    # Literal pathspecs: `lit[A]` names that directory, not a pattern matching
    # `litA` too (a glob character Windows also allows in a name); and the
    # scoped id keeps full paths.
    let literal = computeContentId(repo, worktreeState(), caGitTreeSha1, ["lit[A]"])
    check literal.outcome == coComputed
    check literal.id == "git-tree-sha1:" & treeOfFreshRepo([("lit[A]/x", "star\n")])
    check literal.id != "git-tree-sha1:" & treeOfFreshRepo([("x", "star\n")])

    # The user's index was neither modified nor rewritten.
    check readFile(indexPath) == indexBytes
    check getLastModificationTime(indexPath) == indexMtime
    check not fileExists(indexPath & ".lock")
    # ... and staging still holds exactly what it held.
    check gitIn(repo, ["diff", "--cached", "--name-only"]).strip().splitLines() ==
      @["a.txt", "c.txt"]

  test "a_partially_staged_file_has_its_staged_and_its_working_tree_content":
    # Content-Id §5: the staged state is the index as a commit records it,
    # the working-tree state what `commit -a` would record. A file staged and
    # then edited again has a different blob in each, and computing either
    # leaves the working tree, the index and `git status` as they were.
    let repo = newRepo()
    defer:
      cleanup(repo)
    writeFile(repo / "f.txt", "committed\n")
    writeFile(repo / "g.txt", "g\n")
    commitAll(repo, "base")
    writeFile(repo / "f.txt", "staged\n")
    discard gitIn(repo, ["add", "f.txt"])
    writeFile(repo / "f.txt", "edited after staging\n")
    let status = gitIn(repo, ["status", "--porcelain"])
    require status == "MM f.txt\n"
    let indexBytes = readFile(repo / ".git" / "index")
    let staged = [("f.txt", "staged\n"), ("g.txt", "g\n")]
    let edited = [("f.txt", "edited after staging\n"), ("g.txt", "g\n")]
    proc manifestOf(files: openArray[(string, string)]): string =
      var entries: seq[ManifestEntry]
      for (path, content) in files:
        entries.add ManifestEntry(
          path: path, mode: "100644", contentSha256: sha256Hex(content)
        )
      "manifest-v1-sha256:" & manifestDigest(entries).digest

    for (state, files) in [(stagedState(), staged), (worktreeState(), edited)]:
      checkpoint $state.kind
      let tree = computeContentId(repo, state)
      check tree.outcome == coComputed
      check tree.id == "git-tree-sha1:" & treeOfFreshRepo(files)
      let manifest = computeContentId(repo, state, caManifestV1Sha256)
      check manifest.outcome == coComputed
      check manifest.id == manifestOf(files)
      check readFile(repo / "f.txt") == "edited after staging\n"
      check readFile(repo / ".git" / "index") == indexBytes
      check gitIn(repo, ["status", "--porcelain"]) == status

  test "the working-tree id reads content, not stat data (racy git)":
    when defined(windows):
      # POSIX only: it relies on an unchanged inode and on git's minimal
      # stat check, which Git for Windows does not keep in the same form.
      skip()
    else:
      # With and without a split index (core.splitIndex), where the copy of
      # the index holds its entries in a shared index it only links to.
      for split in [false, true]:
        checkpoint "split index: " & $split
        let repo = newRepo()
        defer:
          cleanup(repo)
        # Stat data git cannot distinguish: same size, same mtime, same inode;
        # ctime is not compared under these settings.
        discard gitIn(repo, ["config", "core.trustctime", "false"])
        discard gitIn(repo, ["config", "core.checkStat", "minimal"])
        if split:
          discard gitIn(repo, ["config", "core.splitIndex", "true"])
        let f = repo / "f.txt"
        writeFile(f, "aaaa\n")
        setLastModificationTime(f, fromUnix(1_700_000_000))
        discard gitIn(repo, ["add", "f.txt"])
        if split:
          discard gitIn(repo, ["update-index", "--split-index"])
          var shared = false
          for kind, path in walkDir(repo / ".git"):
            shared = shared or path.extractFilename.startsWith("sharedindex.")
          require shared
        writeFile(f, "bbbb\n")
        setLastModificationTime(f, fromUnix(1_700_000_000))
        let truth = "git-tree-sha1:" & treeOfFreshRepo([("f.txt", "bbbb\n")])
        let stale = "git-tree-sha1:" & treeOfFreshRepo([("f.txt", "aaaa\n")])
        let computed = computeContentId(repo, worktreeState(), caGitTreeSha1)
        check computed.outcome == coComputed
        check computed.id == truth
        # Negative control: the same recipe WITHOUT dating the copy reads the
        # stat data and names the stale content, so the check above is a real one.
        let scratch = scratchDir()
        defer:
          cleanup(scratch)
        copyFile(repo / ".git" / "index", scratch / "index")
        check git(repo, ["add", "--update"], indexFile = scratch / "index").ok
        let naive = git(repo, ["write-tree"], indexFile = scratch / "index")
        check "git-tree-sha1:" & singleLine(naive.stdout) == stale

  test "worktree_id_of_a_sparse_checkout_refuses_absent_files_in_scope":
    # Content-Id §2, §3: every skip-worktree entry within scope leaves the
    # state without a content id, its file present OR absent. Absent is how
    # a sparse checkout leaves a file outside its patterns, and the tests
    # could not read it; the record cannot say which files those were. So
    # the whole repository, the excluded directory and a file inside it are
    # refused, naming the file (never a sparse-directory entry); a scope
    # inside the checked-out part still has an id, equal to the commit's in
    # that scope, and the commit's own id is unaffected. In both algorithms
    # and all three sparse modes, the last with a sparse index where `out/`
    # is one directory entry that `ls-files` expands.
    for mode in SparseCheckouts:
      checkpoint "git sparse-checkout set " & mode.join(" ")
      let repo = sparseRepo(mode)
      echo "sparse checkout (", mode.join(" "), ") in ", repo
      check not fileExists(repo / "out" / "b.txt")
      check not dirExists(repo / "out")
      let headTreeId =
        "git-tree-sha1:" & gitIn(repo, ["rev-parse", "HEAD^{tree}"]).strip()
      let indexBytes = readFile(repo / ".git" / "index")
      for algorithm in [caGitTreeSha1, caManifestV1Sha256]:
        for scope in [newSeq[string](), @["out"], @["out/b.txt"], @["in", "out"]]:
          checkpoint $algorithm & " over " & $scope
          let refused = computeContentId(repo, worktreeState(), algorithm, scope)
          check refused.outcome == coNoContentId
          check refused.id == ""
          check refused.refusals.len == 1
          if refused.refusals.len == 1:
            check "skip-worktree" in $refused.refusals[0].condition
            check refused.refusals[0].paths == @["out/b.txt"]
        checkpoint $algorithm & " over [in]"
        let inside = computeContentId(repo, worktreeState(), algorithm, ["in"])
        check inside.outcome == coComputed
        check inside.refusals.len == 0
        check inside.id ==
          computeContentId(repo, commitState("HEAD"), algorithm, ["in"]).id
        let committed = computeContentId(repo, commitState("HEAD"), algorithm)
        check committed.outcome == coComputed
        if algorithm == caGitTreeSha1:
          check committed.id == headTreeId
      check readFile(repo / ".git" / "index") == indexBytes

  test "worktree_id_refuses_a_file_written_back_outside_the_sparse_checkout":
    # A tracked file outside the patterns that a program wrote back is
    # present while its entry is skip-worktree: Content-Id §3, no content
    # id, as for an absent one. git clears such a mark while it reads the index unless
    # `sparse.expectFilesOutsideOfPatterns` is set, yet `add --update` still
    # leaves the file out, so a recipe that does not keep the mark would
    # name the indexed bytes while the tests read the file. The test sets no
    # mark by hand: git's own sparse checkout makes it.
    for mode in SparseCheckouts:
      checkpoint "git sparse-checkout set " & mode.join(" ")
      let repo = sparseRepo(mode)
      defer:
        cleanup(repo)
      check not fileExists(repo / "out" / "b.txt")
      let headTreeId =
        "git-tree-sha1:" & gitIn(repo, ["rev-parse", "HEAD^{tree}"]).strip()
      # Absent, the entry is refused already (Content-Id §3, and the test
      # above); written back, it must stay refused, which only the setting
      # that keeps its skip-worktree mark visible achieves.
      let before = computeContentId(repo, worktreeState(), caGitTreeSha1)
      check before.outcome == coNoContentId
      check before.refusals ==
        @[Refusal(condition: ncSkipWorktree, paths: @["out/b.txt"])]
      createDir(repo / "out")
      writeFile(repo / "out" / "b.txt", "what the tests really read\n")
      let indexBytes = readFile(repo / ".git" / "index")
      for algorithm in [caGitTreeSha1, caManifestV1Sha256]:
        checkpoint $algorithm
        let refused = computeContentId(repo, worktreeState(), algorithm)
        check refused.outcome == coNoContentId
        check refused.id == ""
        check refused.refusals ==
          @[Refusal(condition: ncSkipWorktree, paths: @["out/b.txt"])]
      # Scoped away from the written-back file, the state has an id again.
      let scoped = computeContentId(repo, worktreeState(), caGitTreeSha1, ["in"])
      check scoped.outcome == coComputed
      check scoped.id ==
        computeContentId(repo, commitState("HEAD"), caGitTreeSha1, ["in"]).id
      # The index being committed takes the index as it is: not refused.
      let staged = computeContentId(repo, stagedState(), caGitTreeSha1)
      check staged.outcome == coComputed
      check staged.id == headTreeId
      check readFile(repo / ".git" / "index") == indexBytes

  test "staged_id_of_a_partial_clone_needs_no_missing_blob":
    # Content-Id §4.1: a content id needs object ids, never the objects, and
    # an implementation MUST NOT fetch a missing blob to compute one; both
    # recipes end with `write-tree --missing-ok`. A blobless clone whose
    # index was read from HEAD tracks entries whose blobs it lacks, and its
    # promisor points nowhere, so a `write-tree` that checks objects fails
    # instead of fetching. The index being committed is computed with the
    # unscoped recipe's `write-tree`, so this state is where its
    # `--missing-ok` shows.
    let scratch = scratchDir("tcert-partial-")
    echo "partial clone in ", scratch
    let source = scratch / "source"
    createDir(source)
    discard gitIn(source, ["init", "-q"])
    createDir(source / "src")
    writeFile(source / "src" / "a.c", "int a;\n")
    writeFile(source / "README", "partial\n")
    commitAll(source, "base")
    discard gitIn(source, ["config", "uploadpack.allowFilter", "true"])
    let repo = scratch / "repo"
    discard gitIn(
      scratch,
      ["clone", "-q", "--no-checkout", "--filter=blob:none", "file://" & source, repo],
    )
    discard
      gitIn(repo, ["remote", "set-url", "origin", "file://" & scratch / "unreachable"])
    let readTree = gitWith(repo, ["read-tree", "HEAD"], [NoLazyFetch])
    require readTree.exitCode == 0
    let blob = gitIn(repo, ["rev-parse", "HEAD:README"]).strip()
    proc absent(): bool =
      gitWith(repo, ["cat-file", "-e", blob], [NoLazyFetch]).exitCode != 0

    check absent()
    let indexBytes = readFile(repo / ".git" / "index")
    let headTreeId =
      "git-tree-sha1:" & gitIn(repo, ["rev-parse", "HEAD^{tree}"]).strip()
    let staged = computeContentId(repo, stagedState(), caGitTreeSha1)
    checkpoint staged.problem
    check staged.outcome == coComputed
    check staged.id == headTreeId
    let scoped = computeContentId(repo, stagedState(), caGitTreeSha1, ["src"])
    checkpoint scoped.problem
    check scoped.outcome == coComputed
    check scoped.id ==
      computeContentId(repo, commitState("HEAD"), caGitTreeSha1, ["src"]).id
    check absent()
    check readFile(repo / ".git" / "index") == indexBytes

  test "staged_id_of_a_sparse_checkout_is_the_tree_the_commit_records":
    # Content-Id §5: a commit being made (the staged state, a pre-commit
    # gate's lookup) is the tree `write-tree` writes from a COPY of the index
    # git is about to commit. Unlike the working tree it is not refused for
    # skip-worktree entries: the index records their blobs, exactly as the
    # commit will. So in each sparse mode, after `git add` of a change inside
    # the patterns, the working tree is refused (out/b.txt is kept out of
    # it) while the staged state computes, unscoped and scoped to the
    # excluded directory; the real index is never written; and the id is
    # the tree the commit then records.
    for mode in SparseCheckouts:
      checkpoint "git sparse-checkout set " & mode.join(" ")
      let repo = sparseRepo(mode)
      echo "sparse checkout (", mode.join(" "), ") for staged ids in ", repo
      writeFile(repo / "in" / "a.txt", "a, changed and staged\n")
      discard gitIn(repo, ["add", "in/a.txt"])
      let indexBytes = readFile(repo / ".git" / "index")
      let worktree = computeContentId(repo, worktreeState(), caGitTreeSha1)
      check worktree.outcome == coNoContentId
      check worktree.refusals ==
        @[Refusal(condition: ncSkipWorktree, paths: @["out/b.txt"])]
      let staged = computeContentId(repo, stagedState(), caGitTreeSha1)
      checkpoint staged.problem
      check staged.outcome == coComputed
      check staged.refusals.len == 0
      let stagedOut = computeContentId(repo, stagedState(), caGitTreeSha1, ["out"])
      check stagedOut.outcome == coComputed
      check stagedOut.id ==
        computeContentId(repo, commitState("HEAD"), caGitTreeSha1, ["out"]).id
      check readFile(repo / ".git" / "index") == indexBytes
      discard gitIn(repo, ["commit", "-q", "-m", "staged"])
      check staged.id ==
        "git-tree-sha1:" & gitIn(repo, ["rev-parse", "HEAD^{tree}"]).strip()

  test "a_scoped_id_computed_from_a_subdirectory_equals_the_top_level_one":
    # Content-Id §4.1, Standard §3.2.1: scope paths are repo-relative, so
    # where the caller stands inside the repository does not change what
    # they name. `f.txt` from `sub/` is the top-level `f.txt`, never
    # `sub/f.txt` (the control: the two ids differ).
    let repo = newRepo()
    defer:
      cleanup(repo)
    createDir(repo / "sub")
    writeFile(repo / "f.txt", "top\n")
    writeFile(repo / "sub" / "f.txt", "sub\n")
    commitAll(repo, "base")
    writeFile(repo / "f.txt", "top, changed\n")
    writeFile(repo / "sub" / "f.txt", "sub, changed\n")
    discard gitIn(repo, ["add", "sub/f.txt"])
    for state in [commitState("HEAD"), stagedState(), worktreeState()]:
      for algorithm in [caGitTreeSha1, caManifestV1Sha256]:
        checkpoint $state.kind & " " & $algorithm
        let top = computeContentId(repo, state, algorithm, ["f.txt"])
        let fromSub = computeContentId(repo / "sub", state, algorithm, ["f.txt"])
        let other = computeContentId(repo, state, algorithm, ["sub/f.txt"])
        check top.outcome == coComputed
        check fromSub.outcome == coComputed
        check other.outcome == coComputed
        check fromSub.id == top.id
        check fromSub.toplevel == top.toplevel
        check top.id != other.id

  test "a_repository_with_no_index_has_the_empty_tree_and_gets_no_index":
    # A repository nothing was ever added to has no index file: nothing is
    # tracked, so the staged and the working-tree states are the empty tree
    # in the repository's own object format (Content-Id §4.1), and the empty
    # manifest (§4.2). An untracked file changes neither. The computation
    # must not create `.git/index` in the user's repository.
    for objectFormat in ["sha1", "sha256"]:
      let repo = newRepo(objectFormat)
      defer:
        cleanup(repo)
      writeFile(repo / "untracked.txt", "untracked\n")
      require not fileExists(repo / ".git" / "index")
      let emptyTree = gitIn(repo, ["hash-object", "-t", "tree", "--stdin"]).strip()
      let treeId = "git-tree-" & objectFormat & ":" & emptyTree
      let emptyManifest = "manifest-v1-sha256:" & sha256Hex("")
      for state in [stagedState(), worktreeState()]:
        checkpoint objectFormat & " " & $state.kind
        let native = computeContentId(repo, state)
        check native.outcome == coComputed
        check native.id == treeId
        let manifest = computeContentId(repo, state, caManifestV1Sha256)
        check manifest.outcome == coComputed
        check manifest.id == emptyManifest
        check not fileExists(repo / ".git" / "index")

  test "scope_paths_are_literal_whatever_they_look_like":
    # Standard §3.2.1, Content-Id §4.1: a scope path names that file or the
    # subtree beneath it, by whole components, and nothing else. A name that
    # reads as a glob (`a*`, `a?`), as pathspec magic (`:foo`, `:(glob)x`)
    # or as a prefix of its neighbours (`src/d` beside `src/d.c` and
    # `src/db`) selects only itself, and inherited glob or case-folding
    # pathspec settings change nothing. Each expected id is the tree of a
    # fresh repository holding only the in-scope files.
    when not defined(windows): # `*`, `?` and `:` are not Windows file names
      let files = {
        "a*": "star\n",
        "ab": "ab\n",
        "a?": "question\n",
        "ac": "ac\n",
        ":foo": "colon\n",
        "foo": "foo\n",
        ":(glob)x": "magic\n",
        "x": "x\n",
        "src/d/f.c": "d\n",
        "src/d.c": "d.c\n",
        "src/db/a.c": "db\n",
      }
      let repo = newRepo()
      defer:
        cleanup(repo)
      for (path, content) in files:
        createDir((repo / path).parentDir)
        writeFile(repo / path, content)
      commitAll(repo, "base")
      for (path, content) in files:
        writeFile(repo / path, "changed " & content) # a working-tree change
      for scope in ["a*", "a?", ":foo", ":(glob)x", "src/d"]:
        var inScope: seq[(string, string)]
        for (path, content) in files:
          if path == scope or path.startsWith(scope & "/"):
            inScope.add (path, "changed " & content)
        require inScope.len == 1
        let expected = "git-tree-sha1:" & treeOfFreshRepo(inScope)
        for inherited in ["", "GIT_GLOB_PATHSPECS", "GIT_ICASE_PATHSPECS"]:
          checkpoint scope & " with " & inherited & "=1"
          if inherited.len > 0:
            putEnv(inherited, "1")
          try:
            let computed = computeContentId(repo, worktreeState(), [scope])
            check computed.outcome == coComputed
            check computed.id == expected
            check computed.problem == ""
          finally:
            if inherited.len > 0:
              delEnv(inherited)

  test "a_sha256_repository_computes_git_tree_sha256_and_refuses_sha1":
    # Content-Id §4.1 and §5: in a SHA-256 repository the tree ids are
    # git-tree-sha256, the working tree's id is the tree a commit of it
    # records, the manifest is the one any repository holding the same files
    # gives (it is VCS-independent, §4.2), and the other object format's
    # algorithm cannot be computed here: no id, not a failure. The same holds
    # the other way round in a SHA-1 repository.
    var repos: array[2, string]
    for i, objectFormat in ["sha1", "sha256"]:
      let repo = newRepo(objectFormat)
      repos[i] = repo
      createDir(repo / "src")
      writeFile(repo / "src" / "a.c", "int a;\n")
      writeFile(repo / "README", "readme\n")
      commitAll(repo, "base")
      writeFile(repo / "src" / "a.c", "int a = 1;\n")
    defer:
      for repo in repos:
        cleanup(repo)
    let (sha1Repo, sha256Repo) = (repos[0], repos[1])
    let format = repositoryTreeAlgorithm(sha256Repo)
    check format.ok
    check format.algorithm == caGitTreeSha256
    check repositoryTreeAlgorithm(sha1Repo).algorithm == caGitTreeSha1

    let worktree = computeContentId(sha256Repo, worktreeState())
    let manifest = computeContentId(sha256Repo, worktreeState(), caManifestV1Sha256)
    let sha1Manifest = computeContentId(sha1Repo, worktreeState(), caManifestV1Sha256)
    check worktree.outcome == coComputed
    check worktree.algorithm == caGitTreeSha256
    check manifest.outcome == coComputed
    check sha1Manifest.outcome == coComputed
    check manifest.id == sha1Manifest.id
    commitAll(sha256Repo, "the working tree")
    check worktree.id == "git-tree-sha256:" & treeOf(sha256Repo, "HEAD")
    check manifest.id ==
      computeContentId(sha256Repo, commitState("HEAD"), caManifestV1Sha256).id

    for (repo, other) in [(sha256Repo, caGitTreeSha1), (sha1Repo, caGitTreeSha256)]:
      for state in [commitState("HEAD"), stagedState(), worktreeState()]:
        checkpoint $other & " " & $state.kind & " in " & repo
        let cannot = computeContentId(repo, state, other)
        check cannot.outcome == coCannotCompute
        check cannot.id == ""
        check cannot.algorithm == other

  test "a_split_index_is_neither_modified_nor_added_to":
    # Content-Id §4.1 computes in a copy of the index. Under a split index
    # (`core.splitIndex`, git-update-index(1) "--split-index") that copy
    # names a `sharedindex.<id>` in the git directory, and git may write a
    # new shared index, and expire old ones, whenever it writes an index.
    # The computation must leave the git directory's files and their bytes
    # as they were, for the staged and the working-tree state alike.
    let repo = newRepo()
    defer:
      cleanup(repo)
    discard gitIn(repo, ["config", "core.splitIndex", "true"])
    # Settings that make every index write a new shared index and remove
    # each one no longer linked to at once (git-config(1), `splitIndex.*`):
    # a computation that writes its copy as a split index would then remove
    # the user's shared index and leave the user's index unreadable.
    discard gitIn(repo, ["config", "splitIndex.maxPercentChange", "0"])
    discard gitIn(repo, ["config", "splitIndex.sharedIndexExpire", "now"])
    writeFile(repo / "a.txt", "a\n")
    writeFile(repo / "b.txt", "b\n")
    commitAll(repo, "base")
    discard gitIn(repo, ["update-index", "--split-index"])
    writeFile(repo / "a.txt", "a, staged\n")
    discard gitIn(repo, ["add", "a.txt"])
    writeFile(repo / "b.txt", "b, in the working tree\n")
    for kind, path in walkDir(repo / ".git"):
      if kind == pcFile:
        ageTree(path, 3600)
    proc gitDirFiles(): seq[(string, string, Time)] =
      # Every file's name and bytes, and its date unless it is a shared
      # index: git re-dates the shared index it reads on every read, so that
      # an index still in use never expires (read-cache.c,
      # `freshen_shared_index`), which `git status` does too. A new, a
      # rewritten or an expired shared index still shows.
      for kind, path in walkDir(repo / ".git"):
        if kind == pcFile:
          let name = path.extractFilename
          let date =
            if name.startsWith("sharedindex."):
              Time()
            else:
              getLastModificationTime(path)
          result.add (name, readFile(path), date)
      result.sort()

    let before = gitDirFiles()
    var shared = 0
    for (name, _, _) in before:
      if name.startsWith("sharedindex."):
        inc shared
    require shared > 0
    for state in [stagedState(), worktreeState()]:
      for algorithm in [caGitTreeSha1, caManifestV1Sha256]:
        checkpoint $state.kind & " " & $algorithm
        let computed = computeContentId(repo, state, algorithm)
        check computed.outcome == coComputed
        check gitDirFiles() == before
        # Scoped: the scoped tree is built in an index of its own.
        let scoped = computeContentId(repo, state, algorithm, ["a.txt"])
        check scoped.outcome == coComputed
        check gitDirFiles() == before
    check gitIn(repo, ["status", "--porcelain"]).len > 0 # the index still reads
    # The control: git itself, writing this index, does change the files.
    discard gitIn(repo, ["add", "b.txt"])
    check gitDirFiles() != before

  test "a_filesystem_monitor_is_not_trusted_for_content":
    # Content-Id §4.1 reads the working tree's content. A filesystem monitor
    # (core.fsmonitor, git-config(1); the hook protocol is githooks(5)
    # "fsmonitor-watchman") lets git mark index entries valid without
    # looking at their files, so a monitor that misses an edit hides it. The
    # computation must not consult one. The control: with this silent
    # monitor `git status` itself reports no change.
    when defined(windows):
      skip() # the monitor here is a POSIX shell script
    else:
      let repo = newRepo()
      defer:
        cleanup(repo)
      writeFile(repo / "f.txt", "before\n")
      # Dated well before the index, so the entry is not racily clean and
      # git keeps the monitor's word for it.
      setLastModificationTime(repo / "f.txt", fromUnix(1_600_000_000))
      commitAll(repo, "base")
      let hook = repo / ".git" / "silent-fsmonitor"
      writeFile(hook, "#!/bin/sh\nexit 0\n") # version 1: no path has changed
      setFilePermissions(hook, {fpUserRead, fpUserWrite, fpUserExec})
      discard gitIn(repo, ["config", "core.fsmonitor", hook])
      discard gitIn(repo, ["config", "core.fsmonitorHookVersion", "1"])
      discard gitIn(repo, ["update-index", "--fsmonitor"])
      discard gitIn(repo, ["status", "--porcelain"])
      discard gitIn(repo, ["update-index", "--fsmonitor-valid", "f.txt"])
      writeFile(repo / "f.txt", "after, unseen by the monitor\n")
      require gitIn(repo, ["status", "--porcelain"]) == ""
      let truth =
        "git-tree-sha1:" & treeOfFreshRepo(
          [("f.txt", "after, unseen by the monitor\n")]
        )
      for algorithm in [caGitTreeSha1, caManifestV1Sha256]:
        checkpoint $algorithm
        let computed = computeContentId(repo, worktreeState(), algorithm)
        check computed.outcome == coComputed
        check computed.id != computeContentId(repo, commitState("HEAD"), algorithm).id
        if algorithm == caGitTreeSha1:
          check computed.id == truth

  test "a_modified_nested_repository_has_no_working_tree_id":
    # Content-Id §3: a nested repository is identified by its checked-out
    # revision alone (§4), so a tracked change inside it leaves the working
    # tree with no content id, naming the nested repository; a scope without
    # it still has one. An untracked file inside it is not modified content,
    # and a change committed inside it is a new revision the id records.
    let scratch = scratchDir("tcert-submodule-")
    defer:
      cleanup(scratch)
    let upstream = scratch / "dep"
    createDir(upstream)
    discard gitIn(upstream, ["init", "-q"])
    writeFile(upstream / "dep.c", "int dep;\n")
    commitAll(upstream, "dep")
    let repo = scratch / "repo"
    createDir(repo)
    discard gitIn(repo, ["init", "-q"])
    writeFile(repo / "main.c", "int main;\n")
    commitAll(repo, "main")
    discard gitIn(
      repo,
      [
        "-c", "protocol.file.allow=always", "submodule", "add", "-q", upstream,
        "vendor/dep",
      ],
    )
    commitAll(repo, "add the submodule")
    let clean = computeContentId(repo, worktreeState())
    check clean.outcome == coComputed
    check clean.id == "git-tree-sha1:" & treeOf(repo, "HEAD")

    writeFile(repo / "vendor" / "dep" / "dep.c", "int dep = 1;\n")
    for algorithm in [caGitTreeSha1, caManifestV1Sha256]:
      checkpoint $algorithm
      let modified = computeContentId(repo, worktreeState(), algorithm)
      check modified.outcome == coNoContentId
      check modified.id == ""
      check modified.refusals ==
        @[Refusal(condition: ncSubmoduleModified, paths: @["vendor/dep"])]
      check computeContentId(repo, worktreeState(), algorithm, ["main.c"]).outcome ==
        coComputed

    discard gitIn(repo / "vendor" / "dep", ["checkout", "--", "dep.c"])
    writeFile(repo / "vendor" / "dep" / "scratch.txt", "scratch\n")
    check computeContentId(repo, worktreeState()) == clean

    writeFile(repo / "vendor" / "dep" / "dep.c", "int dep = 2;\n")
    discard gitIn(repo / "vendor" / "dep", ["commit", "-q", "-am", "edit"])
    let moved = computeContentId(repo, worktreeState())
    check moved.outcome == coComputed
    check moved.id != clean.id
    let movedTree = moved.id.split(':', 1)[1]
    check gitIn(repo, ["rev-parse", movedTree & ":vendor/dep"]).strip() ==
      gitIn(repo / "vendor" / "dep", ["rev-parse", "HEAD"]).strip()

  test "find_reports_none_found_apart_from_uncomputable":
    let dir = scratchDir()
    defer:
      cleanup(dir)
    let store = dir / "store"
    let env = storeEnv(store, dir / "system")
    let content = "git-tree-sha1:4444444444444444444444444444444444444444"

    # None found: exit 1, and the report names both roots and directories.
    var run = runCliProcess(["find", "--content", content], env)
    check run.exitCode == 1
    check run.output == ""
    check (
      "searched user root " & store & ": " &
      store / "v1" / "git-tree-sha1" / "4444444444444444444444444444444444444444" &
      " [absent]"
    ) in run.errors
    check ("searched system root " & dir / "system" / myAccount()) in run.errors
    check "no certificates found" in run.errors
    # An algorithm outside Content-Id §4 is well-formed: a keyed lookup that
    # finds nothing, not an error.
    run = runCliProcess(["find", "--content", "blake3-tree:abcd"], env)
    check run.exitCode == 1
    # Found: exit 0.
    discard putAt(store, certificateText(content))
    run = runCliProcess(["find", "--content", content], env)
    check run.exitCode == 0

    # Uncomputable: exit 2, and nothing looked up.
    for args in [
      @["--content", "git-tree-sha1:ABC"],
      @["--content", "nocolon"],
      @["--content", "git-tree-sha1:" & repeat('a', 39)],
    ]:
      run = runCliProcess(@["find"] & args, env)
      checkpoint args.join(" ") & ": " & run.errors
      check run.exitCode == 2
      check "malformed" in run.errors
      check "searched" notin run.errors
    run = runCliProcess(["find", "--worktree"], env, cwd = dir) # not a repository
    check run.exitCode == 2
    check "not inside a git working tree" in run.errors

    let repo = newRepo()
    defer:
      cleanup(repo)
    run = runCliProcess(["find", "--commit", "HEAD"], env, cwd = repo) # unborn
    check run.exitCode == 2
    writeFile(repo / "f", "f\n")
    writeFile(repo / "g", "g\n")
    commitAll(repo)
    run = runCliProcess(["find", "--commit", "no-such-revision"], env, cwd = repo)
    check run.exitCode == 2
    run = runCliProcess(["find", "--commit", "--all"], env, cwd = repo)
    check run.exitCode == 64
    # The CLI parser stops `--all` above; the library refuses an empty or
    # option-like revision itself, so git never reads it as an option.
    for revision in ["", "--all", "-h"]:
      checkpoint "commitState(" & revision & ")"
      let computed = computeContentId(repo, commitState(revision))
      check computed.outcome == coFailed
      check computed.id == ""
      check ("`" & revision & "` is not a revision") in computed.problem
    run = runCliProcess(
      ["find", "--worktree", "--algorithm", "git-tree-sha256"], env, cwd = repo
    )
    check run.exitCode == 2
    check "cannot be computed in this repository" in run.errors
    run = runCliProcess(["find", "--worktree", "--algorithm", "md5"], env, cwd = repo)
    check run.exitCode == 2
    run =
      runCliProcess(["find", "--worktree", "--paths", "../outside"], env, cwd = repo)
    check run.exitCode == 2
    # A manifest id is computable here, and simply not found.
    run = runCliProcess(
      ["find", "--worktree", "--algorithm", "manifest-v1-sha256"], env, cwd = repo
    )
    check run.exitCode == 1
    check "content id: manifest-v1-sha256:" in run.errors

    # States with no content id (Content-Id §3) are refused, naming the path.
    discard gitIn(repo, ["update-index", "--assume-unchanged", "f"])
    run = runCliProcess(["find", "--worktree"], env, cwd = repo)
    check run.exitCode == 2
    check "assume-unchanged: f" in run.errors
    # Scoped away from the flagged path, the state has an id; scoped to it,
    # it is refused.
    check computeContentId(repo, worktreeState(), ["g"]).outcome == coComputed
    check computeContentId(repo, worktreeState(), ["f"]).outcome == coNoContentId
    # The staged state has an id: a commit takes the index as it is, and the
    # mark only stops git from looking at the working tree (Content-Id §3,
    # §5).
    let stagedAssumed = computeContentId(repo, stagedState())
    check stagedAssumed.outcome == coComputed
    check stagedAssumed.id == "git-tree-sha1:" & gitIn(repo, ["write-tree"]).strip()
    # Two conditions at once: each is named (Content-Id §3).
    discard gitIn(repo, ["update-index", "--skip-worktree", "g"])
    check computeContentId(repo, worktreeState()).refusals ==
      @[
        Refusal(condition: ncAssumeUnchanged, paths: @["f"]),
        Refusal(condition: ncSkipWorktree, paths: @["g"]),
      ]
    discard gitIn(repo, ["update-index", "--no-skip-worktree", "g"])
    discard gitIn(repo, ["update-index", "--no-assume-unchanged", "f"])
    discard gitIn(repo, ["update-index", "--skip-worktree", "g"])
    run = runCliProcess(["find", "--worktree"], env, cwd = repo)
    check run.exitCode == 2
    check "present or absent" in run.errors
    check "full checkout" in run.errors
    check "inside the checked-out part: g" in run.errors
    # Scoped away from the flagged path, the state has an id.
    run = runCliProcess(["find", "--worktree", "--paths", "f"], env, cwd = repo)
    check run.exitCode == 1
    discard gitIn(repo, ["update-index", "--no-skip-worktree", "g"])
    # An unmerged index refuses both the staged and the working-tree state.
    discard gitIn(repo, ["checkout", "-q", "-b", "side"])
    writeFile(repo / "f", "side\n")
    commitAll(repo, "side")
    discard gitIn(repo, ["checkout", "-q", "main"])
    writeFile(repo / "f", "main\n")
    commitAll(repo, "main")
    discard runProcess(
      "git",
      ["-c", "user.name=T", "-c", "user.email=t@example.invalid", "merge", "-q", "side"],
      repo,
    )
    # The refusal leaves the user's index as it found it: the computation
    # must not resolve the conflict (`add --update`) in it.
    let unmergedIndex = readFile(repo / ".git" / "index")
    for state in ["--staged", "--worktree"]:
      run = runCliProcess(["find", state], env, cwd = repo)
      check run.exitCode == 2
      check "unmerged entries: f" in run.errors
      check readFile(repo / ".git" / "index") == unmergedIndex
    for state in [stagedState(), worktreeState()]:
      for algorithm in [caGitTreeSha1, caManifestV1Sha256]:
        checkpoint $state.kind & " " & $algorithm
        let computed = computeContentId(repo, state, algorithm)
        check computed.outcome == coNoContentId
        check computed.id == ""
        check computed.refusals == @[Refusal(condition: ncUnmerged, paths: @["f"])]
        # Scoped away from the unmerged path, the working tree has an id. The
        # index being committed has none, whatever the scope: git records no
        # commit while any entry is unmerged (Content-Id §5).
        let scopedAway = computeContentId(repo, state, algorithm, ["g"])
        if state.kind == skWorktree:
          check scopedAway.outcome == coComputed
        else:
          check scopedAway.outcome == coNoContentId
          check scopedAway.id == ""
          check scopedAway.refusals == @[Refusal(condition: ncUnmerged, paths: @["f"])]
        check readFile(repo / ".git" / "index") == unmergedIndex
    check not fileExists(repo / ".git" / "index.lock")

    # Usage errors have their own status and precede content-id computation.
    for args in [
      newSeq[string](),
      @["--staged", "--worktree"],
      @["--content", content, "--paths", "x"],
      @["--bogus"],
      @["--content"],
      @["--commit"],
      @["--worktree", "--algorithm"],
      @["--worktree", "--paths"],
      @["--content", content, "--paths"],
      @["--content", content, "--algorithm", "md5"],
      @["--content", "nocolon", "--bogus"],
      @["--worktree", "--algorithm", "md5", "--bogus"],
    ]:
      run = runCliProcess(@["find"] & args, env, cwd = repo)
      check run.exitCode == 64
      check run.output == ""
      check "for usage" in run.errors
      check "searched" notin run.errors
      check "content id:" notin run.errors

  test "find_distinguishes_completed_empty_searches_and_unresolved_roots":
    let dir = scratchDir()
    defer:
      cleanup(dir)
    let user = dir / "user"
    let partition = dir / "system" / myAccount()
    let env = storeEnv(user, dir / "system")
    let content = "git-tree-sha1:" & repeat('5', 40)
    # Absent roots, empty roots, and empty content directories are all a
    # complete empty lookup. None is an unreadable store.
    for root in [user, partition]:
      let run = runCliProcess(["find", "--content", content], env)
      check run.exitCode == 1
      createDir(root)
    for root in [user, partition]:
      createDir(root / "v1" / "git-tree-sha1" / repeat('5', 40))
    var run = runCliProcess(["find", "--content", content], env)
    check run.exitCode == 1
    check run.errors.count("[listed]") == 2
    # An unresolved root makes discovery incomplete on every platform.
    check $findById(StoreRoots(user: user), content).outcome == "foIncomplete"

  when not defined(windows):
    test "find_distinguishes_unreadable_roots_from_empty_searches":
      if geteuid() == 0:
        fatal "this test must not run as root: root reads a mode-000 directory"
      let dir = scratchDir()
      defer:
        cleanup(dir)
      let user = dir / "user"
      let partition = dir / "system" / myAccount()
      let env = storeEnv(user, dir / "system")
      let content = "git-tree-sha1:" & repeat('5', 40)
      let roots = StoreRoots(user: user, system: partition)
      for root in [user, partition]:
        createDir(root / "v1" / "git-tree-sha1" / repeat('5', 40))
      # Either root may be unreadable, at the root itself or below it. A
      # candidate from its peer wins; after removing it, emptiness is unknown.
      for (blocked, peer) in [(user, partition), (partition, user)]:
        for denied in [
          blocked, blocked / "v1", blocked / "v1" / "git-tree-sha1" / repeat('5', 40)
        ]:
          let candidate = putAt(peer, certificateText(content))
          setFilePermissions(denied, {})
          let found = runCliProcess(["find", "--content", content], env)
          removeFile(candidate)
          let empty = runCliProcess(["find", "--content", content], env)
          let report = findById(roots, content)
          setFilePermissions(denied, {fpUserRead, fpUserWrite, fpUserExec})
          checkpoint denied
          check found.exitCode == 0
          check found.output == candidate & "\n"
          check "[unreadable]" in found.errors
          check empty.exitCode == 3
          check empty.output == ""
          check empty.errors.count("searched ") == 2
          check "[unreadable]" in empty.errors
          check "search incomplete" in empty.errors
          # Check the library's classification without coupling to an enum
          # introduced by the fix, so this test runs against the old source.
          check $report.outcome == "foIncomplete"

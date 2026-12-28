## deliver: write a certificate to the user root, then prune that root
## (Transport §2, §2.3, §2.5; Tooling §2 ``prune``), against real
## repositories and a real store, through both delivery calls.
##
## * delivered_and_pruned — for each writer: the record is written, the
##   unrelated old content directories go, and the directory just written
##   and the directories of ``HEAD``'s content ids stay, even with
##   ``keep = 0`` and a clock an hour ahead, so no being-written guard is
##   what keeps them.
## * the_callers_keep_keeps_the_newest_besides_the_protected_ones — with
##   ``keep = 3``: the directory just written and the two newest unrelated
##   ones stay, older unrelated ones go, and ``HEAD``'s directories, the
##   oldest in the store, stay outside the count.
## * each_call_writes_as_its_own_writer — over a stored signed copy the relay
##   keeps it and the signing writer replaces it; the signing writer refuses
##   an unsigned certificate.
## * a_protection_failure_skips_the_prune_but_delivers — an invalid scope
##   declaration: delivered, ``pruneSkipped`` says why, nothing removed, not
##   even an interrupted prune's leftover.
## * without_a_head_to_protect_the_delivery_still_prunes — an unborn branch
##   and a directory outside any repository: protection is empty, and the
##   prune runs (an unrelated directory and a leftover go).
## * a_root_inside_the_tested_repository_is_refused_before_any_write
## * an_unresolved_root_is_refused
## * a_prune_error_is_not_fatal — a content directory that cannot be renamed
##   aside (POSIX, non-root): reported in ``pruned.errors``, still delivered.
## * a_malformed_protected_id_aborts_the_prune — ``pruneRoot`` removes
##   nothing, not even an interrupted prune's leftover (Tooling §2).
##
## No mocks.

import std/[times, unittest]
import ./helpers
import test_certificates

const
  ContentX = "git-tree-sha1:1111111111111111111111111111111111111111"
  Unrelated = "git-tree-sha1:2222222222222222222222222222222222222222"

type Call = enum
  relay = "deliverCertificate"
  signer = "deliverOwnSignedCertificate"

proc deliverBy(
    call: Call,
    roots: StoreRoots,
    bytes, repository: string,
    keep = DefaultKeep,
    now = getTime(),
): Delivery =
  case call
  of relay:
    deliverCertificate(roots, bytes, repository, keep, now = now)
  of signer:
    deliverOwnSignedCertificate(roots, bytes, repository, keep, now = now)

proc oldContentDir(root, id: string): string =
  ## A content directory holding one record, dated a day ago.
  let parsed = parseContentId(id)
  result = root / toNative(contentDirRelative(parsed.algorithmName, parsed.digest))
  createDir(result)
  writeFile(result / (repeat('a', 64) & ".toml"), "old\n")
  ageTree(result, 86400)

proc interruptedPruneLeftover(root: string): string =
  ## A content directory an interrupted prune renamed aside and did not
  ## delete, holding one record.
  result =
    root / "v1" / "git-tree-sha1" / ("." & repeat('4', 40) & RemovalMarker & "1-1")
  createDir(result)
  writeFile(result / (repeat('b', 64) & ".toml"), "old\n")

proc committedRepo(): string =
  result = newRepo()
  writeFile(result / "f.txt", "x\n")
  commitAll(result)

suite "deliver":
  test "delivered_and_pruned":
    for call in Call:
      let repo = committedRepo()
      defer:
        cleanup(repo)
      let dir = scratchDir()
      defer:
        cleanup(dir)
      let root = dir / "store"
      let protection = pruneProtection(repo)
      require protection.ok
      require protection.ids.len >= 2
      var headDirs: seq[string]
      for id in protection.ids:
        headDirs.add oldContentDir(root, id)
      let unrelated = oldContentDir(root, Unrelated)
      let text = certificateText(ContentX, signed = true)
      let d = deliverBy(
        call,
        StoreRoots(user: root),
        text,
        repo,
        keep = 0,
        now = getTime() + initDuration(hours = 1),
      )
      checkpoint $call & ": " & $d
      check d.delivered
      check d.insideTree.len == 0
      check d.pruneSkipped.len == 0
      check d.pruned.ok
      check d.pruned.errors.len == 0
      check readFile(d.put.path) == text
      check not dirExists(unrelated)
      for h in headDirs:
        check dirExists(h)

  test "the_callers_keep_keeps_the_newest_besides_the_protected_ones":
    for call in Call:
      let repo = committedRepo()
      defer:
        cleanup(repo)
      let dir = scratchDir()
      defer:
        cleanup(dir)
      let root = dir / "store"
      let protection = pruneProtection(repo)
      require protection.ok
      # HEAD's directories are the oldest in the store, so only protection
      # keeps them.
      var headDirs: seq[string]
      for id in protection.ids:
        let d = oldContentDir(root, id)
        ageTree(d, 30 * 86400)
        headDirs.add d
      # Unrelated directories one to five days old, newest first.
      var unrelated: seq[string]
      for i in 1 .. 5:
        let d = oldContentDir(root, "git-tree-sha1:" & align($i, 40, '3'))
        ageTree(d, i * 86400)
        unrelated.add d
      let keep = 3
      let text = certificateText(ContentX, signed = true)
      let d = deliverBy(
        call,
        StoreRoots(user: root),
        text,
        repo,
        keep = keep,
        now = getTime() + initDuration(hours = 1),
      )
      checkpoint $call & ": " & $d
      check d.delivered
      check d.pruned.ok
      check d.pruned.errors.len == 0
      check readFile(d.put.path) == text
      # The written directory is the newest and takes one of the three; the
      # two newest unrelated ones take the rest.
      for i, u in unrelated:
        check dirExists(u) == (i < keep - 1)
      for h in headDirs:
        check dirExists(h)
      check d.pruned.removed.len == unrelated.len - (keep - 1)

  test "each_call_writes_as_its_own_writer":
    let dir = scratchDir()
    defer:
      cleanup(dir)
    let signedOne = certificateText(ContentX, signed = true)
    let signedTwo =
      signedOne.replace("value = \"c2lnbmF0dXJl\"", "value = \"b3RoZXI=\"")
    for call in Call:
      let root = dir / $call
      let first = deliverBy(call, StoreRoots(user: root), signedOne, "")
      require first.delivered
      let second = deliverBy(call, StoreRoots(user: root), signedTwo, "")
      checkpoint $call & ": " & $second
      check second.delivered
      case call
      of relay:
        check second.put.kept
        check readFile(second.put.path) == signedOne
      of signer:
        check not second.put.kept
        check readFile(second.put.path) == signedTwo
    let unsigned = deliverBy(
      signer, StoreRoots(user: dir / "unsigned"), certificateText(ContentX), ""
    )
    check not unsigned.delivered
    check "not signed" in unsigned.put.problem
    check not dirExists(dir / "unsigned")

  test "a_protection_failure_skips_the_prune_but_delivers":
    for call in Call:
      let repo = committedRepo()
      defer:
        cleanup(repo)
      # A misspelt key: an invalid scope declaration (Tooling §3.1).
      discard gitIn(repo, ["config", "testCertificatesScope.code.paths", "src"])
      let dir = scratchDir()
      defer:
        cleanup(dir)
      let root = dir / "store"
      let unrelated = oldContentDir(root, Unrelated)
      # An interrupted prune's leftover: any prune deletes it whatever its
      # ``keep``, so a skipped prune must not run one at all.
      let leftover = interruptedPruneLeftover(root)
      let d = deliverBy(
        call,
        StoreRoots(user: root),
        certificateText(ContentX, signed = true),
        repo,
        keep = 0,
      )
      checkpoint $call & ": " & $d
      check d.delivered
      check "not pruned" in d.pruneSkipped
      check "invalid scope declaration" in d.pruneSkipped
      check d.pruned.removed.len == 0
      check d.pruned.leftovers.len == 0
      check dirExists(unrelated)
      check dirExists(leftover)

  test "without_a_head_to_protect_the_delivery_still_prunes":
    # An unborn branch and a directory outside any repository have no HEAD
    # content ids: protection succeeds and is empty, and the store is still
    # bounded (Transport §2.5). Only the directory just written is kept.
    let outside = scratchDir()
    defer:
      cleanup(outside)
    let probe = runProcess("git", ["rev-parse", "--git-dir"], outside)
    let unborn = newRepo()
    defer:
      cleanup(unborn)
    var repositories = @[("unborn branch", unborn)]
    if probe.started and probe.exitCode != 0:
      repositories.add ("outside any repository", outside)
    else:
      echo "    SKIP (outside any repository): the temporary directory '" & outside &
        "' is inside a git repository"
    for (label, repository) in repositories:
      let protection = pruneProtection(repository)
      checkpoint label & ": " & protection.problem
      check protection.ok
      check protection.ids.len == 0
      for call in Call:
        let dir = scratchDir()
        defer:
          cleanup(dir)
        let root = dir / "store"
        let unrelated = oldContentDir(root, Unrelated)
        let leftover = interruptedPruneLeftover(root)
        let text = certificateText(ContentX, signed = true)
        let d = deliverBy(
          call,
          StoreRoots(user: root),
          text,
          repository,
          keep = 0,
          now = getTime() + initDuration(hours = 1),
        )
        checkpoint label & ", " & $call & ": " & $d
        check d.delivered
        check d.pruneSkipped.len == 0
        check d.pruned.ok
        check d.pruned.errors.len == 0
        check not dirExists(unrelated)
        check not dirExists(leftover)
        check readFile(d.put.path) == text

  test "a_root_inside_the_tested_repository_is_refused_before_any_write":
    for call in Call:
      let repo = committedRepo()
      defer:
        cleanup(repo)
      let root = repo / ".certificates"
      let d = deliverBy(
        call, StoreRoots(user: root), certificateText(ContentX, signed = true), repo
      )
      checkpoint $call & ": " & $d
      check not d.delivered
      check "inside the repository" in d.insideTree
      check d.put.problem == d.insideTree
      check not dirExists(root)

  test "an_unresolved_root_is_refused":
    for call in Call:
      let d = deliverBy(
        call,
        StoreRoots(user: "", problems: @["HOME is not set"]),
        certificateText(ContentX, signed = true),
        "",
      )
      checkpoint $call & ": " & $d
      check not d.delivered
      check "could not be resolved" in d.put.problem
      check "HOME is not set" in d.put.problem
      check d.insideTree.len == 0

  test "a_prune_error_is_not_fatal":
    when defined(windows):
      # POSIX permission bits make the directory impossible to rename aside.
      skip()
    else:
      if myAccount() == "0":
        echo "    SKIP: root can rename out of a read-only directory"
        skip()
      else:
        for call in Call:
          let dir = scratchDir()
          defer:
            cleanup(dir)
          let root = dir / "store"
          let stuck = oldContentDir(root, "manifest-v1-sha256:" & repeat('3', 64))
          setFilePermissions(stuck.parentDir, {fpUserRead, fpUserExec})
          let d = deliverBy(
            call,
            StoreRoots(user: root),
            certificateText(ContentX, signed = true),
            "",
            keep = 0,
          )
          setFilePermissions(stuck.parentDir, {fpUserRead, fpUserWrite, fpUserExec})
          checkpoint $call & ": " & $d
          check d.delivered
          check d.pruned.errors.len > 0
          check dirExists(stuck)

  test "a_malformed_protected_id_aborts_the_prune":
    let dir = scratchDir()
    defer:
      cleanup(dir)
    let root = dir / "store"
    let unrelated = oldContentDir(root, Unrelated)
    let leftover = unrelated.parentDir / ".x.removing-1-1"
    createDir(leftover)
    let r = pruneRoot(root, 0, ["git-tree-sha1:NOT-HEX"])
    checkpoint $r
    check not r.ok
    check "malformed" in r.errors[0]
    check dirExists(unrelated)
    check dirExists(leftover)

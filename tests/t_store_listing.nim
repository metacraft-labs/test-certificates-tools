## Two store queries beside ``find``'s paths (Transport §2.2, §2.4), against
## a real store on the real filesystem.
##
## * find_returns_the_bytes_it_judged_with_each_candidate — the same name in
##   both roots with different bytes (signed and unsigned), and a file that
##   does not parse: each candidate carries its own file's bytes, the bytes
##   its ``parsed`` and ``signed`` describe, and keeps them after the file is
##   replaced. ``find`` still reports the same paths.
## * list_content_dirs_of_one_algorithm — newest first, equal times by
##   digest; another algorithm's directories, ``.``-names, files and names
##   that are no digest are not content directories; an unknown algorithm
##   lists; an absent root or algorithm directory is an empty listing, an
##   empty root is unresolved, and a non-portable algorithm is refused.
## * an_unreadable_directory_on_the_way_is_not_an_empty_listing — the root,
##   ``v1`` and the algorithm directory each made unreadable in turn
##   (POSIX, non-root).
##
## No mocks.

import std/[algorithm, sequtils, unittest]
import ./helpers
import test_certificates

when not defined(windows):
  import std/posix except Time

const
  DigestA = "1111111111111111111111111111111111111111"
  DigestB = "2222222222222222222222222222222222222222"
  DigestC = "3333333333333333333333333333333333333333"

suite "store listing":
  test "find_returns_the_bytes_it_judged_with_each_candidate":
    let dir = scratchDir()
    defer:
      cleanup(dir)
    let id = "git-tree-sha1:" & DigestA
    let signed = certificateText(id, signed = true)
    let unsigned = signed.split("\n[certificate.signature]")[0] & "\n"
    let relative = toNative(relativeOf(signed))
    let roots = StoreRoots(user: dir / "user", system: dir / "system")
    for (root, text) in [(roots.user, unsigned), (roots.system, signed)]:
      createDir((root / relative).parentDir)
      writeFile(root / relative, text)
    # A file under another record name that does not parse.
    let garbled = (roots.user / relative).parentDir / (repeat('f', 64) & ".toml")
    writeFile(garbled, "not a certificate\n")
    let report = findById(roots, id)
    checkpoint $report.candidates & " " & $report.problems
    check report.outcome == foFound
    check report.candidates.len == 3
    for candidate in report.candidates:
      check candidate.bytes == readFile(candidate.path)
      let parsed = parseCertificate(candidate.bytes)
      check candidate.parsed == parsed.ok
      if parsed.ok:
        check candidate.signed == parsed.certificate.isSigned
    check report.candidates.mapIt(it.bytes).sorted ==
      @["not a certificate\n", signed, unsigned].sorted
    # Replaced after the search: the candidate still holds what was judged.
    let before = report.candidates.filterIt(it.path == roots.system / relative)
    require before.len == 1
    writeFile(roots.system / relative, unsigned)
    check before[0].bytes == signed
    check before[0].signed

  test "list_content_dirs_of_one_algorithm":
    let dir = scratchDir()
    defer:
      cleanup(dir)
    let root = dir / "store"
    let algo = root / "v1" / "git-tree-sha1"
    let now = getTime()
    for (digest, age) in [(DigestA, 300), (DigestB, 100), (DigestC, 300)]:
      createDir(algo / digest)
      # One instant for A and C, so their order is the digests'.
      setLastModificationTime(algo / digest, now - initDuration(seconds = age))
    createDir(algo / ("." & DigestB & ".removing-1-1")) # a prune's rename aside
    createDir(algo / "not-a-digest")
    createDir(algo / "abc") # hex, but not a git-tree-sha1 digest's length
    writeFile(algo / "stray", "")
    createDir(root / "v1" / "manifest-v1-sha256" / repeat('4', 64))
    let listing = listContentDirs(root, "git-tree-sha1")
    checkpoint $listing
    check listing.status == rsListed
    check listing.problems.len == 0
    check listing.directory == algo
    check listing.entries.mapIt(it.digest) == @[DigestB, DigestA, DigestC]
    check listing.entries[0].modified > listing.entries[1].modified
    check listing.ignored == @["abc", "not-a-digest", "stray"]

    # An algorithm this library does not compute still lists (Content-Id §1).
    createDir(root / "v1" / "future-v2" / "a")
    let future = listContentDirs(root, "future-v2")
    check future.status == rsListed
    check future.entries.mapIt(it.digest) == @["a"]

    # Absent, unresolved and refused.
    check listContentDirs(root, "git-tree-sha256").status == rsAbsent
    check listContentDirs(dir / "nowhere", "git-tree-sha1").status == rsAbsent
    let unresolved = listContentDirs("", "git-tree-sha1")
    check unresolved.status == rsUnresolved
    check unresolved.problems.len == 1
    for bad in ["../v1", "", "Git-Tree-Sha1", "con"]:
      let refused = listContentDirs(root, bad)
      checkpoint "algorithm `" & bad & "`: " & $refused
      check refused.entries.len == 0
      check refused.problems.len == 1
      check "Content-Id §1" in refused.problems[0]

  test "an_unreadable_directory_on_the_way_is_not_an_empty_listing":
    when defined(windows):
      # POSIX permission bits; Windows ACLs are not set by this test.
      skip()
    else:
      if geteuid() == 0:
        # Root reads a mode-000 directory, so nothing here would be unreadable.
        skip()
      else:
        let dir = scratchDir()
        defer:
          cleanup(dir)
        let root = dir / "store"
        let algo = root / "v1" / "git-tree-sha1"
        createDir(algo / DigestA)
        for blocked in [root, root / "v1", algo]:
          setFilePermissions(blocked, {})
          let listing = listContentDirs(root, "git-tree-sha1")
          setFilePermissions(blocked, {fpUserRead, fpUserWrite, fpUserExec})
          checkpoint blocked & ": " & $listing
          check listing.status == rsUnreadable
          check listing.entries.len == 0
          check listing.problems.len == 1
        check listContentDirs(root, "git-tree-sha1").entries.len == 1

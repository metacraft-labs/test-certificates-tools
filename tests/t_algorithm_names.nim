## Content-Id §1 algorithm names and Tooling §2 opaque relay behavior, the
## content-id forms ``parseContentId`` classifies, and the entries
## ``manifestDigest`` accepts (Content-Id §3, §4.2).
## Uses the real filesystem and built executable; no mocks.
##
## * malformed_content_ids_are_never_repaired — every decidably invalid form
##   of Content-Id §1 is malformed, names its problem and keeps the input
##   verbatim; an unknown algorithm with a bad digest is malformed too.
## * manifest_nul_path_is_a_refusal_and_other_bad_entries_are_errors — a path
##   containing NUL has no ``manifest-v1`` id (Content-Id §3), reported as a
##   refusal that names the path; an unknown mode, a duplicate, an empty or a
##   non-normal path breaks §4.2's definition of the entries, an error of the
##   caller's, with no refusal.
import std/[strutils, unittest]
import ./helpers
import test_certificates

suite "portable algorithm names":
  test "invalid prefixes are malformed before lookup or store access":
    let dir = scratchDir()
    defer:
      cleanup(dir)
    let root = dir / "store"
    let outside = dir / "outside"
    writeFile(outside, "sentinel")
    for name in [
      "../x",
      "a/b",
      "a\\b",
      ".x",
      "x.",
      "CON",
      "con",
      "prn",
      "aux",
      "nul",
      "com1",
      "com9",
      "lpt1",
      "lpt9",
      "nul.x",
      "a_b",
      "Upper",
      "é",
      repeat('x', 65),
    ]:
      let content = name & ":aa"
      checkpoint content
      check parseContentId(content).form == cifMalformed
      let file = dir / "input.toml"
      writeFile(file, certificateText(content))
      check runCliProcess(["put", file], storeEnv(root)).exitCode != 0
      check runCliProcess(["find", "--content", content], storeEnv(root)).exitCode == 2
      check not dirExists(root)
      check readFile(outside) == "sentinel"

  test "unknown portable identifiers roundtrip without computation or rewriting":
    let dir = scratchDir()
    defer:
      cleanup(dir)
    let root = dir / "store"
    # `lpt10` is not a reserved device name (only `lpt1`-`lpt9` are), and a
    # name that merely extends a §4 one is a different, unknown algorithm
    # (Content-Id §1).
    for name in [
      "future-v2",
      "-",
      "0",
      "com0",
      "lpt0",
      "con-v2",
      "lpt10",
      "com10",
      "git-tree-sha512",
      repeat('x', 64),
    ]:
      let content = name & ":a"
      check parseContentId(content).form == cifUnknownAlgorithm
      let file = dir / "input.toml"
      let text = certificateText(content)
      writeFile(file, text)
      let written = runCliProcess(["put", file], storeEnv(root))
      require written.exitCode == 0
      let path = written.output.strip()
      check path.parentDir == root / "v1" / name / "a"
      check readFile(path) == text
      let found = runCliProcess(["find", "--content", content], storeEnv(root))
      check found.exitCode == 0
      check found.output.strip() == path

suite "content id forms":
  test "malformed_content_ids_are_never_repaired":
    let hex40 = repeat('a', 40)
    for (text, algorithmName, digest) in [
      ("git-tree-sha1:" & toUpperAscii(hex40), "git-tree-sha1", toUpperAscii(hex40)),
      ("git-tree-sha256:" & hex40, "git-tree-sha256", hex40),
      ("git-tree-sha1:", "git-tree-sha1", ""),
      (":" & hex40, "", hex40),
      ("git-tree-sha1:" & repeat('a', 39) & "g", "git-tree-sha1", repeat('a', 39) & "g"),
      ("git-tree-sha1: " & hex40, "git-tree-sha1", " " & hex40),
      ("git-tree-sha1:" & hex40 & " ", "git-tree-sha1", hex40 & " "),
      ("git-tree-sha1:" & hex40 & "\n", "git-tree-sha1", hex40 & "\n"),
      ("git-tree-sha1:abc:" & hex40, "git-tree-sha1", "abc:" & hex40),
      ("abc:", "abc", ""),
      ("future:AB", "future", "AB"),
      ("future:", "future", ""),
      ("future:ab cd", "future", "ab cd"),
      ("git-tree-sha1:" & repeat('a', 39) & "A", "git-tree-sha1", repeat('a', 39) & "A"),
      ("git-tree-sha1:" & hex40 & "a", "git-tree-sha1", hex40 & "a"),
      ("git tree:" & hex40, "git tree", hex40),
      ("git\ntree:" & hex40, "git\ntree", hex40),
      ("git\0tree:" & hex40, "git\0tree", hex40),
      ("", "", ""),
    ]:
      checkpoint escape(text)
      let parsed = parseContentId(text)
      check parsed.form == cifMalformed
      check parsed.problem.len > 0
      check parsed.text == text
      check parsed.algorithmName == algorithmName
      check parsed.digest == digest
    # The controls: the same shapes, well-formed, are not refused.
    check parseContentId("git-tree-sha1:" & hex40).form == cifWellFormed
    check parseContentId("future:ab").form == cifUnknownAlgorithm
    let unknown = parseContentId("git-tree-sha512:" & repeat('a', 128))
    check unknown.form == cifUnknownAlgorithm
    check unknown.algorithmName == "git-tree-sha512"

  test "manifest_nul_path_is_a_refusal_and_other_bad_entries_are_errors":
    let digest = sha256Hex("x")
    proc entry(path: string, mode = "100644"): ManifestEntry =
      ManifestEntry(path: path, mode: mode, contentSha256: digest)

    let good = manifestDigest([entry("a"), entry("b")])
    require good.ok
    check good.refusals.len == 0

    let nul = manifestDigest([entry("a"), entry("b\0c"), entry("d")])
    check not nul.ok
    check nul.digest == ""
    check nul.refusals.len == 1
    check nul.refusals[0].condition == ncUnrepresentablePath
    check nul.refusals[0].paths == @["b\0c"]

    for entries in [
      @[entry("a", "100664")],
      @[entry("a"), entry("a")],
      @[entry("")],
      @[entry("./a")],
      @[entry("/a")],
      @[ManifestEntry(path: "a", mode: "100644", contentSha256: "AB")],
    ]:
      checkpoint $entries
      let bad = manifestDigest(entries)
      check not bad.ok
      check bad.digest == ""
      check bad.problem.len > 0
      check bad.refusals.len == 0

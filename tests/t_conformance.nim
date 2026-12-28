## store_path_and_content_id_conformance_vectors, notes_framing_vectors
##
## The specification's ``store/``, ``content/``, ``payload/`` and ``notes/``
## vector groups (Conformance §1, §3, §5), read from the specification repository's object
## store at the commit ``tests/spec-vectors.pin`` names, never from whatever
## revision its checkout happens to be on.
##
## * ``store/``: the path is derived from ``certificate.toml`` through the
##   library (canonical payload rebuilt from the parsed fields, never the
##   file hashed) and compared with ``expected-path.txt``; then ``put`` writes
##   the certificate into a scratch store and the file must be at exactly that
##   path, byte for byte the input.
## * ``content/``: every listed id is computed. ``git-tree-*`` ids go through
##   real git and the library's scoping recipe (Content-Id §4.1), in a
##   repository of the matching object format; ``manifest-v1-sha256`` ids are
##   computed both natively from the entries and through the git route.
## * ``payload/``: ``fields.json`` serialized, and any ``received.toml``
##   parsed and re-serialized, byte-compared with ``canonical.txt``.
## * ``verify/unknown-keys``: every malformed record is refused before naming,
##   including unknown claims in the excluded signature block (Standard §3.4).
## * ``verify/content-algorithm-name``: every non-portable prefix is malformed
##   before store naming, with no vector ignored.
## * ``notes/``: ``note.txt`` split per Transport §3.1 and every piece
##   compared with ``expected.json``; for a writer case ``add.txt`` added and
##   the blob byte-compared with ``expected-note.txt`` (notes_framing_vectors).
## * ``repository/``: each case's ``build.sh`` builds its repository in a
##   fresh, empty directory, and every check in ``expected.json`` is computed
##   over it with the library under the isolation the group contract asks
##   for: an id, or a refusal naming its condition and path; a refused scope
##   path also makes a record scoped to it unnameable (the verdict this
##   package can give, as it does not verify); a commit being made is the
##   library's staged state, over the index an ``index`` field names (as
##   ``GIT_INDEX_FILE``) or the repository's own; the objects a partial
##   clone lacks are still absent afterwards, and every index is unchanged
##   (repository_group_conformance_vectors).
## * ``verify/scope-path-invalid``: every record scoped with a path
##   Standard §3.2.1 refuses is refused before naming.
##
## Every group ``index.json`` declares is walked, or is listed here with the
## reason it is not: a group this walker does not know fails the test.
##
## Negative controls prove the walk is real: the number of cases walked must
## equal ``index.json``'s listing, and a corrupted copy of one expected value
## per group must be reported by the same checker. A pin the repository does
## not contain, and a malformed pin file, must be refused. No mocks.
##
## The repository group's directories are never removed: each case prints
## where it was built, and removing them is the caller's (vectors/README.md,
## Group 7).

import std/[base64, json, sequtils, tables, unittest, algorithm]
import ./helpers
import test_certificates

proc caseDirs(vectors, group: string): seq[string] =
  ## Every case of a group, identified by its ``pins.md`` (the directory
  ## contract: every case directory carries one).
  for kind, path in walkDir(vectors / group):
    if kind == pcDir and fileExists(path / "pins.md"):
      result.add path
  result.sort()

proc indexed(vectors, group: string): seq[string] =
  let index = parseJson(readFile(vectors / "index.json"))
  for entry in index["groups"][group]:
    result.add entry["name"].getStr
  result.sort()

# ---------------------------------------------------------------------------
# store/
# ---------------------------------------------------------------------------

proc checkStoreGroup(vectors: string): seq[string] =
  ## Every mismatch, as a sentence; empty when the group passes.
  let store = scratchDir("tcert-store-")
  defer:
    cleanup(store)
  for dir in caseDirs(vectors, "store"):
    let name = dir.extractFilename
    let text = readFile(dir / "certificate.toml")
    let expected = readFile(dir / "expected-path.txt")
    if not expected.endsWith("\n") or expected.count('\n') != 1:
      result.add name & ": expected-path.txt is not one LF-terminated line"
      continue
    let expectedPath = expected[0 ..^ 2]
    let parsed = parseCertificate(text)
    if not parsed.ok:
      result.add name & ": does not parse: " & parsed.problem
      continue
    let payload = canonicalPayload(parsed.certificate)
    if not payload.ok or payload.payload != readFile(dir / "canonical.txt"):
      result.add name & ": the rebuilt canonical payload differs from canonical.txt"
    let derived = storeNameOf(parsed.certificate)
    if not derived.ok or derived.relativePath != expectedPath:
      result.add name & ": derived `" & derived.relativePath & "`, expected `" &
        expectedPath & "`"
      continue
    # Through `put` too: the file lands at that path, byte for byte.
    let root = store / name
    let put = putCertificate(root, text)
    if not put.ok:
      result.add name & ": put failed: " & put.problem
    elif put.path != root / toNative(expectedPath) or readFile(put.path) != text:
      result.add name & ": put wrote `" & put.path & "`, or not the input bytes"

# ---------------------------------------------------------------------------
# content/
# ---------------------------------------------------------------------------

type VectorEntry = object
  path, mode, content: string

proc entriesOf(dir: string): seq[VectorEntry] =
  for e in parseJson(readFile(dir / "entries.json")):
    result.add VectorEntry(
      path: e["path"].getStr,
      mode: e["mode"].getStr,
      content: decode(e["content_b64"].getStr),
    )

proc treeOf(
    entries: seq[VectorEntry], objectFormat: string
): tuple[repo, tree: string] =
  ## Write the entries as objects of a fresh repository, stage them into a
  ## scratch index and write the tree (the re-derivation vectors/README.md
  ## describes). A ``160000`` entry is not an object: its revision is used as
  ## is.
  let repo = newRepo(objectFormat)
  var info = ""
  for e in entries:
    let oid =
      if e.mode == "160000":
        e.content
      else:
        gitIn(repo, ["hash-object", "-w", "--stdin"], input = e.content).strip()
    info.add e.mode & " " & oid & "\t" & e.path & "\0"
  let index = repo / ".git" / "scratch-index"
  let staged =
    git(repo, ["update-index", "-z", "--index-info"], indexFile = index, input = info)
  doAssert staged.ok, staged.failure
  let written = git(repo, ["write-tree"], indexFile = index)
  doAssert written.ok, written.failure
  (repo, singleLine(written.stdout))

proc checkContentGroup(vectors: string): seq[string] =
  for dir in caseDirs(vectors, "content"):
    let name = dir.extractFilename
    let entries = entriesOf(dir)
    var repos = initTable[string, tuple[repo, tree: string]]()
    defer:
      for r in repos.values:
        cleanup(r.repo)
    for expected in parseJson(readFile(dir / "expected.json")):
      let algorithmName = expected["algorithm"].getStr
      var scope: seq[string]
      if expected["paths"].kind == JArray:
        for p in expected["paths"]:
          scope.add p.getStr
      let want = expected["id"].getStr
      let (known, algorithm) = lookupAlgorithm(algorithmName)
      if not known:
        result.add name & ": an algorithm this tool does not implement: " & algorithmName
        continue
      let format = if algorithm == caGitTreeSha256: "sha256" else: "sha1"
      if format notin repos:
        repos[format] = treeOf(entries, format)
      let (repo, tree) = repos[format]
      let computed = computeContentId(repo, commitState(tree), algorithm, scope)
      if computed.outcome != coComputed or computed.id != want:
        result.add name & ": " & algorithmName & " over " & $scope & " via git gave `" &
          computed.id & "` (" & computed.problem & "), expected `" & want & "`"
      if algorithm == caManifestV1Sha256:
        var manifest: seq[ManifestEntry]
        for e in entries:
          if inScope(e.path, scope):
            manifest.add ManifestEntry(
              path: e.path, mode: e.mode, contentSha256: sha256Hex(e.content)
            )
        let native = manifestDigest(manifest)
        if not native.ok or formatContentId(caManifestV1Sha256, native.digest) != want:
          result.add name & ": manifest over " & $scope & " natively gave `" &
            native.digest & "`"

proc oidOf(repo: string, e: VectorEntry): string =
  ## The object id an entry is recorded under: a gitlink's revision as is, a
  ## blob written to ``repo``.
  if e.mode == "160000":
    e.content
  else:
    gitIn(repo, ["hash-object", "-w", "--stdin"], input = e.content).strip()

proc checkContentState(
    dir: string, state: ContentState, build: proc(repo: string): bool
): seq[string] =
  ## Every expected id of the content case ``dir``, computed as ``state`` in a
  ## repository of each object format that ``build`` prepares. ``build``
  ## answers false, having printed why, when this host cannot hold the case.
  ## The repositories are left in place for inspection.
  let name = dir.extractFilename
  var repos = initTable[string, string]()
  for expected in parseJson(readFile(dir / "expected.json")):
    let (known, algorithm) = lookupAlgorithm(expected["algorithm"].getStr)
    if not known:
      continue # reported by checkContentGroup
    var scope: seq[string]
    if expected["paths"].kind == JArray:
      for p in expected["paths"]:
        scope.add p.getStr
    let format = if algorithm == caGitTreeSha256: "sha256" else: "sha1"
    if format notin repos:
      let repo = newRepo(format)
      echo "content/", name, " ", state.kind, " (", format, ") in ", repo
      repos[format] = (if build(repo): repo else: "")
    let repo = repos[format]
    if repo.len == 0:
      continue
    let want = expected["id"].getStr
    let computed = computeContentId(repo, state, algorithm, scope)
    if computed.outcome != coComputed or computed.id != want:
      result.add name & ": " & $state.kind & " " & $algorithm & " over " & $scope &
        " gave `" & computed.id & "` (" & computed.problem & "), expected `" & want & "`"

proc checkContentStaged(vectors: string): seq[string] =
  ## The content vectors through the index being committed: the entries are
  ## staged into the repository's own index, with nothing on disk.
  for dir in caseDirs(vectors, "content"):
    let entries = entriesOf(dir)
    result.add checkContentState(
      dir,
      stagedState(),
      proc(repo: string): bool =
        var info = ""
        for e in entries:
          info.add e.mode & " " & oidOf(repo, e) & "\t" & e.path & "\0"
        discard gitIn(repo, ["update-index", "-z", "--index-info"], input = info)
        true,
    )

proc checkContentWorktree(vectors: string): seq[string] =
  ## The content vectors through the working tree, from real files: every
  ## path is first committed as a placeholder regular file, then written as
  ## the vector has it (content, executable bit, symbolic link), so the id
  ## depends on `add --update` reading each file's type and mode. A gitlink
  ## is an empty directory with the revision recorded in the index
  ## (`update-index --cacheinfo`), as a submodule that is not checked out.
  for dir in caseDirs(vectors, "content"):
    let name = dir.extractFilename
    let entries = entriesOf(dir)
    result.add checkContentState(
      dir,
      worktreeState(),
      proc(repo: string): bool =
        when defined(windows):
          for e in entries:
            if e.mode in ["100755", "120000"]:
              echo "content/",
                name,
                ": working-tree derivation skipped: this host has no executable " &
                  "bit or symbolic link for ",
                e.mode,
                " entry `",
                e.path,
                "`"
              return false
        var files: seq[string]
        for e in entries:
          createDir((repo / e.path).parentDir)
          if e.mode == "160000":
            createDir(repo / e.path)
          else:
            writeFile(repo / e.path, "placeholder\n")
            files.add e.path
        discard gitIn(repo, @["add", "--"] & files)
        for e in entries:
          if e.mode == "160000":
            discard gitIn(
              repo,
              [
                "update-index",
                "--add",
                "--cacheinfo",
                "160000," & e.content & "," & e.path,
              ],
            )
        discard gitIn(repo, ["commit", "-q", "-m", "placeholders"])
        for e in entries:
          case e.mode
          of "100644":
            writeFile(repo / e.path, e.content)
          of "100755":
            writeFile(repo / e.path, e.content)
            setFilePermissions(
              repo / e.path,
              {
                fpUserRead, fpUserWrite, fpUserExec, fpGroupRead, fpGroupExec,
                fpOthersRead, fpOthersExec,
              },
            )
          of "120000":
            # Made beside the placeholder and renamed over it, so the path
            # changes type in one step.
            createSymlink(e.content, repo / e.path & ".symlink")
            moveFile(repo / e.path & ".symlink", repo / e.path)
          else:
            discard
        # The filesystem must hold every path as a distinct file: one that
        # folds names (Unicode normalisation, case) cannot hold this case.
        for e in entries:
          if e.mode in ["100644", "100755"] and readFile(repo / e.path) != e.content:
            echo "content/",
              name,
              ": working-tree derivation skipped: this filesystem does not keep `",
              e.path, "` apart from another path of the case"
            return false
        true,
    )

# ---------------------------------------------------------------------------
# payload/
# ---------------------------------------------------------------------------

proc certificateOfFields(fields: JsonNode): Certificate =
  ## ``fields.json`` mirrors the TOML structure exactly (vectors/README.md).
  let c = fields["certificate"]
  proc strings(n: JsonNode): seq[string] =
    for v in n:
      result.add v.getStr

  result.framework = c["framework"].getStr
  result.project = c["project"].getStr
  result.platform = c["platform"].getStr
  result.targets = strings(c["targets"])
  result.result = c["result"].getStr
  result.issuedAt = c["issued_at"].getStr
  result.issuer = c["issuer"].getStr
  if c.hasKey("key_id"):
    result.hasKeyId = true
    result.keyId = c["key_id"].getStr
  let vcs = c["vcs"]
  result.repo = vcs["repo"].getStr
  if vcs.hasKey("paths"):
    result.paths = strings(vcs["paths"])
  result.content = vcs["content"].getStr
  result.untracked = vcs["untracked"].getBool
  if vcs.hasKey("base"):
    result.hasBase = true
    result.base = vcs["base"].getStr
  for command in c["command"]:
    result.commands.add strings(command["argv"])

proc checkPayloadGroup(vectors: string): seq[string] =
  for dir in caseDirs(vectors, "payload"):
    let name = dir.extractFilename
    let want = readFile(dir / "canonical.txt")
    let fromFields =
      canonicalPayload(certificateOfFields(parseJson(readFile(dir / "fields.json"))))
    if not fromFields.ok or fromFields.payload != want:
      result.add name & ": fields.json serialized differently (" & fromFields.problem &
        ")"
    if fileExists(dir / "received.toml"):
      let parsed = parseCertificate(readFile(dir / "received.toml"))
      if not parsed.ok:
        result.add name & ": received.toml does not parse: " & parsed.problem
      elif canonicalPayload(parsed.certificate).payload != want:
        result.add name & ": received.toml re-serialized differently"

# ---------------------------------------------------------------------------
# notes/
# ---------------------------------------------------------------------------

proc checkNotesGroup(vectors: string): seq[string] =
  ## vectors/README.md, "Group 6": split ``note.txt``, compare every piece
  ## with ``expected.json``; for a writer case, add ``add.txt`` and compare
  ## with ``expected-note.txt`` byte for byte. Signatures are not verified:
  ## this package does not verify (Tooling §1), and ``signed`` is compared as
  ## the presence of a signature block.
  for dir in caseDirs(vectors, "notes"):
    let name = dir.extractFilename
    if name.startsWith("merge-"):
      let other = readFile(dir / "other.txt")
      let merged = mergeNotes(readFile(dir / "base.txt"), other)
      if merged.blob != readFile(dir / "expected-note.txt"):
        result.add name & ": merge did not produce expected-note.txt"
      var categories: seq[string]
      for remark in merged.remarks:
        if "published copy was kept" in remark:
          categories.add "signed-conflict"
        elif "text before the first delimiter" in remark:
          categories.add "leading-joined"
        elif "LF" in remark:
          categories.add "lf-repair"
        else:
          categories.add "unrecognised report: " & remark
      let reports = parseJson(readFile(dir / "expected.json"))["reports"]
      if %categories != reports:
        result.add name & ": merge reports differ: " & $categories
      if mergeNotes(merged.blob, other).blob != merged.blob:
        result.add name & ": repeated merge grew the note"
      continue
    let note = readFile(dir / "note.txt")
    let pieces = splitNote(note)
    if renderNote(pieces) != note:
      result.add name & ": splitting and re-rendering note.txt changed its bytes"
    let expected = parseJson(readFile(dir / "expected.json"))["pieces"]
    if expected.len != pieces.len:
      result.add name & ": " & $pieces.len & " pieces, expected " & $expected.len
      continue
    for i, want in expected.getElems:
      let got = pieces[i]
      if want{"skipped"}.getBool(false):
        if got.kind == pkRecord:
          result.add name & ": piece " & $i & " was read as a record; expected skipped"
        continue
      if got.kind != pkRecord:
        result.add name & ": piece " & $i & " was skipped (" & got.problem &
          "); expected a record"
        continue
      let payload = canonicalPayload(got.certificate)
      if not payload.ok or payload.payload != want["payload"].getStr:
        result.add name & ": piece " & $i & "'s rebuilt payload differs"
      if got.signed != want["signed"].getBool:
        result.add name & ": piece " & $i & " signed=" & $got.signed & ", expected " &
          $want["signed"].getBool
    if fileExists(dir / "add.txt"):
      let add = readFile(dir / "add.txt")
      let record = recordPiece(add)
      if record.kind != pkRecord:
        result.add name & ": add.txt does not parse: " & record.problem
        continue
      # The writer's own rendering of the record is add.txt's form exactly.
      if canonicalRecord(record.certificate).payload != add:
        result.add name & ": canonicalRecord renders add.txt differently"
      var written = pieces
      discard addRecord(written, record)
      if renderNote(written) != readFile(dir / "expected-note.txt"):
        result.add name & ": adding add.txt did not produce expected-note.txt"

# ---------------------------------------------------------------------------
# repository/
# ---------------------------------------------------------------------------

const
  RepositoryIsolationUnset = [
    # The variables vectors/README.md (Group 7) has `build.sh` unset, so that
    # a check sees the configuration of the repository and nothing else:
    # none of these may redirect git or inject configuration.
    "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_CONFIG", "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT",
    "GIT_DEFAULT_HASH", "GIT_NAMESPACE", "GIT_CEILING_DIRECTORIES", "GIT_NO_LAZY_FETCH",
  ]

  RefusalConditions = {
    # Content-Id §3's conditions, in the vocabulary of vectors/README.md.
    "skip-worktree": ncSkipWorktree,
    "assume-unchanged": ncAssumeUnchanged,
    "unmerged": ncUnmerged,
    "nested-repository-modified": ncSubmoduleModified,
  }

template withRepositoryIsolation(dir: string, partialClone: bool, body: untyped) =
  ## Run ``body`` with this process's environment isolated as the group
  ## contract asks: no system configuration, ``HOME`` and
  ## ``XDG_CONFIG_HOME`` inside ``dir`` (where ``build.sh`` put them), and
  ## none of the redirecting variables. The library's git commands inherit
  ## this environment. A partial clone is evaluated under
  ## ``GIT_NO_LAZY_FETCH=1`` as well, so that nothing the computation does
  ## can fetch. Every variable is restored afterwards.
  var saved: seq[(string, bool, string)]
  for name in @RepositoryIsolationUnset &
      @["GIT_CONFIG_NOSYSTEM", "HOME", "XDG_CONFIG_HOME"]:
    saved.add (name, existsEnv(name), getEnv(name))
  try:
    for name in RepositoryIsolationUnset:
      delEnv(name)
    putEnv("GIT_CONFIG_NOSYSTEM", "1")
    putEnv("HOME", dir / "home")
    putEnv("XDG_CONFIG_HOME", dir / "home" / ".config")
    if partialClone:
      putEnv("GIT_NO_LAZY_FETCH", "1")
    body
  finally:
    for (name, present, value) in saved:
      if present:
        putEnv(name, value)
      else:
        delEnv(name)

proc scopedRecordProblem(scope: seq[string]): string =
  ## Why a record scoped to ``scope`` cannot be named, or "" when it can.
  ## This package does not verify (Tooling §1); refusing to name a record is
  ## how it treats one as decidably invalid (Verification §4.1, §7).
  var c: Certificate
  c.framework = "example-framework"
  c.project = "example"
  c.platform = "linux/amd64"
  c.targets = @["t-unit"]
  c.result = "passed"
  c.issuedAt = "2026-06-23T10:14:33Z"
  c.issuer = "example-runner"
  c.repo = "example"
  c.paths = scope
  c.content = "git-tree-sha1:" & EmptyTreeSha1
  c.commands = @[@["example-test"]]
  storeNameOf(c).problem

proc checkRepositoryCheck(repo, gitDir: string, entry: JsonNode): string =
  ## One entry of ``expected.json``: "" when the library agrees with it,
  ## otherwise a sentence saying how it did not. ``gitDir`` is the
  ## repository's git directory, which an ``index`` field is relative to.
  let state =
    case entry["state"].getStr
    of "working-tree":
      worktreeState()
    of "commit":
      commitState(entry["commit"].getStr)
    of "commit-being-made":
      stagedState()
    else:
      return "a state this walker does not know: " & entry["state"].getStr
  # A commit being made with an `index` field: the temporary index git hands a
  # pre-commit hook in GIT_INDEX_FILE (`commit -a`, `commit <paths>`), set
  # for this check alone. The isolation has it unset otherwise.
  let index = entry{"index"}.getStr
  if index.len > 0:
    if entry["state"].getStr != "commit-being-made":
      return "an `index` field with state " & entry["state"].getStr
    putEnv("GIT_INDEX_FILE", gitDir / index)
  defer:
    if index.len > 0:
      delEnv("GIT_INDEX_FILE")
  let algorithmName = entry["algorithm"].getStr
  let (known, algorithm) = lookupAlgorithm(algorithmName)
  if not known:
    return "an algorithm this tool does not implement: " & algorithmName
  var scope: seq[string]
  if entry["paths"].kind == JArray:
    for p in entry["paths"]:
      scope.add p.getStr
  let what =
    entry["state"].getStr & (if index.len > 0: " (index " & index & ")"
    else: "") & " " & algorithmName & " over " & $scope
  let computed = computeContentId(repo, state, algorithm, scope)
  let got =
    "outcome " & $computed.outcome & ", id `" & computed.id & "`, " & computed.problem
  if entry.hasKey("id"):
    if computed.outcome != coComputed or computed.id != entry["id"].getStr:
      return what & ": " & got & "; expected `" & entry["id"].getStr & "`"
    return ""
  let condition = entry["refused"].getStr
  let path = entry["path"].getStr
  if condition == "scope-path":
    # A scope path is checked before anything else (Content-Id §4.1), so the
    # refusal is the problem of the first refused path, which names it.
    let problem = scopePathProblem(path)
    if problem.len == 0:
      return what & ": `" & path & "` is a valid scope path to this library"
    if computed.outcome != coFailed or computed.problem != problem:
      return what & ": " & got & "; expected the refusal of `" & path & "`: " & problem
    case entry{"verdict"}.getStr
    of "":
      discard
    of "decidably-invalid":
      if scopedRecordProblem(scope).len == 0:
        return what & ": a record scoped to it can be named; it is decidably invalid"
    else:
      return what & ": a verdict this walker does not know: " & entry["verdict"].getStr
    return ""
  var expectedCondition: NoContentIdCondition
  var listed = false
  for (name, value) in RefusalConditions:
    if name == condition:
      expectedCondition = value
      listed = true
  if not listed:
    return what & ": a refusal this walker does not know: " & condition
  if computed.outcome != coNoContentId:
    return
      what & ": " & got & "; expected the refusal " & condition & " of `" & path & "`"
  # The path a refusal names is the first offending entry within scope, in
  # index order (vectors/README.md, Group 7).
  for refusal in computed.refusals:
    if refusal.condition == expectedCondition and refusal.paths.len > 0 and
        refusal.paths[0] == path:
      return ""
  what & ": refused with " & $computed.refusals & "; expected " & condition & " of `" &
    path & "`"

proc checkRepositoryGroup(vectors: string, only: seq[string] = @[]): seq[string] =
  ## vectors/README.md, "Group 7": build each case's repository in a fresh,
  ## empty directory with ``sh build.sh <dir>``, then compute every check of
  ## ``expected.json`` over it. The directories are never removed; each is
  ## printed. ``only`` restricts the walk to the named cases.
  for dir in caseDirs(vectors, "repository"):
    let name = dir.extractFilename
    if only.len > 0 and name notin only:
      continue
    let built = scratchDir("tcert-repository-" & name & "-")
    echo "repository/", name, ": built in ", built
    let run = runProcess("sh", [dir / "build.sh", built], built)
    if not run.started or run.exitCode != 0:
      result.add name & ": build.sh failed (exit " & $run.exitCode & "): " & run.failure &
        run.stderr
      continue
    let expected = parseJson(readFile(dir / "expected.json"))
    let repo = built / expected["repository"].getStr
    let absent = expected{"absent_objects"}
    let partialClone = absent != nil and absent.len > 0
    var failures: seq[string]
    withRepositoryIsolation(built, partialClone):
      let gitDir = gitRun(repo, ["rev-parse", "--absolute-git-dir"])
      if not gitDir.started or gitDir.exitCode != 0:
        result.add name & ": no git directory: " & gitDir.failure & gitDir.stderr
        continue
      let dotGit = singleLine(gitDir.stdout)
      # Every check reads the state build.sh left (Group 7, step 3): the
      # repository's index and every index a check names must come out of
      # the walk byte for byte (an index is copied, never written).
      var indexes = @[dotGit / "index"]
      for entry in expected["checks"]:
        let named = entry{"index"}.getStr
        if named.len > 0 and dotGit / named notin indexes:
          indexes.add dotGit / named
      var before: seq[string]
      for file in indexes:
        before.add(
          if fileExists(file):
            readFile(file)
          else:
            ""
        )
      for entry in expected["checks"]:
        let failure = checkRepositoryCheck(repo, dotGit, entry)
        if failure.len > 0:
          failures.add name & ": " & failure
      for i, file in indexes:
        if (if fileExists(file): readFile(file) else: "") != before[i]:
          failures.add name & ": the checks changed the index " &
            file.relativePath(dotGit)
      # Group 7, step 4: after the last check, what the clone lacked it
      # still lacks.
      if partialClone:
        for oid in absent:
          let present =
            gitRun(repo, ["cat-file", "-e", oid.getStr], env = [NoLazyFetch])
          if not present.started or present.exitCode == 0:
            failures.add name & ": object " & oid.getStr &
              " was fetched, or could not be looked for"
    result.add failures

# ---------------------------------------------------------------------------

const
  WalkedGroups = ["store", "content", "payload", "notes", "repository"]
    ## Walked case by case, each compared with ``index.json``.
  UnwalkedGroups = {
    # Not walked, each for a reason; a group in neither list fails the test.
    "signature":
      "this package verifies no signature (Tooling §1): a signature block is " &
      "only told present or absent",
    "verify":
      "this package does not verify (Tooling §1); the cases that bear on what " &
      "it refuses before naming are walked one by one (unknown-keys, " &
      "content-algorithm-name, scope-path-invalid)",
  }

suite "conformance vectors":
  test "every group index.json declares is walked, or listed with its reason":
    let vectors = pinnedVectors()
    for group, cases in parseJson(readFile(vectors / "index.json"))["groups"]:
      checkpoint group
      var reasoned = false
      for (name, reason) in UnwalkedGroups:
        if name == group:
          reasoned = reason.len > 0
      check group in WalkedGroups or reasoned
      check cases.len > 0

  test "repository_group_conformance_vectors":
    let vectors = pinnedVectors()
    echo "vectors extracted to ", vectors
    var names: seq[string]
    for d in caseDirs(vectors, "repository"):
      names.add d.extractFilename
    check names == indexed(vectors, "repository")
    # The walk is driven by expected.json alone: which scope computes and
    # which is refused is the vectors' to say, so no case is assumed here
    # beyond the three the negative controls corrupt.
    for required in ["bare-commit", "partial-clone-scoped", "scope-path-refused"]:
      check required in names
    let failures = checkRepositoryGroup(vectors)
    for f in failures:
      checkpoint f
    check failures.len == 0

  test "a_bare_repository_commit_has_the_manifest_of_its_working_clone":
    # Content-Id §5: a committed state needs only objects, so a bare
    # repository computes it, and an id names content, not where it was
    # computed: every algorithm and scope gives what the non-bare repository
    # the bare one was cloned from gives. `repository/bare-commit` checks the
    # git-tree ids; this adds the manifest, which reads every blob.
    let scratch = scratchDir("tcert-bare-")
    defer:
      cleanup(scratch)
    let repo = scratch / "repo"
    createDir(repo / "src")
    discard gitIn(repo, ["init", "-q"])
    writeFile(repo / "src" / "a.c", "int a;\n")
    writeFile(repo / "README", "bare\n")
    commitAll(repo, "base")
    let bare = scratch / "bare.git"
    discard gitIn(scratch, ["clone", "-q", "--bare", repo, bare])
    for algorithm in [caGitTreeSha1, caManifestV1Sha256]:
      for scope in [newSeq[string](), @["src"], @["README"]]:
        checkpoint $algorithm & " over " & $scope
        let inBare = computeContentId(bare, commitState("HEAD"), algorithm, scope)
        let inRepo = computeContentId(repo, commitState("HEAD"), algorithm, scope)
        check inBare.outcome == coComputed
        check inRepo.outcome == coComputed
        check inBare.id == inRepo.id

  test "negative controls: a corrupted repository vector is reported":
    let vectors = pinnedVectors()
    echo "vectors extracted to ", vectors
    # One expected id, one refused path and one absent object, each in a
    # different case and each reported by the same checker under that case.
    let bare = vectors / "repository" / "bare-commit" / "expected.json"
    let ids = readFile(bare)
    check "643d0ab6" in ids
    writeFile(bare, ids.replace("643d0ab6", "643d0ab7"))
    let refusedFile = vectors / "repository" / "scope-path-refused" / "expected.json"
    let refused = parseJson(readFile(refusedFile))
    refused["checks"].elems[3]["path"] = %"b"
    writeFile(refusedFile, $refused)
    let partialFile = vectors / "repository" / "partial-clone-scoped" / "expected.json"
    let partial = parseJson(readFile(partialFile))
    # The tree of HEAD is present in a blobless clone: claiming it absent
    # must be caught by the absence check.
    partial["absent_objects"].add %"3b814c2b5f7a8bfef0fce7d0462717c688e6b2e5"
    writeFile(partialFile, $partial)
    let failures = checkRepositoryGroup(
      vectors, @["bare-commit", "scope-path-refused", "partial-clone-scoped"]
    )
    for f in failures:
      checkpoint f
    check failures.len == 4
    check failures.countIt(it.startsWith("bare-commit:")) == 2
    check failures.countIt(it.startsWith("scope-path-refused:")) == 1
    check failures.countIt(it.startsWith("partial-clone-scoped:")) == 1

  test "scope path rejection vectors cannot name store directories":
    let vectors = pinnedVectors()
    let dir = vectors / "verify" / "scope-path-invalid"
    let expected = parseJson(readFile(dir / "expected.json"))
    check expected["outcome"].getStr == "not-covered"
    let store = scratchDir("tcert-scope-path-store-")
    echo "verify/scope-path-invalid: store in ", store
    var checked, present: seq[string]
    for rejected in expected["rejected"]:
      let name = rejected["certificate"].getStr
      checkpoint name
      let text = readFile(dir / "certificates" / name)
      let parsed = parseCertificate(text)
      require parsed.ok
      check parsed.certificate.paths.len > 0
      check parsed.certificate.paths.anyIt(scopePathProblem(it).len > 0)
      check not storeNameOf(parsed.certificate).ok
      check not putCertificate(store, text).ok
      checked.add name
    for kind, path in walkDir(dir / "certificates"):
      if kind == pcFile:
        present.add path.extractFilename
    checked.sort()
    present.sort()
    check checked == present
    check checked.len == 5
    check not dirExists(store / "v1")

  test "store_path_and_content_id_conformance_vectors":
    let vectors = pinnedVectors()
    defer:
      cleanup(vectors.parentDir)
    for group in ["store", "content", "payload"]:
      let walked = caseDirs(vectors, group)
      var names: seq[string]
      for d in walked:
        names.add d.extractFilename
      check names == indexed(vectors, group)
      check names.len > 0
    # Every case Conformance §5 and §3 require is present.
    for required in [
      "unsigned", "signed", "signed-non-canonical", "signed-non-canonical-no-block",
      "manifest-content", "scoped", "unknown-algorithm",
    ]:
      check dirExists(vectors / "store" / required)
    for required in [
      "order-independent", "byte-order", "modes", "scope-keeps-paths", "empty-scope",
      "non-ascii-path", "sha256-object-format",
    ]:
      check dirExists(vectors / "content" / required)

    let storeFailures = checkStoreGroup(vectors)
    for f in storeFailures:
      checkpoint f
    check storeFailures.len == 0
    let contentFailures = checkContentGroup(vectors)
    for f in contentFailures:
      checkpoint f
    check contentFailures.len == 0
    let stagedFailures = checkContentStaged(vectors)
    for f in stagedFailures:
      checkpoint f
    check stagedFailures.len == 0
    let worktreeFailures = checkContentWorktree(vectors)
    for f in worktreeFailures:
      checkpoint f
    check worktreeFailures.len == 0
    let payloadFailures = checkPayloadGroup(vectors)
    for f in payloadFailures:
      checkpoint f
    check payloadFailures.len == 0

  test "closed record schema vectors are all refused before naming":
    let vectors = pinnedVectors()
    defer:
      cleanup(vectors.parentDir)
    let dir = vectors / "verify" / "unknown-keys"
    let expected = parseJson(readFile(dir / "expected.json"))
    check expected["outcome"].getStr == "not-covered"
    var checked: seq[string]
    for rejected in expected["rejected"]:
      let name = rejected["certificate"].getStr
      checkpoint name
      let parsed = parseCertificate(readFile(dir / "certificates" / name))
      check not parsed.ok
      check "not a field" in parsed.problem
      checked.add name
    var present: seq[string]
    for kind, path in walkDir(dir / "certificates"):
      if kind == pcFile:
        present.add path.extractFilename
    checked.sort()
    present.sort()
    check checked == present
    check checked.len == 7

  test "algorithm identifier rejection vectors cannot name store directories":
    let vectors = pinnedVectors()
    defer:
      cleanup(vectors.parentDir)
    let dir = vectors / "verify" / "content-algorithm-name"
    let expected = parseJson(readFile(dir / "expected.json"))
    check expected["outcome"].getStr == "not-covered"
    var checked, present: seq[string]
    for rejected in expected["rejected"]:
      let name = rejected["certificate"].getStr
      checkpoint name
      let parsed = parseCertificate(readFile(dir / "certificates" / name))
      require parsed.ok
      check parseContentId(parsed.certificate.content).form == cifMalformed
      check not storeNameOf(parsed.certificate).ok
      checked.add name
    for kind, path in walkDir(dir / "certificates"):
      if kind == pcFile:
        present.add path.extractFilename
    checked.sort()
    present.sort()
    check checked == present
    check checked.len == 19

  test "notes_framing_vectors":
    let vectors = pinnedVectors()
    defer:
      cleanup(vectors.parentDir)
    var names: seq[string]
    for d in caseDirs(vectors, "notes"):
      names.add d.extractFilename
    check names == indexed(vectors, "notes")
    let notesFailures = checkNotesGroup(vectors)
    for f in notesFailures:
      checkpoint f
    check notesFailures.len == 0
    for required in [
      "appended", "corrupt-middle", "duplicate-not-added", "escaped-newline",
      "foreign-preamble", "signed-and-unsigned", "signed-replaces-unsigned",
      "single-unsigned", "unsigned-copy-not-added", "signed-copy-not-replaced",
      "signed-duplicate-protects", "merge-order", "merge-signed-upgrade",
      "merge-empty-signature-upgrade", "merge-unsigned-downgrade",
      "merge-signed-conflict", "merge-signed-duplicate", "merge-leading",
      "merge-leading-present", "merge-leading-substring", "merge-corrupt-lf",
      "merge-eof-append", "merge-eof-delimiter", "merge-eof-noop", "merge-leading-eof",
      "merge-replacement-eof",
    ]:
      check dirExists(vectors / "notes" / required)

  test "negative controls: a corrupted vector is reported by the same checkers":
    let vectors = pinnedVectors()
    defer:
      cleanup(vectors.parentDir)
    # store/: one hex digit of an expected path.
    let pathFile = vectors / "store" / "signed" / "expected-path.txt"
    let original = readFile(pathFile)
    let flipped = original.replace("de22c2c4", "de22c2c5")
    check flipped != original
    writeFile(pathFile, flipped)
    let storeFailures = checkStoreGroup(vectors)
    check storeFailures.len == 1
    check storeFailures.len == 1 and storeFailures[0].startsWith("signed:")
    # content/: one expected id.
    let expectedFile = vectors / "content" / "modes" / "expected.json"
    let ids = readFile(expectedFile)
    writeFile(expectedFile, ids.replace("9f00743e", "9f00743f"))
    let contentFailures = checkContentGroup(vectors)
    check contentFailures.len == 1
    # payload/: one byte of a canonical payload.
    let canonicalFile = vectors / "payload" / "minimal" / "canonical.txt"
    writeFile(canonicalFile, readFile(canonicalFile).replace("passed", "failed"))
    check checkPayloadGroup(vectors).len == 1
    # Two-blob output and diagnostics are load-bearing independently.
    let mergeBytes = vectors / "notes" / "merge-order" / "expected-note.txt"
    writeFile(mergeBytes, readFile(mergeBytes) & "extra")
    let mergeReports = vectors / "notes" / "merge-signed-conflict" / "expected.json"
    writeFile(mergeReports, "{\"reports\": []}\n")
    # notes/: a reader expectation (a skipped piece claimed to be a record),
    # and one byte of a writer's expected note.
    let piecesFile = vectors / "notes" / "foreign-preamble" / "expected.json"
    let pieces = parseJson(readFile(piecesFile))
    pieces["pieces"].elems[0] = %*{"payload": "x", "signed": false}
    writeFile(piecesFile, $pieces)
    let expectedNote = vectors / "notes" / "appended" / "expected-note.txt"
    writeFile(
      expectedNote, readFile(expectedNote).replace("t-unit\"]\n", "t-unit\"] \n")
    )
    let notesFailures = checkNotesGroup(vectors)
    for f in notesFailures:
      checkpoint f
    check notesFailures.len == 4
    check notesFailures.anyIt(it.startsWith("foreign-preamble:"))
    check notesFailures.anyIt(it.startsWith("appended:"))
    check notesFailures.anyIt(it.startsWith("merge-order:"))
    check notesFailures.anyIt(it.startsWith("merge-signed-conflict:"))

  test "negative controls: the pin is honoured":
    let spec = specCheckout()
    let dest = scratchDir()
    defer:
      cleanup(dest)
    check extractVectorsAt(spec, repeat('0', 40), dest).len > 0
    let badPin = dest / "bad.pin"
    writeFile(badPin, "6e99d02\n")
    check readPin(badPin).problem.len > 0
    writeFile(badPin, repeat('a', 40))
    check readPin(badPin).problem.len > 0 # no trailing newline
    let (pin, problem) = readPin(repoRoot / "tests" / "spec-vectors.pin")
    check problem.len == 0
    check git(spec, ["cat-file", "-e", pin & "^{commit}"]).ok

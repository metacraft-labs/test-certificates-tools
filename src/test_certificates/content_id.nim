## Content identifiers: their form, and the VCS-independent algorithm.
##
## A content id is ``<algorithm>:<digest>`` (Content-Id §1). This module
## classifies one without ever repairing it, splits it into the two store
## directory components (Transport §2.2), and computes
## ``manifest-v1-sha256`` over an explicit list of entries (Content-Id §4.2).
## Computing an id from a git repository is ``content_state``'s job.
##
## Specification: Content-Id.md of the test-certificates specification,
## https://github.com/metacraft-labs/test-certificates-spec

import std/[algorithm, strutils]
import ./sha256

type
  ContentAlgorithm* = enum
    ## The algorithms Content-Id §4 defines; the string value is the
    ## identifier, compared by exact string equality.
    caGitTreeSha1 = "git-tree-sha1"
    caGitTreeSha256 = "git-tree-sha256"
    caManifestV1Sha256 = "manifest-v1-sha256"

  ContentIdForm* = enum
    cifWellFormed ## A §4 algorithm and a lowercase hex digest of its length.
    cifUnknownAlgorithm
      ## Well-formed, in an algorithm §4 does not define. Not malformed: only
      ## the algorithm defines the digest length (Content-Id §1).
    cifMalformed ## Decidably invalid.

  NoContentIdCondition* = enum
    ## Content-Id §3: states with no content id. ``content_state`` detects
    ## the working-tree ones; ``manifestDigest`` the unrepresentable path.
    ncUnmerged = "the index has unmerged entries"
    ncAssumeUnchanged = "entries are marked assume-unchanged"
    ncSkipWorktree =
      "entries are kept out of the working tree (skip-worktree, as a sparse checkout " &
      "marks every file outside its patterns), present or absent; run in a full " &
      "checkout, or, if the framework knows which inputs its tests read, scope the " &
      "claim to paths inside the checked-out part"
    ncSubmoduleModified = "a nested repository has modified content"
    ncUnrepresentablePath =
      "a path cannot be represented in manifest-v1: it contains NUL"

  Refusal* = object ## One §3 condition and the in-scope paths that meet it.
    condition*: NoContentIdCondition
    paths*: seq[string]

  ContentId* = object
    ## A classified content id. ``text`` is always the input, verbatim.
    form*: ContentIdForm
    text*: string
    algorithmName*: string ## Everything before the first ``:``.
    digest*: string ## Everything after it.
    algorithm*: ContentAlgorithm ## Meaningful only for ``cifWellFormed``.
    problem*: string ## Why it is malformed; "" otherwise.

const
  DigestLength*: array[ContentAlgorithm, int] = [40, 64, 64]
    ## Hex digits of each §4 algorithm's digest.
  EmptyTreeSha1* = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
    ## The SHA-1 id of git's empty tree (Content-Id §4.1).

proc lookupAlgorithm*(name: string): (bool, ContentAlgorithm) =
  ## The §4 algorithm ``name`` identifies, by exact string equality.
  for a in ContentAlgorithm:
    if $a == name:
      return (true, a)
  (false, caGitTreeSha1)

proc isLowerHex(s: string): bool =
  if s.len == 0:
    return false
  for c in s:
    if c notin {'0' .. '9', 'a' .. 'f'}:
      return false
  true

proc isSafeStoreComponent*(name: string): bool =
  ## Content-Id §1's portable algorithm identifier grammar. The bound and
  ## device exclusions apply before lookup, including on non-Windows hosts.
  if name.len == 0 or name.len > 64:
    return false
  for c in name:
    if c notin {'a' .. 'z', '0' .. '9', '-'}:
      return false
  if name in ["con", "prn", "aux", "nul"]:
    return false
  if name.len == 4 and name[0 .. 2] in ["com", "lpt"] and name[3] in {'1' .. '9'}:
    return false
  true

proc parseContentId*(text: string): ContentId =
  ## Classify ``text`` per Content-Id §1. Never repairs: an uppercase or
  ## abbreviated digest is malformed, not "close enough".
  result.text = text
  let colon = text.find(':')
  if colon < 0:
    result.form = cifMalformed
    result.problem = "it has no `:` separating the algorithm from the digest"
    return
  result.algorithmName = text[0 ..< colon]
  result.digest = text[colon + 1 ..^ 1]
  if result.algorithmName.len == 0:
    result.form = cifMalformed
    result.problem = "nothing precedes the `:`"
    return
  if not isSafeStoreComponent(result.algorithmName):
    result.form = cifMalformed
    result.problem = "the algorithm identifier is not portable"
    return
  if not isLowerHex(result.digest):
    result.form = cifMalformed
    result.problem =
      if result.digest.len == 0:
        "the digest is empty"
      else:
        "the digest is not lowercase hexadecimal"
    return
  let (known, algorithm) = lookupAlgorithm(result.algorithmName)
  if not known:
    result.form = cifUnknownAlgorithm
    return
  if result.digest.len != DigestLength[algorithm]:
    result.form = cifMalformed
    result.problem =
      "a " & $algorithm & " digest has " & $DigestLength[algorithm] &
      " hex digits, this one has " & $result.digest.len
    return
  result.form = cifWellFormed
  result.algorithm = algorithm

proc formatContentId*(algorithm: ContentAlgorithm, digest: string): string =
  $algorithm & ":" & digest

# ---------------------------------------------------------------------------
# manifest-v1-sha256 (Content-Id §4.2)
# ---------------------------------------------------------------------------

type ManifestEntry* = object
  ## One tracked path, with the SHA-256 of its content already taken (so a
  ## caller can stream large files rather than hold them).
  path*: string ## Repo-relative, ``/``-separated, raw bytes.
  mode*: string ## ``100644``, ``100755``, ``120000`` or ``160000``.
  contentSha256*: string ## Lowercase hex SHA-256 of the entry's content.

const ManifestModes* = ["100644", "100755", "120000", "160000"]

proc byteOrder*(a, b: string): int =
  ## Plain unsigned comparison of raw bytes: the order Content-Id §4.2 and
  ## Canonical-Payload §3 require. Spelled out so the contract does not rest
  ## on a library ``cmp``.
  for i in 0 ..< min(a.len, b.len):
    let x = uint8(a[i])
    let y = uint8(b[i])
    if x != y:
      return (if x < y: -1 else: 1)
  cmp(a.len, b.len)

proc inScope*(path: string, scope: openArray[string]): bool =
  ## Whether ``path`` is within ``scope`` (empty: everything). A scope path
  ## names that file or the subtree beneath it, by whole components:
  ## ``src/d`` does not contain ``src/db/a.c``.
  if scope.len == 0:
    return true
  for prefix in scope:
    if path == prefix or
        (path.len > prefix.len and path.startsWith(prefix) and path[prefix.len] == '/'):
      return true
  false

proc scopePathProblem*(path: string): string =
  ## Why ``path`` is not a valid scope path, or "" when it is. Standard
  ## §3.2.1: repo-relative and ``/``-separated, not beginning with ``/`` or
  ## ``./``, not ending in ``/``, with no empty, ``.`` or ``..`` component
  ## and no backslash. Such a path is refused, never normalised: git records
  ## no such component, and a backslash is a separator on Windows only.
  ## Producers refuse to compute or issue for one, and a record carrying one
  ## is decidably invalid (Verification §4.1, §7).
  if path.len == 0:
    return "an empty scope path"
  if '\0' in path:
    return "scope path contains NUL"
  if path.startsWith("/") or path.endsWith("/") or '\\' in path:
    return "scope path `" & path & "` is not repo-relative and `/`-separated"
  for part in path.split('/'):
    if part.len == 0 or part == "." or part == "..":
      return "scope path `" & path & "` has an empty, `.` or `..` component"
  ""

type ManifestDigest* = tuple[ok: bool, digest, problem: string, refusals: seq[Refusal]]
  ## ``ok``: ``digest`` holds the digest. Otherwise ``refusals`` is non-empty
  ## when the entries have no ``manifest-v1-sha256`` id (Content-Id §3), and
  ## empty when they are not entries §4.2 defines, a caller's error.

proc invalidEntries(problem: string): ManifestDigest =
  (false, "", problem, @[])

proc manifestDigest*(entries: openArray[ManifestEntry]): ManifestDigest =
  ## The ``manifest-v1-sha256`` digest of ``entries`` (already scoped), or why
  ## they cannot have one.
  ##
  ## A path containing NUL is a state with no content id: Content-Id §3, "A
  ## path cannot be represented — a path containing NUL, for manifest-v1".
  ## It is answered as a refusal (``ncUnrepresentablePath``, naming every
  ## such path), never as a failure, so a caller refuses to issue as §3
  ## requires. An unknown mode, a path that is empty or not in normal form,
  ## a content digest that is not SHA-256, or a duplicate path is not an
  ## entry list §4.2 defines (its paths are repo-relative, never begin with
  ## ``./`` or ``/``, and are unique): an error, with no refusal.
  var sorted = @entries
  var unrepresentable: seq[string]
  for e in sorted:
    if e.mode notin ManifestModes:
      return invalidEntries(
        "entry `" & e.path & "` has mode " & e.mode &
          ", which a manifest has no record for"
      )
    if e.path.len == 0:
      return invalidEntries("an empty path is not a repo-relative path")
    if e.path.startsWith("/") or e.path.startsWith("./"):
      return invalidEntries("path `" & e.path & "` is not repo-relative")
    if not isLowerHex(e.contentSha256) or e.contentSha256.len != 64:
      return invalidEntries("entry `" & e.path & "` carries no SHA-256 of its content")
    if '\0' in e.path:
      unrepresentable.add e.path
  sorted.sort(
    proc(a, b: ManifestEntry): int =
      byteOrder(a.path, b.path)
  )
  for i in 1 ..< sorted.len:
    if sorted[i - 1].path == sorted[i].path:
      return invalidEntries("path `" & sorted[i].path & "` appears twice")
  if unrepresentable.len > 0:
    return (
      false,
      "",
      "this state has no content id (Content-Id §3)",
      @[Refusal(condition: ncUnrepresentablePath, paths: unrepresentable)],
    )
  var ctx = initSha256()
  for e in sorted:
    ctx.update(e.mode & " " & e.contentSha256 & " " & e.path & "\0")
  (true, ctx.hexDigest(), "", @[])

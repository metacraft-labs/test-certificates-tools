## Finding the candidate certificates stored for a content id, in both roots
## (Transport §2.4, §5; Tooling §2 ``find``).
##
## ``find`` returns CANDIDATES. It does not verify anything (Tooling §1): a
## framework's verifier judges what it returns. What it does decide is only
## what Transport §2.4 asks of every reader:
##
## * both roots are listed; a missing root or directory, or an empty one,
##   means "no certificates found", never an error;
## * a root that exists but cannot be read is REPORTED, and the other root is
##   still searched;
## * a name found in both roots is one payload, but the two copies need not
##   be the same certificate (one may be signed): a copy byte-identical to one
##   already taken is skipped, any other copy is a candidate too, so neither
##   hides one that would have counted;
## * a record whose own ``content`` is not the id it was found under is
##   reported and ignored. A file that cannot be parsed is still a candidate
##   (and noted): whether it counts is the verifier's call, and dropping it
##   here would turn "unverifiable" into "not found".
##
## The report says what was searched, so "nothing found" can be told apart
## from "looked in the wrong place" (Transport §5).
##
## Each candidate carries the bytes it was judged by. A caller that parses
## or verifies a candidate uses them rather than reading ``path`` again,
## which could meet a file replaced in between (a writer renames a new
## record onto the name, Transport §2.3). Path callers ignore them.
##
## ``listContentDirs`` is the other query: the content directories of one
## algorithm, for a reader that does not know the content id it wants.

import std/[algorithm, os, strutils, times]
import ./[content_id, content_state, certificate, layout, roots]

when not defined(windows):
  import std/posix except Time

type
  RootStatus* = enum
    rsListed = "listed" ## The content directory was listed (possibly empty).
    rsAbsent = "absent" ## No such root or directory: nothing found.
    rsUnreadable = "unreadable" ## It exists and could not be read.
    rsUnresolved = "unresolved" ## The root itself could not be resolved.

  RootSearch* = object
    label*: string ## ``user`` or ``system``.
    root*: string
    directory*: string ## The content directory looked in.
    status*: RootStatus
    problem*: string

  Candidate* = object
    path*: string
    label*: string ## Which root it was found in.
    parsed*: bool ## Whether it parsed as a certificate.
    signed*: bool ## When parsed: whether it carries a signature block.
    note*: string ## Why it is noteworthy (e.g. it did not parse).
    bytes*: string
      ## The file's contents as this search read them, which every field
      ## above describes.

  Skipped* = object
    path*: string
    reason*: string

  FindReport* = object
    contentId*: string ## The id looked up; "" when it could not be computed.
    computed*: ComputedContentId ## How the id was obtained, for a state query.
    searches*: seq[RootSearch]
    candidates*: seq[Candidate]
    skipped*: seq[Skipped]
      ## Byte-identical duplicates and records whose content does not match.
    problems*: seq[string] ## Root resolution problems, unreadable files.

  FindOutcome* = enum
    foFound ## At least one candidate (exit 0).
    foNone ## None found in a completed search (exit 1).
    foUncomputable ## The content id could not be computed (exit 2).
    foIncomplete ## None found, but a root could not be read or resolved (exit 3).

proc outcome*(r: FindReport): FindOutcome =
  if r.contentId.len == 0:
    foUncomputable
  elif r.candidates.len > 0:
    foFound
  else:
    # A candidate is useful even if its peer root was inaccessible. With none,
    # distinguish absence from a search that could not cover both roots.
    for search in r.searches:
      if search.status in {rsUnreadable, rsUnresolved}:
        return foIncomplete
    foNone

proc accessState(path: string): tuple[exists, denied: bool, problem: string] =
  ## Whether ``path`` exists, telling "absent" from "cannot be looked at".
  when defined(windows):
    (dirExists(path) or fileExists(path), false, "")
  else:
    var st: Stat
    if stat(path.cstring, st) == 0:
      return (true, false, "")
    let e = errno
    if e == ENOENT or e == ENOTDIR:
      return (false, false, "")
    (false, true, "'" & path & "' cannot be examined: " & $strerror(e))

proc reachStoreDir(
    root, relative: string
): tuple[status: RootStatus, directory, problem: string] =
  ## Walk from ``root`` down to ``relative`` (``/``-separated), telling an
  ## absent directory from one hidden by an unreadable directory on the way,
  ## which makes everything below it LOOK absent (Transport §2.4). The status
  ## is ``rsListed`` when the directory exists and may now be listed.
  result.directory = root / toNative(relative)
  var probe = root
  let rootState = accessState(root)
  if rootState.denied:
    return (rsUnreadable, result.directory, rootState.problem)
  if not rootState.exists:
    return (rsAbsent, result.directory, "")
  for part in relative.split('/'):
    try:
      for _ in walkDir(probe, checkDir = true):
        break
    except OSError as err:
      return (
        rsUnreadable, result.directory, "'" & probe & "' could not be read: " & err.msg
      )
    let next = probe / part
    let state = accessState(next)
    if state.denied:
      return (rsUnreadable, result.directory, state.problem)
    if not state.exists:
      return (rsAbsent, result.directory, "")
    probe = next
  result.status = rsListed

proc searchRoot(
    label, root, algorithm, digest: string
): tuple[search: RootSearch, files: seq[string]] =
  result.search = RootSearch(label: label, root: root)
  if root.len == 0:
    result.search.status = rsUnresolved
    result.search.problem = "the " & label & " root could not be resolved"
    return
  let reached = reachStoreDir(root, contentDirRelative(algorithm, digest))
  let dir = reached.directory
  result.search.directory = dir
  if reached.status != rsListed:
    result.search.status = reached.status
    result.search.problem = reached.problem
    return
  var names: seq[string]
  try:
    for kind, path in walkDir(dir, checkDir = true):
      if kind notin {pcFile, pcLinkToFile}:
        continue
      if isRecordName(path.extractFilename):
        names.add path
  except OSError as err:
    result.search.status = rsUnreadable
    result.search.problem = "'" & dir & "' could not be listed: " & err.msg
    return
  names.sort()
  result.search.status = rsListed
  result.files = names

proc findById*(roots: StoreRoots, contentId: string): FindReport =
  ## The candidates stored for ``contentId`` in both roots. The id is used as
  ## given (a keyed lookup): it must be well-formed, or well-formed in an
  ## algorithm outside Content-Id §4 with a name usable as a directory.
  result.problems = roots.problems
  let dir = contentDirOf(contentId)
  if not dir.ok:
    result.problems.add dir.problem
    return
  result.contentId = contentId
  var seen: seq[tuple[name, bytes: string]]
  for (label, root) in [("user", roots.user), ("system", roots.system)]:
    let (search, files) = searchRoot(label, root, dir.algorithm, dir.digest)
    result.searches.add search
    for path in files:
      var bytes: string
      try:
        bytes = readFile(extendedPath(path))
      except CatchableError as err:
        result.problems.add "'" & path & "' could not be read: " & err.msg
        continue
      let name = path.extractFilename
      var duplicate = false
      for s in seen:
        if s.name == name and s.bytes == bytes:
          duplicate = true
          break
      if duplicate:
        result.skipped.add Skipped(
          path: path,
          reason: "byte-identical to the copy already found under the same name",
        )
        continue
      var candidate = Candidate(path: path, label: label, bytes: bytes)
      let parsed = parseCertificate(bytes)
      if parsed.ok:
        if parsed.certificate.content != contentId:
          result.skipped.add Skipped(
            path: path,
            reason:
              "its content `" & parsed.certificate.content &
              "` is not the id of the directory " &
              "it was found in; ignored (Transport §2.4)",
          )
          continue
        candidate.parsed = true
        candidate.signed = parsed.certificate.isSigned
      else:
        candidate.note =
          "does not parse as a certificate (" & parsed.problem &
          "); returned for the verifier to report"
      seen.add (name, bytes)
      result.candidates.add candidate

type FindQuery* = object
  ## What to look up: an explicit content id, or a state of a repository
  ## whose content id is computed first (Content-Id §5).
  case byContent*: bool
  of true:
    contentId*: string
  of false:
    repository*: string ## A directory inside the working tree.
    state*: ContentState
    algorithm*: string ## "" means the repository's ``git-tree-*``.
    paths*: seq[string] ## The scope; empty for the whole repository.
    host*: ContentIdHost
      ## How the content id is computed and its refusals worded
      ## (``content_state.ContentIdHost``); the default value runs git from
      ## ``PATH``.

proc find*(roots: StoreRoots, query: FindQuery): FindReport =
  ## Tooling §2 ``find``: compute the content id if a state was given, then
  ## look it up in both roots.
  if query.byContent:
    let parsed = parseContentId(query.contentId)
    if parsed.form == cifMalformed:
      result.problems = roots.problems
      result.problems.add "content id `" & query.contentId & "` is malformed: " &
        parsed.problem & " (Content-Id §1)"
      return
    return findById(roots, query.contentId)
  var computed: ComputedContentId
  if query.algorithm.len == 0:
    computed = computeContentId(query.repository, query.state, query.paths, query.host)
  else:
    let (known, algorithm) = lookupAlgorithm(query.algorithm)
    if not known:
      result.problems = roots.problems
      result.problems.add "`" & query.algorithm &
        "` is not an algorithm this tool computes (Content-Id §4)"
      return
    computed = computeContentId(
      query.repository, query.state, algorithm, query.paths, query.host
    )
  if computed.outcome != coComputed:
    result.problems = roots.problems
    result.computed = computed
    var problem = computed.problem
    for refusal in computed.refusals:
      problem.add "; " & refusalMessage(query.host, refusal)
    result.problems.add problem
    return
  result = findById(roots, computed.id)
  result.computed = computed

type
  ContentDirEntry* = object
    digest*: string ## The directory's name: a content id's digest.
    modified*: Time
      ## When the directory last changed: writing a record into it updates
      ## it (Transport §2.5). This library's put also touches it when it
      ## keeps an existing copy, which the standard does not require.

  ContentDirListing* = object
    root*: string
    directory*: string ## ``<root>/v1/<algorithm>``.
    status*: RootStatus
      ## ``rsListed``, ``rsAbsent`` (no root or no such directory: an empty
      ## listing), ``rsUnreadable`` (it, or a directory on the way, exists
      ## and cannot be read: never an empty listing), or ``rsUnresolved``
      ## (``root`` is empty).
    entries*: seq[ContentDirEntry] ## Newest first; equal times by digest.
    ignored*: seq[string]
      ## Names in the directory that are not content directories of the
      ## algorithm: files, and names that are no digest (Content-Id §1).
      ## A ``.``-name (a prune's rename aside, Transport §2.5) is passed over
      ## without being listed here.
    problems*: seq[string] ## Why it could not be listed, or an entry examined.

proc listContentDirs*(root, algorithm: string): ContentDirListing =
  ## The content directories of ``algorithm`` in one store root
  ## (``<root>/v1/<algorithm>/<digest>``, Transport §2.2), for a reader that
  ## does not know the content id it wants, such as a gate looking for
  ## certified content that differs from what it judges only in files it
  ## manages. It reads no record: one listing, one ``stat`` per entry. A
  ## caller that wants a directory's records looks its id up with
  ## ``findById``.
  ##
  ## ``algorithm`` is any portable identifier (Content-Id §1), known or not;
  ## one that is not is reported and nothing is listed.
  result.root = root
  if root.len == 0:
    result.status = rsUnresolved
    result.problems.add "the store root could not be resolved"
    return
  if not isSafeStoreComponent(algorithm):
    result.status = rsAbsent
    result.problems.add "`" & algorithm &
      "` is not a portable algorithm identifier (Content-Id §1)"
    return
  let reached = reachStoreDir(root, LayoutVersion & "/" & algorithm)
  result.directory = reached.directory
  if reached.status != rsListed:
    result.status = reached.status
    if reached.problem.len > 0:
      result.problems.add reached.problem
    return
  var found: seq[ContentDirEntry]
  try:
    for kind, path in walkDir(result.directory, checkDir = true):
      let name = path.extractFilename
      if name.startsWith("."):
        continue
      if kind notin {pcDir, pcLinkToDir} or
          parseContentId(algorithm & ":" & name).form == cifMalformed:
        result.ignored.add name
        continue
      try:
        found.add ContentDirEntry(
          digest: name, modified: getLastModificationTime(extendedPath(path))
        )
      except OSError as err:
        result.problems.add "'" & path & "' could not be examined: " & err.msg
  except OSError as err:
    result.status = rsUnreadable
    result.problems.add "'" & result.directory & "' could not be listed: " & err.msg
    return
  found.sort(
    proc(a, b: ContentDirEntry): int =
      result = cmp(b.modified, a.modified)
      if result == 0:
        result = cmp(a.digest, b.digest)
  )
  result.status = rsListed
  result.entries = found
  result.ignored.sort()

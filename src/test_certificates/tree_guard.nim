## Keeping the store out of the working tree it attests (Transport §2).
##
## A certificate "never belongs in the working tree — a tracked certificate
## would change the content it attests" (Transport §2), and a producer
## delivers "never writing ... into a working tree" (Standard §7). The rule
## binds the producer, which knows the repository its tests ran in, not the
## store writer, which is handed a root and a record and knows no repository.
## So this is a check the producer calls before it delivers, with
## ``putCertificate`` or ``putOwnSignedCertificate``, and ``put`` itself
## does not make it.
##
## Paths are compared component by component, so ``/x/repo-certs`` is not
## inside ``/x/repo``, after resolving symbolic links in whatever prefix of
## each exists, so a root not yet created is still placed correctly.
##
## * On Linux and macOS links are resolved with ``realpath``, so a root
##   reached through a link into the repository is caught.
## * On Windows ``expandFilename`` makes the path absolute but resolves no
##   symbolic link or junction, so a root reached through one is NOT
##   caught there.
## * On Windows and macOS, whose file systems usually ignore case, the
##   comparison ignores ASCII case: a guard that refuses is the safe side to
##   err on. On Linux it is exact, so a directory there that ignores case
##   (ext4 ``casefold``) is compared as if it did not.

import std/[os, strutils]
import ./[git, content_state]

proc resolvedPath(p: string): string =
  ## ``p`` absolute and normalised, with symbolic links resolved in the
  ## longest prefix of it that exists; the rest is appended unchanged.
  var existing = absolutePath(p).normalizedPath
  var suffix: seq[string]
  while existing.len > 0 and not dirExists(existing) and not fileExists(existing):
    let parent = existing.parentDir
    if parent == existing or parent.len == 0:
      break
    suffix.insert(existing.extractFilename, 0)
    existing = parent
  try:
    # realpath on POSIX: every link in the prefix resolved. On Windows
    # only absolute and normalised: no link or junction is resolved.
    existing = expandFilename(existing)
  except OSError:
    discard
  for part in suffix:
    existing = existing / part
  existing

proc components(path: string): seq[string] =
  for part in path.split({DirSep, AltSep}):
    if part.len > 0:
      when defined(windows) or defined(macosx):
        result.add part.toLowerAscii
      else:
        result.add part

proc pathIsInside*(path, ancestor: string): bool =
  ## Whether ``path`` is ``ancestor`` or below it, symbolic links resolved.
  ## Either empty: false.
  if path.len == 0 or ancestor.len == 0:
    return false
  let p = components(resolvedPath(path))
  let a = components(resolvedPath(ancestor))
  a.len <= p.len and p[0 ..< a.len] == a

proc rootInsideTree*(
    root: string, trees: openArray[string]
): tuple[inside: bool, tree: string] =
  ## The first of ``trees`` that ``root`` is inside (or is), if any. Empty
  ## entries are passed over.
  for tree in trees:
    if pathIsInside(root, tree):
      return (true, tree)

proc rootInsideRepository*(
    root, repository: string, host = ContentIdHost()
): tuple[inside: bool, tree, problem: string] =
  ## Whether the store root ``root`` lies inside the repository whose tests
  ## are being certified: inside ``repository`` (the directory the tests ran
  ## in) or inside its working tree's top level, which ``git rev-parse
  ## --show-toplevel`` names, run through ``host`` like every other git
  ## command of the library. A producer refuses to deliver when ``inside``;
  ## ``problem`` is then the sentence to report.
  ##
  ## When git cannot name a top level (not a repository, a bare one, or git
  ## could not run), only ``repository`` itself is checked.
  var trees = @[repository]
  if repository.len > 0:
    let toplevel = git(gitContext(host), repository, ["rev-parse", "--show-toplevel"])
    if toplevel.ok and singleLine(toplevel.stdout).len > 0:
      trees.add singleLine(toplevel.stdout)
  let found = rootInsideTree(root, trees)
  if found.inside:
    result = (
      true,
      found.tree,
      "the certificate store root '" & root & "' is inside the repository at '" &
        found.tree & "', and a certificate never belongs in the working tree it " &
        "attests (Transport §2); use a store root outside the repository",
    )

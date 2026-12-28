## Keeping the store out of the working tree it attests (Transport §2).
##
## A certificate "never belongs in the working tree — a tracked certificate
## would change the content it attests", and "a producer refuses to deliver
## to a store root inside the working tree its tests ran in" (Transport §2;
## Standard §7). The rule binds the producer, which knows the repository its
## tests ran in, not the store writer, which is handed a root and a record and
## knows no repository. So this is a check the producer calls before it
## delivers, with ``putCertificate`` or ``putOwnSignedCertificate``, and
## ``put`` itself does not make it.
##
## Transport §2 defines "inside": with symbolic links resolved, the root is
## the working tree's top level or the directory the tests ran in, or lies
## below either; paths are compared one component at a time, without regard
## to case on a file system that ignores case. Here:
##
## * **Links.** The longest prefix of each path that exists is resolved, and
##   the rest appended, so a root not yet created is still placed. On Linux
##   and macOS with ``realpath``; on Windows with ``GetFinalPathNameByHandleW``
##   (``windows_paths``), which resolves symbolic links and junctions. If the
##   Windows call fails, the path is only made absolute.
## * **Components.** ``/x/repo-certs`` is not inside ``/x/repo``.
## * **Case is decided per file system, on the repository's side.** Component
##   ``i`` of the repository path names an entry in the directory made of the
##   components before it, and that directory is asked whether it ignores case
##   (``caseRuleOf``): on Linux its ``casefold`` attribute (``FS_IOC_GETFLAGS``,
##   ``FS_CASEFOLD_FL``), on macOS ``pathconf(_PC_CASE_SENSITIVE)``, on Windows
##   its per-directory case sensitivity (``FILE_CS_FLAG_CASE_SENSITIVE_DIR``;
##   otherwise Windows ignores case). **A probe that fails counts as
##   ignoring case**: the guard then refuses a root it might have allowed,
##   which is the safe side. A drive letter or UNC server and share is always
##   compared without regard to case.
## * **Evidence beats the probe.** Any two spellings of a component are the
##   same component when the root's spelling, looked up in that directory,
##   is the very entry the repository's names (same device and inode, or on
##   Windows the same volume and file id). That catches a file system that
##   ignores case without saying so through the probe (a ZFS dataset with
##   ``casesensitivity=insensitive``, for one) and one that ignores Unicode
##   normalisation (APFS: composed and decomposed spellings name one entry).
##   The probe decides only when the lookup cannot: the directory cannot be
##   searched, or the repository's component does not exist.
## * **Folding** is Unicode simple case folding, computed as the lowercase of
##   the uppercase of each code point (``std/unicode``): it merges every pair
##   simple folding merges (``ſ`` and ``s``, ``ẞ`` and ``ß``, final and medial
##   sigma), and a few more, which errs toward refusing. A name that is not
##   UTF-8 is folded in ASCII only. Unicode normalisation is not applied:
##   where the lookup cannot be made, two spellings that differ only in
##   composed and decomposed forms are different components, even on a file
##   system that would treat them as one. That is the guard's remaining gap.

import std/[os, strutils, unicode]
import ./[git, content_state]

when defined(windows):
  import ./windows_paths
elif defined(linux):
  import std/posix
  import ./posix_at # O_DIRECTORY

  var FsIocGetFlags {.importc: "FS_IOC_GETFLAGS", header: "<linux/fs.h>".}: culong
  const FsCasefoldFl = 0x40000000'u32
    ## ``FS_CASEFOLD_FL`` in ``<linux/fs.h>`` (since Linux 5.2); spelled out
    ## so an older header still builds.
    ## https://www.kernel.org/doc/html/latest/filesystems/ext4/overview.html#case-insensitive-file-names

  proc flagsIoctl(
    fd: cint, request: culong
  ): cint {.importc: "ioctl", header: "<sys/ioctl.h>", varargs.}

elif defined(macosx):
  import std/posix

  var PcCaseSensitive {.importc: "_PC_CASE_SENSITIVE", header: "<unistd.h>".}: cint
    ## https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/pathconf.2.html

type CaseRule* = enum
  ## How a file system compares the names in one directory.
  crSensitive = "case-sensitive"
  crInsensitive = "case-insensitive"
  crUnknown = "unknown" ## The probe failed; treated as ``crInsensitive``.

proc ignoresCase*(rule: CaseRule): bool =
  ## Whether names under ``rule`` are compared without regard to case. An
  ## unknown rule ignores case: the guard errs toward refusing.
  rule != crSensitive

proc caseRuleOf*(dir: string): CaseRule =
  ## How the file system compares the names in the existing directory
  ## ``dir``. ``crUnknown`` when it cannot be asked: ``dir`` cannot be
  ## opened, or the file system does not answer the query.
  when defined(linux):
    let fd = posix.open(dir.cstring, O_RDONLY or O_DIRECTORY or O_CLOEXEC or O_NONBLOCK)
    if fd < 0:
      return crUnknown
    defer:
      discard posix.close(fd)
    var flags: cint # the kernel reads and writes an int, whatever the macro says
    if flagsIoctl(fd, FsIocGetFlags, addr flags) != 0:
      return crUnknown
    if (cast[uint32](flags) and FsCasefoldFl) != 0: crInsensitive else: crSensitive
  elif defined(macosx):
    case pathconf(dir.cstring, PcCaseSensitive)
    of 1: crSensitive
    of 0: crInsensitive
    else: crUnknown
  elif defined(windows):
    let probe = directoryCaseSensitive(dir)
    if not probe.known:
      crUnknown
    elif probe.sensitive:
      crSensitive
    else:
      crInsensitive
  else:
    crUnknown

proc foldCase*(name: string): string =
  ## ``name`` case-folded for comparison: Unicode simple case folding,
  ## approximated per code point by the lowercase of its uppercase, which
  ## merges every pair simple folding merges and a few more. Not UTF-8:
  ## ASCII folding only.
  if validateUtf8(name) >= 0:
    return name.toLowerAscii
  for r in name.runes:
    result.add toLower(toUpper(r))

proc pathComponents*(path: string): seq[string] =
  ## The non-empty components of ``path``, exactly as spelled.
  for part in path.split({DirSep, AltSep}):
    if part.len > 0:
      result.add part

proc componentsInside*(
    path, ancestor: openArray[string], ignoreCase: openArray[bool]
): bool =
  ## Whether the components ``path`` begin with ``ancestor``'s. Component
  ## ``i`` matches when it is spelled the same, or when ``ignoreCase[i]`` and
  ## the two fold to the same name. A component with no ``ignoreCase`` entry
  ## ignores case (errs toward refusing).
  if ancestor.len > path.len:
    return false
  for i in 0 ..< ancestor.len:
    if path[i] == ancestor[i]:
      continue
    let ignore = i >= ignoreCase.len or ignoreCase[i]
    if not (ignore and foldCase(path[i]) == foldCase(ancestor[i])):
      return false
  true

proc resolvedPath(p: string): string =
  ## ``p`` absolute and normalised, with symbolic links (and on Windows
  ## junctions) resolved in the longest prefix of it that exists; the rest
  ## is appended unchanged.
  var existing = absolutePath(p).normalizedPath
  var suffix: seq[string]
  while existing.len > 0 and not dirExists(existing) and not fileExists(existing):
    let parent = existing.parentDir
    if parent == existing or parent.len == 0:
      break
    suffix.insert(existing.extractFilename, 0)
    existing = parent
  when defined(windows):
    let final = finalPath(existing)
    if final.ok:
      existing = final.path
    else:
      try:
        existing = expandFilename(existing)
      except OSError:
        discard
  else:
    try:
      existing = expandFilename(existing) # realpath: every link resolved
    except OSError:
      discard
  for part in suffix:
    existing = existing / part
  existing

proc sameEntry(a, b: string): bool =
  try:
    sameFile(a, b)
  except OSError:
    false

proc pathIsInside*(path, ancestor: string): bool =
  ## Whether ``path`` is ``ancestor`` or below it, as Transport §2 defines
  ## it (see the module header). Either empty: false.
  if path.len == 0 or ancestor.len == 0:
    return false
  let p = pathComponents(resolvedPath(path))
  let resolvedAncestor = resolvedPath(ancestor)
  let a = pathComponents(resolvedAncestor)
  if a.len > p.len:
    return false
  # parents[i]: the directory holding the ancestor's component i, or "" when
  # there is none to ask (a drive letter, a UNC server or share).
  var parents = newSeq[string](a.len)
  var dir = resolvedAncestor
  while true:
    let parent = dir.parentDir
    if parent.len == 0 or parent == dir:
      break
    let n = pathComponents(parent).len
    if n < a.len:
      parents[n] = parent
    dir = parent
  when not defined(windows):
    # On POSIX the first component's directory is the file-system root.
    if a.len > 0 and parents[0].len == 0:
      parents[0] = $DirSep
  # A component spelled differently on the root's side is first looked up:
  # when the root's spelling names the very entry the repository's names,
  # the file system treats the two as one name, whatever the difference (case,
  # Unicode normalisation, or a rule no probe reports), and the root's
  # spelling is taken as the repository's. Otherwise case alone is left to
  # the probe, and any other difference makes them different components.
  var spelled = p
  var ignore = newSeq[bool](a.len)
  for i in 0 ..< a.len:
    if p[i] == a[i]:
      continue
    if parents[i].len > 0 and sameEntry(parents[i] / p[i], parents[i] / a[i]):
      spelled[i] = a[i]
    elif foldCase(p[i]) != foldCase(a[i]):
      discard # different names on any file system this guard knows of
    elif parents[i].len == 0:
      ignore[i] = true
    else:
      ignore[i] = caseRuleOf(parents[i]).ignoresCase
  componentsInside(spelled, a, ignore)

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

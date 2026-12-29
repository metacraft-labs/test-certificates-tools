## Every callback a caller supplies to the library is ``{.gcsafe.}``, so a
## caller whose own code is ``{.gcsafe.}`` can use the library: a build tool
## whose validity checks are ``{.closure, gcsafe.}`` procs reaching the
## content-id recipe through its own ``ContentIdHost``, or a thread that
## delivers a certificate. A callback type without ``gcsafe`` makes every
## library routine that calls it unsafe for such a caller.
##
## Most of this file is checked when it compiles: if any callback type
## loses ``gcsafe``, or a library routine that calls one becomes unsafe,
## the ``{.gcsafe.}`` procs below stop compiling.
##
## * every_callback_type_is_callable_from_gcsafe_code — one ``{.gcsafe.}``
##   proc calls a value of each type: ``GitRunner``, ``OutputSink``, each
##   ``ContentIdFiles`` field, ``PutStepHook``, ``PruneStepHook`` and
##   ``Environment``.
## * every_public_routine_is_gcsafe — each routine the ``test_certificates``
##   module exports converts to its own type with ``gcsafe`` added, so none
##   of them, callbacks or not, is closed to a ``gcsafe`` caller. The
##   routines are found by reading the library's own sources (every
##   ``proc name*`` and ``func name*`` in a module ``test_certificates``
##   imports), so a routine added later is checked without editing this
##   file.
## * a_gcsafe_caller_drives_the_library — a ``{.gcsafe.}`` proc computes a
##   content id through a host it builds (git runner and file access),
##   writes as both writers with both put seams, prunes with a step hook,
##   resolves roots from an environment it supplies and delivers as both
##   writers. Each call is run and its result checked, so the routines it
##   pins are the ones that really run.
##
## No mock: the host wraps the default git runner and file access, which run
## the real git on a real repository and touch the real filesystem.

import std/[macros, os, strutils, times, unittest]
import ./helpers
import test_certificates
import test_certificates/content_files

macro assertGcsafe(routine: typed): untyped =
  ## Fails the compilation naming every overload of ``routine`` that is not
  ## ``gcsafe``: each must convert to its own proc type with ``gcsafe``
  ## added. A generic overload has no such type and is not checked.
  result = newStmtList()
  var overloads: seq[NimNode]
  if routine.kind in {nnkClosedSymChoice, nnkOpenSymChoice}:
    for choice in routine:
      overloads.add choice
  else:
    overloads.add routine
  for overload in overloads:
    if overload.symKind notin {nskProc, nskFunc}:
      continue
    let impl = overload.getImpl
    if impl.kind in {nnkProcDef, nnkFuncDef} and impl[2].kind != nnkEmpty:
      continue
    let safeType = copyNimTree(overload.getTypeInst)
    if safeType.kind != nnkProcTy:
      continue
    # Fresh parameter names and no defaults: the type alone is compared,
    # and the routine's own parameter symbols must not leak into the probe.
    for i in 1 ..< safeType[0].len:
      let defs = safeType[0][i]
      for j in 0 ..< defs.len - 2:
        defs[j] = ident("p" & $i & "x" & $j)
      defs[^1] = newEmptyNode()
    if safeType[1].kind == nnkEmpty:
      safeType[1] = newNimNode(nnkPragma)
    safeType[1].add ident"gcsafe"
    let message =
      newLit("'" & overload.strVal & "' (" & impl.lineInfo & ") is not gcsafe")
    let probe = genSym(nskLet, "probe")
    result.add quote do:
      when not compiles((let `probe`: `safeType` = `overload`)):
        {.error: `message`.}

const SourceDir =
  # Joined with ``/`` by hand: under ``--os:windows`` (``just lint`` checks
  # this file for Windows) ``os./`` would join a host path with ``\``.
  block:
    let here = currentSourcePath().replace('\\', '/')
    here[0 ..< here.rfind("/tests/")] & "/src"

proc moduleNames(line: string): seq[string] {.compileTime.} =
  ## The library modules an ``import`` or ``from`` clause names: ``./x``,
  ## ``./[x, y]``, ``test_certificates/[x, y]``. Standard-library and other
  ## packages' modules are not the library's.
  var spec = line.strip()
  if spec.startsWith("from "):
    spec = spec["from ".len .. ^1]
    let cut = spec.find(" import")
    if cut >= 0:
      spec = spec[0 ..< cut]
  elif spec.startsWith("import"):
    spec = spec["import".len .. ^1]
  else:
    return
  let cut = spec.find(" except ")
  if cut >= 0:
    spec = spec[0 ..< cut]
  spec = spec.strip()
  var prefix = ""
  for p in ["./", "test_certificates/"]:
    if spec.startsWith(p):
      prefix = p
  if prefix.len == 0:
    return
  spec = spec[prefix.len .. ^1].strip(chars = {'[', ']', ' '})
  for name in spec.split(','):
    let n = name.strip()
    if n.len > 0:
      result.add n

proc publicRoutineNames(): seq[string] {.compileTime.} =
  ## Every routine marked for export (``proc name*`` or ``func name*``) in a
  ## module the ``test_certificates`` module imports, directly or through
  ## another library module. A routine that is not visible here (a module
  ## nothing re-exports, a platform's own code) is skipped by ``when
  ## declared`` below; everything a caller can reach is checked, a routine
  ## added tomorrow included, without editing this file.
  var pending = @["test_certificates"]
  var seen: seq[string]
  while pending.len > 0:
    let module = pending.pop()
    if module in seen:
      continue
    seen.add module
    let path =
      if module == "test_certificates":
        SourceDir & "/test_certificates.nim"
      else:
        SourceDir & "/test_certificates/" & module & ".nim"
    let text = staticRead(path)
    var clause = ""
    for raw in text.splitLines():
      # A comment is not code: ``import ./x # why`` names only ``x``.
      let hash = raw.find('#')
      let line = (if hash >= 0: raw[0 ..< hash] else: raw).strip()
      if clause.len > 0:
        # An import list continued on the following lines.
        clause.add " " & line
        if ']' in line:
          pending.add moduleNames(clause)
          clause = ""
        continue
      if line.startsWith("import") or line.startsWith("from "):
        if ']' notin line and ('[' in line or line == "import"):
          # The list continues on the following lines.
          clause = line
        else:
          pending.add moduleNames(line)
        continue
      for keyword in ["proc ", "func "]:
        if line.startsWith(keyword):
          # ``proc name*``, the name possibly in backticks.
          let rest = line[keyword.len .. ^1].strip(trailing = false, chars = {'`'})
          var name = ""
          while name.len < rest.len and rest[name.len] in IdentChars:
            name.add rest[name.len]
          let marker = rest[name.len .. ^1].strip(trailing = false, chars = {'`'})
          if name.len > 0 and marker.startsWith("*") and name notin result:
            result.add name

var checkedRoutines {.compileTime.} = 0

macro assertEveryPublicRoutineGcsafe(): untyped =
  ## ``assertGcsafe`` over every name ``publicRoutineNames`` finds that is
  ## visible here, counting the names it checked.
  result = newStmtList()
  for name in publicRoutineNames():
    let routine = ident(name)
    result.add quote do:
      when declared(`routine`):
        assertGcsafe(`routine`)
        static:
          inc checkedRoutines

assertEveryPublicRoutineGcsafe()

static:
  # A scanner that stopped finding routines would check nothing and pass:
  # 110 routines were visible here when this floor was set.
  doAssert checkedRoutines >= 110,
    "only " & $checkedRoutines & " public routines were checked for gcsafe"

proc callsEveryCallbackType(
    runGit: GitRunner,
    sink: OutputSink,
    files: ContentIdFiles,
    putStep: PutStepHook,
    pruneStep: PruneStepHook,
    env: Environment,
): int {.gcsafe.} =
  ## Compiles only while every callback type is ``gcsafe``. Never called:
  ## it exists to be compiled.
  discard runGit(GitInvocation())
  discard sink(['x'])
  discard files.createTempDir("p", "s")
  files.removeDir("")
  discard files.fileExists("")
  discard files.dirExists("")
  discard files.symlinkExists("")
  files.copyFile("", "")
  files.setModificationTime("", 0)
  putStep(0)
  pruneStep(psChosen, "")
  discard env("")
  1

type Outcome = object
  contentId, contentProblem: string
  relayOk, relayKept, signerOk: bool
  gitCalls, fileCalls, putSteps, pruneSteps: int
  pruned: seq[string]
  rootsUser: string
  relayDelivered, signerDelivered: bool

proc drive(repo, store, otherStore, text, other: string): Outcome {.gcsafe.} =
  ## A ``gcsafe`` caller using the library through callbacks it builds.
  var gitCalls = 0
  var fileCalls = 0
  let inner = defaultGitRunner()
  let defaults = defaultContentIdFiles()
  let host = ContentIdHost(
    runGit: proc(call: GitInvocation): GitRun =
      inc gitCalls
      inner(call),
    files: ContentIdFiles(
      createTempDir: proc(prefix, suffix: string): string =
        inc fileCalls
        defaults.createTempDir(prefix, suffix),
      removeDir: proc(path: string) =
        inc fileCalls
        defaults.removeDir(path),
      fileExists: proc(path: string): bool =
        defaults.fileExists(path),
      dirExists: proc(path: string): bool =
        defaults.dirExists(path),
      symlinkExists: proc(path: string): bool =
        defaults.symlinkExists(path),
      copyFile: proc(source, dest: string) =
        inc fileCalls
        defaults.copyFile(source, dest),
      setModificationTime: proc(path: string, unixSeconds: int64) =
        inc fileCalls
        defaults.setModificationTime(path, unixSeconds),
    ),
  )
  let computed = computeContentId(repo, stagedState(), host = host)
  result.contentId = computed.id
  result.contentProblem = computed.problem
  result.gitCalls = gitCalls
  result.fileCalls = fileCalls

  var putSteps = 0
  let step: PutStepHook = proc(attempt: int) =
    inc putSteps
  let relay = putCertificate(store, text, beforeRename = step, beforeInspect = step)
  let signer =
    putOwnSignedCertificate(store, text, beforeRename = step, beforeInspect = step)
  result.relayOk = relay.ok
  result.relayKept = relay.kept
  result.signerOk = signer.ok
  result.putSteps = putSteps

  var pruneSteps = 0
  let pruneStep: PruneStepHook = proc(stage: PruneStage, relative: string) =
    inc pruneSteps
  result.pruned = pruneRoot(
    store, keep = 0, onStep = pruneStep, now = getTime() + initDuration(hours = 2)
  ).removed
  result.pruneSteps = pruneSteps

  let env: Environment = proc(name: string): string =
    if name == "TEST_CERTIFICATES_DIR": otherStore else: ""
  let roots = resolveRoots(rpUnix, env, "")
  result.rootsUser = roots.user
  result.relayDelivered = deliverCertificate(roots, other, repo, host = host).delivered
  result.signerDelivered =
    deliverOwnSignedCertificate(roots, other, repo, host = host).delivered

suite "gcsafe callers":
  test "every_callback_type_is_callable_from_gcsafe_code":
    # The proof is that this file compiled; taking the proc's address keeps
    # it from being dropped unchecked.
    let checked = callsEveryCallbackType
    check checked != nil

  test "every_public_routine_is_gcsafe":
    # Checked by assertGcsafe when this file compiled.
    check true

  test "a_gcsafe_caller_drives_the_library":
    let repo = newRepo()
    defer:
      cleanup(repo)
    writeFile(repo / "a.txt", "a\n")
    commitAll(repo, "base")
    let dir = scratchDir()
    defer:
      cleanup(dir)
    let text = certificateText("git-tree-sha1:" & '1'.repeat(40), signed = true)
    let other = certificateText("git-tree-sha1:" & '2'.repeat(40), signed = true)
    let o = drive(repo, dir / "store", dir / "other", text, other)
    checkpoint o.contentProblem
    check o.contentId.len > 0
    check o.gitCalls > 0
    # The staged state copies the index into a temporary directory and
    # removes it: the caller's file access is what did it.
    check o.fileCalls >= 3
    # The relay writes (one rename), then the signing writer finds the copy
    # (one inspection) and replaces it (one rename).
    check o.relayOk
    check not o.relayKept
    check o.signerOk
    check o.putSteps == 3
    check o.pruned == @[relativeDirOf(text)]
    check o.pruneSteps > 0
    check o.rootsUser == dir / "other"
    check o.relayDelivered
    check o.signerDelivered

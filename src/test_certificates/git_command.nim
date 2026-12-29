## The git commands of the recipes, as data: what to run (``GitInvocation``),
## what came back (``GitRun``), and the runner that connects the two
## (``GitRunner``). Nothing here starts a process, so it compiles for every
## target, JavaScript included; spawning git is ``git_process``'s, which only
## native builds import. ``git`` joins the two.

import std/[monotimes, strutils, times]

const DefaultGitExe* = "git"
  ## The git a command runs unless its caller names another: the first
  ## ``git`` on ``PATH``.

type
  OutputSink* = proc(data: openArray[char]): bool {.closure, gcsafe.}
    ## Receives a process's standard output piece by piece as it arrives
    ## (``runProcess(onStdout = …)``); answers false to stop the process.

  GitRun* = object
    started*: bool ## False when git could not be run at all.
    exitCode*: int
    stdout*: string
    stderr*: string
    failure*: string ## Why it could not be started; "" when it was.
    timedOut*: bool
      ## It ran past its time limit and was stopped. ``started`` is then
      ## false and ``failure`` says so, so every caller that handles "could
      ## not run" handles this too.
    stopped*: bool
      ## The ``onStdout`` sink asked to stop, and the process was stopped.
      ## ``started`` is then false, as for ``timedOut``.

  Deadline* = object
    ## A point in time by which a sequence of commands must be done, or no
    ## limit at all (the default value).
    limited*: bool
    at*: MonoTime

  GitStep* = object
    ok*: bool
    stdout*: string
    failure*: string ## A sentence naming the command and why it failed.

  GitInvocation* = object
    ## One git command exactly as the library decided it: everything a
    ## ``GitRunner`` needs to run it. A runner runs it as given; it never
    ## adds, drops or reorders an argument, since the ``-c`` settings and
    ## the environment are part of the recipe that makes an answer correct.
    cwd*: string ## The directory the command runs in.
    args*: seq[string]
      ## Every argument after the git executable, the recipe's own ``-c``
      ## settings included (see ``gitRun``).
    env*: seq[(string, string)]
      ## Added to the runner's environment, overriding a variable of the
      ## same name. Later pairs override earlier ones.
    input*: string ## Standard input; "" means an empty one.
    timeoutMs*: int ## 0 means no limit; otherwise stop the command after it.

  GitRunner* = proc(call: GitInvocation): GitRun {.closure, gcsafe.}
    ## Runs one ``GitInvocation`` and answers what happened, as ``gitRun``
    ## does: ``started`` false (with ``failure``) when it could not run at
    ## all, otherwise its exit status, stdout and stderr, apart. For callers
    ## that run git through their own process host, or a git of their own
    ## (``defaultGitRunner(gitExe)``). A runner must not raise.

  GitContext* = object
    ## How every command of one operation runs, for code that spawns git on
    ## behalf of an operation it does not own (``scopes``, ``content_state``).
    ## The default value is the default git, nothing added, and no limit.
    gitExe*: string ## As for ``gitRun``; unused when ``runner`` is set.
    env*: seq[(string, string)] ## Added to each command's environment.
    deadline*: Deadline ## No command outlives it.
    runner*: GitRunner
      ## Runs every command instead of spawning ``gitExe``; nil spawns it.

proc deadlineIn*(ms: int): Deadline =
  ## ``ms`` milliseconds from now; no limit when ``ms`` is 0 or less.
  if ms <= 0:
    return Deadline()
  Deadline(limited: true, at: getMonoTime() + initDuration(milliseconds = ms))

proc expired*(d: Deadline): bool =
  d.limited and getMonoTime() >= d.at

proc remainingMs*(d: Deadline): int =
  ## The time left, for ``runProcess(timeoutMs = …)``: 0 (no limit) when
  ## unlimited, and at least 1 otherwise, so a limited deadline never turns
  ## into "no limit" by running out.
  if not d.limited:
    return 0
  max(1, int((d.at - getMonoTime()).inMilliseconds))

const PathspecEnvironment* = [
  # Scope paths are passed with `--literal-pathspecs` (Content-Id §4.1:
  # "Pathspecs MUST be literal"); an inherited setting must not fight that
  # flag or make matching case-insensitive.
  ("GIT_GLOB_PATHSPECS", "0"),
  ("GIT_NOGLOB_PATHSPECS", "0"),
  ("GIT_ICASE_PATHSPECS", "0"),
  # Read-only commands such as `git status` opportunistically rewrite the
  # index they read (refreshing stat data). Nothing here may write the
  # user's index, so no optional write is wanted anywhere.
  ("GIT_OPTIONAL_LOCKS", "0"),
  # A library call must never stop to ask for credentials on a terminal:
  # `notes push` and `notes fetch` talk to remotes, and a hook or a CI job
  # has nobody to answer. A remote that needs credentials it cannot get
  # fails, and the failure is reported.
  ("GIT_TERMINAL_PROMPT", "0"),
]

const NoLazyFetch* = ("GIT_NO_LAZY_FETCH", "1")
  ## For a command's ``env``: it answers from this repository's objects alone.
  ## In a partial clone git otherwise fetches an absent object from the
  ## promisor remote, inside commands that look purely local (``rev-parse``,
  ## ``write-tree``), with no time limit of their own; a child process inherits
  ## the variable.
  ## See GIT_NO_LAZY_FETCH in https://git-scm.com/docs/git
  ##
  ## The variable rather than the ``--no-lazy-fetch`` option, because a git
  ## that predates the feature ignores a variable but stops with "unknown
  ## option" at an option, which would break every command here. Measured:
  ## git 2.42.2, 2.44.2 and 2.53.0 honour the variable, 2.38.5 ignores it. Such
  ## a git still lazy-fetches, so a caller with a time budget does not rely on
  ## this alone (``GitContext.deadline``).

proc gitInvocation*(
    cwd: string,
    args: openArray[string],
    indexFile = "",
    input = "",
    env: openArray[(string, string)] = [],
    timeoutMs = 0,
): GitInvocation =
  ## The command ``gitRun`` runs for these arguments: ``args`` after the
  ## settings the recipe needs, in the fixed environment above plus ``env``,
  ## which may override it.
  ##
  ## With ``indexFile``, git reads and writes that index instead of the
  ## repository's, with the split index and the filesystem monitor off for
  ## the command (both would otherwise make git write outside, or trust state
  ## from outside, the temporary index), and with every entry's
  ## ``skip-worktree`` mark kept as the index records it (see below).
  result = GitInvocation(cwd: cwd, env: @PathspecEnvironment, input: input)
  result.timeoutMs = timeoutMs
  if indexFile.len > 0:
    result.env.add ("GIT_INDEX_FILE", indexFile)
    result.args.add ["-c", "core.splitIndex=false", "-c", "core.fsmonitor=false"]
    # In a sparse checkout git CLEARS the skip-worktree mark of every entry
    # whose file is present while it reads the index, unless
    # `sparse.expectFilesOutsideOfPatterns` is true (git-config(1),
    # https://git-scm.com/docs/git-config#Documentation/git-config.txt-sparseexpectFilesOutsideOfPatterns).
    # A temporary index is only ever used to compute a content id, and a
    # tracked file written back outside the patterns is exactly the state
    # Content-Id §3 says has no id: `ls-files -v` must show its mark so that
    # the recipe refuses, and every other command of the recipe (`add
    # --update`, `write-tree`, ...) must read the same marks the detection
    # read. Without this, `ls-files -v` shows an ordinary entry, while `add
    # --update` still leaves the file out, so the id names the indexed bytes
    # while the tests read the file.
    result.args.add ["-c", "sparse.expectFilesOutsideOfPatterns=true"]
  result.env.add env
  result.args.add args

proc stepOf*(run: GitRun, args: openArray[string]): GitStep =
  ## ``run`` as a ``GitStep``: success with its stdout, or a sentence naming
  ## the command, its status and its stderr.
  let shown = "`git " & args.join(" ") & "`"
  if not run.started:
    return GitStep(failure: "could not run " & shown & ": " & run.failure)
  if run.exitCode != 0:
    return GitStep(
      failure: shown & " failed (exit " & $run.exitCode & "): " & run.stderr.strip()
    )
  GitStep(ok: true, stdout: run.stdout)

proc singleLine*(output: string): string =
  ## The one line a plumbing command printed, without its terminator only:
  ## a path may legitimately end in spaces.
  result = output
  result.stripLineEnd()

proc nulRecords*(output: string): seq[string] =
  ## Split ``-z`` output. The final record is NUL-terminated, so the empty
  ## string after it is not a record.
  if output.len == 0:
    return @[]
  result = output.split('\0')
  if result[^1].len == 0:
    result.setLen(result.len - 1)

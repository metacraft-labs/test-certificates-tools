## Running git: the commands of the recipes (``git_command``) and, in native
## builds, spawning git to run them (``git_process``). A ``GitContext`` with a
## ``runner`` sends every command to it; without one, a native build spawns
## ``gitExe``, and a JavaScript build, which cannot start a process, answers
## that no runner was supplied.

import ./git_command
export git_command

when not defined(js):
  import ./git_process
  export git_process

proc gitRun*(
    context: GitContext,
    cwd: string,
    args: openArray[string],
    indexFile = "",
    input = "",
    onStdout: OutputSink = nil,
): GitRun =
  ## ``gitRun`` as ``context`` says. With a ``runner``, the command goes to
  ## it, and ``onStdout`` receives the whole of its stdout once it is done.
  let call = gitInvocation(
    cwd, args, indexFile, input, context.env, context.deadline.remainingMs
  )
  if context.runner == nil:
    when defined(js):
      # No process to spawn here: the host supplies the runner.
      return GitRun(
        started: false,
        failure:
          "no git runner: this build cannot start a process, so the caller " &
          "must supply one (GitContext.runner, ContentIdHost.runGit)",
      )
    else:
      return spawnGit(call, context.gitExe, onStdout)
  result = context.runner(call)
  if onStdout != nil and result.started:
    if not onStdout(result.stdout.toOpenArray(0, result.stdout.len - 1)):
      result.started = false
      result.stopped = true
      result.failure = "its output was refused by the reader"
    result.stdout = ""

proc git*(
    context: GitContext,
    cwd: string,
    args: openArray[string],
    indexFile = "",
    input = "",
): GitStep =
  ## ``git`` as ``context`` says.
  stepOf(gitRun(context, cwd, args, indexFile, input), args)

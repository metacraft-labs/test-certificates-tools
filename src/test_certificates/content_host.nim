## What a content-id computation needs from the program it runs in
## (``ContentIdHost``): how git runs, the recipe's own file access, and the
## wording of refusals. Plain data, so it compiles for every target; the
## defaults a native build fills in are ``content_files``'.

import ./[git_command, content_id]

type
  ContentIdFiles* = object
    ## The file access the recipe performs itself, outside git: the
    ## temporary directory holding its index copies, the copy of the user's
    ## index, the date it gives that copy, and the existence probes
    ## ``headContentIds`` makes. In a native build each field left nil is done
    ## with ``std/os`` (``defaultContentIdFiles``); a JavaScript build has no
    ## such default, and a computation that needs a nil field fails naming
    ## it. A field may raise ``CatchableError`` to
    ## report a failure; the computation then fails with its message, and
    ## nothing is raised to the caller.
    ##
    ## The paths are those the git runner's commands see: the temporary
    ## directory must be one the runner's git can read and write.
    ##
    ## Every field is ``gcsafe``, as is every callback the library takes, so
    ## that a ``gcsafe`` caller can use the library.
    createTempDir*: proc(prefix, suffix: string): string {.closure, gcsafe.}
      ## Create a new, empty directory and answer its path.
    removeDir*: proc(path: string) {.closure, gcsafe.}
      ## Remove that directory and everything in it, once the computation
      ## is done with it.
    fileExists*: proc(path: string): bool {.closure, gcsafe.}
      ## Whether ``path`` is an existing file (following symbolic links).
    dirExists*: proc(path: string): bool {.closure, gcsafe.}
      ## Whether ``path`` is an existing directory (following symbolic links).
    symlinkExists*: proc(path: string): bool {.closure, gcsafe.}
      ## Whether ``path`` is a symbolic link, dangling or not.
    copyFile*: proc(source, dest: string) {.closure, gcsafe.}
      ## Copy the file ``source`` to the new file ``dest``, byte for byte.
    setModificationTime*: proc(path: string, unixSeconds: int64) {.closure, gcsafe.}
      ## Set the file's modification time to ``unixSeconds`` after the epoch.

  ContentIdHost* = object
    ## What a content-id computation needs from the program it runs in: the
    ## seam through which callers that run git through their own process
    ## host, read files through their own file access, or word refusals
    ## their own way supply each of them. In a native build the default
    ## value, ``ContentIdHost()``, spawns the first ``git`` on ``PATH``, uses
    ## ``std/os`` and words refusals as the library does. A JavaScript build
    ## can do neither by itself: its host supplies ``runGit`` and every
    ## ``files`` field the computation uses, and a computation missing one
    ## fails with a problem naming the field.
    ##
    ## The host decides HOW a command runs, never WHAT runs: the library
    ## still builds every command of the recipe, its ``-c`` settings,
    ## environment and options included (``GitInvocation``), so no host can
    ## weaken it. Every git command of a computation goes through
    ## ``runGit``, and every file operation of its own through ``files``.
    runGit*: GitRunner
      ## Runs each git command; nil means ``defaultGitRunner()`` in a native
      ## build. A caller with a git of its own passes
      ## ``defaultGitRunner(itsGit)``.
    files*: ContentIdFiles ## The recipe's own file access.
    refusalTexts*: array[NoContentIdCondition, string]
      ## Replaces the library's sentence for a refusal condition (its
      ## ``$condition``: what the state has, and for skip-worktree entries
      ## the remedy) in the messages ``refusalMessage`` and ``find`` write;
      ## "" keeps the library's.

## tree_guard: a store root inside the repository being tested (Transport §2,
## Standard §7), against real repositories, real directories and real
## symbolic links.
##
## * a_root_inside_the_tested_repository_is_reported — inside the directory
##   the tests ran in, inside the working tree's top level when the tests ran
##   in a subdirectory, the top level itself, a root not yet created, and a
##   root reached through a symbolic link into the repository. Outside: a
##   sibling whose name only begins with the repository's, and a root outside
##   any repository.
## * outside_a_repository_only_the_directory_itself_counts — with no top level
##   to ask git for, the directory the tests ran in is still checked.
## * the_top_level_is_asked_of_the_callers_git — the ``rev-parse`` runs
##   through the host's runner, which wraps the default one and records what
##   it ran; with ``PATH`` emptied a default-spawned git would fail, so the
##   answer can only have come through the host.
##
## * case_folding_is_unicode_simple_folding, components_match_one_at_a_time,
##   a_failed_probe_counts_as_ignoring_case, windows_final_paths_lose_their_prefix
##   — the pure parts of the comparison, on every platform.
## * case_on_this_file_system_follows_its_probe — a root spelled with another
##   case than the repository, on the scratch file system: inside exactly
##   when its directory ignores case (or cannot say), printed.
## * a_normalisation_pair_is_judged_by_the_lookup — a composed and a
##   decomposed spelling of the repository's directory: inside exactly when
##   the scratch file system makes them one entry, printed. On a file system
##   that keeps names as bytes (this suite's usual Linux host) only the
##   "two entries" half runs; the "one entry" half needs one that ignores
##   normalisation, such as APFS.
## * a_bind_mount_names_the_repository_under_another_name — Linux: in a user
##   and mount namespace (``unshare``), the repository bind-mounted at a
##   second name, a root below that name is inside: the one test on a
##   byte-keeping file system that only the same-entry lookup passes. It is
##   skipped, printing why, where no namespace can be made.
## * a_casefold_directory_ignores_case — Linux: a directory given the
##   ``casefold`` attribute, when the scratch file system supports one;
##   otherwise the test prints why and is skipped, never passed silently.
##
## The Windows (``GetFinalPathNameByHandleW``, per-directory case
## sensitivity) and macOS (``pathconf``) probes are type-checked by ``just
## lint`` only; nothing here runs them on Linux.
##
## No mocks: the recording host runs the real git.

import std/unittest
import ./helpers
import test_certificates
import test_certificates/windows_paths

when defined(linux):
  import std/posix
  import test_certificates/posix_at # O_DIRECTORY

  var FsIocGetFlags {.importc: "FS_IOC_GETFLAGS", header: "<linux/fs.h>".}: culong
  var FsIocSetFlags {.importc: "FS_IOC_SETFLAGS", header: "<linux/fs.h>".}: culong
  proc flagsIoctl(
    fd: cint, request: culong
  ): cint {.importc: "ioctl", header: "<sys/ioctl.h>", varargs.}

  proc makeCasefold(dir: string): string =
    ## Give the empty directory ``dir`` the casefold attribute; "" on
    ## success, otherwise why not.
    let fd = posix.open(dir.cstring, O_RDONLY or O_DIRECTORY)
    if fd < 0:
      return "open: " & $strerror(errno)
    defer:
      discard posix.close(fd)
    var flags: cint
    if flagsIoctl(fd, FsIocGetFlags, addr flags) != 0:
      return "FS_IOC_GETFLAGS: " & $strerror(errno)
    flags = flags or cint(0x40000000) # FS_CASEFOLD_FL
    if flagsIoctl(fd, FsIocSetFlags, addr flags) != 0:
      return "FS_IOC_SETFLAGS +casefold: " & $strerror(errno)
    ""

  # Probe mode: a_bind_mount_names_the_repository_under_another_name runs
  # this binary again inside a mount namespace, with the repository
  # bind-mounted at a second name, to ask ``pathIsInside`` there. Exit 10:
  # inside, 11: not.
  if existsEnv("TREE_GUARD_PROBE_ROOT"):
    quit(
      if pathIsInside(getEnv("TREE_GUARD_PROBE_ROOT"), getEnv("TREE_GUARD_PROBE_TREE")):
        10
      else:
        11
    )

suite "tree guard":
  test "a_root_inside_the_tested_repository_is_reported":
    let repo = newRepo()
    defer:
      cleanup(repo)
    createDir(repo / "sub" / "deeper")
    let outside = scratchDir()
    defer:
      cleanup(outside)
    # (root, the directory the tests ran in, expected inside, expected tree)
    let cases = [
      (repo / "certs", repo, true, repo),
      (repo / "certs", repo / "sub" / "deeper", true, repo),
      (repo, repo / "sub", true, repo),
      (repo / "not" / "yet" / "created", repo, true, repo),
      (repo & "-certs", repo, false, ""),
      (outside / "store", repo, false, ""),
    ]
    for (root, ran, inside, tree) in cases:
      let got = rootInsideRepository(root, ran)
      checkpoint "root=" & root & " ran in=" & ran & " got=" & $got
      check got.inside == inside
      if inside:
        check sameFile(got.tree, tree)
        check "inside the repository" in got.problem
        check "Transport §2" in got.problem
      else:
        check got.problem.len == 0
    when not defined(windows):
      # Windows: creating a symbolic link needs a privilege the test account
      # may not hold.
      createSymlink(repo / "sub", outside / "link")
      let viaLink = rootInsideRepository(outside / "link" / "store", repo)
      checkpoint $viaLink
      check viaLink.inside
      # And the repository itself named through a link.
      createSymlink(repo, outside / "repo-link")
      check rootInsideRepository(repo / "certs", outside / "repo-link").inside
      check pathIsInside("/x/y", "/")

  test "outside_a_repository_only_the_directory_itself_counts":
    let dir = scratchDir()
    defer:
      cleanup(dir)
    createDir(dir / "work")
    let ceiling = @[("GIT_CEILING_DIRECTORIES", dir)]
    # No repository above `work` (the ceiling stops git's search), so git
    # names no top level and the directory alone is checked.
    let host = ContentIdHost(
      runGit: proc(call: GitInvocation): GitRun =
        # A test's body is top-level code, so the variables it declares are
        # globals, and a callback reading one is not inferred gcsafe. It runs on
        # this thread only, which the cast states.
        {.cast(gcsafe).}:
          var c = call
          c.env.add ceiling
          defaultGitRunner()(c)
    )
    check rootInsideRepository(dir / "work" / "store", dir / "work", host).inside
    check not rootInsideRepository(dir / "store", dir / "work", host).inside
    check not rootInsideRepository(dir / "store", "", host).inside

  test "the_top_level_is_asked_of_the_callers_git":
    let repo = newRepo()
    defer:
      cleanup(repo)
    createDir(repo / "sub")
    var ran: seq[seq[string]]
    let git = findExe("git")
    require git.len > 0
    let host = ContentIdHost(
      runGit: proc(call: GitInvocation): GitRun =
        {.cast(gcsafe).}:
          ran.add call.args
          defaultGitRunner(git)(call)
    )
    let savedPath = getEnv("PATH")
    putEnv("PATH", "")
    let got =
      try:
        rootInsideRepository(repo / "certs", repo / "sub", host)
      finally:
        putEnv("PATH", savedPath)
    checkpoint $got & " ran " & $ran
    check got.inside
    check sameFile(got.tree, repo)
    check ran.len == 1
    check "--show-toplevel" in ran[0]

  test "case_folding_is_unicode_simple_folding":
    check foldCase("Repo") == "repo"
    for (a, b) in [
      ("ÄÖÜ", "äöü"),
      ("ΣΑΣ", "σας"), # medial and final sigma fold alike
      ("ẞ", "ß"),
      ("\u212A", "k"), # KELVIN SIGN
      ("ſ", "s"), # LATIN SMALL LETTER LONG S
      ("ДОМ", "дом"),
    ]:
      checkpoint a & " / " & b
      check foldCase(a) == foldCase(b)
    check foldCase("a") != foldCase("b")
    check foldCase("\xffREPO") == "\xffrepo" # not UTF-8: ASCII only

  test "components_match_one_at_a_time":
    check componentsInside(["x", "repo", "c"], ["x", "repo"], [false, false])
    check not componentsInside(["x", "repo-c"], ["x", "repo"], [false, false])
    check not componentsInside(["x"], ["x", "repo"], [true, true])
    check not componentsInside(["x", "REPO", "c"], ["x", "repo"], [false, false])
    check componentsInside(["x", "REPO", "c"], ["x", "repo"], [false, true])
    # Only the component whose directory ignores case may differ in case.
    check not componentsInside(["X", "REPO"], ["x", "repo"], [false, true])
    check componentsInside(["x", "Café"], ["x", "CAFÉ"], [false, true])
    # A component with no rule ignores case.
    check componentsInside(["x", "REPO"], ["x", "repo"], [false])
    check pathComponents("/x//y/") == @["x", "y"]

  test "a_failed_probe_counts_as_ignoring_case":
    check crUnknown.ignoresCase
    check crInsensitive.ignoresCase
    check not crSensitive.ignoresCase

  test "windows_final_paths_lose_their_prefix":
    check dosPath(r"\\?\C:\x\y") == r"C:\x\y"
    check dosPath(r"\\?\UNC\server\share\x") == r"\\server\share\x"
    check dosPath(r"C:\x") == r"C:\x"

  test "case_on_this_file_system_follows_its_probe":
    let dir = scratchDir()
    defer:
      cleanup(dir)
    createDir(dir / "Repo")
    let rule = caseRuleOf(dir)
    let sameEntry = dirExists(dir / "REPO") # the file system ignores case
    echo "    the scratch directory ",
      dir, " is ", $rule, (if sameEntry: ", and REPO names Repo" else: "")
    check pathIsInside(dir / "REPO" / "certs", dir / "Repo") ==
      (rule.ignoresCase or sameEntry)
    check pathIsInside(dir / "Repo" / "certs", dir / "Repo")
    check not pathIsInside(dir / "Rep" / "certs", dir / "Repo")

  test "a_normalisation_pair_is_judged_by_the_lookup":
    # The repository's directory is spelled composed (U+00E9), the root's
    # decomposed (e + U+0301): two spellings no case folding merges. Creating
    # the decomposed one either makes a second directory (a file system that
    # keeps names as bytes, such as ext4) or finds the first (one that
    # ignores normalisation, such as APFS). The guard must follow that
    # answer: inside exactly when the two spellings name one entry.
    let dir = scratchDir()
    defer:
      cleanup(dir)
    let composed = dir / "caf\xC3\xA9"
    let decomposed = dir / "cafe\xCC\x81"
    createDir(composed)
    createDir(decomposed) # a no-op where the two spellings are one name
    let oneEntry = sameFile(composed, decomposed)
    echo "    on the scratch file system the composed and decomposed spellings ",
      (if oneEntry: "name one entry" else: "are two entries")
    check pathIsInside(decomposed / "certs", composed) == oneEntry
    check pathIsInside(composed / "certs", composed)

  test "a_bind_mount_names_the_repository_under_another_name":
    # The lookup's red test on a file system that keeps names as bytes: in
    # a user and mount namespace the repository is bind-mounted at `view`,
    # so `view` and `repo` are two spellings no folding merges that name one
    # entry (one device and inode). A root below `view` is inside the
    # repository, and only the lookup can tell.
    when defined(linux):
      let dir = scratchDir()
      defer:
        cleanup(dir)
      createDir(dir / "repo")
      createDir(dir / "view")
      let run = runProcess(
        "unshare",
        [
          "--user",
          "--map-root-user",
          "--mount",
          "sh",
          "-c",
          "mount --bind \"$1\" \"$2\" && exec \"$0\"",
          getAppFilename(),
          dir / "repo",
          dir / "view",
        ],
        dir,
        [
          ("TREE_GUARD_PROBE_ROOT", dir / "view" / "certs"),
          ("TREE_GUARD_PROBE_TREE", dir / "repo"),
        ],
      )
      if not run.started or run.exitCode notin [10, 11]:
        echo "    SKIP: no user and mount namespace here (",
          (
            if run.started: "exit " & $run.exitCode & ": " & run.stderr.strip()
            else: run.failure
          ),
          ")"
        skip()
      else:
        check run.exitCode == 10
        # Outside the namespace `view` is an empty directory of its own.
        check not pathIsInside(dir / "view" / "certs", dir / "repo")
    else:
      echo "    SKIP: the bind-mount fixture is Linux's"
      skip()

  test "a_casefold_directory_ignores_case":
    when defined(linux):
      let dir = scratchDir()
      defer:
        cleanup(dir)
      createDir(dir / "folded")
      let why = makeCasefold(dir / "folded")
      if why.len > 0:
        echo "    SKIP: no casefold directory on this file system (", why, ")"
        skip()
      else:
        check caseRuleOf(dir / "folded") == crInsensitive
        createDir(dir / "folded" / "Repo")
        check pathIsInside(dir / "folded" / "REPO" / "certs", dir / "folded" / "Repo")
    else:
      echo "    SKIP: the casefold attribute is Linux's"
      skip()

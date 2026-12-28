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
## No mocks: the recording host runs the real git.

import std/unittest
import ./helpers
import test_certificates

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
      # may not hold, and the guard resolves links with realpath on POSIX.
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

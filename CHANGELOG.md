# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Changes made
before this file was started are in the git history.

## Unreleased

### Added

- `putOwnSignedCertificate`: the signing writer of the store, for the process
  that made the signature it delivers. It is a library call with no command.
  It takes the certificate from memory and refuses one that is not signed. It
  replaces a regular file it owns under the certificate's name, whatever that
  file holds, and refuses a symbolic link, a directory or another account's
  file. Every command, hook and notes operation stays a relay. A relay must
  not call it: it could replace a good stored signature with a bad one.
- The content-id recipe builds for JavaScript, with the host supplying git
  and file access. The native defaults are not compiled into a JavaScript
  build, and a host field left unset is refused by name.
- `rootInsideRepository`, `rootInsideTree` and `pathIsInside`: a producer's
  check that a store root is not inside the working tree its tests ran in
  (Transport §2). Symbolic links, and on Windows junctions, are resolved.
  Case is ignored where the repository's file system ignores it, or cannot
  say whether it does, and two spellings that name the same entry (a file
  system that ignores case or Unicode normalisation) are one name.
- `find` returns, with each candidate, the bytes it read (`Candidate.bytes`),
  so a caller need not read the record again by path.
- `listContentDirs`: the content directories of one algorithm in a store
  root, newest first.
- `deliverCertificate` and `deliverOwnSignedCertificate`: a producer's whole
  delivery. They refuse an unresolved user root and a root inside the tested
  repository, write as a relay or as the signing writer, then prune the root,
  keeping the directory just written and the repository's `HEAD` content ids.
  When those ids cannot be computed the prune is skipped and the reason
  reported; the certificate is still delivered. A prune error is never fatal.

### Changed

- Every callback a caller supplies is now `{.closure, gcsafe.}`: `GitRunner`,
  `OutputSink`, each `ContentIdFiles` field, `PutStepHook`, `PruneStepHook`
  and `Environment`. A caller's callback must therefore be `gcsafe` (it may
  not touch a global holding garbage-collected memory). In exchange every
  public routine is `gcsafe`, so a caller whose own code is `gcsafe` can use
  the library. Before, a `gcsafe` caller could not call the content-id
  recipe through its own host, or `put`, `prune` or `deliver` at all.

- `pruneRoot` refuses a malformed protected content id and removes nothing,
  as `prune` aborts when a required id fails. It used to drop the id and
  prune as if it had been honoured.
- **Windows:** `put` refuses a symbolic link or other reparse point, or a
  directory, under a certificate's name, as it already did on Linux and macOS.
  It used to follow a symbolic link there.
- An index with an unmerged entry anywhere has no content id for the commit
  being made, even when the scope leaves the entry out. The id is refused
  with the conflicted path. The working tree is still refused only for an
  unmerged entry within scope.

### Fixed

- On Windows, a writer whose content directory a prune moved aside now
  retries once (Transport §2.5) in every case the POSIX writer does. It
  compares the directory's identity (volume and file index) when the attempt
  began with what is at the path after the rename, after keeping an existing
  copy, and after a failed rename, where a temporary file that went with the
  moved tree counts too. Before, it retried only when a failed rename left
  the path gone: a directory recreated at the same path made it report a
  failure, and a directory moved aside just before a successful rename left
  the record in a tree outside the store while the writer reported success.
- A writer that found a stored copy under the record's name, and lost it to
  a prune before it could judge it, now retries once into a recreated
  directory (Transport §2.5). Before, a relay reported "could not inspect the
  existing certificate: No such file or directory". A problem with a stored
  copy whose directory is still in the store is reported, as before. The new
  `beforeInspect` test seam of `putCertificate` and `putOwnSignedCertificate`
  pins the interleaving.
- A store root, and its writer lock, created under a umask that removes the
  owner's write bit are now `0700` and `0600`. Before, the root came out
  unwritable and `put` failed.

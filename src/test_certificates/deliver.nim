## Delivering an issued certificate to the user root and pruning it: the
## composition a producer otherwise writes itself (Transport §2, §2.3, §2.5;
## Tooling §2 ``prune``, §5).
##
## In order:
##
## 1. The user root must be resolved (Transport §2.1); an unresolved root is
##    refused, and nothing is written anywhere else.
## 2. A root inside the repository whose tests were certified is refused
##    before anything is written (Transport §2, ``tree_guard``).
## 3. The certificate is written atomically (Transport §2.3), as a relay
##    (``deliverCertificate``, through ``putCertificate``) or as the signing
##    writer (``deliverOwnSignedCertificate``, through
##    ``putOwnSignedCertificate``). There is no role parameter: which writer
##    runs is chosen by which call is made, as for put (Tooling §5).
## 4. The root is pruned, because "each root is pruned by whoever writes it"
##    (Transport §2.5). The prune keeps the ``keep`` newest content
##    directories (the caller's retention), the directory just written, and
##    every ``pruneProtection`` id of the repository: ``HEAD``'s content in
##    both algorithms, unscoped and in every declared scope.
##
## When the protection cannot be computed, the prune is skipped and the
## reason reported (``pruneSkipped``): Tooling §2 ``prune`` aborts "before any
## directory is removed" when a required id fails, and pruning without it
## could delete the certificates of the very content checked out. The
## certificate still counts as delivered. A prune that runs and fails to
## remove something is reported in ``pruned.errors`` and is never fatal
## either: the store is a cache (Transport §2.5).
##
## Every git command, the guard's and the protection's, runs through the
## caller's ``ContentIdHost``.

import std/times
import ./[certificate, content_state, prune, put, roots, scopes, tree_guard]

type
  Delivery* = object
    put*: PutResult
      ## The write. ``put.ok`` is whether the certificate was delivered;
      ## ``put.problem`` says why not, an unresolved root included.
    insideTree*: string
      ## Non-empty when the root is inside the tested repository: the
      ## refusal. Nothing was written.
    pruned*: PruneResult ## The prune, when it ran.
    pruneSkipped*: string
      ## Non-empty when no prune ran after a delivery: why the protection
      ## could not be computed. Empty when nothing was delivered.

  DeliveryWriter = proc(root, bytes: string): PutResult {.nimcall, gcsafe.}

proc delivered*(d: Delivery): bool =
  ## Whether the certificate is in the store, whatever became of the prune.
  d.put.ok

proc relayWrite(root, bytes: string): PutResult {.gcsafe.} =
  putCertificate(root, bytes)

proc signerWrite(root, bytes: string): PutResult {.gcsafe.} =
  putOwnSignedCertificate(root, bytes)

proc deliverWith(
    write: DeliveryWriter,
    roots: StoreRoots,
    bytes, repository: string,
    keep: int,
    host: ContentIdHost,
    now: Time,
): Delivery =
  ## The one composition behind both entry points.
  let root = roots.user
  if root.len == 0:
    var problem = "the user root of the certificate store could not be resolved"
    for p in roots.problems:
      problem.add "; " & p
    result.put = PutResult(problem: problem)
    return
  if repository.len > 0:
    let inside = rootInsideRepository(root, repository, host)
    if inside.inside:
      result.insideTree = inside.problem
      result.put = PutResult(problem: inside.problem)
      return
  result.put = write(root, bytes)
  if not result.put.ok:
    return
  # The written certificate names its own content directory; it parsed, or
  # the write would have failed.
  var protectedIds = @[parseCertificate(bytes).certificate.content]
  if repository.len > 0:
    let protection = pruneProtection(repository, @[], host)
    if not protection.ok:
      result.pruneSkipped =
        "the store was not pruned: the content ids of HEAD to protect could " &
        "not be computed (" & protection.problem & ")"
      return
    protectedIds.add protection.ids
  result.pruned = pruneRoot(root, keep, protectedIds, now = now)

proc deliverCertificate*(
    roots: StoreRoots,
    bytes, repository: string,
    keep = DefaultKeep,
    host = ContentIdHost(),
    now = getTime(),
): Delivery =
  ## Deliver ``bytes`` to the user root of ``roots`` as a relay
  ## (``putCertificate``: an existing signed copy is kept), then prune that
  ## root. ``repository`` is the directory the tests ran in: the root must
  ## not be inside it or its working tree, and its ``HEAD`` content ids
  ## survive the prune. With ``repository`` empty there is neither check nor
  ## ``HEAD`` protection, only the directory just written. ``keep`` is the
  ## caller's retention (Transport §2.5's reference policy keeps 20).
  ## ``now`` is the prune's clock (``pruneRoot``), a test seam.
  deliverWith(relayWrite, roots, bytes, repository, keep, host, now)

proc deliverOwnSignedCertificate*(
    roots: StoreRoots,
    bytes, repository: string,
    keep = DefaultKeep,
    host = ContentIdHost(),
    now = getTime(),
): Delivery =
  ## ``deliverCertificate`` with the signing writer
  ## (``putOwnSignedCertificate``): for the process that made the signature
  ## it delivers, and only that process. It replaces the file under the
  ## name and refuses an unsigned certificate. A daemon's client is a relay
  ## and calls ``deliverCertificate``.
  deliverWith(signerWrite, roots, bytes, repository, keep, host, now)

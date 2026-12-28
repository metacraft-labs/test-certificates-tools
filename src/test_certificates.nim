## The test-certificates store operations, as a library.
##
## Every command of the ``test-certificates`` tool is a thin wrapper over a
## call exported here, with the same name and semantics:
##
## ============================  ==============================================
## Command                       Library call
## ============================  ==============================================
## ``store-root``                ``nativeRoots`` / ``resolveRoots``
## ``put <file>…``               ``putFile`` / ``putCertificate``
## ``find <state>``              ``find`` / ``findById``
## ``prune``                     ``pruneRoot``
## ``notes publish <commit>…``   ``publishNotes``
## ``notes import [<commit>…]``  ``importNotes``
## ``notes push <remote>``       ``pushNotes``
## ``notes fetch <remote>``      ``fetchNotes``
## ``hook pre-push``             ``prePushHook``
## ``hook install``              ``installPrePushHook``
## ============================  ==============================================
##
## One call has no command: ``putOwnSignedCertificate``, put's signing writer
## (Tooling §5), for the process that made the signature it delivers. Every
## command, hook and notes operation writes as a relay.
##
## Errors are returned in the result objects, never raised to the caller and
## never fatal, and nothing here logs: reporting is the caller's.
##
## The library implements the local certificate store of the test-certificate
## standard (Transport §2), the content-id computations a ``find`` needs
## (Content-Id §4, §5), and the git-notes carrier (Transport §3, with the
## note framing of §3.1 in ``note_framing``). It does not verify, issue or
## sign certificates.

import
  test_certificates/[
    sha256, toml, content_id, certificate, content_state, roots, put, find, prune,
    layout, note_framing, notes, hook, scopes, tree_guard, deliver,
  ]

export
  sha256, toml, content_id, certificate, content_state, roots, put, find, prune, layout,
  note_framing, notes, hook, scopes, tree_guard, deliver

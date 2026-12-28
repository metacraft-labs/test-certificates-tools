## The content-id recipe modules on the JavaScript target, where a host such
## as an Electron application computes ids through its own ``ContentIdHost``.
## The digests are the risk there: JavaScript numbers are not machine
## integers, so SHA-256 and the manifest records are checked against
## FIPS 180-4 examples, ``sha256sum`` and the specification's content vectors
## (``vectors/content/<case>``, copied below at the pinned revision). A build
## that cannot spawn git or touch files must refuse a zero-value host with a
## problem naming the missing field, never crash.
##
## Compiled and run natively too (``just test``), where the same digests must
## come out; the zero-value host part is JavaScript only, since natively that
## host has defaults. No mocks: no git runs in this file.
##
## * sha256_matches_fips_and_sha256sum_on_this_target
## * manifest_digests_match_the_content_vectors_on_this_target
## * a_zero_value_host_is_refused_naming_the_missing_field

import std/[base64, strutils, unittest]
import test_certificates/[sha256, content_id]
when defined(js):
  import test_certificates/[content_state, git_command]

when defined(js):
  # Under node ``unittest`` cannot set the exit status (it has no
  # ``setProgramResult`` there), so a failed test would still exit 0 and
  # ``just test-js`` would pass. This formatter sets it; the console one
  # still prints.
  type ExitStatusFormatter = ref object of OutputFormatter

  method testEnded(formatter: ExitStatusFormatter, testResult: TestResult) =
    if testResult.status == TestStatus.FAILED:
      {.emit: "process.exitCode = 1;".}

  addOutputFormatter(defaultConsoleFormatter())
  addOutputFormatter(ExitStatusFormatter())

proc entry(path, mode, contentB64: string): ManifestEntry =
  ManifestEntry(path: path, mode: mode, contentSha256: sha256Hex(decode(contentB64)))

proc manifestId(entries: openArray[ManifestEntry]): string =
  let digest = manifestDigest(entries)
  doAssert digest.ok, digest.problem
  formatContentId(caManifestV1Sha256, digest.digest)

suite "content-id recipe on this target":
  test "sha256_matches_fips_and_sha256sum_on_this_target":
    # FIPS 180-4 examples (https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines/example-values).
    check sha256Hex("") ==
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    check sha256Hex("abc") ==
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    check sha256Hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq") ==
      "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    # Every byte value, across padding boundaries (sha256sum of the same bytes).
    var bytes = newString(1000)
    for i in 0 ..< bytes.len:
      bytes[i] = char((i * 7 + 3) mod 256)
    check sha256Hex(bytes) ==
      "1e9bc38cbf860b9ec31918b065f9b52476c549a782e0e7990bed8ce3868d2371"
    # A long message: the bit length no longer fits 32 bits' worth of bytes
    # handled by small numbers alone.
    check sha256Hex(repeat('a', 1_000_000)) ==
      "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"

  test "manifest_digests_match_the_content_vectors_on_this_target":
    # vectors/content/byte-order
    let byteOrder = [
      entry("a0", "100644", "YTAK"),
      entry("a/b", "100644", "YS9iCg=="),
      entry("a.b", "100644", "YS5iCg=="),
    ]
    check manifestId(byteOrder) ==
      "manifest-v1-sha256:1627cc999756b257f236a240b7c107b2b5353f0911e7295a1bafd05da1cfd2ad"
    var inA: seq[ManifestEntry]
    for e in byteOrder:
      if inScope(e.path, ["a"]):
        inA.add e
    check manifestId(inA) ==
      "manifest-v1-sha256:d84f6f4e8defed0ef88cb60862c2dee0aafc7cbb3a0d19a5cd191c52a2212c84"
    # vectors/content/modes
    check manifestId(
      [
        entry("bin/run.sh", "100755", "IyEvYmluL3NoCmV4ZWMgZXhhbXBsZSAiJEAiCg=="),
        entry("lib.c", "100644", "aW50IGxpYjsK"),
        entry("current", "120000", "bGliLmM="),
        entry(
          "vendor/dep", "160000",
          "M2YyYTljMWU1YjdkNDA2OGExYzJlM2Y0MDUxNjI3Mzg0OTVhNmI3Yw==",
        ),
      ]
    ) ==
      "manifest-v1-sha256:1f03dedc74d53af945a80403c4b4765fa204d0d3b2ed448a44fefed64ff1017a"
    # vectors/content/non-ascii-path: the same name precomposed and decomposed,
    # two different byte strings, and a path outside ASCII entirely.
    let nonAscii = [
      entry("caf\xC3\xA9.txt", "100644", "cHJlY29tcG9zZWQK"),
      entry("cafe\xCC\x81.txt", "100644", "ZGVjb21wb3NlZAo="),
      entry(
        "\xE6\x97\xA5\xE6\x9C\xAC\xE8\xAA\x9E/\xE8\xAA\xAC\xE6\x98\x8E.md", "100644",
        "6Kqs5piOCg==",
      ),
    ]
    check manifestId(nonAscii) ==
      "manifest-v1-sha256:c87fbc361baf5074af4b560d634bc34f66ecf9a04bd821ed4b3f215783e1b6b9"
    check manifestId([nonAscii[0]]) ==
      "manifest-v1-sha256:f46f12cbe22e213a1b21206b9e88d0b57d48e8456eeda1daee4f65b147a6dc16"

  test "a_zero_value_host_is_refused_naming_the_missing_field":
    when defined(js):
      let computed = computeContentId(".", worktreeState())
      check computed.outcome == coFailed
      check computed.id == ""
      check "ContentIdHost.runGit" in computed.problem
      # With a runner but no file access, the next missing field is named.
      let runner = proc(call: GitInvocation): GitRun =
        GitRun(started: false, failure: "this runner runs nothing")
      let partial =
        computeContentId(".", worktreeState(), host = ContentIdHost(runGit: runner))
      check partial.outcome == coFailed
      check "ContentIdHost.files.createTempDir" in partial.problem
      let probes = headContentIds(".", host = ContentIdHost(runGit: runner))
      check not probes.ok
      check "ContentIdHost.files.fileExists" in probes.problem
    else:
      skip() # natively the zero-value host has defaults

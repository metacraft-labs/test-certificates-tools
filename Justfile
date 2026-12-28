# test-certificates-tools — run `just` for the recipe list.
#
# Every recipe runs inside the dev shell (`nix develop`, or direnv with the
# committed `.envrc`), which provides nim, nph, nixfmt and git.

set shell := ["bash", "-euo", "pipefail", "-c"]

bin := "build/bin/test-certificates"

default:
    @just --list

# Build the `test-certificates` executable into build/bin/.
build:
    nim c -d:release --hints:off -o:{{ bin }} src/test_certificates_cli.nim

# Run the full test suite. The tests drive the BUILT executable (concurrent
# publishers are separate processes), so this builds it first; they never
# build it themselves. The conformance test reads the specification's vectors
# from a sibling `../test-certificates-spec` checkout (or
# $TEST_CERTIFICATES_SPEC_DIR) at the commit `tests/spec-vectors.pin` names.
test: build
    #!/usr/bin/env bash
    set -euo pipefail
    export TEST_CERTIFICATES_BIN="$PWD/{{ bin }}"
    mkdir -p build/tests
    failed=()
    for t in tests/t_*.nim; do
      name="$(basename "$t" .nim)"
      echo "=== $name"
      if ! nim c --hints:off -o:"build/tests/$name" "$t" || ! "build/tests/$name"; then
        failed+=("$name")
      fi
    done
    echo "=== t_js_recipe (JavaScript)"
    if ! just test-js; then
      failed+=("t_js_recipe (JavaScript)")
    fi
    if [ "${#failed[@]}" -gt 0 ]; then
      echo "FAILED: ${failed[*]}" >&2
      exit 1
    fi
    echo "all test files passed"

# ci-test-audit: covered-by test, which runs every tests/t_*.nim
# Run one test file: `just test-one t_put`. `t_js_recipe` runs twice, as a
# native build and as the JavaScript build `test-js` makes.
test-one name: build
    TEST_CERTIFICATES_BIN="$PWD/{{ bin }}" nim c -r --hints:off -o:build/tests/{{ name }} tests/{{ name }}.nim
    if [ "{{ name }}" = t_js_recipe ]; then just test-js; fi

# ci-test-audit: covered-by test, which runs it after the native test files
# Build tests/t_js_recipe.nim for JavaScript and run it under node: the
# content-id recipe on the target an Electron host uses, where the host
# supplies the git runner and the file access.
test-js:
    mkdir -p build/tests
    nim js -d:nodejs --hints:off -o:build/tests/t_js_recipe.js tests/t_js_recipe.nim
    node build/tests/t_js_recipe.js

# All linters and checks.
lint: lint-nim lint-nix

# Formatting is nph's, and every module type-checks with no warnings. The
# Windows and macOS code paths, the tests included, are type-checked by cross
# `nim check`s (on macOS `std/posix` differs: signal numbers are variables).
lint-nim:
    nph --check src tests
    for f in src/test_certificates.nim src/test_certificates_cli.nim tests/t_*.nim tests/process_helper.nim; do \
      nim check --hints:off --warningAsError:UnusedImport:on "$f"; \
    done
    for f in src/test_certificates.nim src/test_certificates_cli.nim tests/t_*.nim tests/process_helper.nim; do \
      nim check --hints:off --os:windows "$f"; \
    done
    for f in src/test_certificates.nim src/test_certificates_cli.nim tests/t_*.nim tests/process_helper.nim; do \
      nim check --hints:off --os:macosx --cpu:arm64 "$f"; \
    done
    # The content-id recipe compiles for JavaScript, where a host (an Electron
    # application) supplies the git runner and the file access itself.
    nim check --hints:off --backend:js --warningAsError:UnusedImport:on src/test_certificates/content_state.nim
    nim check --hints:off --backend:js --warningAsError:UnusedImport:on src/test_certificates/scopes.nim
    nim check --hints:off --backend:js --warningAsError:UnusedImport:on tests/t_js_recipe.nim

lint-nix:
    nixfmt --check flake.nix

# Auto-format all source files.
format: format-nim format-nix

format-nim:
    nph src tests

format-nix:
    nixfmt flake.nix

# Remove build outputs and the per-checkout nimcache.
clean:
    rm -rf build .nimcache

alias t := test
alias fmt := format

# Set the package version: `just bump-version 0.2.0`. The nimble file holds
# the version the flake and the release tooling read; `version.nim` carries the
# same value into the code (`test-certificates --version`), inside `src/`, so
# the sources compile without the nimble file beside them. Both are written
# here, and `tests/t_version.nim` refuses a mismatch.
bump-version new:
    sed -i.bak -E 's/^version = "[^"]*"/version = "{{ new }}"/' test_certificates.nimble && rm test_certificates.nimble.bak
    sed -i.bak -E 's/^const Version\* = "[^"]*"/const Version* = "{{ new }}"/' src/test_certificates/version.nim && rm src/test_certificates/version.nim.bak
    grep -n '^version' test_certificates.nimble
    grep -n '^const Version' src/test_certificates/version.nim

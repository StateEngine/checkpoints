#!/usr/bin/env bash
# Run the staged native macOS test binaries on one APFS volume.
#
#   scripts/macos-staged-tests.sh <volume tmp dir> <sensitive|insensitive>
#
# Each line of scripts/macos-staged-tests.txt names a test binary and the
# exact number of tests it must run:
#
# - a libtest binary (an integration test target, or `lib` for the crate's
#   unit tests) must list exactly that many tests that are not `#[ignore]`d,
#   and every one must run and pass: no failed, filtered or missing test
#   passes this check, and a test that gains or loses a cfg gate changes the
#   count and fails it until the list is updated;
# - a `harness = false` binary (marked `cases`) cannot list its tests; it
#   must exit 0, print exactly that many `<case>: ok` lines and no FAILED.
#
# No test may print a skip marker (`SKIPPED (`, `SKIPPED name:`, `SKIP-LOUD`,
# `SKIP name:`, as the Linux job checks): a test that could not set up what
# it proves fails here instead of passing with less. TMPDIR points
# into the volume, so the tests' temporary trees are on it,
# CKPT_TEST_APFS_CASE tells the name-semantics test which case rule to
# expect, CKPT_TEST_HDIUTIL lets the CLI suite attach a disk image, and
# CKPT_TEST_WRITE_HOME lets it use a scratch directory in $HOME.
set -euo pipefail

tmp=${1:?usage: macos-staged-tests.sh <volume tmp dir> <sensitive|insensitive>}
case_rule=${2:?usage: macos-staged-tests.sh <volume tmp dir> <sensitive|insensitive>}
list="$(dirname "$0")/macos-staged-tests.txt"
export TMPDIR="$tmp" CKPT_TEST_APFS_CASE="$case_rule" CKPT_TEST_HDIUTIL=1 CKPT_TEST_WRITE_HOME=1

status=0
while read -r package target count kind; do
    case "$package" in '' | '#'*) continue ;; esac
    if [ "$target" = lib ]; then select=(--lib); else select=(--test "$target"); fi
    where="$package/$target on the $case_rule volume"
    out=$(mktemp)
    if [ "${kind:-}" = cases ]; then
        if ! cargo test --locked -p "$package" "${select[@]}" >"$out" 2>&1; then
            tail -n 80 "$out"
            echo "::error::$where failed"
            status=1
            continue
        fi
        passed=$(grep -c ': ok$' "$out" || true)
        if [ "$passed" != "$count" ] || grep -q 'FAILED' "$out"; then
            tail -n 80 "$out"
            echo "::error::$where: $passed cases ok, exactly $count wanted"
            status=1
            continue
        fi
    else
        if ! cargo test --locked -q -p "$package" "${select[@]}" -- --list --format terse >"$out" 2>&1; then
            tail -n 80 "$out"
            echo "::error::$where could not list tests"
            status=1
            continue
        fi
        all=$(grep -c ': test$' "$out" || true)
        if ! cargo test --locked -q -p "$package" "${select[@]}" -- --list --ignored --format terse >"$out" 2>&1; then
            tail -n 80 "$out"
            echo "::error::$where could not list ignored tests"
            status=1
            continue
        fi
        ignored=$(grep -c ': test$' "$out" || true)
        listed=$((all - ignored))
        if [ "$listed" != "$count" ]; then
            echo "::error::$where lists $listed tests (not counting $ignored ignored), exactly $count wanted"
            status=1
            continue
        fi
        if ! cargo test --locked -p "$package" "${select[@]}" -- --test-threads=4 --nocapture >"$out" 2>&1; then
            tail -n 80 "$out"
            echo "::error::$where failed"
            status=1
            continue
        fi
        summary=$(grep -E '^test result:' "$out" | tail -n 1)
        passed=$(sed -E 's/.* ([0-9]+) passed.*/\1/' <<<"$summary")
        if [ "$passed" != "$listed" ] || ! grep -qE " 0 failed; $ignored ignored; 0 measured; 0 filtered out" <<<"$summary"; then
            echo "::error::$where: listed $listed, $summary"
            status=1
            continue
        fi
    fi
    if grep -E 'SKIPPED \(|SKIPPED [a-z0-9_]+:|SKIP-LOUD|SKIP [a-z0-9_]+:' "$out"; then
        echo "::error::$where skipped a test"
        status=1
        continue
    fi
    echo "ok $where: $passed tests"
done <"$list"
exit $status

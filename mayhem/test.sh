#!/usr/bin/env bash
#
# mayhem/test.sh — run the codec known-answer test that mayhem/build.sh built
# (build/test/codec_test, from mayhem/tests/codec_test.cc). Upstream ships no test suite; this
# asserts exact decoded fields and encoded bytes for the HTTP, TinyPB and FTP codecs and the FTP
# command handler, so a no-op build fails it.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"
cd "$SRC"
# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

runner="$SRC/build/test/codec_test"
if [ ! -x "$runner" ]; then
  echo "test.sh: $runner missing — mayhem/build.sh did not build it" >&2
  emit_ctrf "tinyrpc-codec-test" 0 1 0
  exit 1
fi

out="$("$runner" 2>&1)"; rc=$?
printf '%s\n' "$out"
passed=$(printf '%s\n' "$out" | grep -c '^ok ')
failed=$(printf '%s\n' "$out" | grep -c '^FAIL ')
result=$(printf '%s\n' "$out" | sed -n 's/^RESULT passed=\([0-9]*\) failed=\([0-9]*\)$/\1 \2/p')
# A run that did not reach its RESULT line, disagrees with it, or exited non-zero counts as a failure.
if [ -z "$result" ] || [ "$result" != "$passed $failed" ] || [ "$rc" -ne 0 ]; then
  [ "$failed" -gt 0 ] || failed=1
fi
emit_ctrf "tinyrpc-codec-test" "$passed" "$failed" 0

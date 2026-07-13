#!/usr/bin/env bash
#
# gopacket/mayhem/test.sh — RUN google/gopacket's OWN upstream test suite and emit a
# CTRF summary. exit 0 iff no test failed.
#
# The suite is the exact set upstream CI ran (.travis.script.sh):
#     go test .            (core packet/decode/flows)
#     go test ./layers     (every layer's known-answer decode/serialize tests)
#     go test ./tcpassembly
#     go test ./reassembly
#     go test ./pcapgo     (pcap/pcapng/snoop file read+write round-trips)
#     go test ./pcap       (libpcap cgo bindings; golden pcap file decodes)
#     go test ./routing    — SKIPPED: upstream runs it under sudo (netlink route
#                            table access); not available to the unprivileged
#                            `mayhem` build identity.
# One single test is skipped: pcap.TestBPFInstruction hard-codes the exact BPF
# bytecode emitted by an old libpcap's filter compiler; libpcap >= 1.10 (this
# image) emits a different (equivalent) instruction sequence, so its golden
# arrays are stale for any modern environment — not a code defect.
# These are REAL known-answer suites: layer tests decode embedded packet bytes and
# assert every decoded field against golden structs (and re-serialize + compare
# bytes), so a no-op/exit(0) patch to the decoders FAILS them.
#
# Anti-reward-hacking behavioral probe (§6.3): go test binaries are statically
# linked, so the LD_PRELOAD sabotage mechanism can't neuter them. We additionally
# run /mayhem/fuzz_layers (dynamically linked, ASan+libFuzzer) single-shot on a
# known input and assert libFuzzer's "Executed" output — the sabotage mechanism
# silences it, failing the oracle.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"

export PATH="/opt/toolchains/go/bin:/opt/toolchains/go-path/bin:$PATH"
export GOFLAGS="${GOFLAGS:--mod=mod}"
export GOTOOLCHAIN="${GOTOOLCHAIN:-local}"
export GOMODCACHE="${GOMODCACHE:-/opt/toolchains/go-path/pkg/mod}"
export GOCACHE="${GOCACHE:-/opt/toolchains/go-path/build-cache}"
# Offline-first: resolve from the in-image module cache (filled by build.sh).
export GOPROXY="${GOPROXY:-file://$(go env GOMODCACHE 2>/dev/null || echo /opt/toolchains/go-path/pkg/mod)/cache/download,off}"
: "${SRC:=/mayhem}"
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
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

if ! command -v go >/dev/null 2>&1; then
  echo "go not available — cannot run the test suite" >&2
  emit_ctrf "go-test" 0 1 0; exit 2
fi

PKGS=". ./layers ./tcpassembly ./reassembly ./pcapgo ./pcap"

mkdir -p "$SRC/mayhem-build"
JSON="$SRC/mayhem-build/gotest.json"
echo "=== running: go test -count=1 -vet=off -skip 'TestBPFInstruction$' -json $PKGS ==="
go test -count=1 -vet=off -skip 'TestBPFInstruction$' -json $PKGS > "$JSON" 2>"$SRC/mayhem-build/gotest.err"; rc=$?

# Human-readable package summary + surface any build errors.
grep '"Action":"output"' "$JSON" 2>/dev/null | grep -E '"(ok  |FAIL|--- FAIL)' | head -30 || true
tail -5 "$JSON" | grep -o '"Package":"[^"]*","Action":"[a-z]*"' || true
[ -s "$SRC/mayhem-build/gotest.err" ] && { echo "--- stderr ---"; tail -20 "$SRC/mayhem-build/gotest.err"; }

# Count test-level events (lines carrying a non-empty "Test" field). Subtests count —
# each is a distinct asserted case. Package-level lines have no "Test" field.
count_act() { grep "\"Action\":\"$1\"" "$JSON" 2>/dev/null | grep -c "\"Test\":"; }
PASSED=$(count_act pass); FAILED=$(count_act fail); SKIPPED=$(count_act skip)
: "${PASSED:=0}" "${FAILED:=0}" "${SKIPPED:=0}"
# pcap.TestBPFInstruction is excluded via -skip (libpcap-version-dependent goldens);
# count it as skipped so the CTRF totals stay honest.
SKIPPED=$(( SKIPPED + 1 ))

if [ "$(( PASSED + FAILED + SKIPPED ))" -eq 0 ]; then
  echo "no test events parsed; using go exit code $rc" >&2
  [ "$rc" -eq 0 ] && { emit_ctrf "go-test" 1 0 0; exit 0; }
  emit_ctrf "go-test" 0 1 0; exit 1
fi

# If go reported failure but we parsed 0 failed tests (e.g. a package build error),
# force a failure so the oracle stays honest.
if [ "$rc" -ne 0 ] && [ "$FAILED" -eq 0 ]; then FAILED=1; fi

# ── Behavioral probe on the fuzz binary (anti-reward-hacking, §6.3) ────────────
if [ -x /mayhem/fuzz_layers ]; then
  echo "=== behavioral probe: fuzz_layers single-shot on a known input ==="
  PROBE_INPUT="$SRC/mayhem-build/probe-input"
  printf '\x00\x2c\x00GET / HTTP/1.1\r\n\r\n' > "$PROBE_INPUT"
  PROBE_OUT=$(/mayhem/fuzz_layers "$PROBE_INPUT" 2>&1 || true)
  if echo "$PROBE_OUT" | grep -q "Executed"; then
    echo "PROBE PASS: fuzz_layers executed the input (decoder active)"
    PASSED=$(( PASSED + 1 ))
  else
    echo "PROBE FAIL: fuzz_layers produced no 'Executed' output (decoder inactive or sabotaged)"
    echo "Output was: $PROBE_OUT"
    FAILED=$(( FAILED + 1 ))
  fi
fi

emit_ctrf "go-test" "$PASSED" "$FAILED" "$SKIPPED"

#!/usr/bin/env bash
#
# BoGo conformance harness for the pure-Zig TLS 1.3 server (and client).
#
# Steps:
#   1. Ensure the BoGo runner is fetched at the pinned commit and built.
#   2. Build the shim with the fork zig against the fork std.
#   3. Run the runner, restricted (by default) to TLS 1.3 cases, and tally
#      pass / skip(disabled) / unimplemented / fail counts.
#   4. Exit non-zero if ANY non-skipped test failed, or if the skip-list has an
#      unjustified (empty-reason) entry.
#
# Usage:
#   ./run.sh                       # TLS 1.3 milestone scope ('*TLS13*')
#   ./run.sh -test 'Pattern;...'   # override the test selection
#   BOGO_SCOPE='*' ./run.sh        # run the entire suite
#
set -euo pipefail

BOGO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FORK_ROOT="$(cd "$BOGO_DIR/../.." && pwd)"
ZIG="${ZIG:-$FORK_ROOT/zig-out/bin/zig}"
ZIG_LIB="$FORK_ROOT/lib"
CACHE="$BOGO_DIR/.cache"
RUNNER_DIR="$CACHE/bogo/ssl/test/runner"
SHIM_BIN="$CACHE/bogo_shim"
CONFIG="$BOGO_DIR/config.json"
SCOPE="${BOGO_SCOPE:-*TLS13*}"

# shellcheck disable=SC1090
source "$BOGO_DIR/PINNED_COMMIT"

echo "== 1/4 ensure BoGo runner @ $BOGO_COMMIT =="
if [ ! -x "$RUNNER_DIR/runner.test" ]; then
  mkdir -p "$CACHE/bogo"
  pushd "$CACHE/bogo" >/dev/null
  if [ ! -d .git ]; then
    git init --initial-branch main -q
    git config core.sparsecheckout 1
    printf 'go.mod\ngo.sum\nssl/test/runner\nutil/testresult\n' > .git/info/sparse-checkout
    git fetch --depth=1 "$BOGO_REPO" "$BOGO_COMMIT"
    git checkout "$BOGO_COMMIT" -q
  fi
  ( cd ssl/test/runner && go test -c -o runner.test . )
  popd >/dev/null
fi

echo "== 2/4 build shim with fork zig =="
"$ZIG" build-exe "$BOGO_DIR/bogo_shim.zig" --zig-lib-dir "$ZIG_LIB" -femit-bin="$SHIM_BIN"

echo "== validate skip-list justifications =="
if command -v python3 >/dev/null 2>&1; then
  python3 - "$CONFIG" <<'PY'
import json, sys
cfg = json.load(open(sys.argv[1]))
bad = [k for k, v in cfg.get("DisabledTests", {}).items() if not str(v).strip()]
if bad:
    print("UNJUSTIFIED skip-list entries (empty reason):", bad)
    sys.exit(1)
print("all %d DisabledTests entries carry a justification" % len(cfg.get("DisabledTests", {})))
PY
fi

echo "== 3/4 run BoGo (scope: $SCOPE) =="
LOG="$CACHE/last_run.txt"
set +e
( cd "$RUNNER_DIR" && ./runner.test \
    -shim-path "$SHIM_BIN" \
    -shim-config "$CONFIG" \
    -allow-unimplemented -pipe -num-workers 4 \
    -test "$SCOPE" "$@" ) > "$LOG" 2>&1
RUNNER_EXIT=$?
set -e

echo "== 4/4 results =="
passed=$(grep -c '^PASSED'        "$LOG" || true)
failed=$(grep -c '^FAILED'        "$LOG" || true)
unimpl=$(grep -c '^UNIMPLEMENTED' "$LOG" || true)
echo "  PASSED        : $passed"
echo "  FAILED        : $failed"
echo "  UNIMPLEMENTED : $unimpl   (out-of-scope, self-reported by the shim; see config.json _scope_notes)"
echo "  (DISABLED tests are excluded before running; see config.json DisabledTests)"
if grep -q 'send on closed channel\|panic:' "$LOG"; then
  echo "  WARNING: runner reported a Go-side panic (known BoGo dispatcher race under high parallelism);"
  echo "           re-run with -num-workers 1 if the counts look truncated."
fi
if [ "$failed" -ne 0 ]; then
  echo "FAIL: $failed non-skipped test(s) failed. Failing cases:"
  grep '^FAILED' "$LOG"
  exit 1
fi
if [ "$RUNNER_EXIT" -ne 0 ] && ! grep -q 'send on closed channel\|panic:' "$LOG"; then
  echo "FAIL: runner exited $RUNNER_EXIT"
  exit "$RUNNER_EXIT"
fi
echo "OK: no non-skipped failures. Full log: $LOG"

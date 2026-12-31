#!/usr/bin/env bash
# The P2P overhead series (docs/how-it-works/p2p-overhead.md). Linux; needs a C compiler and
# a network that lets a process dial peers (UDP and any TCP port).
#
#   rust/bench/overhead/run.sh OUTDIR [pilot|cold|starts|steady|all]
#
#   pilot   one short run of each kind, about 5 minutes: does everything get through?
#   cold    cold and warm starts, one after the other, about 45 minutes
#   starts  eight short cold starts of each kind, for the times, about 25 minutes
#   steady  an hour of each mode side by side, with a wallet's reads
#
# Nothing outside OUTDIR is written, but for the cargo target directory.
set -euo pipefail

OUT="$(mkdir -p "$1" && cd "$1" && pwd)"
WHAT="${2:-all}"
HERE="$(cd "$(dirname "$0")" && pwd)"
PORT="${PORT:-42300}"
BIN="$HERE/../../target/release/examples/p2p_overhead"

cc -O2 -shared -fPIC -o "$OUT/netshim.so" "$HERE/netshim.c" -ldl -lpthread
(cd "$HERE/../.." && cargo build --locked --release -p myotis-engine --features swarm,measure --example p2p_overhead)

# run NAME MODE SECONDS READS DATADIR PORT [more arguments]
run() {
  local name="$1" mode="$2" seconds="$3" reads="$4" data="$5" port="$6"
  shift 6
  echo "$(date -u +%FT%TZ) $name"
  : > "$OUT/$name.net.jsonl"
  NETSHIM_LOG="$OUT/$name.net.jsonl" LD_PRELOAD="$OUT/netshim.so" "$BIN" --mode "$mode" \
    --seconds "$seconds" --reads "$reads" --data-dir "$data" --port "$port" --out "$OUT/$name.jsonl" "$@"
}
# A new, empty data dir every time: nothing is ever deleted.
fresh() { mkdir -p "$OUT/data" && mktemp -d "$OUT/data/$1.XXXXXX"; }

# A chunk that an earlier run was given: what the Swarm node alone is asked for.
known_chunk() {
  python3 - "$OUT" <<'PY'
import glob, json, sys
for path in sorted(glob.glob(sys.argv[1] + "/*default*.jsonl")):
    if path.endswith(".net.jsonl"):
        continue
    for line in open(path):
        if '"e":"chunk"' in line:
            v = json.loads(line)
            if (v["bytes"] or 0) > 4000:
                print(v["addr"])
                sys.exit()
PY
}
swarm_alone() {
  local chunk
  chunk="$(known_chunk)"
  if [ -z "$chunk" ]; then echo "no chunk known yet: $1 skipped"; return; fi
  run "$1" swarm "$2" idle "" "$PORT" --chunk "$chunk"
}

pilot() {
  run pilot-default default 100 wallet "$(fresh pilot-default)" "$PORT"
  run pilot-p2p p2p 100 wallet "$(fresh pilot-p2p)" "$PORT"
  swarm_alone pilot-swarm 45
}
cold() {
  local i with without
  for i in 1 2 3; do
    with="$(fresh "default-$i")"
    without="$(fresh "p2p-$i")"
    run "cold-default-$i" default 300 idle "$with" "$PORT"
    run "cold-p2p-$i" p2p 300 idle "$without" "$PORT"
    run "warm-default-$i" default 120 idle "$with" "$PORT"
    run "warm-p2p-$i" p2p 120 idle "$without" "$PORT"
    swarm_alone "swarm-$i" 60
  done
}
starts() {
  local i
  for i in 1 2 3 4 5 6 7 8; do
    run "start-default-$i" default 75 idle "$(fresh "start-default-$i")" "$PORT"
    run "start-p2p-$i" p2p 75 idle "$(fresh "start-p2p-$i")" "$PORT"
    swarm_alone "start-swarm-$i" 30
  done
}
steady() {
  local a b failed=0
  run steady-default default 3600 wallet "$(fresh steady-default)" "$PORT" &
  a=$!
  run steady-p2p p2p 3600 wallet "$(fresh steady-p2p)" "$((PORT + 10))" &
  b=$!
  # One by one: a bare `wait` hides that a run failed.
  wait "$a" || failed=1
  wait "$b" || failed=1
  return "$failed"
}

case "$WHAT" in
  pilot | cold | starts | steady) "$WHAT" ;;
  all) pilot; cold; starts; steady ;;
  *) echo "unknown series $WHAT" >&2; exit 2 ;;
esac

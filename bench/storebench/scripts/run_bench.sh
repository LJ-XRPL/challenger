#!/usr/bin/env bash
# Runs the whole benchmark, one engine at a time, never two at once.
#
#   scripts/run_bench.sh <dataset-dir> <run-dir>
#
# Every step is one `storebench` process that writes one JSON file into
# <run-dir>/<engine>/; a step whose JSON already exists is skipped, so an
# interrupted run can be resumed with the same command. Nothing is deleted
# outside <run-dir>.
#
# Order: phase A = every engine in its main configuration (W1..W7), phase B =
# the secondary configurations (baselines with rippled's default tree cache,
# flat with single-threaded hashing). Phase B starts from a copy of each
# database taken right after W1.
#
# Environment (all optional):
#   ENGINES="flat nudb rocksdb"   order matters: flat first, its measured RAM
#                                 (tree_ram_bytes + index_ram_bytes) becomes
#                                 the baselines' tree-node cache budget
#   LEDGERS=1000 READS=1000000
#   CACHE_MB=<n>                  override the baselines' cache budget
#   DEFAULT_CACHE_ITEMS=4194304   rippled TreeCacheSize at node_size "large"
#   MAX_SECS=0                    time cap per read pass (0 = none)
#   MEMCAP=4G                     W7 cgroup memory cap ("" = skip W7)
#   SECOND_CONFIG=1               run phase B
#   SECOND_READS=$READS           reads per W3 step in phase B
#   NO_VERIFY=1                   prefix smoke test: skip account_hash checks
#   ROCKS_PROFILE=default|classic
#   DBROOT=<dir>                  where databases live (default <run-dir>/db)
#   DEADLINE=<unix time>          do not START any step after this time
set -uo pipefail

DATA="${1:?dataset dir}"
RUN="${2:?run dir}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${BIN:-$HERE/target/release/storebench}"
ENGINES="${ENGINES:-flat nudb rocksdb}"
LEDGERS="${LEDGERS:-1000}"
READS="${READS:-1000000}"
SECOND_READS="${SECOND_READS:-$READS}"
MAX_SECS="${MAX_SECS:-0}"
DEFAULT_CACHE_ITEMS="${DEFAULT_CACHE_ITEMS:-4194304}"
MEMCAP="${MEMCAP-4G}"
SECOND_CONFIG="${SECOND_CONFIG:-1}"
ROCKS_PROFILE="${ROCKS_PROFILE:-default}"
DBROOT="${DBROOT:-$RUN/db}"
DEADLINE="${DEADLINE:-}"
VERIFY=()
[ -n "${NO_VERIFY:-}" ] && VERIFY=(--no-verify)

mkdir -p "$RUN" "$DBROOT"
RUN="$(cd "$RUN" && pwd)"
DBROOT="$(cd "$DBROOT" && pwd)"
WORK="$RUN/work"
LOG="$RUN/run.log"
PREFIX=()

say() { echo "[$(date -u +%H:%M:%S)] $*" | tee -a "$LOG"; }

# step <json-out> <storebench args...>
# returns 0 ok/skipped-existing, 2 verification failure, 3 not started (deadline), else failure
step() {
  local out="$1"; shift
  local name; name="$(basename "$(dirname "$out")")/$(basename "$out")"
  if [ -s "$out" ]; then say "skip  $name (exists)"; return 0; fi
  if [ -n "$DEADLINE" ] && [ "$(date +%s)" -gt "$DEADLINE" ]; then
    say "NOT RUN (time budget exhausted): $name"; echo "$*" > "$out.NOT-RUN"; return 3
  fi
  mkdir -p "$(dirname "$out")"
  say "start $name: load1=$(cut -d' ' -f1 /proc/loadavg) storebench $*"
  echo "${PREFIX[*]} $BIN $* --out $out" >> "$RUN/commands.txt"
  local t0=$SECONDS rc=0
  "${PREFIX[@]}" "$BIN" "$@" --out "$out.tmp" > /dev/null 2> "$out.stderr" || rc=$?
  if [ -s "$out.tmp" ]; then mv "$out.tmp" "$out"; fi
  if [ "$rc" -eq 2 ]; then
    say "VERIFICATION FAILED ($((SECONDS - t0))s): $name"; echo "$*" > "$out.VERIFY-FAILED"
  elif [ "$rc" -ne 0 ]; then
    say "FAILED rc=$rc ($((SECONDS - t0))s): $(tail -1 "$out.stderr")"; cp "$out.stderr" "$out.FAILED"
  else
    say "done  ($((SECONDS - t0))s)"; rm -f "$out.stderr"
  fi
  return "$rc"
}

jget() { python3 -c 'import json,sys; v=json.load(open(sys.argv[1]));
for k in sys.argv[2].split("."): v=v[k]
print(v)' "$1" "$2" 2>/dev/null; }

say "storebench run: data=$DATA run=$RUN engines=[$ENGINES] ledgers=$LEDGERS reads=$READS max_secs=$MAX_SECS deadline=${DEADLINE:-none}"
"$BIN" env --db "$DBROOT" --out "$RUN/environment.json" > /dev/null 2>&1
{ echo "git: $(git -C "$HERE" rev-parse HEAD 2>/dev/null) ($(git -C "$HERE" status --porcelain 2>/dev/null | wc -l) uncommitted paths)"
  echo "uname: $(uname -a)"; lscpu | grep -E 'Model name|^CPU\(s\)|Thread|L3'; free -b | head -2
  lsblk -d -o NAME,SIZE,ROTA,MODEL; df -T "$DBROOT" | tail -1; rustc --version; g++ --version | head -1
  cat "$HERE/vendor/SHA256SUMS" 2>/dev/null; } > "$RUN/machine.txt" 2>&1

step "$WORK/prep.json" prep --data "$DATA" --work "$WORK" --ledgers "$LEDGERS" --reads "$READS" || exit 1

# W3..W6 on an already replayed database.
#   $1 engine  $2 config label  $3 reads  $4.. engine options
after_replay() {
  local e="$1" c="$2" n="$3"; shift 3
  local d="$RUN/$e" db="$DBROOT/$e/db"
  step "$d/restart-cold-$c.json" restart --engine "$e" --db "$db" --work "$WORK" --data "$DATA" --drop-caches "${VERIFY[@]}" "$@"
  step "$d/restart-warm-$c.json" restart --engine "$e" --db "$db" --work "$WORK" --data "$DATA" "${VERIFY[@]}" "$@"
  for dist in uniform hot; do
    for t in 8 1; do
      step "$d/read-$dist-${t}t-$c.json" read --engine "$e" --db "$db" --keys "$WORK/keys-$dist.bin" \
        --count "$n" --threads "$t" --passes 4 --drop-caches --max-secs "$MAX_SECS" --label "$dist" "$@"
    done
  done
  step "$d/succ-$c.json" succ --engine "$e" --db "$db" --work "$WORK" --passes 4 "$@"
  step "$d/peer-$c.json" peer --engine "$e" --db "$db" --work "$WORK" --back 100 "$@"
  step "$d/digests-$c.json" digests --engine "$e" --db "$db" --work "$WORK" "$@"
}

# W7: cold uniform reads under a cgroup memory cap.
capped() {
  local e="$1" c="$2"; shift 2
  [ -z "$MEMCAP" ] && return 0
  if ! systemd-run --user --scope -q -p MemoryMax="$MEMCAP" -p MemorySwapMax=0 true 2>/dev/null; then
    say "W7 skipped: systemd-run --user --scope -p MemoryMax=$MEMCAP does not work here"
    echo "systemd-run --user --scope -p MemoryMax did not work" > "$RUN/W7-UNAVAILABLE"
    return 0
  fi
  PREFIX=(systemd-run --user --scope -q -p MemoryMax="$MEMCAP" -p MemorySwapMax=0)
  step "$RUN/$e/read-uniform-8t-memcap-$c.json" read --engine "$e" --db "$DBROOT/$e/db" --keys "$WORK/keys-uniform.bin" \
    --count "$READS" --threads 8 --passes 4 --drop-caches --max-secs "$MAX_SECS" --label "uniform-memcap-$MEMCAP" "$@"
  PREFIX=()
}

snapshot() { # engine: copy the freshly loaded database for phase B
  local e="$1" db="$DBROOT/$1/db"
  [ "$SECOND_CONFIG" = 1 ] || return 0
  [ -d "$db.loaded" ] && return 0
  say "snapshot $e database after W1 (for phase B)"
  cp -a "$db" "$db.loaded"
}

restore() { # engine: put the post-W1 copy back in place (once)
  local e="$1" db="$DBROOT/$1/db"
  [ -d "$db.loaded" ] || return 1
  mv "$db" "$db.after-main.$$" && mv "$db.loaded" "$db"
}

# ------------------------------------------------------------------ phase A
for e in $ENGINES; do
  d="$RUN/$e"; db="$DBROOT/$e/db"
  say "===== phase A: $e ====="
  if [ "$e" = flat ]; then
    OPTS=()
  else
    # Baselines: the cache budget is the flat engine's measured RAM.
    if [ -z "${CACHE_MB:-}" ]; then
      ram="$(jget "$RUN/flat/replay-main.json" engine_index_ram_bytes)"
      if [ -n "$ram" ] && [ "$ram" != None ]; then
        CACHE_MB=$(( (ram + 1048575) / 1048576 ))
        say "baseline cache budget = flat tree_ram_bytes + index_ram_bytes = $ram bytes = $CACHE_MB MiB"
      else
        say "no flat result and no CACHE_MB given: cannot size the baseline cache"; exit 1
      fi
    fi
    echo "$CACHE_MB" > "$RUN/cache_mb.txt"
    OPTS=(--cache-mb "$CACHE_MB" --rocks-profile "$ROCKS_PROFILE")
  fi
  if [ ! -s "$d/load.json" ]; then
    step "$d/load.json" load --engine "$e" --db "$db" --data "$DATA" --force "${VERIFY[@]}" "${OPTS[@]}" || { say "$e load did not succeed; skipping $e"; continue; }
    snapshot "$e"
  fi
  step "$d/replay-main.json" replay --engine "$e" --db "$db" --data "$DATA" --ledgers "$LEDGERS" "${VERIFY[@]}" "${OPTS[@]}" || { say "$e replay did not succeed; skipping the rest of $e"; continue; }
  after_replay "$e" main "$READS" "${OPTS[@]}"
  capped "$e" main "${OPTS[@]}"
done

# ------------------------------------------------------------------ phase B
if [ "$SECOND_CONFIG" = 1 ]; then
  for e in $ENGINES; do
    d="$RUN/$e"; db="$DBROOT/$e/db"
    [ -s "$d/load.json" ] || continue
    if [ "$e" = flat ]; then
      # Sensitivity: the flat engine hashes dirty nodes on the rayon pool,
      # rippled's flushDirty (and the baselines here) on one thread.
      say "===== phase B: flat replay with RAYON_NUM_THREADS=1 ====="
      if [ ! -s "$d/replay-1thread.json" ]; then restore flat || continue; fi
      PREFIX=(env RAYON_NUM_THREADS=1)
      step "$d/replay-1thread.json" replay --engine flat --db "$db" --data "$DATA" --ledgers "$LEDGERS" "${VERIFY[@]}"
      PREFIX=()
    else
      say "===== phase B: $e with rippled's default tree cache ($DEFAULT_CACHE_ITEMS nodes) ====="
      OPTS=(--cache-items "$DEFAULT_CACHE_ITEMS" --rocks-profile "$ROCKS_PROFILE")
      if [ ! -s "$d/replay-default.json" ]; then restore "$e" || continue; fi
      step "$d/replay-default.json" replay --engine "$e" --db "$db" --data "$DATA" --ledgers "$LEDGERS" "${VERIFY[@]}" "${OPTS[@]}" || continue
      after_replay "$e" default "$SECOND_READS" "${OPTS[@]}"
    fi
  done
fi

say "all steps finished"
python3 "$HERE/scripts/report.py" "$RUN" > "$RUN/tables.md" 2>> "$LOG" && say "wrote $RUN/results.json and $RUN/tables.md"
touch "$RUN/DONE"

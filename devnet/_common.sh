# devnet/_common.sh — shared by the cl-deposits devnet scripts.
# DEVNET (or CLD_CHAIN) selects the network:
#   signet (default)  the signet devnet at /mnt/lisp/signet (bitcoind + miner wallet + Lightning):
#                     the soak, at real block pacing.
#   regtest           a private bitcoind under CLD_ROOT with no Lightning, where `mine` is instant:
#                     the persistent red-team network (devnet/regtest-net.sh, CLD_ROOT
#                     /mnt/lisp/regtest-devnet, REGTEST_CL cl nodes + REGTEST_REFS reference
#                     nodes) and CI's smoke (devnet/regtest.sh: /tmp, 4 cl nodes, no references).
set -u
CLD_CHAIN="${CLD_CHAIN:-${DEVNET:-signet}}"
SIGNET_ROOT="${SIGNET_ROOT:-/mnt/lisp/signet}"
# The source tree the nodes run: by default the checkout this script is in, never a fixed path
# (a stale ~/cl-deposits once ran in place of the worktree under test).
CLD_SRC="${CLD_SRC:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)}"
# ASDF registry for every cl process the devnet starts: the source tree, then Quicklisp's
# software, then whatever the user's config inherits.  The inherited config here is
# (:tree ~/), so any other project's same-named system under ~ competed with Quicklisp's
# copy: a stripped /home/claude/ironclad-zero (another project's, 2026-10-20 21:03) won,
# every fresh cl process failed to compile cl-consensus, and the soak's cl bots read every
# balance as 0.  Quicklisp's tree first settles it; the vendored deps/ still come first.
CLD_QL_SOFTWARE="${CLD_QL_SOFTWARE:-$HOME/quicklisp/dists/quicklisp/software}"
# DEPS names a checkout's populated deps/ when this one's are empty (a worktree), as inspect/run-onevault.sh.
cld_registry() { echo "(:source-registry (:tree \"${1:-$CLD_SRC}\")$([ -n "${DEPS:-}" ] && echo " (:tree \"$DEPS\")")$([ -d "$CLD_QL_SOFTWARE" ] && echo " (:tree \"$CLD_QL_SOFTWARE\")") :inherit-configuration)"; }
compile_cl() {   # compile_cl SRC — build a tree as its nodes load it; a build from before bin/load.lisp silences its warnings
  local how=(--load bin/load.lisp)
  [ -f "$1/bin/load.lisp" ] || how=(--eval '(require :asdf)' --eval '(handler-bind ((warning (function muffle-warning))) (asdf:load-system "cl-deposits"))')
  ( cd "$1" && CL_SOURCE_REGISTRY="$(cld_registry "$1")" "${CLD_SBCL:-/usr/bin/sbcl}" --noinform --dynamic-space-size 8192 --non-interactive "${how[@]}" >/dev/null )
}
MINER_WALLET="${MINER_WALLET:-miner}"
case "$CLD_CHAIN" in
  signet)
    RELAY_PORT="${RELAY_PORT:-7777}"
    CLD_NODES=("cld1:10041" "cld2:10042" "cld3:10043" "cld4:10044" "cld5:10045" "cld6:10046"   # name:control-port
               "cld7:10047" "cld8:10048" "cld9:10049" "cld10:10050"     # fresh keys for the red team (2026-10-02);
               "cld11:10055" "cld12:10056" "cld13:10057" "cld14:10058"   # 10101+ are the regtest network's
               "cld15:10059" "cld16:10060" "cld17:10061" "cld18:10062")
    CLD_ROOT="${CLD_ROOT:-$SIGNET_ROOT/deposits}"        # data dirs live OUTSIDE the repo
    # Red-team actors minted on signet for the adversarial soak (redteam/_lib.sh mint_cl): cld19.., ports 10063..10099.
    _nm=$(cat "$CLD_ROOT/minted-cl" 2>/dev/null || echo 0); [ "$_nm" -gt 37 ] && _nm=37
    for _i in $(seq 1 "$_nm"); do CLD_NODES+=("cld$((18 + _i)):$((10062 + _i))"); done
    BITCOIN_DATADIR="$SIGNET_ROOT/bitcoin"
    BITCOIN_CLI="${BITCOIN_CLI:-$SIGNET_ROOT/bin/bitcoin-cli}"
    BCLI="$BITCOIN_CLI -signet -datadir=$BITCOIN_DATADIR"
    mine_once() { "$SIGNET_ROOT/mine.sh" "${1:-1}" >/dev/null; }
    ;;
  regtest)
    CLD_ROOT="${CLD_ROOT:-/mnt/lisp/regtest-devnet}"
    RELAY_PORT="${RELAY_PORT:-7787}"                       # distinct ports: the signet devnet is up alongside
    # REGTEST_CL nodes from `up`, plus any the red-team harness minted since (redteam/_lib.sh mint_cl).
    _ncl=$(( ${REGTEST_CL:-24} + $(cat "$CLD_ROOT/minted-cl" 2>/dev/null || echo 0) ))
    CLD_NODES=(); for i in $(seq 1 "$_ncl"); do CLD_NODES+=("cld$i:$((${REGTEST_PORT_BASE:-10100}+i))"); done
    BITCOIN_DATADIR="$CLD_ROOT/bitcoin"
    _bin() { command -v "$1" 2>/dev/null || { [ -x "$SIGNET_ROOT/bin/$1" ] && echo "$SIGNET_ROOT/bin/$1"; } || echo "$1"; }
    BITCOIN_CLI="${BITCOIN_CLI:-$(_bin bitcoin-cli)}"
    BITCOIND="${BITCOIND:-$(_bin bitcoind)}"
    BITCOIN_RPC_PORT="${BITCOIN_RPC_PORT:-18543}"
    BCLI="$BITCOIN_CLI -regtest -datadir=$BITCOIN_DATADIR -rpcport=$BITCOIN_RPC_PORT"
    # Past height 4950 (33 halvings of 150 blocks) a regtest coinbase is worth only its fees, and one
    # paid to the wallet makes every block a wallet transaction: 80,190 of the miner's 81,542 UTXOs
    # were worth nothing by 2026-12-16.  From there on blocks pay an OP_RETURN, which no wallet
    # writes and no UTXO set keeps.
    mine_once() {
      if [ "$($BCLI getblockcount 2>/dev/null || echo 0)" -lt 4950 ]; then $BCLI -rpcwallet="$MINER_WALLET" -generate "${1:-1}" >/dev/null
      else $BCLI generatetodescriptor "${1:-1}" 'raw(6a)#4mhr9ur5' >/dev/null; fi
    }
    ;;
  *) echo "CLD_CHAIN must be signet or regtest" >&2; exit 2;;
esac
RELAY_URL="ws://127.0.0.1:$RELAY_PORT"
RELAY_STORE="$CLD_ROOT/relay.jsonl"
RELAY_IMPL="${RELAY_IMPL:-beacon}"                       # beacon (pure CL, ~/beacon) | py (devnet/relay.py, kept one cycle)
BEACON_DIR="$CLD_ROOT/beacon-data/"
RELAY_FAULTS="$RELAY_STORE.faults.json"                  # red-team fault rules, read by either relay
bcli() { $BCLI "$@"; }
wcli() { $BCLI -rpcwallet="$MINER_WALLET" "$@"; }
# mine N — N blocks, and the chain is CHECKED to have risen by N: the shortfall is mined again (up to
# 6 tries), and 1 is returned, loudly, if it still has not.  mine_once's miner can fail silently:
# signet, 2026-11-21 23:14, `Could not satisfy difficulty target` three times inside form_ledger's
# `mine 3`, so the funding never confirmed and begin-quorum FAILed on "0 of 3 cosignatures".
# Another miner's blocks count toward N (what a caller needs is the confirmations).
mine() {
  local want=${1:-1} h0 h i
  h0=$(bcli getblockcount 2>/dev/null)
  case "$h0" in ''|*[!0-9]*) mine_once "$want"; return;; esac   # cannot check: as before
  h=$h0
  for i in 1 2 3 4 5 6; do
    mine_once $(( want - (h - h0) ))
    h=$(bcli getblockcount 2>/dev/null); case "$h" in ''|*[!0-9]*) h=$h0;; esac
    [ $(( h - h0 )) -ge "$want" ] && return 0
    sleep 2
  done
  echo "mine: asked for $want block(s), the chain rose $(( h - h0 )) ($h0 -> $h)" >&2; return 1
}
# await_confs TXID N SECS — until the miner wallet's TXID has N confirmations (mining a block every
# 30 s meanwhile); 1 after SECS.
await_confs() {
  local txid=$1 n=${2:-1} secs=${3:-300} t0=$SECONDS c
  while :; do
    c=$(wcli gettransaction "$txid" 2>/dev/null | python3 -c "import json,sys
try: print(json.load(sys.stdin).get('confirmations', 0))
except Exception: print(0)")
    [ "${c:-0}" -ge "$n" ] 2>/dev/null && return 0
    [ $(( SECONDS - t0 )) -ge "$secs" ] && return 1
    [ $(( (SECONDS - t0) % 30 )) -lt 5 ] && mine 1 >/dev/null 2>&1; sleep 5
  done
}

CLD_LN_NODE="${CLD_LN_NODE:-clp3}"                       # cld1's Lightning node (a cl-payments daemon)
CLD_LN_CONTROL="127.0.0.1:$(( 9930 + ${CLD_LN_NODE#clp} + 100 ))"
ln_cli() { "$SIGNET_ROOT/bin/lightning-cli" --lightning-dir="$SIGNET_ROOT/$1" "${@:2}"; }   # CLN nodes only
cld_names() { for e in "${CLD_NODES[@]}"; do echo "${e%%:*}"; done; }
cld_port()  { for e in "${CLD_NODES[@]}"; do [ "${e%%:*}" = "$1" ] && echo "${e##*:}" && return; done; return 1; }
cld_dir()   { echo "$CLD_ROOT/$1"; }
# NULs are stripped: a node's (:log) carries every line since start, and one backtrace that printed a
# zero-filled read buffer (cld364, 2026-12-10T05:38:57Z) made every later `grep` of it answer "binary
# file matches" and print nothing (n9b: confiscation-answer "no challenge", rearm-late "no winner").
# The exit status stays the exchange's (check-rotation.sh: `out=$(cld_ctl ...) || continue`).
cld_ctl()   { local n=$1; shift; printf '%s\n' "$*" | timeout "${CLD_CTL_TIMEOUT:-60}" bash -c "exec 3<>/dev/tcp/127.0.0.1/$(cld_port "$n"); cat >&3; head -n1 <&3" | tr -d '\000'; return "${PIPESTATUS[1]}"; }   # the exit status is the exchange's, not tr's
cld_pid()   { cat "$(cld_dir "$1")/cld.pid" 2>/dev/null; }
cld_running(){ local p; p=$(cld_pid "$1") && [ -n "$p" ] && kill -0 "$p" 2>/dev/null; }
cld_pubkey(){ cld_ctl "$1" "(:info)" | sed -E 's/.*:PUBKEY "([0-9a-f]+)".*/\1/'; }
# field extraction from an s-expression reply: sx REPLY :KEY  -> value token (strings unquoted)
sx() { printf '%s' "$1" | grep -oiE "$2 (\"[^\"]*\"|[^ )]+)" | head -1 | sed -E "s/^$2 //; s/^\"//; s/\"$//"; }

bitcoind_running() { $BCLI getblockcount >/dev/null 2>&1; }
start_bitcoind() {   # regtest only: a private chain under CLD_ROOT with a funded miner wallet
  bitcoind_running && return 0
  mkdir -p "$BITCOIN_DATADIR"
  # -unsafesqlitesync: no fsync in the miner wallet.  Each wallet write is several, and with the nodes,
  # the relay and other builds syncing on the same spindle one took seconds.  The wallet writes a
  # block's transactions on bitcoind's one notification thread; getrawtransaction waits for that
  # thread (the txindex follows it), so the nodes' calls filled all 32 RPC threads and getblockcount
  # itself waited 37 s; blocks and nodes stood still for minutes (gate 1216-smoke1).  What it gives
  # up is the wallet's last seconds if the HOST dies, and these coins are worth nothing.
  $BITCOIND -regtest -datadir="$BITCOIN_DATADIR" -rpcport=$BITCOIN_RPC_PORT -port=$((BITCOIN_RPC_PORT+1)) \
    -listen=0 -txindex=1 -fallbackfee=0.0001 -rpcthreads=32 -rpcworkqueue=512 -unsafesqlitesync -daemonwait >"$CLD_ROOT/bitcoind.log" 2>&1 || { echo "bitcoind did not start; see $CLD_ROOT/bitcoind.log" >&2; return 1; }
  $BCLI -named createwallet wallet_name="$MINER_WALLET" load_on_startup=true >/dev/null 2>&1 || $BCLI loadwallet "$MINER_WALLET" >/dev/null
  [ "$(bcli getblockcount)" -ge 101 ] || mine 101
}
stop_bitcoind() {   # returns once bitcoind has exited: an RPC stop returns first, and an `up` that
  # followed at once found the datadir still locked and aborted (CHAOS.md lead, Nov 3)
  local pid; pid=$(cat "$BITCOIN_DATADIR/regtest/bitcoind.pid" 2>/dev/null) || pid=$(pgrep -f "[b]itcoind .*-datadir=$BITCOIN_DATADIR" | head -1)
  bitcoind_running && $BCLI stop >/dev/null 2>&1
  local i; for i in $(seq 1 120); do [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null || return 0; sleep 1; done
  echo "bitcoind ($pid) still running 120 s after stop" >&2; return 1
}

# ─── Reference nodes (deposits-rust) ─────────────────────────────────────────
# The second implementation in the quorum, as LND is to CLN on the Lightning
# devnet: name:admin-port.  Each has its own data dir (seed.hex, wallet, node.log)
# and talks to the same relay and bitcoind; its wallet syncs through the Esplora
# shim.  (ref1 is the hand-run node from the first interop session; left alone.)
if [ "$CLD_CHAIN" = regtest ]; then
  REF_NODES=(); for i in $(seq 2 $(( ${REGTEST_REFS:-6} + 1 ))); do REF_NODES+=("ref$i:$((8864+i))"); done
else
  REF_NODES=("ref2:8766" "ref3:8767" "ref4:8768" "ref5:8769" "ref6:8770" "ref7:8771")
fi
# regtest runs its own build (a rebuild for the signet devnet never pulls the binary from under it)
DEPOSITS_RUST="${DEPOSITS_RUST:-$([ "$CLD_CHAIN" = regtest ] && echo /mnt/lisp/cargo-target/regtest-net/release || echo /mnt/lisp/cargo-target/signet/release)}"   # out-of-tree builds; the soak runs these
REF_NODE_BIN="$DEPOSITS_RUST/deposits-node"; REF_WALLET_BIN="$DEPOSITS_RUST/deposits-wallet"
# Versioned builds (devnet/soak-deploy.sh).  A node whose data dir holds a `version` file runs the
# build that file names, immutable and side by side with every other: cl from the worktree
# $CL_BUILDS/cl-$CLD_CHAIN-<sha>, the reference from $RUST_BUILDS/<sha>/.  Without the file a node
# runs the defaults above ($CLD_SRC, $DEPOSITS_RUST).  start_cld/start_ref read it on every start,
# so a chaos restart keeps a node on the version it was deployed to.
CL_BUILDS="${CL_BUILDS:-/mnt/lisp/wt}"
RUST_BUILDS="${RUST_BUILDS:-/mnt/lisp/cargo-target/$CLD_CHAIN-bin}"
node_dir()     { case "$1" in cld*) echo "$CLD_ROOT/$1";; ref*) echo "$CLD_ROOT/$1";; esac; }
node_version() { cat "$(node_dir "$1")/version" 2>/dev/null; }
cl_build()     { echo "$CL_BUILDS/cl-$CLD_CHAIN-$1"; }
rust_build()   { echo "$RUST_BUILDS/$1"; }
# The code a cl build loads: its sources, its system definition and its dependency commits.  A node
# records it when it starts (loaded-tree), so a running node on an older tree can be told apart
# from one on the current tree (regtest 2026-11-15: pool nodes left running from earlier code
# passed scenarios on rules the tree no longer had).
cld_tree_hash() { local src=${1:-$CLD_SRC}; { cat "$src"/src/*.lisp "$src"/bin/*.lisp "$src"/*.asd 2>/dev/null; git -C "$src" submodule status 2>/dev/null | cut -c2-41; } | sha256sum | cut -c1-16; }
cld_src_of()   { local v; v=$(node_version "$1"); if [ -n "$v" ]; then cl_build "$v"; else echo "$CLD_SRC"; fi; }
ref_bin_of()   { local v; v=$(node_version "$1"); if [ -n "$v" ]; then echo "$(rust_build "$v")/deposits-node"; else echo "$REF_NODE_BIN"; fi; }
live_build()   {   # what a running node actually runs: its cl worktree (the daemon's cwd) or its reference binary's dir
  local p; case "$1" in cld*) p=$(cld_pid "$1");; ref*) p=$(ref_pid "$1");; esac; [ -n "$p" ] && kill -0 "$p" 2>/dev/null || return 1
  case "$1" in cld*) readlink "/proc/$p/cwd";; ref*) dirname "$(readlink "/proc/$p/exe" | sed 's/ (deleted)$//')";; esac
}
live_version() {   # the version (build sha) a running node runs, "down", or default(<path>) for an unversioned build
  local b; b=$(live_build "$1") || { echo down; return; }
  case "$b" in "$CL_BUILDS/cl-$CLD_CHAIN-"*) echo "${b##*-}";; "$RUST_BUILDS/"*) basename "$b";; *) echo "default($b)";; esac
}
versions_report() {   # one line per node (version file / what runs), then the mix
  local n v l; declare -A mix=()
  for n in $(cld_names) $(ref_names); do v=$(node_version "$n"); l=$(live_version "$n")
    printf '  %-6s %-10s %s%s\n' "$n" "${v:-(none)}" "$l" "$([ -n "$v" ] && [ "$v" != "$l" ] && echo '   <- differs')"
    mix["${n%%[0-9]*}:$l"]=$(( ${mix["${n%%[0-9]*}:$l"]:-0} + 1 ))
  done
  printf '  mix:'; for k in "${!mix[@]}"; do printf ' %s=%s' "$k" "${mix[$k]}"; done; echo
}
ref_names() { for e in "${REF_NODES[@]}"; do echo "${e%%:*}"; done; }
ref_port()  { for e in "${REF_NODES[@]}"; do [ "${e%%:*}" = "$1" ] && echo "${e##*:}" && return; done; return 1; }
ref_dir()   { echo "$CLD_ROOT/$1"; }
ref_pid()   { pgrep -nf "deposits-node run .*--data-dir $(ref_dir "$1") " 2>/dev/null || cat "$(ref_dir "$1")/ref.pid" 2>/dev/null; }   # the daemon itself, not a wrapper
ref_running(){ local p; p=$(ref_pid "$1") && [ -n "$p" ] && kill -0 "$p" 2>/dev/null; }
# dispute_grace — blocks past a quorum's expiry before a member disputes it (DEP-05 "The wait before an
# expiry dispute").  Regtest scenarios mine a lapse and expect the dispute, in either implementation, at
# once; everywhere else the default both implementations share.  DISPUTE_GRACE overrides it.
dispute_grace() { if [ "$CLD_CHAIN" = regtest ]; then echo "${DISPUTE_GRACE:-3}"; else echo "${DISPUTE_GRACE:-144}"; fi; }
ref_env()   { echo "LIGHTNING_BACKEND=none CHAIN_BACKEND=bitcoind BITCOIND_RPC_URL=http://127.0.0.1:${BITCOIN_RPC_PORT:-38332} BITCOIND_COOKIE_FILE=$BITCOIN_DATADIR/$CLD_CHAIN/.cookie DEPOSITS_STACK_DUMP=1 DEPOSITS_AUTO_DISPUTE_GRACE_BLOCKS=$(dispute_grace)"; }   # SIGUSR2 dumps a stack (a stalled node)
# ref_cli NAME CMD ARGS...  — the reference CLI against NAME's data dir (the daemon may be running; the CLI reaches it over the relay)
ref_cli()   { local n=$1; shift; env $(ref_env) RUST_LOG=error "$(ref_bin_of "$n")" "$@" --network "$CLD_CHAIN" --esplora "$ESPLORA_URL" --relay "$RELAY_URL" --data-dir "$(ref_dir "$n")" 2>&1 | grep -vE '^\S*\[[0-9]m|^\[2m' ; }
# The protocol identity (operator/cosigner key) is NOT the Nostr key: it is what `quorum show-identity` prints.
ref_pubkey(){ ref_cli "$1" quorum show-identity | sed -nE 's/^ *pubkey: *([0-9a-f]{66}).*/\1/p' | head -1; }
ref_ledger(){ ref_cli "$1" quorum show-identity | sed -nE 's/^ *([0-9a-f]{66}):([0-9a-f]{64}).*/\2/p' | head -1; }   # its first own ledger
# soak_plan — the soak's ledgers as "NAME:operator:m1,...,m7 ...": every node operates one
# ledger with Q = 7 (docs/TRUST-MODEL.md §2a: ~30% collusion tolerated at R = 0.5).  Nodes
# are interleaved cl, ref, cl, ref ... and each operator takes the next seven around the
# ring, so every node serves 7 quorums, every quorum splits 4-3 by implementation, and the
# operator's own implementation is always the minority of its quorum.  (With two
# implementations one always holds a majority of 7; a third is needed to avoid that.)
soak_plan() {
  local ring=() c r i j names=(A B C D E F G H I J K L M N O P) plan=""
  local cl=($(cld_names | head -n "${SOAK_PLAN_CL:-6}")) rf=($(ref_names))   # cld7+ are red-team actors, not soak operators
  for i in "${!cl[@]}"; do ring+=("${cl[$i]}"); [ -n "${rf[$i]:-}" ] && ring+=("${rf[$i]}"); done
  local n=${#ring[@]} q=${SOAK_Q:-7}
  for i in $(seq 0 $((n-1))); do
    local m=(); for j in $(seq 1 $q); do m+=("${ring[$(( (i+j) % n ))]}"); done
    plan+="${names[$i]}:${ring[$i]}:$(IFS=,; echo "${m[*]}") "
  done
  echo "${plan% }"
}
start_ref() {
  local n=$1 dir i; dir=$(ref_dir "$n"); mkdir -p "$dir"   # i is local, as in start_cld
  ref_running "$n" && { echo "$n already running"; return 0; }
  [ -f "$dir/seed.hex" ] || head -c 32 /dev/urandom | xxd -p -c 64 >"$dir/seed.hex"
  local from=$(( $(stat -c %s "$dir/node.log" 2>/dev/null || echo 0) + 1 ))   # the log is ~1 GB: grep only this run's part
  local bin; bin=$(ref_bin_of "$n"); [ -x "$bin" ] || { echo "$n: no build at $bin (version $(node_version "$n"))" >&2; return 1; }
  # REF_EXTRA_ENV: testing knobs for this start only (e.g. DEPOSITS_REDTEAM_NO_ARM=1, redteam/check-rearm-mixed.sh)
  ( cd "$dir" && setsid -f nohup env $(ref_env) ${REF_EXTRA_ENV:-} "$bin" run --network "$CLD_CHAIN" --relay "$RELAY_URL" --esplora "$ESPLORA_URL" \
      --data-dir "$dir" --seed-file "$dir/seed.hex" --name "$n" --admin-bind "127.0.0.1:$(ref_port "$n")" >>"$dir/node.log" 2>&1 </dev/null
    sleep 1; pgrep -nf "deposits-node run .*--data-dir $dir " >"$dir/ref.pid" )
  sha256sum "$bin" | cut -c1-16 >"$dir/loaded-bin"   # the binary it launched (ref_ensure_current)
  # Up = this run logged "Node started, listening for messages" (deposits-node main_loop.rs: its
  # message loop is serving) AND the admin API answers an authenticated /api/status.  Not "Wallet
  # synced": the daemon syncs its wallet in the background after it starts, 7-14 min on the soaked
  # regtest devnet (ref7, 2026-12-11), and serves requests throughout.  Loading a soaked node's
  # ledgers still takes minutes, hence REF_START_WAIT.
  local port tok; port=$(ref_port "$n")
  for i in $(seq 1 "${REF_START_WAIT:-600}"); do
    if tail -c +"$from" "$dir/node.log" 2>/dev/null | grep -q 'Node started, listening for messages' \
       && tok=$(cat "$dir/admin-token" 2>/dev/null) \
       && curl -sf -m 5 -o /dev/null -H "Authorization: Bearer $tok" "http://127.0.0.1:$port/api/status"; then
      echo "$n up (admin $port)"; return 0
    fi
    ref_running "$n" || break; sleep 1
  done
  echo "$n did not come up; see $dir/node.log" >&2; return 1
}
# ref_begin_quorum NAME LEDGER [ratio] — fund the ledger's reserves address, then drive `quorum begin`
# (the CLI times out at 30 s while the daemon waits for confirmations; a rerun resumes).
ref_begin_quorum() {
  local n=$1 l=$2 ratio=${3:-0.5} addr out i
  addr=$(ref_cli "$n" ledger address "$l" | grep -oE '(tb1|bcrt1)[0-9a-z]+' | head -1) || return 1
  wcli sendtoaddress "$addr" 0.5 >/dev/null && mine 3 && sleep 45     # the reference wallet syncs through the shim on a timer
  for i in 1 2 3 4 5 6; do
    out=$(timeout 120 "$(ref_bin_of "$n")" quorum begin "$l" --collateral-ratio "$ratio" --network "$CLD_CHAIN" --esplora "$ESPLORA_URL" --relay "$RELAY_URL" --data-dir "$(ref_dir "$n")" 2>&1 | grep -vE '^\S*\[[0-9]m|^\[2m')
    echo "$out" | grep -qi 'No response' || { echo "$out" | tail -1; return 0; }
    mine 1; sleep 15
  done
  echo "quorum begin on $l did not complete" >&2; return 1
}
# A running reference node whose launched binary is not its build's current one restarts on it (by
# binary sha, recorded at start_ref; a node with no record restarts too).  The cl side is
# cld_tree_hash / pick.
ref_ensure_current() {
  local n=$1 dir want; dir=$(ref_dir "$n")
  ref_running "$n" || return 0
  want=$(sha256sum "$(ref_bin_of "$n")" | cut -c1-16)
  [ "$(cat "$dir/loaded-bin" 2>/dev/null)" = "$want" ] && return 0
  echo "== restarting $n on its current binary" >&2
  stop_ref "$n" >/dev/null 2>&1; start_ref "$n" >/dev/null
}

# The cl twin: a running actor whose loaded code is not its build's current tree restarts on it
# (by tree hash, cld_tree_hash; start_cld records it in loaded-tree; a node with no record restarts too).
cld_stale()          { cld_running "$1" || return 1; [ "$(cat "$(cld_dir "$1")/loaded-tree" 2>/dev/null)" != "$(cld_tree_hash "$(cld_src_of "$1")")" ]; }
cld_ensure_current() { cld_stale "$1" || return 0; echo "== restarting $1 on its current tree" >&2; stop_cld "$1" >/dev/null 2>&1; start_cld "$1" >/dev/null; }

stop_ref() {   # and wait for it to exit: a start while the old daemon still shuts down saw it "already running"
  local p i; p=$(ref_pid "$1") || return 0; [ -n "$p" ] && kill "$p" 2>/dev/null && echo "$1 stopped"; rm -f "$(ref_dir "$1")/ref.pid"
  [ -n "$p" ] && for i in $(seq 1 60); do kill -0 "$p" 2>/dev/null || return 0; sleep 1; done; [ -n "$p" ] && kill -9 "$p" 2>/dev/null; return 0
}
# restart_node NAME — stop and start one node under its restart lock, so the chaos loop and a
# deploy never restart the same node at once.
restart_node() {
  local n=$1; ( flock -w 1800 9 || { echo "$n: restart lock busy" >&2; exit 1; }
    # 9>&-: the daemon start_* spawns must not inherit the lock, or it holds it for life and the
    # node's next restart waits forever (every switched node did, 2026-10-30).
    case "$n" in cld*) stop_cld "$n" 9>&-; sleep 5; start_cld "$n" 9>&-;; ref*) stop_ref "$n" 9>&-; sleep 5; start_ref "$n" 9>&-;; esac ) 9>"$(node_dir "$n")/restart.lock"
}

ESPLORA_PORT="${ESPLORA_PORT:-$([ "$CLD_CHAIN" = regtest ] && echo 3012 || echo 3002)}"
ESPLORA_URL="http://127.0.0.1:$ESPLORA_PORT"
esplora_running() { curl -sf "$ESPLORA_URL/blocks/tip/height" >/dev/null 2>&1; }   # by port: each network has its own shim
start_esplora() {   # Esplora-compatible API over our bitcoind, for the reference node's wallet
  esplora_running && return 0
  mkdir -p "$CLD_ROOT"
  ESPLORA_BITCOIN_CLI="$BCLI" ESPLORA_PORT=$ESPLORA_PORT setsid nohup python3 "$CLD_SRC/devnet/esplora.py" >"$CLD_ROOT/esplora.log" 2>&1 &
  echo $! >"$CLD_ROOT/esplora.pid"
  for i in $(seq 1 120); do curl -sf "$ESPLORA_URL/blocks/tip/height" >/dev/null 2>&1 && return 0; sleep 1; done
  echo "esplora shim did not come up" >&2; return 1
}
stop_esplora() {   # the pid file, then whoever still listens on the port: started as `setsid nohup python3 &`,
  # $! can be the setsid wrapper's pid, and the shim then outlived `down` (found 2026-12-16, seven hours
  # after a down, still serving its old index to the next run).
  local p; p=$(cat "$CLD_ROOT/esplora.pid" 2>/dev/null) && [ -n "$p" ] && kill "$p" 2>/dev/null; rm -f "$CLD_ROOT/esplora.pid"
  for p in $(ss -ltnpH "sport = :$ESPLORA_PORT" 2>/dev/null | grep -oE 'pid=[0-9]+' | cut -d= -f2 | sort -u); do
    grep -qa 'esplora\.py' "/proc/$p/cmdline" 2>/dev/null && kill "$p" 2>/dev/null
  done; return 0
}
relay_running() { (echo >/dev/tcp/127.0.0.1/$RELAY_PORT) 2>/dev/null; }
relay_events() {   # stored events, for status lines
  if [ "$RELAY_IMPL" = py ]; then { [ -f "$RELAY_STORE" ] && wc -l < "$RELAY_STORE"; } || echo 0
  else curl -s "http://127.0.0.1:$RELAY_PORT/stats" 2>/dev/null | grep -o '"events":[0-9]*' | cut -d: -f2; fi
}
relay_mb() { if [ "$RELAY_IMPL" = py ]; then du -m "$RELAY_STORE" 2>/dev/null | cut -f1; else du -sm "$BEACON_DIR" 2>/dev/null | cut -f1; fi; }
start_relay() {
  relay_running && return 0
  mkdir -p "$CLD_ROOT"
  if [ "$RELAY_IMPL" = py ]; then
    RELAY_PORT=$RELAY_PORT RELAY_STORE=$RELAY_STORE setsid nohup python3 "$CLD_SRC/devnet/relay.py" >"$CLD_ROOT/relay.log" 2>&1 &
    sleep 0.5; pgrep -nf "python3 $CLD_SRC/devnet/relay.py" >"$CLD_ROOT/relay.pid"   # the python, not the setsid wrapper
  else
    local sbcl="${CLD_SBCL:-/usr/bin/sbcl}" lisp=(--dynamic-space-size "${BEACON_HEAP:-16GB}" --noinform --non-interactive --load "$CLD_SRC/devnet/beacon-relay.lisp" --end-toplevel-options)
    if [ ! -s "$BEACON_DIR/events.log" ] && [ -s "$RELAY_STORE" ]; then   # first start: carry relay.py's store over
      mkdir -p "$BEACON_DIR"; BEACON_DIR=$BEACON_DIR "$sbcl" "${lisp[@]}" import "$RELAY_STORE" >>"$CLD_ROOT/relay.log" 2>&1
    fi
    RELAY_PORT=$RELAY_PORT BEACON_DIR=$BEACON_DIR RELAY_FAULTS=$RELAY_FAULTS setsid nohup "$sbcl" "${lisp[@]}" >"$CLD_ROOT/relay.log" 2>&1 &
    sleep 1; pgrep -nf "sbcl.*devnet/beacon-relay[.]lisp" >"$CLD_ROOT/relay.pid"
  fi
  for i in $(seq 1 600); do (echo >/dev/tcp/127.0.0.1/$RELAY_PORT) 2>/dev/null && return 0; sleep 0.3; done   # beacon replays its log first
  echo "relay did not come up; see $CLD_ROOT/relay.log" >&2; return 1
}
start_cld() {
  local n=$1 dir i; dir=$(cld_dir "$n"); mkdir -p "$dir"   # i is local: a caller looping on i (mint_cl) must not see it move
  cld_running "$n" && { echo "$n already running"; return 0; }
  (echo >/dev/tcp/127.0.0.1/$(cld_port "$n")) 2>/dev/null && { echo "$n: control port $(cld_port "$n") already bound by another process; stop_cld first" >&2; return 1; }
  local lnenv=(); [ "$n" = cld1 ] && lnenv=("CLD_LN_CONTROL=$CLD_LN_CONTROL")
  local src; src=$(cld_src_of "$n"); [ -f "$src/bin/cl-deposits.lisp" ] || { echo "$n: no build at $src (version $(node_version "$n"))" >&2; return 1; }
  # Appended, not truncated: a node that died leaves its stderr (the unhandled condition) for the
  # next start to keep (regtest 1119-185830: cld364's last words were overwritten twice).
  echo "=== $(date -u +%FT%TZ) start_cld $n from $src" >>"$dir/cld.log"
  ( cd "$src" && exec setsid -f nohup env CLD_DIR="$dir" CLD_RELAYS="$RELAY_URL" CLD_CONTROL_PORT="$(cld_port "$n")" CLD_NETWORK=$CLD_CHAIN \
      CLD_BITCOIN_CLI="$BCLI" CLD_MIN_CONFS=1 CLD_AUTO_DISPUTE_GRACE_BLOCKS="$(dispute_grace)" ${CLD_WATCH_SECONDS:+CLD_WATCH_SECONDS=$CLD_WATCH_SECONDS} "${lnenv[@]}" \
      CL_SOURCE_REGISTRY="$(cld_registry "$src")" \
      "${CLD_SBCL:-/usr/bin/sbcl}" --noinform --dynamic-space-size "${CLD_HEAP_MB:-32768}" --non-interactive --load bin/cl-deposits.lisp >>"$dir/cld.log" 2>&1 ) </dev/null >/dev/null 2>&1
      # setsid -f: the node is its own session leader, reparented to init, and no wrapper
      # shell survives as its parent.  A surviving wrapper carried its caller's argv, so
      # every node the chaos loop restarted showed up as another "soak-chaos.sh" in pgrep,
      # which read as leaked loops (25 by 2026-10-14); it also held the caller's stdout
      # unless redirected (2026-10-08).
      # A pinned SBCL, not whatever is first on PATH: under the 2.6.8 in ~/.local/bin
      # secp256k1-fast derives a WRONG public key and no signature verifies — a node
      # started with it comes back as a stranger to its own ledgers (2026-09-24 night).
      # 32 GB, not SBCL's 1 GB default: a node keeps every replica's full history in memory
      # (~1 KB per update; the soak's ledgers passed 80k updates overnight) and the old
      # loader held an 84 MB file as a 4-byte-per-char string.  Three nodes died "Heap
      # exhausted, game over" on the first night.
  # Loading a soaked node's ledgers (~180k updates each) takes minutes before the control port opens.
  cld_tree_hash "$src" >"$dir/loaded-tree"   # hashed at launch: what the daemon is about to load
  for i in $(seq 1 "${CLD_START_WAIT:-600}"); do (echo >/dev/tcp/127.0.0.1/$(cld_port "$n")) 2>/dev/null && { echo "$n up (control $(cld_port "$n"))"; return 0; }; sleep 1; done
  echo "$n did not come up; see $dir/cld.log" >&2; return 1
}
stop_relay() { local p; p=$(cat "$CLD_ROOT/relay.pid" 2>/dev/null) && [ -n "$p" ] && kill "$p" 2>/dev/null; rm -f "$CLD_ROOT/relay.pid"; }
stop_cld() {   # every daemon on this data dir, not just the one the pid file names: a stale
               # instance kept a control port and its ledger files while a new one died
               # beside it, and "did not come up" hid it (2026-09-25)
  local p killed=0
  for p in $(pgrep -f "sbcl.*bin/cl-deposits.lisp"); do
    if tr '\0' '\n' < /proc/$p/environ 2>/dev/null | grep -qx "CLD_DIR=$(cld_dir "$1")"; then kill "$p" 2>/dev/null && killed=$((killed+1)); fi
  done
  [ "$killed" -gt 0 ] && echo "$1 stopped ($killed process(es))"; rm -f "$(cld_dir "$1")/cld.pid"
  local i; for i in $(seq 1 20); do (echo >/dev/tcp/127.0.0.1/$(cld_port "$1")) 2>/dev/null || return 0; sleep 1; done
  echo "$1: control port $(cld_port "$1") still bound after stop" >&2; return 1
}

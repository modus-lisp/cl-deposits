# devnet/onevault-env.sh — sourced: the one-vault (DEP-23) regtest devnet.  A private bitcoind,
# the relay and seven cl nodes: op (the operator), m1 m2 m3 (members), s1 s2 (standbys), and n1,
# a key outside the vault that the succession's winner seats (a new quorum needs five keys
# besides its operator's).
#   CLD_ROOT   data (default $HOME/.cld-onevault)        DEPS  a populated deps/ (a worktree has none)
#   RELAY_PORT 7897   OV_PORT_BASE 10300 (control 10301-10307)   BITCOIN_RPC_PORT 18653 (p2p +1)
#   BITCOIND / BITCOIN_CLI pick binaries; without a bitcoin-cli, devnet/bitcoin-cli.py stands in.
#   OV_NET     regtest (default) | signet: a private signet whose challenge is OP_TRUE (bitcoind
#              -signet -signetchallenge=51), so a block needs no signature, only the signet's least
#              proof of work (under a second here).  The nodes then run as on any signet: tb1
#              addresses, 3 confirmations where regtest asks 1.
#   OV_BLOCK_EVERY  seconds between blocks a ticker mines on its own (0, the default: none, and
#              `mine N` mines).  With a ticker `mine N` mines nothing: it returns when the chain has
#              risen by N blocks, so a script's "mine 144" is 144 blocks of waiting.
OV_NET="${OV_NET:-regtest}"; OV_BLOCK_EVERY="${OV_BLOCK_EVERY:-0}"
case "$OV_NET" in regtest|signet) ;; *) echo "OV_NET must be regtest or signet" >&2; exit 2;; esac
export CLD_CHAIN=$OV_NET DEVNET=$OV_NET
export CLD_ROOT="${CLD_ROOT:-$HOME/.cld-onevault}"
export RELAY_PORT="${RELAY_PORT:-7897}" BITCOIN_RPC_PORT="${BITCOIN_RPC_PORT:-18653}" ESPLORA_PORT="${ESPLORA_PORT:-3112}"
export RELAY_IMPL="${RELAY_IMPL:-py}" REGTEST_CL=0 REGTEST_REFS=0
export CLD_WATCH_SECONDS="${CLD_WATCH_SECONDS:-10}"   # the nodes' watch (removals, seats, first rotations): every 10 s here
export CLD_HEAP_MB="${CLD_HEAP_MB:-4096}" CLD_START_WAIT="${CLD_START_WAIT:-300}"
_ov_here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
command -v bitcoin-cli >/dev/null 2>&1 || export BITCOIN_CLI="${BITCOIN_CLI:-$_ov_here/bitcoin-cli.py}"
[ "$OV_NET" = signet ] && export BITCOIN_CLI="${BITCOIN_CLI:-$(command -v bitcoin-cli)}"   # never the shared signet devnet's
if [ -z "${BITCOIND:-}" ] && ! command -v bitcoind >/dev/null 2>&1; then
  for _b in "$HOME/bin/bitcoind" "$HOME/rust-miniscript/bitcoind-tests/bin/bitcoind"; do [ -x "$_b" ] && export BITCOIND="$_b" && break; done
fi
source "$_ov_here/_common.sh"
OV_PORT_BASE="${OV_PORT_BASE:-10300}"
OV_OPERATOR=op; OV_MEMBERS=(m1 m2 m3); OV_STANDBYS=(s1 s2); OV_KEYS=("${OV_MEMBERS[@]}" "${OV_STANDBYS[@]}"); OV_FRESH=n1
CLD_NODES=(); _i=0; for _n in "$OV_OPERATOR" "${OV_KEYS[@]}" "$OV_FRESH"; do _i=$((_i+1)); CLD_NODES+=("$_n:$((OV_PORT_BASE+_i))"); done
REF_NODES=()
# OV_CLD_NODES="c1:10401 c2:10402 ...": other cl nodes than the seven above (devnet/onevault-soak.py)
[ -n "${OV_CLD_NODES:-}" ] && read -ra CLD_NODES <<<"$OV_CLD_NODES"

if [ "$OV_NET" = signet ]; then
  # _common.sh's signet is the shared devnet under $SIGNET_ROOT: here it is a private chain under CLD_ROOT
  BITCOIN_DATADIR="$CLD_ROOT/bitcoin"
  BCLI="$BITCOIN_CLI -signet -datadir=$BITCOIN_DATADIR -rpcport=$BITCOIN_RPC_PORT"
  # A block's proof of work is ground by bitcoind (about 2^22 hashes at the signet's least
  # difficulty: generatetoaddress's default of a million tries finds one block in four).  The first
  # 110 blocks pay the miner wallet; later ones an OP_RETURN, which no wallet keeps.
  mine_once() {
    if [ "$($BCLI getblockcount 2>/dev/null || echo 0)" -lt 110 ]; then
      local a; a=$(cat "$CLD_ROOT/miner-address" 2>/dev/null) || { a=$($BCLI -rpcwallet="$MINER_WALLET" getnewaddress) && echo "$a" >"$CLD_ROOT/miner-address"; }
      $BCLI generatetoaddress "${1:-1}" "$a" 1000000000 >/dev/null
    else $BCLI generatetodescriptor "${1:-1}" 'raw(6a)#4mhr9ur5' 1000000000 >/dev/null; fi
  }
  start_bitcoind() {
    bitcoind_running && return 0
    mkdir -p "$BITCOIN_DATADIR"
    $BITCOIND -signet -signetchallenge=51 -datadir="$BITCOIN_DATADIR" -rpcport=$BITCOIN_RPC_PORT -port=$((BITCOIN_RPC_PORT+1)) \
      -listen=0 -dnsseed=0 -txindex=1 -fallbackfee=0.0001 -rpcthreads=32 -rpcworkqueue=512 -unsafesqlitesync -daemonwait >"$CLD_ROOT/bitcoind.log" 2>&1 || { echo "bitcoind did not start; see $CLD_ROOT/bitcoind.log" >&2; return 1; }
    $BCLI -named createwallet wallet_name="$MINER_WALLET" load_on_startup=true >/dev/null 2>&1 || $BCLI loadwallet "$MINER_WALLET" >/dev/null
    [ "$(bcli getblockcount)" -ge 101 ] || mine_now 101
  }
fi

# The ticker: a block every OV_BLOCK_EVERY seconds whatever a script is doing, as on a network
# whose blocks are not ours to order.  It logs each block's time and height to ticker.log.
eval "$(declare -f mine | sed '1s/^mine /mine_now /')"   # _common.sh's mine: N blocks now, checked
[ "$OV_NET" = regtest ] && eval "$(declare -f start_bitcoind | sed 's/|| mine 101/|| mine_now 101/')"
ticker_running() { _pid_of "$CLD_ROOT/ticker.pid" >/dev/null; }
ticker_loop() {
  local every=$OV_BLOCK_EVERY next now
  next=$(( $(date +%s) + every ))
  while :; do
    now=$(date +%s); [ "$now" -lt "$next" ] && sleep $(( next - now ))
    mine_once 1 2>&1; echo "$(date -u +%T) height $(bcli getblockcount 2>/dev/null)"
    every=$(cat "$CLD_ROOT/ticker.every" 2>/dev/null); case "$every" in ''|*[!0-9]*|0) every=$OV_BLOCK_EVERY;; esac
    next=$(( next + every )); now=$(date +%s); [ "$next" -lt "$now" ] && next=$now   # a slow block is not made up for
  done
}
# ticker_pace [SECONDS]: the ticker's interval from its next block on (none: OV_BLOCK_EVERY again).
# Blocks do not come evenly on a network; a script slows them where it rehearses an hour's outage.
ticker_pace() { if [ -n "${1:-}" ]; then echo "$1" > "$CLD_ROOT/ticker.every"; else rm -f "$CLD_ROOT/ticker.every"; fi; }
start_ticker() {
  [ "$OV_BLOCK_EVERY" -gt 0 ] || return 0
  ticker_running && return 0; rm -f "$CLD_ROOT/ticker.every"
  _spawn "$CLD_ROOT/ticker.pid" "$CLD_ROOT/ticker.log" bash "$_ov_here/onevault.sh" ticker-loop
}
stop_ticker() { local p; p=$(_pid_of "$CLD_ROOT/ticker.pid") && kill "$p" && _wait_gone "$p"; rm -f "$CLD_ROOT/ticker.pid"; }
if [ "$OV_BLOCK_EVERY" -gt 0 ]; then
  mine() {   # N blocks pass: none is mined here.  1, loudly, when they take three times their interval and two minutes more
    local want=${1:-1} h0 h t0=$SECONDS
    h0=$(bcli getblockcount) || return 1; h=$h0
    until [ $(( h - h0 )) -ge "$want" ]; do
      [ $(( SECONDS - t0 )) -ge $(( want * OV_BLOCK_EVERY * 3 + 120 )) ] && { echo "mine: waited for $want block(s), the chain rose $(( h - h0 )) ($h0 -> $h): is the ticker up?" >&2; return 1; }
      sleep 1; h=$(bcli getblockcount 2>/dev/null) || h=$h0
    done
  }
fi
# Everything below stops by pid file, and only what this data root started.
_pid_of() { local p; p=$(cat "$1" 2>/dev/null) && [ -n "$p" ] && kill -0 "$p" 2>/dev/null && echo "$p"; }
_wait_gone() { local i; for i in $(seq 1 "${2:-60}"); do kill -0 "$1" 2>/dev/null || return 0; sleep 0.5; done; return 1; }
_spawn() {   # _spawn PIDFILE LOG CMD...: detached, its own pid in PIDFILE (setsid may fork: $! is not it)
  local pf=$1 log=$2; shift 2
  setsid -f bash -c 'echo $$ >"$0"; exec "$@"' "$pf" "$@" >"$log" 2>&1 </dev/null
}
start_relay() {
  relay_running && return 0
  mkdir -p "$CLD_ROOT"
  RELAY_PORT=$RELAY_PORT RELAY_STORE=$RELAY_STORE _spawn "$CLD_ROOT/relay.pid" "$CLD_ROOT/relay.log" python3 "$CLD_SRC/devnet/relay.py"
  local i; for i in $(seq 1 100); do relay_running && return 0; sleep 0.2; done
  echo "relay did not come up; see $CLD_ROOT/relay.log" >&2; return 1
}
start_esplora() {   # an Esplora API over this bitcoind, for a second implementation's wallet
  esplora_running && return 0
  mkdir -p "$CLD_ROOT"
  ESPLORA_BITCOIN_CLI="$BCLI" ESPLORA_PORT=$ESPLORA_PORT _spawn "$CLD_ROOT/esplora.pid" "$CLD_ROOT/esplora.log" python3 "$CLD_SRC/devnet/esplora.py"
  local i; for i in $(seq 1 300); do esplora_running && return 0; sleep 1; done
  echo "esplora shim did not come up; see $CLD_ROOT/esplora.log" >&2; return 1
}
stop_relay() { local p; p=$(_pid_of "$CLD_ROOT/relay.pid") && kill "$p" && _wait_gone "$p"; rm -f "$CLD_ROOT/relay.pid"; }
stop_esplora() { local p; p=$(_pid_of "$CLD_ROOT/esplora.pid") && kill "$p" && _wait_gone "$p"; rm -f "$CLD_ROOT/esplora.pid"; }
stop_bitcoind() {
  local pid; pid=$(_pid_of "$BITCOIN_DATADIR/$OV_NET/bitcoind.pid") || return 0
  $BCLI stop >/dev/null 2>&1 || kill "$pid"
  _wait_gone "$pid" 240 || { echo "bitcoind ($pid) still running 120 s after stop" >&2; return 1; }
}
stop_cld() {   # the daemon cld.pid names, if it is this data dir's
  local p; p=$(_pid_of "$(cld_dir "$1")/cld.pid") || return 0
  if tr '\0' '\n' <"/proc/$p/environ" 2>/dev/null | grep -qx "CLD_DIR=$(cld_dir "$1")"; then
    kill "$p" && { _wait_gone "$p" 40 || kill -9 "$p"; } && echo "$1 stopped"
  fi
  rm -f "$(cld_dir "$1")/cld.pid"
}

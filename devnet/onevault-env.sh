# devnet/onevault-env.sh — sourced: the one-vault (DEP-23) regtest devnet.  A private bitcoind,
# the relay and seven cl nodes: op (the operator), m1 m2 m3 (members), s1 s2 (standbys), and n1,
# a key outside the vault that the succession's winner seats (a new quorum needs five keys
# besides its operator's).
#   CLD_ROOT   data (default $HOME/.cld-onevault)        DEPS  a populated deps/ (a worktree has none)
#   RELAY_PORT 7897   OV_PORT_BASE 10300 (control 10301-10307)   BITCOIN_RPC_PORT 18653 (p2p +1)
#   BITCOIND / BITCOIN_CLI pick binaries; without a bitcoin-cli, devnet/bitcoin-cli.py stands in.
export CLD_CHAIN=regtest DEVNET=regtest
export CLD_ROOT="${CLD_ROOT:-$HOME/.cld-onevault}"
export RELAY_PORT="${RELAY_PORT:-7897}" BITCOIN_RPC_PORT="${BITCOIN_RPC_PORT:-18653}" ESPLORA_PORT="${ESPLORA_PORT:-3112}"
export RELAY_IMPL="${RELAY_IMPL:-py}" REGTEST_CL=0 REGTEST_REFS=0
export CLD_WATCH_SECONDS="${CLD_WATCH_SECONDS:-10}"   # the nodes' watch (removals, seats, first rotations): every 10 s here
export CLD_HEAP_MB="${CLD_HEAP_MB:-4096}" CLD_START_WAIT="${CLD_START_WAIT:-300}"
_ov_here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
command -v bitcoin-cli >/dev/null 2>&1 || export BITCOIN_CLI="${BITCOIN_CLI:-$_ov_here/bitcoin-cli.py}"
if [ -z "${BITCOIND:-}" ] && ! command -v bitcoind >/dev/null 2>&1; then
  for _b in "$HOME/bin/bitcoind" "$HOME/rust-miniscript/bitcoind-tests/bin/bitcoind"; do [ -x "$_b" ] && export BITCOIND="$_b" && break; done
fi
source "$_ov_here/_common.sh"
OV_PORT_BASE="${OV_PORT_BASE:-10300}"
OV_OPERATOR=op; OV_MEMBERS=(m1 m2 m3); OV_STANDBYS=(s1 s2); OV_KEYS=("${OV_MEMBERS[@]}" "${OV_STANDBYS[@]}"); OV_FRESH=n1
CLD_NODES=(); _i=0; for _n in "$OV_OPERATOR" "${OV_KEYS[@]}" "$OV_FRESH"; do _i=$((_i+1)); CLD_NODES+=("$_n:$((OV_PORT_BASE+_i))"); done
REF_NODES=()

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
  local pid; pid=$(_pid_of "$BITCOIN_DATADIR/regtest/bitcoind.pid") || return 0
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

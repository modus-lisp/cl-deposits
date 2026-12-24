#!/usr/bin/env bash
# devnet/onevault.sh up|down [--wipe]|restart [NAME...]|status — the one-vault regtest devnet (devnet/onevault-env.sh).
#   up [--esplora]   bitcoind (funded miner wallet), the relay, op m1 m2 m3 s1 s2; --esplora adds the
#                    Esplora shim a second implementation's wallet may want (cl reads bitcoind's RPC)
#   devnet/onevault-smoke.sh then carries a ledger through its life.
source "$(dirname "$0")/onevault-env.sh"
case "${1:-status}" in
  up)
    [ -x "${BITCOIND:-}" ] || command -v "${BITCOIND:-bitcoind}" >/dev/null || { echo "no bitcoind: set BITCOIND" >&2; exit 1; }
    mkdir -p "$CLD_ROOT"
    start_bitcoind && echo "bitcoind regtest at height $(bcli getblockcount) (rpc $BITCOIN_RPC_PORT)" || exit 1
    start_relay && echo "relay $RELAY_URL" || exit 1
    [ "${2:-}" = --esplora ] && { start_esplora && echo "esplora shim $ESPLORA_URL"; }
    for n in $(cld_names); do start_cld "$n" || exit 1; done;;
  down)
    for n in $(cld_names); do stop_cld "$n"; done
    stop_esplora; stop_relay; stop_bitcoind; echo "relay and bitcoind stopped"
    [ "${2:-}" = --wipe ] && rm -rf "$CLD_ROOT" && echo "wiped $CLD_ROOT";;
  restart)   # restart [NAME...]: the cl nodes named, or all six (after a source change)
    shift; for n in ${@:-$(cld_names)}; do stop_cld "$n"; start_cld "$n" || exit 1; done;;
  status)
    echo "root $CLD_ROOT   height: $(bcli getblockcount 2>/dev/null)   relay $RELAY_URL: $(relay_running && echo up || echo down)   stored events: $(relay_events)"
    for n in $(cld_names); do
      if cld_running "$n"; then echo "$n (control $(cld_port "$n"), pid $(cld_pid "$n")): $(cld_ctl "$n" "(:info)" | cut -c1-600)"; else echo "$n: down"; fi
    done;;
  *) echo "usage: $0 up [--esplora] | down [--wipe] | restart [NAME...] | status" >&2; exit 2;;
esac

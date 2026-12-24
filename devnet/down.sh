#!/usr/bin/env bash
# OLD DESIGN (before DEP-23): written for the lottery/custody flow and the signet devnet; not run since.
# The one-vault devnet is devnet/onevault.sh and devnet/onevault-smoke.sh.
# Its pkill -f lines match any relay.py or esplora.py on the machine, not only this devnet's.
source "$(dirname "$0")/_common.sh"
for n in $(cld_names); do stop_cld "$n"; done
for n in $(ref_names); do stop_ref "$n"; done
stop_relay; pkill -f "relay[.]py"; pkill -f "devnet/beacon-relay[.]lisp"; echo "relay stopped"
pkill -f "esplora[.]py" && echo "esplora shim stopped"
[ "${1:-}" = "--wipe" ] && rm -rf "$CLD_ROOT" && echo "wiped $CLD_ROOT"

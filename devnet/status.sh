#!/usr/bin/env bash
# OLD DESIGN (before DEP-23): written for the lottery/custody flow and the signet devnet; not run since.
# The one-vault devnet is devnet/onevault.sh and devnet/onevault-smoke.sh.
source "$(dirname "$0")/_common.sh"
echo "height: $(bcli getblockcount 2>/dev/null)   relay: $(relay_running && echo up || echo down)   stored events: $(relay_events) ($RELAY_IMPL)"
for n in $(cld_names); do
  if cld_running "$n"; then echo "$n: $(cld_ctl "$n" "(:info)")"; else echo "$n: down"; fi
done
for n in $(ref_names); do
  if ref_running "$n"; then echo "$n (reference): pid $(ref_pid "$n"), identity $(ref_pubkey "$n")"; else echo "$n (reference): down"; fi
done

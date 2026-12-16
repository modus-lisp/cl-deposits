# Replica gaps (signet, 2026-12): C1, C2, C3

Three cl-deposits defects found on the signet devnet's stalled ledgers, what changed, and what is
left to the specification and to deposits-rust.

## C1: a cosigned update the relay lost froze the replica

Ledger F (5effb9e8): ref4 committed seq 722066 with the cl members' late cosignatures during an 18%
relay-drop window. The committed update never reached the cl members, and the relay had no copy.
Every later request was refused "expected seq 722066" (cld1 alone: 2779 times), until the quorum
expired and the ledger was confiscated. Our replica of D froze at 794552 the same way.

Fixed in three independent ways:

1. **`previous_updates`.** The cosigner now applies a request's `previous_updates` before checking
   the sequence. deposits-rust's operator attaches up to 20 to every `cosign_update`, as base64 of
   the TLV-encoded SignedLedgerUpdate. Each one goes through `ACCEPT-UPDATE`, as a relayed update
   would: operator signature, cosign threshold, chain link, the rules. Our own requests now carry
   them too.
2. **The relay, retried from the watch.** A sequence we cosigned that is still missing after 20 s
   is fetched by ledger + sequence, with backoff up to 15 min.
3. **The operator.** We send `ledger_history` with `from_sequence`/`to_sequence`, addressed with a
   `p` tag. The answer is `result.updates`, base64 TLV, at most 64. We serve it as operator, and as
   a member when the request is addressed to us. Answers are budgeted, because one request makes
   us encode, sign and publish up to 64 updates. Each quorum member (current or staged) gets one
   answer per 2 s, the interval of DEP-05's catch-up gate. Everyone else shares a single budget per
   ledger, one answer per 10 s, so more keys buy no more answers and strangers cannot starve a
   member. Over budget there is no answer at all. A member whose Nostr key is a DEP-04 delegate
   counts as a stranger.

**Spec gaps (need a sentence each):**
- `previous_updates` is in neither DEP-04 nor DEP-05. Proposed sentence for DEP-05 §Cosign Rounds:
  "A `cosign_update` request MAY carry `previous_updates`: the operator's updates before the one it
  asks about, oldest first, each the base64 of its TLV encoding. A member applies them as it applies
  a relayed update (every check, in sequence order) before it judges the request's sequence. Neither
  side may rely on them."
- `ledger_history` is listed in DEP-04 and required by DEP-11 §History Service, but its parameters
  and its answer are specified nowhere. Neither implementation served it before this change.
  deposits-rust still does not, so against a reference operator the third way gets no answer.

## C2: false expiry disputes from a stale replica

`relay-tip-seq` was a `LOOP ... MAXIMIZE`, which SBCL answers with 0 when there are no values.
A lookup that found none of the operator's updates therefore read as "the relay's tip is 0", which
made the replica look current. The 20 newest events can all be members' forks, as on a ledger in
dispute.

That happened on cld3 for L (fdeb53f9). It disputed from seq 730422, about 86k behind, quoting
expiry 14947 against the real 16243, and ref3 rejected the proof.

Now `REPLICA-CURRENCY` returns `:current` only when the relays hold the operator's update at our
tip, identical to ours, and nothing of the operator's past it. It checks a window of 8 by number,
plus the newest-20 read. `:behind` and `:unknown` both mean "do not judge".

Consequence: a member whose relays never return its own tip never disputes an expiry. That trade
is deliberate.

## C3: phantom "reserves spent"

`%disputed-reserves` took the latest QuorumBegin's vault even when no rung of its ladder ever
confirmed. `VAULT-RUNG` falls back to rung 0, which is not in the UTXO set, so the vault read as
spent. Disputes on B, H, J and D then stuck on "reserves spent, but not by a confiscation we can
rebuild", while the real previous vault was unspent.

The fact that is not ambiguous: every rung of a rotation spends the vault before it. If that vault
is still unspent (mempool included), then no rung of the rotation, or of any later one, ever
existed.

`LIVE-VAULT-QUORUM-BEGIN` returns `:named`, `:never-confirmed` (the vault that exists, and the
QuorumBegins skipped), or `:spent`. `DISPUTED-RESERVES`, which the dispute and confiscation code
asks, names the vault that exists and returns the status. `NAMED-RESERVES` (the latest QuorumBegin
regardless) serves the rotation and DormancyAccept checks, whose behaviour is unchanged.

**The hold.** While the status is `:never-confirmed`, nothing confiscates either vault
(`CONFISCATION-HELD-P`):
- the drive does not pledge, arm or propose;
- `arm-dispute` and `confiscate` refuse;
- `confiscation_sign` is refused;
- no ladder rung is bumped or broadcast.

The dispute stays open, neither concluded nor "reserves spent". Its note says once: "holding: the
rungs of QuorumBegin N never confirmed (vault … still unspent); waiting for the recorded rotation to
complete, P1 open". It is re-judged on every pass. Once a rung confirms, the status is `:named` and
the dispute goes on or ends as normal.

Neither target is safe before P1 is ruled:
- **The vault that exists.** Confiscating it pays the ledger at its fork point, which no longer owes
  the exits and dormancy outputs settled only in the rungs that never existed. Those depositors
  would go unpaid; the C3 hold gate measures it with a 1000 sat exit. Its armers and lottery voters
  also come from the final QuorumBegin, not from the quorum in its script. And it races the
  operator completing the recorded rotation (deposits-rust `rung-recovery`).
- **The vault the ledger names.** That outpoint never existed, so a confiscation of it can never
  confirm.

A healthy rotation, recorded but with its rungs not yet in the mempool, is the same state. Outside
a dispute nothing changes: the hold is asked only by the dispute and confiscation paths. A dispute
open in that window waits for the rotation's first rung.

**Not covered: recognising a confiscation of the older vault.** If one ever confirms, the walk
answers `:spent` and names the latest QuorumBegin, so the rebuild and match paths do not recognise
it. With the hold, cl never builds one, and deposits-rust builds the latest's.

**Depends on P1** (which vault a ledger names when a final rotating QuorumBegin's rungs never
confirm). What the hold is waiting on; none of it is decided here:
- **Who signs and who wins.** The confiscation's script, tiers and CLTVs are the previous
  QuorumBegin's, a chain fact. But the dispute's armers, lottery voters and the voter count in the
  confiscation fee are still read from the governing (final) QuorumBegin.
- **What it pays.** Confiscation obligations are read from the ledger at the fork point. That ledger
  already reflects the final QuorumBegin's exits and dormancy outputs, which were settled only in
  rungs that never confirmed.
- **Feerate and collateral.** These come from the vault's own QuorumBegin.
- **The expiry ground.** The `quorum_expired` ground and its ending still use the final
  QuorumBegin's expiry.
- **Later rotations.** A cosigner asked for a later QuorumBegin judges it against the NAMED vault,
  as before. `vault-spent-confirmed-p` on that phantom rung reads "spent", so cl members refuse
  every later rotation of such a ledger: "the vault was spent on chain (a confiscation confirmed)".
- **deposits-rust.** Rust's `dispute_vault` / `current_vault` take the newest QuorumBegin's
  outpoint, so its confiscation of such a ledger spends the phantom and the two implementations'
  rebuilds differ. Shared vector and spec sentence wait on P1.

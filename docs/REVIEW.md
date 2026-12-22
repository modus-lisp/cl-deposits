# Provisional rulings awaiting review

Rules adopted or proposed to see whether they work, and to be reviewed together later.
Each entry gives where it lives, why, the alternatives, and the evidence gathered so far.

Status: **provisional** = written into the spec draft and/or code, not final; **held** =
proposed, not adopted; **open** = a question with no rule yet.

## 1. strict-lottery-v8: freeze status (provisional)

- **What:** `strict-lottery-v8` = `grounded-arms-v7` plus a strict lottery. A confiscation whose
  lottery includes the operator or any key in Accused(grounds) is not authorised; it is challenged
  and, unanswered, proven against its witness signers. Earlier rulesets accept either reading.
- **Where:** spec `a7da7f7` (DEP-03/06/18, marked Draft, not frozen). cl branch `v8` (`c9461ab`,
  `11b485a`, `943bfe7`, `8f6c7ed`, `3122561`, `768e316`); Rust branch `v8` (`a4b6e68`, `ae9f993`).
  Not merged to master/main, not deployed to the soak.
- **Why:** under the lenient reading a guilty majority could confiscate into a lottery of its
  own colluders.
- **Evidence:** regtest 8/8 on v8 builds (confiscation-answer, confiscation-bump,
  invalid-credit-collude, collude-q7, vault-spend, ruleset-prior, ruleset-undeclared). Shared
  vectors `lottery_accused.txt` (22 cases) and `ruleset_naming.txt` (48) pass in both
  implementations. No live colluder self-lottery has run under v8 yet (`:lottery-include-accused`
  exists; the scenario is not wired).
- **Before freezing:** review entries 2, 4 and 5. Entry 2 changes the lottery output's script, so it
  is part of v8.

## 2. Recovery voters exclude the accused (provisional)

- **What:** under `strict-lottery-v8` the lottery's recovery voters are the governing quorum's members
  minus the operator minus Accused(grounds). Every threshold (subset attestation and the recovery
  tiers) is sized over what remains by the existing rule: T = ⌊r/2⌋ + 1, tiers T / T−1 / T−2 / 1.
  With no voter left (the whole quorum accused) the lottery has only its full-set leaf: the
  all-revealed claim works, anything else strands, and that is accepted.
- **Where:** spec DEP-06 §Lottery, `730c7cf`. cl `lot:strict-voters` and node `lottery-voters`
  (`40622cb`); Rust `types::strict_voters`, `armers::lottery_voters_with` and
  `Node::lottery_voters` at every lottery site (`5be6517`).
- **Why:** accused voters could otherwise meet the recovery thresholds and take the output (30ea46ac:
  3 of 5 voters accused; the CSV-8064 leaf needs only 1).
- **Alternatives dropped:** shrinking the voter set to a minimum (it breaks subset-claim
  attestation); thresholds of at least |Accused| + 1 over the full quorum (the user: "asking losers
  to help winners"); proper-subset claims without attestation (entry 6, dropped).
- **Evidence:** the shared vector `lottery_voters_accused.txt` (0, 1, 3 and 5 of 5 accused: voters,
  thresholds, tiers, leaf count, address, leaves) passes in both implementations. cl's vectors gate
  also spends each lottery under consensus: a subset claim attested by the remaining voters
  verifies, attestations by accused keys don't count, and the all-accused lottery has only its
  full-set claim.

## 3. Raised thresholds (dropped)

Proposed (every threshold at least |Accused| + 1 over the full quorum) and dropped in favour of
entry 2.

## 4. A lottery unclaimed despite revealers also re-arms (provisional)

- **What:** if the lottery output is still unspent when its CSV-144 recovery leaf opens, a re-arm
  round starts even though some participants revealed.
- **Why:** otherwise a winner that never claims, or yields by mistake, strands the ledger.
  Soak, 2026-11-04: ledger 30ea46ac's sole participant ref6 yielded its own custody (a Rust bug,
  fixed in deposits-rust `b230c92`) and the output stayed unspent.
- **Where:** spec DEP-06 Phase 4, `d5aa6e0` (draft).
- **Alternative:** re-arm only when nobody revealed (the earlier text); strands on any unclaimed
  lottery with revealers.

## 5. The re-arm round's recovery spend (provisional)

- **What:** version 2, nLockTime 0, one input through the recovery leaf of tier t with nSequence
  that tier's CSV (144/1008/4032/8064, the proposer names the lowest elapsed tier), one output to
  the next round's lottery, fee = reference feerate × ⌈(4·94 + W)/4⌉ with W the witness as the
  tier's threshold signs it.
- **Where:** spec DEP-06 Phase 4 `88afbef` (fixes the draft's nSequence 144, which could not spend
  the later tiers). cl `lot:rearm-spend` (`768e316`), Rust `LotteryOutput::rearm_spend`
  (`ae9f993`). Shared vector `rearm_spend.txt`, 9 cases, byte-identical in both; cl also checks each
  claimed vsize against a fully witnessed spend.
- **Status (Nov 7):** cl orchestrates the round (deadline, the round's arms, proposing and signing
  the spend, following it, reveal and claim). Regtest passes `rearm` (everyone withholds) and
  `rearm-yield` (everyone reveals, and the drawn winner yields its own custody, as ref6 did on soak
  30ea46ac). Both runs had only cl voters: deposits-rust builds the spend byte-identically (vector)
  but doesn't run a round, so a mixed quorum's re-arm needs a cl voter to propose, and a Rust voter
  won't sign.

## 6. Proper-subset claims without voter attestation (dropped)

Considered and dropped: holdouts are already handled by the subset leaves. The assessment, in short:
without attestation every revealer can claim through a favourable subset (the singleton leaf at
least), so claims become a race. It would be sound only with chain-dated reveals (signed heights
can be back-dated to frame an honest claimant) and a `target_reserves` that honest keys can
re-confiscate.

## 7. Re-arming a lottery whose window has already closed (ruled 2026-11-07: option (c), recurring windows)

- **What:** DEP-06 Phase 4 dates round r+1's arm window only from h_L: (h_L + 72, h_L + 72 + w] when
  nobody revealed, (h_L + 144, h_L + 144 + w] otherwise, reopening once. A lottery that stranded
  before re-arm was deployed, or while every voter was down, is past both windows and can never
  re-arm.
- **Seen:** regtest 4a6487ee (round-1 output at 649, still unspent at 1750, reveals held). The soak's
  stranded lotteries, 30ea46ac and f5274842, are the same case, so re-arm can't rescue them as the
  spec stands.
- **Options:** (a) leave them stranded, the residual risk the spec already names; (b) a late round:
  the window opens at the first block, at or after h_L + 144, in which a voter sees the output
  unspent and no window open, which every voter must agree on from public state (hard: "first seen"
  isn't public); (c) windows recur every k blocks after h_L + 144 while the output is unspent,
  bounded by the four-arm limit. (c) is deterministic from h_L alone, so every voter rebuilds the
  same round, and it's my recommendation (provisional, under strict-lottery-v8).
- **Ruling (the user, 2026-11-07):** "permanent stranding isn't going to work, so let's go with 3",
  i.e. option (c). Specified in DEP-06 Phase 4 step 3 (spec, under strict-lottery-v8). Window 0 is
  (o, o+w] and window 1 its reopening; windows j >= 2 are (o+(j-1)k, o+(j-1)k+w], with
  k = 144·⌈(2w+1)/144⌉ (144 for w <= 71). The round takes the first window whose cut is non-empty,
  and the four-arm bound spans every window. Why this k: the first recurring window opens at
  o + k >= h_L + 216, after the reveal deadline and the CSV-144 claim time for revealers, so no
  window runs while a reveal or claim is pending. k > 2w keeps the windows disjoint. Built in cl
  (`lot:rearm-round-window` and friends, `nd::rearm-round-window-of`) and Rust (`rearm_round_window`
  et al.). Vector `rearm_windows.json`; regtest `check-rearm-late.sh`.
- **Pre-v8 lotteries (ruled by the user, 2026-11-07: "they're devnet - don't worry too much"):**
  re-arm stays v8-only. The soak's pre-v8 stranded lotteries (30ea46ac, f5274842) stay stranded as
  devnet casualties. Extending re-arm to them would mean running a frozen ruleset's lottery with new
  behaviour, and would give 30ea46ac's colluders recovery votes.


## 8. A rotation by the non-disputing subset dissolves a standing dispute (ruled 2026-11-10: "no")

- **Seen:** signet soak, ledger J. Members disputed J's expired quorum (QUORUM-EXPIRED); ref6, who
  had not disputed, then cosigned the operator's re-establishing rotation `27d16c7a`, and J
  unfroze. Evidence: `/mnt/lisp/signet/archive/cascade-20261107/` (forks snapshot, ref6/cld logs).
- **As the spec stands:** DEP-05 ends an expiry dispute on any later QuorumBegin, and a QuorumBegin
  needs only the threshold, so a subset that never disputed can lift the freeze. That's
  rule-consistent for an expiry ground, which a fresh quorum answers.
- **Question:** should the same hold for a fraud ground (equivocation, a non-conforming update)?
  A colluding subset could otherwise rotate an accused operator out of a dispute it should lose.
- **Options:** (a) keep it as is for every ground; (b) a QuorumBegin ends only expiry disputes,
  and a fraud dispute stands until its lottery resolves (recommended); (c) require the disputers'
  consent to any rotation while a dispute stands.

- **Ruling (2026-11-10, the user: "no"):** option (b). Under `strict-lottery-v8` a QuorumBegin
  ends only expiry disputes; a dispute on any other ground freezes co-signing whatever its
  `last_valid_sequence` (DEP-05 §Deposed operator, spec 72ee902). Both implementations
  (`cosign-refusal` / `cosign_refusal`, ruleset-gated), vector `cosign_refusal.json` (v8 cases),
  regtest `fraud-rotation`. Still open: a colluding threshold can rotate the vault *away from* the
  disputants (not re-seating them); the dispute then stands on a vault already spent by a
  rotation the rules call authorised. That needs its own ruling (a rotation cosigned while a
  fraud dispute stands as non-conforming, or the dispute following the vault).

## 9. A DisputeAcquire whose claim never landed (ruled 2026-11-10: "yes")

- **Seen:** signet soak, ledger 751e6951. cld7's fork carries a DisputeAcquire at seq 11 for a
  claim that never reached the chain (a restart before claims had to be accepted first). cl now
  lets such a node keep re-arming (`drive-rearm`: an acquire counts only once the lottery output is
  literally spent), but the acquire stays on its fork, and other nodes read it as the dispute's end.
- **Options:** (a) an acquire is final as published; the node simply lost its turn; (b) an acquire
  binds only once its claim confirms, and implementations ignore unconfirmed ones (recommended:
  it matches the "literal = confirmed" rule elsewhere); (c) a later DisputeRetract op voids it.

- **Ruling (2026-11-10, the user: "yes"):** option (b). Under `strict-lottery-v8` a
  `DisputeAcquire` binds only once its `claim_txid` is confirmed (DEP-06 §Phase 4, spec 72ee902).
  cl reads confirmations through `getrawtransaction` (`tx-confs-fn`, cached once confirmed); Rust
  learns them in the vault watch (`note_confirmed_claims`) so the co-sign path only reads a cache.
  Vector `cosign_refusal.json`; regtest `acquire-unconfirmed` (red-team op `:phantom-acquire`).
  Still open: Rust's branch choice (`main_loop`, "chains with DisputeAcquire > longest") and its
  operator-side custody check still read an acquire as published.
- **Follow-up (2026-11-12): the re-arm path.** The ledger fold is pure: a published acquire left the
  acquirer's fork at `normal`, and a round-2 arm needed a dispute, so 751e6951's round 2 never armed.
  Under v8 a later round's arm is now valid on such a fork. The reasoning: a confirmed claim spends the
  lottery output, so if a later round exists, the acquire never bound (DEP-06 spec 129b983, cl
  d637db8, vector `dispute_rearm.json`). This applies an existing ruling, so it needs no new one.
  Rust now folds re-arm rounds too (TLV 366 `rearm_round` on DisputeArmed; a later round from Disputed,
  Armed or Tombstoned, or from Normal on an armed acquire-on-confirm fork; a lower round refused), so
  `dispute_rearm.json` (13 cases) and the TLV vector `dispute_armed_round.json` run in both, not cl-only.
  Lead, unruled: spec step 2 takes "each armer's latest [arm] there" (in the window); both
  implementations take the round's latest counted arm and then filter by window.

## 10. soak-rotate keeps a stuck member in the plan (ruled 2026-11-10: "permissionless means letting people gfy")

- **Seen:** the Nov 7 cascade began with every rotation of A failing on cld2's silent consent for
  five hours until A's quorum expired. The consent wait is now 180 s, but a member that never
  answers still blocks the operator's rotation.
- **Options:** (a) leave it to the operator; (b) near expiry, rotate without a member whose consent
  failed N times (recommended for the soak harness; DEP-18 operator policy allows it).
- **Ruling (2026-11-10, the user: "permissionless means letting people gfy"):** beyond the harness,
  a spec rule (DEP-11 §Rotating without a silent member, every ruleset, it judges nothing): from
  `drop_margin` blocks before expiry the operator seats the consenting members, cut to the largest
  valid size (current members first, then newcomers, each in consent order), and validators never
  refuse a QuorumBegin for leaving a member out. cl `lg:seat-consenting` + `:trim-staged`, Rust
  `rotation_seat::seat_consenting` + the auto-refresh drop path, vector `rotation_seat.json`,
  `soak-rotate` drops a silent member within `SOAK_DROP_MARGIN`, regtest `rotation-drop`.

## 11. A rotation past expiry (ruled 2026-11-14: "i think we can allow it, but we can't require members to sign")

- **Asked:** may a quorum rotate after its expiry? Under REVIEW 8 a rotation ends an expiry
  dispute, and the soak fork reported that cl never cosigns a post-expiry QuorumBegin, so a lapsed
  ledger could never be saved that way.
- **What the code actually did:** both implementations already cosigned establishment ops
  (QuorumAddMember, QuorumRemoveMember, QuorumBegin) past expiry, at the tier's threshold (DEP-05
  §Lifecycle, DEP-06 §Race). The "not cosignable at this height" refusals on the soak were
  transfer-locks (op 70), which are rightly refused past expiry. On the live soak H, J and L
  re-established past expiry (expiries 5855/5881/5874 became 7151/7177/7170, and the rotation
  rungs confirmed). B, D and F had already been confiscated.
- **Ruling (2026-11-14):** allowed, never owed, under every ruleset (it judges nothing):
  - A post-expiry QuorumBegin is valid at its tier's threshold until a confiscation of the vault
    confirms. Confirmed spends decide the race; mempool spends do not.
  - No member is obliged to take part. A refusal is never a fault, never grounds for a proof,
    dispute or arm, and never counts as silence against the member. Its only consequence is DEP-11's:
    the member is not seated.
  - When the re-establishment confirms first, every expiry dispute on the ledger ends: each
    disputant yields, armed or not, and every pledge lapses with no lottery and no loss.
  - A member never cosigns a QuorumBegin over a vault whose confiscation confirmed.
  - Implementation policy: cosign by default, with an opt-out (cl `CLD_REFUSE_POST_EXPIRY_ROTATION`
    or the control port's `(:policy :post-expiry-rotation nil)`; Rust
    `DEPOSITS_REFUSE_POST_EXPIRY_ROTATION`).
- **Gap found:** Rust yielded only an armed expiry dispute. An un-armed one stayed open for good
  (ref2, ref3 and ref7 on J). Rust now yields it too.
- **Where:** spec DEP-05 §A rotation past expiry is allowed, never owed, and §When a
  `quorum_expired` dispute ends; DEP-06 §Race, "Confirmed decides; pledges lapse with the loser".
  Vector `post_expiry_rotation.json`; regtest `rotation-post-expiry` (`rescue`, `confiscated`).
- **Closed (2026-11-15): an opted-out member no longer signs the rungs.** The policy first gated
  only the cosign of the establishment ops and the consent to a seat. If the rotation was recorded
  anyway (the other members a majority), an opted-out member of the spent vault still answered
  `rotation_sign`, because its replica then showed the new quorum's expiry. That couldn't harm the
  member:
  - it signs only rungs of a final, recorded `QuorumBegin`, so no type-7 proof can stand against it;
  - a rung and a confiscation of one vault are not equivocation;
  - none of its own funds move.
  But its signature could still carry a rotation it declined over the tier's threshold. An opt-out
  that can do that isn't one (coordinator, 2026-11-15). Rung signing now applies the same policy,
  at the `QuorumBegin`'s block height, against the spent vault's expiry (the replica before the
  `QuorumBegin`). In cl that's `rung-sign-policy-allows-p` in `handle-rotation-sign`; in Rust,
  `rung_sign_policy_allows` in `process_rotation_sign_request`. Vector `post_expiry_rotation.json`,
  cases `rung_sign`.

- **Amendment (2026-11-15): under v8 only a confirmed re-establishment ends the expiry dispute.**
  Regtest `rotation-post-expiry` (rescue, default arm window) produced a real race:
  - 17:58:30: the operator's post-expiry QuorumBegin was recorded.
  - 17:58:32: ref6 (d40db88) broadcast its confiscation.
  - 17:59:09: ref6 yielded its armed expiry dispute ("quorum re-established") while its own
    confiscation was still in the mempool.
  - 17:59:31: the confiscation confirmed, and the rotation's rungs could never be signed.
  ref6 gave up its lottery stake in the spend that won. cl's member did not yield. The spec was
  inconsistent: DEP-05 ended the dispute once the chain *held* a later QuorumBegin, while DEP-06
  §Race (this item) said the rotation's spend must *confirm*. The coordinator ruled this an
  application of the standing reading that only confirmed spends decide (acquire-on-confirm,
  REVIEW 9), so no new user ruling was needed.
  - Under strict-lottery-v8 (`:expiry-ends-on-spend`, judged at the dispute's fork point), the
    dispute ends only once some QuorumBegin after its fork point has a rung in a block. A recorded
    but unspent one leaves the dispute standing: no yield, still armed on, still confiscated.
  - Earlier rulesets keep the old reading.
  - This also closes DEP-06's "liveness of a recorded rotation" stall for v8 ledgers.
  - Where: spec 4efadff (DEP-05, DEP-06 §Race and Limits, DEP-18); cl `expiry-dispute-ended-p` /
    `arm-on-expiry-dispute-p` (`:on-spend`), `reestablishment-confirmed-p` in `drive-dispute` and
    `fork-live-p`; Rust `expiry_dispute_ended_under` / `arm_on_expiry_dispute_under`,
    `ruleset_expiry_ends_on_spend`, `expiry_watch`. Vector `expiry_dispute_ends.json`: 4 `ended`
    and 2 `arm` ruleset cases.
  - Still open: Rust's arm decision on another member's expiry DisputeEnter
    (`validate_dispute_enter_quorum_expired` in `inbound.rs`) still compares the anchor with the
    ledger's *current* expiry. A recorded but unspent QuorumBegin therefore still stops a reference
    member arming on a v8 expiry dispute.

## 12. Backdated arms (ruled 2026-11-15: "A for now, but let's write down the scenario in the repo")

- **Asked:** a fork's `DisputeArmed` is self-signed, so an armer can date an arm inside a window
  that has closed (round 1: at or below the confiscation block) and publish it after the spend.
  Every rebuild through "each armer's latest arm" then changes. The options were:
  - (A) judge a spend by the arm set its signers used;
  - (B) make arm timestamps provable, by cosigning or anchoring arms;
  - (C) leave it.
- **Ruling (2026-11-15):** A for now; B recorded as the open future fix.
  - Under `strict-lottery-v8` signers publish arm manifests, and judges are existential over
    valid manifests.
  - Omission of an armer is signing policy, not a provable fault. That is the accepted cost.
  - The next round's lottery is the confirmed output's.
- **Where:** docs/ADVERSARIAL.md §Backdated arms (the scenario, its evidence, what A accepts, B's
  costs); spec DEP-03 §Arm manifests, DEP-06 §Authorised confiscation, §Spend challenge and Phase 4
  step 5. Vector `arm_manifest.json`; regtest `backdated-arm`.


## 13. A rotation recorded below its rungs' answer floor (found 2026-11-19; fixed cl f28a49f, rust answer-floor, spec 0373ba0)

**Decision taken, for review: it is a duty on every ruleset, not a v8 rule.**  Nothing in it changes
what a validator accepts: the `QuorumBegin` C recorded was valid under DEP-05, and the judge's answer
rule (DEP-06 §Spend challenge 1) was already the rule.  What was missing was the obligation that
keeps the two consistent: an operator records a rotating `QuorumBegin` only with cosignatures by the
rungs' tier reaching that tier's threshold, and a member signs rungs only for such a one.  Gating it
on v8 would have left every older vault able to repeat C.  If you want it ruleset-gated anyway, the
only change is where the cl/Rust checks read their switch.

**What happened.**  Signet ledger C (8b19a178): a post-expiry rescue was planned at vault tier 0
(5 of 8, the operator among them) just before tier 1 opened at 8285, and its `QuorumBegin` (seq
361569) recorded at 8287 with the 3 cosignatures the lifecycle then asks.  The rung (2653505d) spent
tier 0, where an answer needs 4.  The operator's own vault watch challenged its rotation and answered
itself with a `QuorumBegin` no judge could accept; the window lapsed and, once its relay read
worked again, it proved all five rung signers (six false oracle ALARMs, none acted on).

**Also decided here:** a node never presents a proof against its own key (DEP-06): a judgement that
calls our own signature theft is our judge's fault.  Both implementations log it loudly instead.

**Still open:** the answer path (Kind 9112) publishes a `QuorumBegin` without asking whether it meets
the floor, so an operator can "answer" with something every judge rejects.  Harmless once the floor
is enforced at recording, and left as it is; an answerer could warn.

## 14. A rotation already recorded below the answer floor (ruled 2026-11-19: option 1, under strict-lottery-v8)

**The ruling.**  Legacy rescues like C's stop drawing proofs: a rotating `QuorumBegin` answers a
vault-spend challenge of its rungs when its cosignatures met **the ledger's own threshold at the
height it was recorded**, even below the spent tier's floor.  The operator-side floor of item 13
stays, so no new such rotation is recorded; this changes only how the old ones are judged.

**Which ruleset gates it — decided here, for review:** the ruleset the **answering** `QuorumBegin`
names, not the spent vault's.  C's governing `QuorumBegin` (seq 326490) names `grounded-arms-v7`;
its rescue (seq 361569) names `strict-lottery-v8`.  Gated on the spent vault, the ruling would not
reach the very rescue it was made for.  It is safe to gate on the answer: the relaxed rule still
asks exactly the count without which the ledger would not have accepted the `QuorumBegin` (DEP-05
§Lifecycle's establishment requirement in the lifecycle tier of its `block_height`, against the
governing quorum's expiry and size), so a minority below that threshold cannot meet it by naming v8.

**The numbers, from the signet updates (vector `rotation_answer_floor.json`):** recorded at 8287 =
tier 1 of a 7-member quorum whose expiry is 7565 (tier 1 from 8285); the ledger required 3 member
cosignatures and the `QuorumBegin` carries 3, so it answers 2653505d.  The negative cannot be cut
from C's own update (the operator's signature commits to its cosignatures), so the vector's
`synthetic` case re-signs C's operations with test keys: 3 member cosignatures answer, 2 do not.  By the tier floor alone it still needs 4 of
the tier-0 keys and has 3.

**Implemented:** cl `fr:recorded-threshold-met-p` (v8 rule `:recorded-threshold-answer`,
`lg:establishment-requirement` / `lg:lifecycle-tier-at` now shared with `cosign-requirement`); Rust
`vault_spend::recorded_threshold_met` (`types::ruleset_recorded_threshold_answer`,
`cosign_threshold::establishment_requirement`); spec DEP-06 §Spend challenge "Recorded-threshold
answer", DEP-05 §Cosignature Threshold, DEP-18 §strict-lottery-v8.

**Left as it was:** a member still refuses to sign rungs below the tier floor and says "no judge can
answer"; that stays true of every judge that is not v8-aware, and the floor is what the operator
records at anyway.  Proofs already published against C's signers stay published; the oracle rows for
them stay resolved.

## 15. A lone armer's lottery (found 2026-12-16; open; a design for v10, nothing built)

**The fault.** From `quorum_expiry + 720` one signature spends a vault whose quorum has two to four members,
and from + 4032 any vault. DEP-03 §Arm manifests excuses a lottery over any valid set of arms, so the one
member who signs may name only itself, and wins. Run in cl on 2026-12-16: three members armed, one
confiscated over its own arm, and both a fellow armer and an outsider that read all three arms off the relay
excused it. The rule is both implementations' (`case subset` of `authorised_confiscation.txt`).

Nothing makes the thief wait, either. Of a dispute entered at + 760, the first honest builder proposed at
+ 769: the arm window (six blocks), then three more for the proposer whose turn it is. The thief confiscated
at + 760, in the block it armed in, and was excused. A dispute that starts at + 4, as an expiry does while
its members are up, leaves a majority some 700 blocks to confiscate with everyone in first.

Making omission a fault again does not close it: an arm's height is its signer's own word, so one signed
afterwards and dated before would convict an honest builder (entry 12).

**Direction 2 (recommended): announce the set, and let who was left out add itself.** For a spend signed by
less than a majority of the quorum:

1. *Announcement.* A builder puts on chain, after the arm window has closed, a commitment to the arms its
   lottery will name. Relay times prove nothing to a later judge; a block does.
2. *Objection.* Within W blocks an armer left out puts its own arm on chain, whole. It does not undo the
   announcement: **it adds the arm to it.** One per armer, for the round; a member already named has none.
3. *The set* is then fixed: the announced arms and the added ones, through the same pledge cut as today. Any
   armer may spend over it. A judge excuses such a spend only over that set, confirmed more than W blocks
   after the announcement. No second wait.

| Case | What happens |
|---|---|
| An objector who backdates its arm | It gets into the lottery, as anyone who armed in time would. It can't undo anything: past W no arm is added, whatever its date, and nobody is convicted over one |
| One who objects to every set | It has one objection, and it adds an arm. There is no second announcement to object to, and a pledge that fails the cut is dropped as it is today |
| A builder who announces and vanishes | The announcement is nobody's. Any armer spends over the set after W |
| A thief who announces only itself | Each armer left out adds itself, at the price of a transaction. One that is down for all of W still loses its chance |
| Two announcements | The first confirmed one that is valid counts. One that names an arm nobody holds is not valid |
| Relays that hold an objection back | The objection is on chain, with the whole arm in it: were it only a digest, an honest builder could be refused over an arm it was never able to read |
| A thief who skips the announcement | The vault is gone, as with any theft by a threshold of one, and the spend is now proof against it on every ledger it operates |

*Costs:* W blocks more before a minority's confiscation, on chain fees for the announcement and for each
objection, a new message and a new judge's rule. *Open:* W (it must outlast an ordinary outage, so nearer 144
than 6); whether the arm fits cheaply in a witness; who pays when fees pass the lottery's worth; what a judge
does when a reorganisation moves an announcement.

**Direction 1: two signatures for longer.** The vault's leaves can read the height, not who armed. "Two
signers while two have armed" can be a judge's rule, and then a second member's backdated arm convicts an
honest lone builder; or the leaves can ask for two signatures until a later height. With two until, say,
+ 8064, a quorum with one member left waits 56 days where a quorum of three now waits five, and at + 8064
the operator's own leaf opens. It holds only for vaults made after it, and two members that agree still take
the lottery between them.

| | 2: announce | 1: two signatures |
|---|---|---|
| Closes the theft by one | yes, for armers that are up during W | yes, until the later height |
| By two that agree | yes | no |
| One member left | W blocks later | weeks later |
| Vaults already made | a judge's rule, under a new ruleset | no |
| New on chain | an announcement, and objections | nothing |

## 16. The vault's spending tiers in ruleset v10 (open, 2026-12-17: nothing built; ruling 29)

**Why.** Two things the tiers of today allow (docs/ADVERSARIAL.md "After an expiry: who can take the vault,
and when"), found by running them:

- The operator's key is in the script of every tier, though DEP-03 says it is excluded from Tiers 0-2.
  With up to three members its signature alone spends the vault from `quorum_expiry + 720`, with more from
  `+ 4032`.
- One silent member of three keeps the other two short of a majority (3 of 4 voters), and at + 720 its own
  signature is enough. It is a race that it can win, and no judge faults it.

More generally, the members that can withhold a majority are always as many as the tier at + 720 asks for.

**The options.** `m` members, `n = m + 1` voters, `maj = floor(m/2) + 1` (2 of 3, 3 of 5, 4 of 7). Each
keeps "one member at + 4032" and "the operator alone at + 8064". Heights are counted from `quorum_expiry`.

| | Tier 0, at any time | Next tier | Operator's key |
|---|---|---|---|
| **Today** | `floor(n/2) + 1` voters | `max(1, ceil(n/2) - 1)` voters at + 720 | in all |
| **1.** Key out of the later tiers, majority of members | as today | `maj` members at + 720 | Tier 0 only |
| **2.** Members only | `maj` members | `m - maj` members, at least 1, at + 720 | + 8064 only |
| **3.** The operator counts before the expiry, members alone after it | as today | `maj` members at **+ 144** | Tier 0 only |

**Who can steal, and when** (signatures needed; "O" is the operator; computed from the leaves):

| Members | Today | 1 | 2 | 3 |
|---|---|---|---|---|
| 1 | O + 1 any time; O alone or the member alone + 720 | O + 1 any time; the member + 720 | **the member any time** | O + 1 any time; the member + 144 |
| 2 | O + 1 or 2 any time; O alone or 1 + 720 | O + 1 or 2 any time; 1 + 4032 | 2 any time; 1 + 720 | as 1 |
| 3 | O + 2 or 3 any time; O alone or 1 + 720 | O + 2 or 3 any time; 2 + 720; 1 + 4032 | **2 any time**; 1 + 720 | O + 2 or 3 any time; 2 + 144; 1 + 4032 |
| 5 | O + 3 or 4 any time; O + 1 or 2 + 720; O alone or 1 + 4032 | O + 3 or 4 any time; 3 + 720; 1 + 4032 | **3 any time**; 2 + 720; 1 + 4032 | O + 3 or 4 any time; 3 + 144; 1 + 4032 |
| 7 | O + 4 or 5 any time; O + 2 or 3 + 720; O alone or 1 + 4032 | O + 4 or 5 any time; 4 + 720; 1 + 4032 | **4 any time**; 3 + 720; 1 + 4032 | O + 4 or 5 any time; 4 + 144; 1 + 4032 |

**Silent or dead members, the operator gone: from when the others can confiscate.** "Race" means that
the silent ones, if they act together, can spend at that height too.

| Members, silent | Today | 1 | 2 | 3 |
|---|---|---|---|---|
| 2, one | + 720, race | + 4032, race | + 720, race | + 4032, race |
| 3, one | **+ 720, race** | + 720, no race | any time | + 144, no race |
| 3, two | + 720, race | + 4032; two silent spend first | + 720; two silent spend first | + 4032; two silent spend first |
| 5, one | any time | any time | any time | any time |
| 5, two | + 720, race | + 720, no race | any time | + 144, no race |
| 7, two | any time | any time | any time | any time |
| 7, three | + 720, race | + 720, no race | any time | + 144, no race |

So with an honest majority of the members answering, all three options end the race. Without one, none does,
and where the dishonest are themselves a majority the race becomes a certain loss. One
dishonest member and one gone for good, of three: the vault is stuck until + 4032 under 1 and 3, which is
3,312 blocks or about 23 days longer than today, and then the honest member races. Under 2 it races at
+ 720, as today.

**Seated outsiders.** A lottery winner with one consenting former member fills the other two of three seats
with outsiders (DEP-06 "Whom it seats"), and both may be one attacker. An outsider is a member to every tier,
so it counts as a possible silent thief above. Each seat takes a third of the claim as collateral; the thief
keeps that money, so it is capital and not a loss. Three members, the rest honest:

| Silent outsiders | Today | 1 | 2 | 3 |
|---|---|---|---|---|
| One, everybody else answers | the operator rotates with the other two; if the operator is gone, race at + 720 | the operator rotates; if it is gone, the two confiscate at + 720, no race | the two can act any time | the operator rotates; if it is gone, the two confiscate at + 144, no race |
| One, and one former member is down | one signature forced: + 720, race | forced: + 4032, race | forced: + 720, race | forced: + 4032, race |
| **Two, one attacker** | the operator and the honest member have 2 of 3 and cannot rotate: + 720, **race** | **they take the vault at + 720, no race**; the honest member alone could not before + 4032 | **they take it at any time** | **they take it at + 144, no race** |

So no option helps against two, and each makes it worse: every threshold that lets an honest majority of the
members act without the operator lets a dishonest one do so too. What has to hold is that outsiders are a
minority of the seats: at most one of three. Decision 30 (may a winner seat more than one outsider?) asks
exactly that. Its price: a winner that finds only one former member seats nobody, and holds the claim under
its own key until a second consents. With five or seven members, of whom one or two are outsiders and the
rest honest, options 1 to 3 never come to one signature; today two of five do (+ 720, when the operator is
gone). But DEP-06 seats outsiders only in quorums of three, so three is the case that counts.

**A stalled majority counts as a silent one.** Whatever keeps the members from signing together until one
signature is enough pays whoever confiscates first there, over its own arm alone (DEP-03 §Arm manifests, 4).
One such stall, a member that floods the relays so that builder and voters hold different arms, is being
closed on branch `arms-attached`; it protects the blocks before that tier, not the tier. Today a stall has to
last until + 720 with up to three members. Under options 1 and 3 it has to last until + 4032 with two or more,
under 2 until + 720 with two or three. (From the spec and the code, not run.)

**A late but honest operator** re-establishes through Tier 0, which never closes:

| Members | Today | 1 and 3 | 2 |
|---|---|---|---|
| 1, 2 | one member | one member | one, or both of two |
| 3 | two members; one from + 720 | two members; one from + 4032 | two members; one from + 720 |
| 5 | three; two from + 720; one from + 4032 | three; one from + 4032 | three; two from + 720; one from + 4032 |
| 7 | four; three from + 720; one from + 4032 | four; one from + 4032 | four; three from + 720; one from + 4032 |

The off-chain thresholds of DEP-05 §Lifecycle follow the script. An operator that can reach only a minority
of its members waits until + 4032 under 1 and 3.

**Routine rotations.** Unchanged under 1 and 3: the operator and half its members, rounded down. Under 2 the
operator's signature no longer counts: three, five and seven members need as many members as today, two
members need both instead of one.

**Punishing a live operator that cheats, with one member of three silent.** Today, and under 1 and 3, the
two others cannot: before the expiry they need all three. They can from + 720 today and under 1, and from
+ 144 under 3. Under 2 they can at once. This is what 2 does better than 3. Requiring the operator's
signature before the expiry would be worse than any of them: it would veto its own punishment.

**The price of 2** is the theft it opens on a ledger that is healthy: any two of three members, at any time,
instead of all three or two with the operator.

**What none of them solves.** One or two members. With two, one honest and one dishonest member are alike to
any threshold; it can only choose when they race. With one, that member is the quorum. At + 4032 one
signature is enough for every size, so a vault still unclaimed there is raced for.

**Recommendation: option 3, at least three members, and outsiders never a majority of the seats** (at most one
of three, decision 30). The three belong together: if a winner may go on seating two outsiders, options 1 to 3
should not be adopted for such a vault, because today's race is better than a certain loss.

- It has the thresholds of 1, and its members can act from + 144 instead of + 720. The operator's day of
  grace is then in the script, where no setting and no early entrant can shorten it against a minority;
  a Tier 0 majority of the members alone (three of three) could still act before.
- It asks of thieves what today's Tier 0 asks while the ledger is live.
- Odd sizes: four members tolerate one silent member, as three do, and six tolerate two, as five do. Even
  sizes stay allowed.
- Three at least, because the guarantee does not exist below. The cost: an operator must find three members
  with collateral, and a ledger whose quorum shrinks to two must find a third before it can rotate under
  v10. Ledgers of one and two members can stay under their present ruleset, with a warning of what that means.

**What it needs.** A new tier table in the ruleset (`tiers-for`, `tier_config_factory`), the operator's key
left out of the leaves of Tiers 1 and 2, and the same counts in the off-chain thresholds and in who may
answer a spend challenge. The scripts differ, so a ledger moves to it by a rotation on chain, not by a
`QuorumUpgrade`. The members' wait becomes the script's 144 and their arm window falls after it. Vaults made
before keep the old tiers until they rotate.

**Not checked.** The options, and the theft by outsiders, are computed from the leaves, not run; only today's tiers were run with whole
nodes, for three members. Whether a ledger may be refused a rotation because it has too few members, or must
be let past its expiry on the old ruleset, is part of the ruling.

## 17. The winner holds the money alone (found 2026-12-17; open; nothing built)

**The fault.** A lottery's claim pays the winner's own key, and the winner then moves it into a new quorum's
vault. Nothing makes it. It can spend the output anywhere: the ledger then has no vault, its depositors lose
everything, and no proof accuses the winner, whose claim was as declared. Run in deposits-rust
(`a_winner_that_spends_its_claim_elsewhere_leaves_the_ledger_without_a_vault`); cl builds the same claim. Each
member that arms gets this chance in each dispute. A punitive lottery holds the whole vault, a respectful one
what is owed.

Holding the first vault to what the claim should have paid (question 36) does not touch it. That binds a
winner that still wants a quorum.

**What can be done before v10, with nobody's script changed**

| Idea | Does it work? |
|---|---|
| A deadline between claim and rotation | No. A judge could name one that missed it, but not stop it. An honest winner that finds no members misses it too |
| Keep the winner's pledge at stake until it has rotated | No. The pledge is an ordinary coin at the winner's key. If the claim did not spend it, the winner could spend it just as well. To hold it, it has to sit in a script that others can spend, which is a new output and a new rule for who may arm |
| A voter's signature on every claim | Not now. The leaf for a lottery in which everyone revealed asks for none, and the judge rebuilds that script byte for byte |
| A new punitive proof (option A) | In part. It takes nothing back, and costs the thief what it has on other ledgers |

So until v10 **every dispute ends by trusting its winner**, and the release notes have to say it. Proposed:
"When a quorum takes a ledger from its operator, one of its members, drawn by lot, holds the money alone until
it has set up a new vault. The protocol does not stop that member from keeping it. Until the new vault is
recorded, a wallet should show the ledger as unsecured and not pay into it. Choose an operator by who its
members are."

**Option A: a proof that the claim's output went somewhere else**

1. Anybody who sees the output spent publishes a spend challenge, as for a vault (DEP-06 §Spend challenge).
2. The winner answers with the vault its spend paid: the members, the expiry and the ledger hash that rebuild
   the script, and the signed consent of each member. It has the usual time.
3. The spend is excused iff output 0 of the spend pays that script, whole but for the fee, and its members keep
   DEP-06 "Whom it seats" (strangers alone never reach its threshold). Otherwise the lapse is a punitive proof
   against the winner's key, on every ledger it operates or sits on.

| Case | What happens |
|---|---|
| The output is not spent | Nothing. The money is still there, and an honest winner may be looking for members |
| A vault of made-up members | Not excused: at least one former member's consent is needed, and two if decision 30 allows only one stranger |
| The old quorum is gone | The proof stands without it: the chain and the missing answer are all it needs |
| An honest winner | Must keep the consents and answer a challenge. It loses its other ledgers if it is down for the whole answer time |

It deters a winner only where its other ledgers hold more collateral than the claim is worth. The winner
decides after it has won, so the odds of winning do not count. That would mean members with more at stake each
than the vault holds. The depositors get nothing back. It is additive: a new proof type, which older nodes ignore.

**Option B (recommended, v10): the old quorum signs the claim**

Bitcoin cannot make an output pay a given script, so someone has to check before signing. The old quorum's
members without the accused (the lottery's recovery voters) already do that for a lottery in which not everyone
revealed. In v10 every claim needs it:

1. The winner is known from the reveals. It gathers consents for its new quorum *before* it claims.
2. It sends the voters its claim: input 0 the lottery, input 1 its pledge, output 0 the **new quorum's vault**.
   No output is ever under its key alone, and the rotation is the claim.
3. A majority of the voters sign if that vault is one they would cosign a `QuorumBegin` for: the members, and the
   amount of question 36. Who has signed a claim signs no re-arm for the next 144 blocks.
4. The winner broadcasts, signs its `DisputeAcquire` and, once the vault has confirmed, the `QuorumBegin`.
5. From 144 blocks a majority of the voters may draw again, as today, **also when everyone revealed**, and
   without the winner that did not claim.
6. From 1008 the winner may claim alone, so that voters who are gone do not lock the money.

*Corrected 2026-12-17.* The first version forbade step 5 before 1152, to protect a winner from voters who
refuse it. That gave everything to a patient thief: it asks nobody, waits for 1008, and who stopped it would have
been convicted. Found by the coordinator. The order has to be the voters first and the lone winner after.

**Three ways to tell a winner who did not ask from voters who did not answer**

- *B1, the order above.* Nothing is told apart. Living voters decide for 864 blocks, about six days.
- *B2, the lone claim is judged.* From 1008 the winner may pay any output, so it can pay a proper vault too. If its
  claim does not, it is option A's proof. An honest winner that still has no members leaves the output alone.
- *B3, the request is public and dated.* A date in the winner's own ledger is its signer's word, and can be put
  back. Only a block proves one, so the request, or its digest, has to go on chain. Even then it moves no money: it
  only shows a judge who was asked.

| | Today | B as first written | B1 | B2 without B1 | B3 without B1 |
|---|---|---|---|---|---|
| Honest winner, dead voters | claims at once | after 7 days | after 7 days | after 7 days, into a vault | after 7 days, and a transaction more |
| Honest winner, hostile majority | claims at once if all revealed | after 7 days | **loses the draw** | after 7 days | after 7 days, and can prove it asked |
| Thief, honest voters | **takes all** | **takes all** after 7 days | nothing | takes all, and is proven against | takes all, and is proven against |
| Thief, dead voters | **takes all** | **takes all** after 7 days | **takes all** after 7 days | takes all, and is proven against | takes all; "nobody answered" excuses it unless B2 is there too |

Only B1 changes the third row, and it alone decides where the money goes.

**What does a hostile majority gain by B1?** Little, but not nothing.

- It can take the lottery output today. If one of its own armers withholds its reveal, the claim needs its
  attestation. It refuses, and 144 blocks after the confiscation its own signatures spend the output, to anywhere.
  If that spend is not the next round, it convicts them. If it is, it is a lawful redraw.
- B1 makes that no cheaper, only easier. Today the one that withholds can be the last to reveal: it sees that it
  has lost, and gives up a draw that was worth nothing to it. DEP-06 §Arm-and-reveal forfeiture has it lose a
  share for that, but neither implementation's confiscation pays shares, so there is none to lose. Under B1 they
  all reveal, and nobody has to be last. The time is the same, 144 blocks a round. They may repeat it until one
  of them wins, then as today, and no proof accuses them.
- It is not quite "a majority can spend the vault anyway". The lottery counts the members without the accused:
  two of three. The vault asks for three of four until + 720, so two members need the operator's key as well.

That can be narrowed by B3: a winner that puts its request on chain in the first 144 blocks, naming a vault that a
judge finds proper, makes a redraw within the next 144 a punitive proof against its signers. It costs a transaction
only where the voters refuse, and it needs a judge's rule for "proper" that all read alike. I would leave it out of
v10's first version, and write down that a hostile majority can redraw.

**Recommendation: B1 with B2.** B1 protects the depositors as long as a majority of the old quorum answers within a
week, and no scheme here does better without one. B2 makes the theft that remains cost the thief its other ledgers.

*Where somebody withheld its reveal* there is no lone claim, today or then: a script cannot see who did not reveal,
so a lone leaf would let a thief claim a draw of itself only. With dead voters such a lottery waits, as today, for
the recovery leaves that ask for fewer signatures (1008, 4032, 8064).

*What an honest winner loses:* time. It needs its new members and a majority of the old ones before it can
claim, and where the old ones are silent it waits seven days. One that has no members after 144 blocks may lose
the draw. Its claim's fee is fixed when they sign, so a higher one needs new signatures.

*How long to look for members.* 144 blocks, as today's recovery leaf has it, are too few. The reveals may take 72 of
them, so the winner has about half a day. And a quorum of three always needs a stranger: its winner does not seat
itself, so two former members are left for three seats. The stranger has to be found among those with collateral
at stake, checked on the chain, and online. How often a day is too short on mainnet nobody has measured; with
three members I would expect it to be common. From five members up, the former members can fill the three seats.

Proposed: the voters' leaf opens at **432** blocks (three days) and the winner's own at **1296** (nine days). That
gives the thief nothing, since what stops it is the voters' time between the two, and that stays 864 blocks. It
costs two days more in every lottery that is drawn again, also where somebody withheld its reveal, and two more for
an honest winner whose voters are gone. The heights are in the script, so no judge has to ask whether a redraw came
too early. Where this entry says 144 and 1008, read these two.

*The script is small enough.* Counted with cl's `build-lottery` for seven armers and seven voters, four to sign:
today it has 131 leaves, and the 126 for a part of the armers already hold the voters' check. The full leaf gets it
too, 632 bytes becoming 873, and one leaf is added: 132 leaves, still eight deep. The claim's largest witness grows
from about 1,530 to 2,030 bytes, 126 vbytes more.

*What it needs:* a new lottery script, so a new ruleset. It holds for confiscations of vaults begun under that
ruleset. The vault's own script does not change for it, and no covenant is needed. Judges need the new script,
the shape of the claim, that a later round leaves out who did not claim, and option A's proof.

*With ruling 29 (the tiers, entry 16):* option B is only as good as the old majority. Where one signature is
enough to confiscate, the others are usually gone, and the winner gets the lone leaf. Under option 3 of entry
16 the members' majority acts from + 144, which is when option B holds. A thief that confiscates alone at + 4032
also waits 1008 blocks more. *With entry 15:* the announced set decides who may win, this decides what the winner
may do.

*With proposal 33* (docs/ADVERSARIAL.md "What a winner owes: the confiscation's whole arm set"), which says
*what* a winner owes, while this entry asks what makes it pay:

- **Option A works without 33.** The proof reads the claim's spend and the vault it paid, and no arm set.
- **Option B works without 33 too.** The voters look at the vault's script and its amount. The records the winner
  owes on top are credited after its `QuorumBegin`, and proven against it afterwards, as today. With 33 they
  could also check the amount against every record beneath the set: each voter signed the confiscation, so it has
  the set, and the commitment shows it is the right one.
- **An output the old quorum can recover needs no commitment of its own.** Its script names the winner and the
  voters, and neither depends on the arm set. But a recovery from it starts another round, and under 33 every
  round's spend commits to its set, so that one must as well.
- Both 33 and option B change what a judge rebuilds of a confiscation. If both are wanted, they belong in one
  ruleset.

A variant: the claim pays an interim output that the winner spends only with the old majority, and the old
majority alone after a wait. The winner can then claim before it has found members. But nothing makes the
claim pay that output either, so it needs the same signature, and one transaction more.

| | A: proof | B: signed claim (B1 and B2) |
|---|---|---|
| Stops the theft | no | yes, if a majority of the old quorum answers within a week |
| Depositors get their money | no | yes, then |
| The old quorum is gone | still proven | trusts the winner after 1008 blocks, and proves it if it steals |
| Ledgers that exist | all, once nodes know the proof | after their next rotation into v10 |

**Not checked:** all of this is from the spec and the code; only the script's size was computed. The heights are
proposals.

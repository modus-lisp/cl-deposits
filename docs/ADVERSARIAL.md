# Adversarial: participants who mean harm

The backlog of deliberate attacks to run, from one-off red-team scenarios up to
live attackers inside the soak. Ideas go in as soon as anyone has them, even
half-formed, since they are easy to lose. Environmental faults with no malice
are in [CHAOS.md](CHAOS.md). The concern-to-facility map is
`redteam/CONCERNS.md`, and run results go in `docs/REDTEAM.md`.

Status: **have** = a scenario or switch exists; **next** = agreed and queued;
**idea** = written down, not yet built.

## Oracle

Prerequisite for running anything below inside the soak. The soak must know
which ledgers and keys are adversarial:

- a dispute, proof or confiscation against an attacker is a **pass** when it
  arrives in time, and a **failure** when it doesn't;
- any dispute, proof, challenge or refusal-to-cosign against an honest
  party is an **alarm**.

False accusations have been the most damaging class of bug so far (Oct 21:
an honest rotation proven as theft, then spread to four ledgers by slashing).
Without the oracle, a busy adversarial soak is noise.

Status: **have**: `devnet/soak-oracle.py`, started by `soak.sh start` (summary in `soak.sh status`,
verdicts in `soak/log/oracle.log`). It judges what nodes publish on the relay, the same for both
implementations: fraud proofs (9101), spend challenges (9111) and answers (9112). Adversaries are
listed in `soak/adversaries.tsv`, scheduled attacks in `soak/attacks.tsv`. Replaying the Nov 3 archive
(`--replay`) gives ALARM 11: the Oct 30 NonConformingUpdate and its four contagion proofs, and the
Nov 2 lapsed-challenge vault-spend proofs.

A scheduled turn is judged only once its fault LANDED (`soak/attack-landed.tsv`, written by
`redteam/_lib.sh` `fault_landed`); a turn that dies in setup reports `INVALID: setup: …` and is moot
("unlanded" in the summary), not a MISS.  Three of the four MISSes of Nov 20-21 were such turns
(form_ledger: a born-expired quorum from a height-0 add-member, a refused `sendtoaddress`, a `mine 3`
that mined nothing).  attack-vault-anchored's window is the 72-block challenge at the turn's
observed block rate (`spb=` in its attacks.tsv row), not 3600 s: on Nov 21 those 72 blocks took
132 minutes.

## Live attackers in the soak

| Attacker | Status | Notes |
|---|---|---|
| Attacker ledgers: two or three ledgers whose operators periodically run an attack from the catalogue below | **have** | `soak-attackers.sh`, one scenario every 4 h in rotation: check-obligations (uncredited payment + unhonoured obligation, depositors paid from the confiscation), `attack-soak-fault.sh` forge-lock / invalid-credit (blind colluding majority) / equivocate (end to end: proof, confiscation, lottery claim), vault-spend, vault-anchored. Attacker roles only from minted nodes outside the soak (`soak/soak-nodes`), stopped once burned; the honest member and ref6 are soak nodes. End-to-end verdicts in `soak/attack-outcomes.tsv`, per attack in the oracle summary |
| Byzantine member seated in honest quorums: randomly withholds or delays cosignatures, omits balance commitments, withholds ruleset declarations | **have** | `soak-byzantine.sh` (member: `:lag-replica`, `:withhold-rulesets`); the commitment faults are an operator's, so they run as attacks: `attack-soak-fault.sh omit-commitments` and `falsify-commitments` (new switch, a balance 1 msat off). Expected: refused, nothing commits, nobody disputed. Nov 4 09:00: omit refused (0 of 3 cosignatures), PASS; 10:22: falsify refused (0 of 3), PASS |
| Hostile depositor bot: malformed descriptors, replays, duplicate deliveries, reused nonces, dust exits, fee-griefing | **have** | `soak-hostile.sh` + `devnet/hostile-wallet.lisp`, every 20 min from a funded fresh key: bad-descriptor, overdraw, dust-exit, nonce-reuse, and replay (an exit request twice, then a different one under its nonce, while the relay duplicates every request to the operator for 3 min). Nov 4 manual replay on E (cl) and B (Rust): the duplicate got the original result and the different request was refused on both |
| Lagging or blind judge, kept permanently behind | have (regtest) | `redteam/check-confiscation-answer.sh` (`:blind-relay`): the judge challenges and accepts the answer; a judge that cannot read where answers go reaches no verdict on a lapse (DEP-06, Nov 5) |

## Operator attacks

| Attack | Status | Notes |
|---|---|---|
| Invalid credit; forged lock (honest and colluding arms) | have | `attack1-invalid-credit.sh`, `attack-forge-lock.sh` |
| A `Batch` carrying an `InvoiceLock` its depositor never signed and the `InvoiceFulfill` that spends it | fixed (found by review, 2026-12; never on a recorded ledger) | Rust applied the inner operations but judged only the outer `Batch`, so its operator, cosigners, replicas and fraud finder all passed it; cl refused every Batch, so a mixed quorum could cosign none. Now every inner operation is judged exactly as if it stood alone, in order, under every ruleset (DEP-02 §Batch), in both. `inspect/batch-test.lisp`, Rust `batch_rules_tests.rs`, shared vector `batch_rules.json`: also a signed lock replayed in or after a batch, one payment credited twice, one lock fulfilled twice. A Batch may carry only `DepositOpen`, `InvoiceCredit`, `InvoiceLock` and `InvoiceFulfill` (proposed; DEP-02): inside one, the node checks that read an update's operation type (a `QuorumBegin`'s vault, dormancy, exits, disputes) were all skipped too. No Batch exists in any recorded signet or regtest history (80.8 million updates read). |
| An `InvoiceCredit` that takes obligations over reserves | have (2026-12) | `inspect/reserve-test.lisp` (gate `reserve`), vector `reserve_rules.json` shared with Rust. cl's fold checked reserves only for an `OnchainCredit`, so cl members cosigned an invoice credit that Rust refuses and convicts on (`InsufficientReserves`). Now every credit, alone or in a batch, is held to reserves less an outstanding `DormancyAccept`'s total, a `QuorumBegin` must leave obligations covered, and a ledger with a quorum is held to it whatever reserves it declared (only a ledger that has begun no quorum and declared none is not; whether that one should be is open: Rust's conformance check holds it to the rule). Recorded histories scanned first (regtest and every signet relay log): none is judged differently. |
| An operator asked for an invoice it could not credit once paid (two invoices that each fit, together past reserves) | have (2026-12) | Same gate, on whole nodes: the operator counts its unpaid invoices, pending offers and an outstanding accept before promising more, and refuses the second invoice when it is asked for. Before, it issued both, took the payment and could not credit it. Rust's operator had the same gap. |
| A stranger's free `make_offer` (or `make_invoice`) for all of a ledger's room, with a distant deadline: every later deposit and invoice is refused | have (2026-12), partly open | `inspect/promise-test.lisp` (gate `promise`), vector `promise_policy.json` shared with Rust. Counting open promises (the row above) made this possible: both requests are anyone's to ask and the requester chose `max_sats` and `blocks_valid`. Operator policy now (DEP-10, never judged): an offer is open for 1008 blocks at most; promises not backed by their deposit's own balance (asked by a key of its descriptor) hold at most half the free room. Still open: the unbacked half can be taken for nothing and re-taken when it lapses, which keeps a new depositor's first funding out; shutting out existing depositors costs deposits worth a third of the room. |
| An offer held completed, expired or cancelled frees its room before its deadline, and a payment by the deadline is then owed with no room for it | have (2026-12) | Same gate; Rust `only_its_deadline_frees_an_offers_room`. cl counted only `:pending` offers, Rust none that were `Expired` or `Cancelled`. Every offer now holds its maximum until its deadline is behind the tip and the watch has read through it. Rust also dropped a pending invoice an hour after it was made whatever its expiry (up to 24 h): one paid later was neither credited nor counted. |
| One offer paid twice: each payment by the deadline is owed a credit, and only one maximum is held | open, needs a ruling | DEP-10 §Completion owes every output; §Obligation Limits holds one. The payer spends real coins to do it. |
| A lock whose `timeout_height` is past the quorum's `max_transfer_timeout_blocks` | have (2026-12) | Same gate, vector `lock_timeout_cap.json` shared with Rust. cl stored the members' cap and nothing read it: neither the operator nor a cosigner refused. Both now do, from the update's `block_height`. A refusal only, never a conviction. |
| A `MigrationCredit` that arrives after its accept's reservation lapsed (`expires_at_height + 6`) and ordinary credits took the room | open, needs a ruling | Neither implementation holds a `MigrationCredit` to reserves, and the credit is owed (`UncreditedOnchainPayment`), so the ledger then owes more than its declared reserves until the next rotation splices the migration output in. In that state both refuse further credits and `TransferComplete`. DEP-20 §8.3 does not say whether the reservation should outlast expiry once the source has migrated. |
| Equivocation; rollback depth | have | `member-equivocate.lisp`, `attack-rollback-depth.sh` |
| An operator disputes its own ledger: on a proof against itself it opens a fork and signs a `DisputeEnter` at the fork point's next sequence, then keeps signing its chain | have (found live; a rule since DEP-06 §Enter "The accused never disputes itself") | Not an attack on anyone else: it hands every member an Equivocation proof against itself, signed by its own key at one sequence, whenever a member holds both updates. A republished fork is enough: Rust ref4 on 5effb9e8 (signet Nov 19–20, CHAOS.md), proved by four members the morning after. Gates: `self_dispute.json` (both), Rust `self_dispute_vector` / `no_permitted_dispute_makes_us_equivocate` / `fork_fate_vector`, cl nodes "respectful dispute on quorum expiry" (the operator opens no fork and signs nothing). A live arm would point a member's QuorumExpired proof at an attacker operator with a pre-fix binary and check the oracle scores the Equivocation as a PASS |
| Censorship / held funds | have | `attack-censor-hold.sh` |
| Unanchored vault spend; forged anchor | have | `attack-vault-spend.sh`, `attack-vault-anchored.sh` |
| Recovery-tier spend outside any rotation or dispute | have | `attack-vault-recovery-tier.sh` |
| Stale signed heights: stamping old heights to dodge windows | idea | Heights are non-decreasing, but how stale can they be? |
| Nonsense `block_hash` values | idea | Never judged against the chain by design; confirm nothing breaks |
| Rotating with members' stale commitments (born expired) | have (as a rule) | DEP-05 born expired; no live scenario |
| Fee extraction just under the DEP-07 cap | idea | |
| Withholding a rotation tx after recording its QuorumBegin | idea | |
| Racing a challenge answer: publishing the answer late, just inside the window | idea | |
| Spam QuorumChallenges against honest spends | idea | Cost of answering at scale |

## Member and quorum attacks

| Attack | Status | Notes |
|---|---|---|
| Arm on another member's grounds by copying its carried proof into one's own DisputeEnter (allowed by grounded-arms-v7; motive is never examined) | idea | Check the copy counts exactly like the original |
| Carry a proof that verifies but accuses someone else, or an old one from an earlier vault period | have (vector) | grounded_arms.txt: wrong accused is ungrounded; an old valid proof still grounds a new dispute (by design?) |
| A groundless DisputeEnter entered first, then the real proof arrives: one DisputeEnter per live fork keeps the groundless one | idea | Race in redteam scenarios that enter disputes by hand; a member could lose its grounds |
| Colluding majority (Q7) and contagion | have | `attack-collude-q7.sh` |
| Withholding a reveal | have | `attack-withhold-reveal.sh` |
| Every participant withholds its reveal, so the lottery can't be claimed | have | `check-rearm.sh` (`:withhold-reveal`): the re-arm round recovers it (DEP-06 Phase 4, provisional) |
| The drawn winner yields its own custody (every fork yields, nobody claims) | have | `check-rearm-yield.sh` (`:yield-win`, round 1 only; the soak 30ea46ac shape): the re-arm round recovers it |
| Every voter is down (or runs a build without re-arm) through a round's scheduled windows | have | `check-rearm-late.sh` (`:hold-rearm-until`): the first recurring window re-arms the stranded lottery (DEP-06 Phase 4 step 3, ruled Nov 7) |
| An armer arms between windows, or in every recurring window with a failing pledge, to burn the four-arm bound | idea | A between-window arm counts against the bound but belongs to no window; once every armer has run out, the output stays unspent until the vault's post-expiry tiers. Untested |
| A recovery voter refuses to sign or follow the re-arm spend, below the tier's threshold | idea | Should fall through to the later tiers (1008/4032/8064); untested |
| A participant withholds in every round, burning the four-arm bound to strand the output for good | idea | The spec's named residual risk; check that honest armers' rounds still claim through the subset leaves |
| Dereliction (a member that won't confirm a disclosed fraud) | have | `attack-dereliction.sh` |
| Veto via pledge spend | have (never valid) | `attack-veto-pledge.sh`: its precondition hasn't arisen in any run |
| A member that stops cosigning entirely | idea | Not provable today (known limit) |
| Strategic seating to capture quorums | have (sim) | `analysis/seating_sim.py` |
| A receiver whose whole quorum is attacker keys (L4) | idea | Seating / trust-model limit |
| Lottery griefing: arming without ever claiming | idea | |
| A guilty majority confiscates into a lottery of its own colluders (`:lottery-include-accused`) | next | Authorised under v7, a theft under strict-lottery-v8; scenario not yet wired |
| **Deliver the proof before the updates.** Hand a member a valid proof whose fault sits past its replica's tip (or let it arrive while the member lags), so it refuses the proof as "follows an update that is not in this ledger's history" and never judges it again: the member loses its standing in the dispute (no fork, no arm, no vote) | have (vector + gates) | Regtest 1120-075609, 2026-11-20T08:02:51Z: ref7, 3 s behind 7341c3d1 at seq 4, refused four seq-9 NonConformingUpdate proofs for good. Mitigation (DEP-06 §Verification, "missing history is not invalidity"): a proof that fails while a history need (`fr:proof-history-needs` / `history_needs`) is unmet is PARKED, never refused; the ledger is caught up off the handler (`kick-proof-catch-up`; the Rust run loop's gap-fill) and the proof is judged again when its needs are met or the replica advances. Vector `proof_history_needs.json` (judge / park / refuse); node gate "a proof we cannot judge YET is parked, not refused" |
| **Flood the parked set.** Publish many proofs (valid-looking, distinct hashes) whose needs reach far past every replica, to grow members' memory or push out the one real parked proof | have (gates) | Bounded per accused ledger: 32 held, one per proof hash; when full a proof displaces the one reaching FURTHEST past the replica, or is dropped if it reaches further itself, so far-ahead junk cannot evict a proof about to become judgeable; each is held at most an hour; a progress re-judge is at most once a minute (Rust) / once a watch pass (cl). Residual: 32 x (ledgers a member cosigns) proofs of memory, and a flood can still fill a ledger's set ahead of a real proof that reaches further than the junk |
| Grief a lottery with dust: pay the lottery's address (anyone can derive it from the public arms) so "a UTXO at the lottery's script" is the attacker's coin, not the confiscation's output | have (unit) | **Fixed (Rust, branch lottery-outpoint; cl never searched by script, its UTXO scan covers only its own target address):** the lottery is claimed, re-armed and judged at its outpoint (the confiscation's output 0, or the latest re-arm spend's), never by searching for a UTXO paying its script. Rust's `claim_lottery` had taken the first UTXO at the script (`find_utxo_for_script`); `chain_backend::outpoint_tests` holds a dust coin and the real output at one script and requires the named outpoint. A redteam scenario (`:lottery-dust`, pay the address before the confiscation confirms) is not yet wired |
| Name any confirmed transaction in a `DisputeAcquire`: an armer appends an acquire whose `claim_txid` is some confirmed transaction (its own payment, another dispute's claim), and under v8's confirm-only rule members read custody as moved to it | have (vector) | **Fixed (branch lottery-outpoint, cl and Rust; DEP-06 "An acquire binds once its claim confirms", now MUST):** an acquire binds only if its claim is confirmed AND its input 0 spends the dispute's current lottery outpoint, walked back from the claim through re-arm spends to a transaction that spends the vault. Seen without malice in regtest rearm-rust 1120-090836 (CHAOS.md §Chain). Vector `acquire_binding.json` (the unrelated-payment, other-output and older-round cases); nodes gate "v8: the same confirmed claim does not bind when its lottery is another vault's". A scenario (`:phantom-acquire` with a real confirmed txid instead of a random one) is not yet wired |
| Reuse of cl's preimage across disputes of one ledger: cl derived the lottery seed from the node key and the ledger id (plus the round), so its second dispute of a ledger committed the preimage it revealed in the first. Anyone could compute cl's contribution before the second draw's arms closed and arm (or withhold) to steer it | have (gate) | **Fixed (branch lottery-outpoint, cl; DEP-06 Phase 2 "fresh per dispute and per round", now MUST):** the seed (`lottery-seed`, v2) binds the fork's `last_valid_sequence` and the chain hash at its fork point (both from our own DisputeEnter, so a restart re-derives it before the base is loaded) and the round. A fork armed by an older build is still recovered through the v1 seed. Restart gate "a dispute of the same ledger at another fork point draws a fresh seed". Rust already bound `last_valid_sequence` |

| **Grind the lottery cut against early reveals.** cl published each preimage as soon as its own confiscation proposal reached the mempool. When two proposers raced over different cuts of the arms, the losing proposal's participants had already revealed, and a proposer seeing those preimages could pick the subset (DEP-06 admits any subset of the arms counted at the confiscation's block) that makes itself win. Seen on the signet soak Nov 8–9: B `4c37ee24`, C `2e746831`, H `34ee321e`, L `900c3874` were logged "on chain; revealed" and never confirmed (the competing `90c29326`, `c58f3a19`, `a1da468e`, `477414c9` did). Evidence: `/mnt/lisp/signet/archive/cascade-20261107/` | fixed | (cl rungfix): reveal only at 3 confirmations, as deposits-rust; save a lottery only once confirmed. Scenario idea: two proposers, one grinding, assert no reveal precedes depth 3 |
| **A false theft proof by a judge that cannot rebuild a bumped vault's confiscation.** Any node that (re)starts after a vault is confiscated, or never looked while it was unspent, rebuilt the confiscation from rung 0's amounts when the rotation had confirmed at a higher rung, challenged the authorised spend, and its lapse convicted the signers (cl only; DEP-03 already said to read the rung from the spending input). Soak Nov 8: G `1707005c`, spend `df9cac8c`, Δ 6076 sats; cld4 challenged, cld2/cld3/cld4 then disputed honest A, I, K by contagion (ALARMs 2026-11-08T20:43). An attacker can cause this on purpose: bump a rotation (anyone may broadcast a higher rung) and wait for a restarted judge | fixed | (cl rungfix; spec DEP-03 clarified; vector + `redteam/check-confiscation-vault-rung.sh`) |
| **Strand a lottery by being its only Rust participant.** deposits-rust looked for the lottery over every arm it holds now; a confiscation over a valid subset (a proposer that saw fewer arms) was never recognised, so its sole participant neither claimed nor yielded and nobody else can. 751e6951 round 1 (output `343e8375`, block 4259, participant ref6 only) stranded from Nov 6. A cl proposer can do this to a Rust member deliberately by proposing over a subset | fixed | (deposits-rust: subset search in the claim) |
| **Withhold Rust's voters from a re-arm.** deposits-rust answers `lottery_rearm_sign` with "Unknown action", so a mixed quorum's tier-0 re-arm (threshold T) never gathers T. cl only ever asked tier 0: E `d5880288` round-1 lottery `543cfc26` sat at "3 of 4 re-arm signatures" for ~3000 blocks | fixed | (cl: fall through open tiers, per DEP-06 "or a later tier if fewer sign"); Rust (2026-11-14) folds round-tagged arms and, as a recovery voter, answers `lottery_rearm_sign` only for the spend it rebuilds byte for byte through an open tier; regtest `rearm-mixed` needs ref7's signature for tier 0 (threshold 2 of 2) and passes. Still open: Rust proposing and assembling a re-arm spend, arming a later round, and claiming in one. Related, fixed in cl d637db8: **slow voters.** A voter whose answer comes after the proposer's 30 s wait was dropped on every pass (d5880288, a2d44d7a: "only 1 of 3"). Late answers are now kept by sighash; regtest `rearm-slow` slows both voters past the wait |
| **A phantom DisputeAcquire outlives the fix that stops new ones.** cld7's fork of 751e6951 ends in a DisputeAcquire (seq 11) committed by the pre-69c3225 restart bug; its fork is "normal" for good, so it can never arm a re-arm round ("DISPUTE-ARMED-REARM ... state normal", 108 times). Under "no retraction" cld7 is out of that quorum; recovery depends on the remaining voters and the lower tiers | have | ruled 2026-11-10 (REVIEW 9, "yes"): under strict-lottery-v8 an acquire binds only once its claim confirms, so a phantom one deposes no one and the lottery stays live (DEP-06 §Phase 4). cl `acquire-binds-p`, Rust `claim_confirmed`; regtest `acquire-unconfirmed` (red-team `:phantom-acquire`) |
| **Rotate a fraud dispute away.** A threshold of members that never disputed cosigns the accused operator's QuorumBegin; before the 2026-11-10 ruling the freeze rule scoped every non-expiry dispute to the latest QuorumBegin, so the disputants' freeze lifted and they cosigned the accused's chain again (J unfroze this way on an expiry ground, which is correct) | have | ruled (REVIEW 8, "no"): under strict-lottery-v8 a fraud dispute freezes whatever its last_valid_sequence (DEP-05). Regtest `fraud-rotation`. **Still open:** the colluders can rotate *without re-seating* the disputants, so the dispute stands on a vault the rotation already spent (needs a ruling) |
| **Hold a quorum hostage by staying silent.** A member that never answers consent requests blocked every rotation of its operator until the quorum expired (soak A, Nov 7, cld2), handing every member a respectful-confiscation path | have | ruled (REVIEW 10, "permissionless means letting people gfy"): DEP-11 §Rotating without a silent member; the operator seats the consenting members from `drop_margin` before expiry. Regtest `rotation-drop`. Idea: a silent *majority* (fewer than three consent): only the expiry cascade remains, by design |
| **Send an old proof again and again.** Anyone can. When the fault lies before the ledger's latest QuorumBegin, every copy drew another `DisputeEnter` and another arm from each cl member, at the same sequence (signet 5effb9e8, 2026-11-20: 6 to 9 entries by each of four honest members). Proofs of two such faults, sent in turn, did the same | fixed 2026-12-16, cl (deposits-rust never entered again, but let an old fork absorb a new fault) | DEP-06 §Enter: one entry for every fault below the QuorumBegin in effect together; a fault past it gets its own. Gate `repeat-proof` (copies from a stranger, a restart, two proofs of one fault, two faults in turn, a new fault), Rust `repeat_proof_tests.rs`, vector `expiry_dispute_ends.json` (`punitive_fork_reuse`) |
| **Convict a later round's armer with a re-sent contagion proof.** After a dispute's confiscation confirms, re-send (or first send) a valid contagion proof against the ledger whose fault a round's participant cosigned. A member that enters on it adds a DisputeEnter that is still "in the current dispute" (its lvs is Q), and its grounds put that participant in `Accused(grounds)`: its arm is cut from the round's window (the round goes unspent and the next window re-arms without it) and the voters lose it, so they no longer match the lottery already on chain. Needs only one honest-but-naive member, a proof anyone can rebuild, and no key | have (vector + gates); **proposed rule, awaiting a ruling** | Seen without malice on regtest, 2026-11-21: cld364's restart re-sent its contagion proof against 12bc96d2 (02c5fffb's fault on 06a9de67, convicting 6c47523b, 9ae481d7, c30c1b29 and c5fffbbb) 10 767 blocks after the confiscation at 23996; deposits-rust ref6 entered on it at 34763, and from 01:06Z cld364 found round 2's only arm (c30c1b29, seq 11, window 24140..24146) cut and armed round 2 itself every window. Mitigation, both sides, branch rearm-round-agree: **the rule** (DEP-03 §When the set is final, spec commit kept separate): a DisputeEnter signed above the confiscation's block takes no part (no fork point, no grounds counted, no later round): cl `dispute-enter-of`, Rust `dispute_scope_final`; vector `rearm_round_agree.json` `late_enter` (c30c1b29's arm survives; without the rule the lottery no longer pays the chain's output). **Locally**: no dispute of a confiscated vault and no second DisputeEnter on a proof already entered and armed on (Rust `proof_dispute_refusal`; cl already refused in `enter-dispute`), and cl sends no contagion proof against a confiscated ledger (`contagion-target-p`). A scenario (`:resend-contagion` after the confiscation, assert the round's arm survives) is not yet wired |
| **Game the seating order.** The seated set is the current members first, then newcomers, each in consent order (`seat_consenting`); a newcomer cannot displace a current member, but among current members the earliest consents are kept. A member could race its consent to stay seated over a slower honest one | idea | operator policy, not judged; watch for it if seats become valuable |

## Rule inverters

A **rule inverter** deliberately computes the opposite of a rule that every node must compute
identically (user, 2026-11-15). Most such rules sit behind two guards: a spend or claim that honest
voters sign only if it is byte for byte the one they rebuild, and a voter threshold. Against
both, an inverter only builds something nobody else signs, and the honest result lands without it
(**self-defeating**). An inverse that wins anyway is a finding. The inverters in the harness:
cl `ADVERSARY :invert-arm-selection` (a voter and proposer on the replaced arm rule) and
`:late-rearm` (an armer that re-arms after its window closed); regtest `rearm-invert` runs both.

| Rule (DEP-03/06) | Inverse | Guard | Self-defeating? |
|---|---|---|---|
| Re-arm arm selection (DEP-06 Phase 4 step 2): each armer's latest arm inside the window, of its first four | latest counted arm, then window-filtered (both implementations until 2026-11-15) | byte-identical spend | Yes for a proposer or voter now (`rearm-invert`: refused, the honest spend lands). **It was not for an armer** under the replaced rule: a later same-round arm signed past the close withdrew it from a closed window or emptied the cut. Fixed in both (cl `pick-round-arms`, Rust `pick_round_arms`; vector `rearm_window_arms.json`) |
| **Arm `block_height` inside a closed window** (the dating every window rule reads) | sign a same-round arm with a `block_height` inside an already-closed window and publish it late (after some voters signed, or after the spend confirmed) | none: fork updates are not cosigned, so DEP-02's 6-block bound never applies; only "non-decreasing along the armer's own fork" does | **NOT self-defeating: ruled 2026-11-15 (option A, arm manifests); see §Backdated arms below.** The arm is valid and in-window, so voters who rebuild before and after it arrives build different spends, and once the spend has confirmed every node that rebuilds the round afterwards derives a different next lottery and stops following it (a liveness grief; a newcomer can backdate a first arm into the cut the same way). Raised to the coordinator |
| Accused exclusion (DEP-03 §Lottery): Accused(grounds) are neither participants nor recovery voters (v8) | include the accused as participants or voters | under v8 a confiscation whose lottery includes the accused is not authorised (REVIEW 1); the re-arm spend is byte-identical | Yes under strict-lottery-v8. **No under earlier rulesets**, which accept either reading: a guilty signing majority can confiscate into its own lottery (known; the reason for v8) |
| Re-arm window j (step 3): the first closed window with a non-empty cut | a later non-empty window | byte-identical spend | Yes |
| Four-arm bound: an armer's first four arms by sequence count | the last four | byte-identical spend (round 1: the confiscation rebuild) | Yes |
| Recovery voters: the QuorumBegin governing the fork point, minus the operator (and the accused under v8) | a QuorumBegin past the fork point (e.g. one the operator rotated in afterwards) | byte-identical spend and confiscation | Yes |
| Recovery tier: the spend's nSequence is the tier's CSV | an earlier tier | consensus (CSV) | Yes |
| Re-arm fee: `reference_feerate` × the tier's exact vsize | another fee | byte-identical spend | Yes |
| Eligibility split at the window's close (`split_at`, confiscated_at = close) | at the tip | byte-identical spend | Yes |
| Grounded arms (v7+): only grounded DisputeEnters' arms count | count ungrounded arms | byte-identical spend and confiscation | Yes |
| Winner draw: sum of (len − 16) mod n over the revealed set | another winner | full-set leaf: consensus; subset leaf: voters attest only that subset's winner | Yes |
| Reveal deadline (72 blocks) before a subset claim | attest a subset early | voters attest only past it | Yes |
| Recovery destination: only the next round's lottery output | anywhere | the voter threshold only (the script does not bind it) | **No if the inverters hold the threshold**: honest voters must not sign, and v8 removes the accused, but colluders the grounds do not accuse still count (CHAOS Nov 5 lead). The trust assumption, not a new finding |

Every "Yes" assumes the honest voters hold the threshold. Any rule can be inverted by voters who
hold it.

## Backdated arms (ruled 2026-11-15: option A, arm manifests)

**What is possible, and why.** A `DisputeArmed` is an update on the armer's own fork. Its author
signs it and nobody cosigns it. DEP-02's bound on a header's height (within six blocks of the
cosigner's tip) is a cosigner check, so it never applies to these updates. The fold asks only that
heights do not decrease along the fork. A same-round re-arm must repeat the commitment and declare
collateral, but its target and pledge may change. So any armer can sign an arm dated at or below a
block that has already passed:

- at or below the confiscation block C, for round 1;
- inside a re-arm window that has already closed, for a later round.

It can then publish that arm after the spend is signed, or after it confirms. Every rule that
reads "each armer's latest arm" up to a height then gives a later reader a different answer than
the spend's signers had. Three ways this hurts:

1. **Round 1, the judge (the serious one).**
   - Judges rebuild a confirmed confiscation from each armer's latest arm at or below C (cl
     `rebuild-matches-p` over `armers-of :until C`; Rust `rebuild_matching` over
     `collect_armers_until`). They try every subset, and each subset's E (the highest signed height
     of its arms) fixes its pledge cut and obligations.
   - Say a participant publishes, after C, a re-arm dated C that pledges a coin created after E.
     Every subset containing that armer now excludes it at its own E, and every subset without it
     builds a different lottery. No subset rebuilds the confirmed bytes.
   - A judge without a cached verdict then challenges the honest confiscation, and proves against
     its signers when the challenge lapses: the Nov 4 false-proof chain, started after the fact by
     one armer. The cached verdict is cl's `*rebuilt-confiscations*`, held in memory only: a
     restart loses it, and a new or wiped node never had it. Rust re-judges in the same way.
   - **Reproduced on regtest, 2026-11-15** (`redteam/check-backdated-arm.sh` on `0ee6c1f` plus the
     testing-only `:backdated-rearm` knob). The scenario is ledger aa5bdc01: OP cld391, C2..C5
     cosign blind (cld390, cld389, cld388, cld387), H cld386 disputes, and X cld368 and J cld364
     are honest.
     - The confiscation c57e78a0 confirmed at 12107, and J first judged it "answered by its
       anchor".
     - X then published a round-1 re-arm signed at 12107, pledging a coin created at 12111.
     - J restarted without its vault-watch state, then logged: "armer 02ad368d excluded … pledge
       confirmed at 12111, after the snapshot 12107"; "VAULT SPEND CHALLENGED … nothing we hold
       answers it; challenging (5 signers)"; and after the window "vault spend: 3d42a6c1 signed it;
       lapsed-challenge proof against its ledger c0573b85" and "4cd8690d signed it; lapsed-challenge
       proof".
     - Both are proofs against signers of an honest confiscation. 3d42a6c1 is J itself: it proved
       against its own ledger.
2. **Round 1, the landed set, past eight armers.**
   - Claimers recover the confirmed lottery's participants by trying subsets of the current arms
     (cl `lottery-paid-by`, Rust `match_landed_set`). The output script binds only keys and
     commitments, so a changed target or pledge still matches, and so does a backdated newcomer.
   - Above eight candidates the search does not run, so seven backdated newcomers on a two-armer
     dispute lose the set. Rust re-derives it on every claim pass; cl keeps the lottery it signed
     or saw, but a node that never saw it re-derives it too.
   - Rust unit test `a_backdated_round_1_arm_loses_the_landed_set_only_past_8_armers` (`32bd467`)
     asserts that behaviour.
3. **Re-arm rounds, the split.**
   - The next round's lottery was re-derived from the window's cut (each armer's latest in-window
     arm). An arm backdated into a closed window, published after some voters signed, leaves
     voters that rebuilt before it and voters that rebuilt after it with different spends.
   - Published after the spend confirmed, it leaves every later reader with a different next
     lottery, so they stop following the round: a liveness grief.

**The ruling (A).** Arms stay self-signed. A spend is judged by the arm set its signers used, not
by "latest" (DEP-03 §Arm manifests, `strict-lottery-v8` only; frozen rulesets unchanged):

- Signers publish a **manifest**: (armer, sequence) per participant, carried in a Challenge
  Answer, Kind 9112, as `round` and `arms`.
- A spend is honest iff some valid manifest rebuilds it byte for byte. Valid means each named arm
  exists, no armer is named twice, each arm is within its armer's four-arm bound and of the round,
  and each is signed in the window.
- A judge without a manifest never proves on a failed rebuild. It challenges, and only a lapse
  proves. A manifest that does not rebuild the spend is no answer.
- The set after confirmation, including the next round's lottery, is the manifest's whose lottery
  pays the confirmed output.
- A backdated arm can at most delay a spend before it confirms, while voters' views converge.

**What we accept under A.**
- Before A, leaving out an armer was provable: the judge's rebuild from every arm would not match.
  Under A it is signing policy. A spend over any valid subset of the arms is honest, so a recovery
  threshold could quietly exclude an armer it dislikes, and the excluded armer has no proof to
  publish.
- Honest signers include every armer they saw by the close, and both implementations do. The guard
  is the threshold, as for the recovery destination in the table above.
- An excluded armer loses only its chance at custody. Its pledge is never taken.

**The open future fix (B): make arm timestamps provable.** Two ways:
- *Cosign arms*, so DEP-02's six-block bound applies. This costs a cosigning round per arm, and
  the cosigners are the recovery quorum, the parties a dispute already distrusts. A quorum that
  withholds cosignatures could then keep an armer out, the veto the self-signed arm was meant to
  avoid.
- *Anchor arms* on chain or in a timestamping service, so an arm counts only from its anchor's
  block. This costs a transaction (or an external dependency) per arm, and adds latency inside a
  six-block window.

Either way, "each armer's latest arm" becomes safe to re-derive, and omission becomes provable
again. Not scheduled.

**After A, the same regtest** (`backdated-arm`, flipped to expect no challenge and no proof;
ledger 4ae05a84):
- The confiscation e05b97a4 confirmed at 12247.
- X published a round-1 re-arm signed at 12247, pledging a coin created at 12251.
- The restarted judge J logged "4ae05a84's spend e05b97a4d603a127 rebuilds from its arm manifest
  (2 arms)" and "answered by its anchor". It raised no challenge and made no proof.

Unit evidence:
- cl `inspect/node-test.lisp`: the latest-arms rebuild fails after the backdated arm, and the
  manifest rebuilds it. A manifest missing a participant, or naming the backdated arm, does not.
  A manifest published by a node that signed nothing answers for the spend (permissionless).
- Shared vectors: `arm_manifest.json` (11 cases of arm-set validity, including the newcomer and
  the nine-armer case) and `confiscation_manifest.txt` (the rebuild), both run by cl and Rust.

## Re-arm rounds, 2026-12 (scenarios arm-equivocate, window-edge, window-edge-late)

| Attack | Status | Notes |
|---|---|---|
| Arms signed exactly on round 2's window boundaries, o and o+w, with a reference voter | have | `check-window-edge.sh`: the tier-0 re-arm spend lands only if cl and Rust both put the arm at o outside and the one at o+w inside (`rearm_window_arms.json` end to end) |
| A late same-round arm after the window closed: which pledge does the claim spend? | **known-open, needs a ruling** | `window-edge-late`. The cut and the manifest keep the in-window arm, but the claim takes "the latest arm of the round" (cl `round-arm-of`, Rust `round_arm_of`; DEP-03 claim text says "the latest of that round"), so the late arm's pledge is claimed while the counted arm's is not. A winner could swap its collateral after being counted; possible `WinnerCollateralDeviation` interaction unchecked. Fix once ruled: pin the claimed coin to the arm the cut counted (the manifest's `(armer, seq)`) |
| **Arm equivocation**: two DisputeArmed at one fork sequence, different contents | **known-open, needs a ruling** | `check-arm-equivocate.sh`, cl control `(:arm-sibling ...)` (testing only), read back with `(:arm-of ...)`. Neither implementation detects it and the spec has no tie-break (DEP-03 has a content_hash tie-break for DisputeEnter only; DEP-03 and DEP-06 take "the latest by sequence"; DEP-02 forbids signing twice, but no proof covers a fork author). cl keeps the first one it received (`ingest-member-update` holds the second aside); Rust stores both (the relay dedupes by content hash), `collect_armers_in` reads in relay order, `pick_round_arms` is last-wins, and both siblings count against MAX_ARMS. Manifests name arms by `(armer, seq)`, which is ambiguous here. Effect: voters that kept different siblings rebuild different round-2 spends and refuse each other's ("the re-arm spend is not the one we rebuild", cl node.lisp, Rust rearm.rs); tier 0 never forms, and the output waits for tier 1 (1008), 2 (4032) or the timeout tier (8064). Options: **(a)** a canonical sibling (lowest content_hash) everywhere arms are collected; **(b)** an armer with two arms at one sequence is out of the cut (it cannot win; its pledge stays at risk); **(c)** extend Equivocation to fork authors, so the double arm is provable and punishes the armer's collateral; (b) or (c) with (a) so honest voters still agree |

## Quorum freeze, 2026-12 (scenario quorum-freeze)

| Attack | Status | Notes |
|---|---|---|
| An operator walks away; the quorum expires; a lottery winner holds custody and never rotates | **have (node gate); live check not yet run** | Ruled 2026-12-16: the winner rotates, within `service_response_blocks` (DEP-06 §Phase 4 "The acquirer's rotation"). `src/acquire.lisp`, gate `inspect/acquire-test.lisp`, vector `acquisition_quorum.json`, live `check-quorum-freeze.sh`. Signet 2026-12: A C E F G I K frozen in cl winners' custody. Open: a winner that simply keeps the funds (next row) |
| A lottery winner withholds its rotation (adversary switch `:withhold-acquisition-rotation`) | **known-open; needs a ruling** | Nothing punishes it: the claim output is under its key alone, so there is no vault to confiscate. The old quorum may still dispute it (DEP-06 proof 11's rule), which moves the record but not the funds |
| A winner's first QuorumBegin names a vault its quorum does not control | **fixed 2026-12 on the second attempt, cl and Rust (node gates); live check not yet run** | The first fix only asked the outpoint to pay `reserves_id`, which the winner writes itself: its own claim output, under its own key, passed. Members now rebuild the vault script from the custodian, the declared members, the expiry, ledger_hash and ruleset (DEP-05 §QuorumBegin), for ordinary rotations too, and for an acquirer's first one also want the claim moved whole (the vault descends from output 0 of `claim_txid`) and reserves at least the obligations (DEP-06 §Phase 4). What the chain view cannot tell refuses for now |
| **An accused operator freezes its ledger in the winner's hands for 300 sats**: it leaves one payment uncredited that is too small for the confiscation to pay out. The winner credited it right after its acquire, as DEP-06 §Residue had it; §Phase 4 has members refuse a QuorumBegin on a chain that credited anything before it, and by then the claim was spent into the vault | **fixed 2026-12, cl and Rust (node gates); live check not yet run** | The winner credits residue after its QuorumBegin, cosigned by the new quorum, within a deadline that leaves it half of `service_response_blocks` from there; its reserves are sized for it and members hold them to it. A chain an earlier release credited early is still begun a quorum over. `inspect/winner-residue-test.lisp`, `winner_residue.json`, live `check-quorum-freeze.sh residue`. Signet: no ledger stuck by it; regtest: one, 56e4d915, of a withholding adversary |
| A winner that stops right after its acquire never credits the residue, and proof 11 convicts it | **fixed 2026-12, cl and Rust (node gates)** | The credit had one call site. It is a step driven from the ledger and the chain, taken until nothing is left; the gates kill the winner after every update |
| A winner credits residue 1 msat, as an operator paid past its room may | **fixed 2026-12, cl and Rust** | Proof 11 wants the payment's whole value (`unhonoured_obligation.txt`, `short`): the winner's reserves were held to it |
| A payment is proven only once the winner's custody is past, to convict it on what it could not know | **fixed 2026-12, cl and Rust** | Proof 11 wants the payment on record before the acquire, on the winner's chain or an armed participant's fork (`late`, `late-on-a-fork`) |
| A stranger publishes a fork of its own with that record on it, or a copy of a member's it did not sign | **refused, cl and Rust** (`late-on-a-strangers-fork`, `late-on-a-forged-fork`) | Only members of the confiscated vault's quorum count, each update under its signature |
| A member of that quorum signs such a fork after the custody change, its heights written back | **open: needs a ruling** | A real payment nobody had proven, and one dishonest member, convict an honest winner that never saw the record. Before the on-record rule any proven payment did, so this is narrower than it was. Counting the winner's own chain alone would close it, and would let a winner leave a payment off its record and keep it |
| A credited migration's output is swept by the confiscation, or confirms too late for it: the winner can never rotate again | **fixed, cl and Rust (node gates, vector `migration_custody.json`)** | The fold still held the rotation to splicing that outpoint, and refused any new `DormancyAccept`. The winner's quorum lapses in the end and it is disputed. A `DisputeAcquire` now clears it. One that confirmed after the snapshot stays at the old vault's script, where nobody's rotation reaches it: the depositors are owed it all the same, and the winner bears it |
| A winner accepts a migration itself: its credit is judged as residue of the confiscation it won by | **fixed, cl and Rust (node gates, same vector)** | The credit was refused without that confiscation, so proof 1 stood against an honest receiver; with it, the output was never to be spliced and an entry it had paid alike was dropped. Only an accept made before the acquire is judged so |
| Strangers take the acquirer's quorum: advertise several operators, with keys ground to sort first | **fixed, cl and Rust (node gates, vector `seats`)** | Five strangers of seven were seated, enough for tier 0. Former members come first, outsiders only fill up to three, never alone, need `min_member_collateral` in vaults verified on chain, and are asked in random order. Remaining: that collateral may sit in a vault the stranger's friends control, and a quorum of three needs one signature from expiry + 720 on |
| A winner moves value before its QuorumBegin, when nobody cosigns | **refused by members; validity unruled** | No member cosigns a QuorumBegin on a chain holding anything but the quorum's operations since the acquire. A replica still accepts the operations themselves. Option, needs a ruling: a ruleset under which they are invalid |
| A vault funded for a quorum that lapses before its QuorumBegin is recorded | **fixed, cl and Rust (node gates)** | It is moved through its own tiers into the next quorum's vault (`acquisition_sign`, DEP-06 §Phase 4) |
| Consent requests make a member read the relays for any ledger, on every request | **fixed, cl and Rust** | At most once in 10 s a ledger (DEP-05) |
| A winner whose quorum lapsed 8064 blocks ago records a QuorumBegin no member cosigned | **open: validity unruled** | The inherited expiry's tier 3 asks no cosignature, so an unattested vault is valid. Both implementations refuse to record one by policy (a majority of the new quorum); no member refuses to accept one. DEP-05 §QuorumBegin, "from PreQuorum", reads as asking a majority always |
| The quorum lapses again under the new custodian and is disputed and acquired a second time | have (node gate, cl) | `acquire-test.lisp` "acquired again". It found stale confiscations, ladders and forks of the first dispute judged as the second's |

### The winner's seat, on signet's data (2026-12-16; branch `winner-seat`)

A run of the release candidate on an isolated copy of signet (2026-12-16) had honest winners disputed, and
could not seat a quorum across implementations.

| Finding | Status | Notes |
|---|---|---|
| **An honest winner is disputed as `quorum_expired` the moment it wins** (deposits-rust) | **fixed, Rust (node gates); cl entered none on its own, and is now gated too** | Until the winner's `QuorumBegin` the ledger still names the expiry of the quorum the dispute ended. ref6 opened 30 such disputes in 24 minutes (the release before it: none) and then refused to cosign for two winners it had consented to join. DEP-06 §Phase 4; vector `acquisition_quorum.json`, `expiry_ground`. The gate is where a dispute is entered, so every caller passes it: the sweep, a peer's entry, a 9103 notice, and a `QuorumExpired` proof, **which anyone can broadcast** against any winner (found on review of the first fix, which missed it). An un-armed one an earlier build entered is dropped at the next start, before anyone is answered, and before a dispute on a proof at the same base, which it would have blocked |
| **A winner's proven misconduct could not be disputed before its `QuorumBegin`** (cl) | **fixed, cl (node gate); Rust was sound** | `%enter-dispute` read the vault the first dispute confiscated as this one's and refused ("its vault was confiscated"), proof 11 included. It enters now and signs nothing after the entry: there is no vault to take. No arm is possible either in deposits-rust, which refuses a `DisputeArmed` without an active quorum |
| **A cl winner could never seat a reference member** | **fixed, cl and Rust (node gates); live modes `quorum-freeze-cl-rust`, `quorum-freeze-rust-cl` not yet run** | The consent request named the acquired ledger, where a reference member is silent. A member is asked at a ledger it operates: the recorded one, then up to two others of its own. Seen on regtest 1216-smoke4: cld1900 asked ref6 (02a41759) and ref7 (02c1e295) for a seat in 1108010e at that ledger's own id; both dropped it at debug level, and both show as "did not consent" |
| A request that names a member at a ledger it does not operate got silence (deposits-rust) | **fixed (Rust, node gate)** | The node hears every request; `handle_ledger_request` dropped one about a ledger not its own before the handler could say so. Now a consent request that names it is answered, and deposits-rust names the member in its own requests. Requests about ledgers it neither holds nor follows share one worker: a worker each would be a task, kept for good, for every id a stranger makes up |
| **Anyone can say no for a member** (cl), or end the wait with a consent nobody signed (deposits-rust) | **fixed, cl and Rust (node gates)** | A request's id is public. cl took the first answer, deposits-rust the first success, whoever sent it: one key watching the relay kept a winner from seating anybody. A consent counts on the member's signature; a no, when the member's key signed it or one the answer carries its delegation for (DEP-05 §Consent). deposits-rust dropped every no and waited out 60 s for each |
| **A round waits out the silent though its seats are filled** | **fixed, cl and Rust (node gates)** | 180 s in cl, 29 of the 72 blocks the winner of 1108010e had. It ends when the seats are filled; a consent that comes later is recorded whole, before the round closes, or not at all. Former members are asked first and alone |
| A former member that is down, when the rest cannot fill the quorum | **narrowed; open** | It is waited for, up to 180 s in both, before an outsider is asked: the price of not letting a quick stranger take its seat. Asking at up to three of its ledgers had made that 540 s in cl, more than 72 blocks at regtest's pace; the wait is now shared between them |
| **deposits-rust signs again at sequences it has signed, on its own dispute forks** | **fixed (Rust, node gate)** | An arm copied our quorum's members onto the fork and signed them in memory, then failed, for want of an active quorum, before anything was saved. The publication retry sent them from memory, and each restart, finding them missing on disk, signed them again under a later header (signet 53ab052b seq 7-11, 9dd28e1e seq 9-13). The sign-once guard asks whether the update in hand is already signed and what the disk holds; neither knew. Members are signed only on a fork that can arm, saved at once, and a fork is saved before it is published, whoever signed it. What ref6 published twice on signet stays published |
| A deposits-rust wallet could miss an answer that landed before it listened | **fixed, Rust (000758b, branch `rung-finality-3`); not an attack** | `wait_for_response` saw only what arrived after it took its notification receiver, so an earlier answer read as a timeout. Found here as well, by two tests of `wallet_verify_tests` failing on a busy host |
| Both `verify_quorum_expired` still call a proof on the inherited expiry valid against a winner | **open (read); harmless now** | Nothing acts on it: neither implementation enters that dispute (first row). A reader that shows proofs to people would show a wrong one |
| A dropped expiry dispute, then a dispute on a proof at the same base: two `DisputeEnter`s of one member at one sequence | **have; by the rule** | What §"What a yield must say" `superseded_by` provides for: a punitive entry at a sequence not below the un-armed one's. cl has done so since 2026-11-24. The dropped fork's file is kept (`.jsonl.void`) |

### Before signet restarts (2026-12-16; branch `restart-ready`)

| Finding | Status | Notes |
|---|---|---|
| **A member leaves a lottery it is still in, on a confiscation that never confirmed** (cl) | **fixed, cl (node gate); Rust sound by reading** | `confiscations.txt` listed whatever confiscation a retired fork held, confirmed or not: 17 of 111 entries on signet name transactions in no block. `lottery-output-spent-p` read "bitcoind has no such output" as "claimed", so cld2 yielded a lottery one block after its confiscation. A fork's confiscation is now listed once confirmed, and an entry counts while the chain holds its transaction, asked whenever the list is read; a bitcoind that does not answer empties nothing. The output counts as spent only where its transaction is confirmed. deposits-rust's `known_confiscation_txids` is only ever inserted into; how its durable `lottery_completed` marker is set was not examined beyond the claim and yield pass |
| **The same false entry hid a vault theft** (cl) | **fixed, cl (node gate)** | `reserves-confiscated-p` took the spent vault as the listed confiscation's doing, so no member disputed a spend that nothing authorised. The gate runs the theft beside a false entry: on the old source no member disputes it |
| A dispute entered over a vault already spent (cl) | **fixed, cl (node gate); Rust had it** | Over before it starts (DEP-03 "When the set is final"). Refused once a block holds the spend, unless that spend is what is disputed, or the custodian has begun no quorum and so has no vault |
| An answer taken off the wire by one wait was lost to another (deposits-rust, 000758b) | **fixed, Rust (four tests that fail on 000758b)** | The fix for the missed answer (above) kept one queue for all waits: two waits at once took each other's answers; a wait dropped midway lost what it had read; a busy relay's other answers pushed ours out; and a second receiver beside the node's loop held every message in memory. Answers to our own requests are now filed by request id, by one reader, bounded in number and age |
| 32 forged answers sent before a wait begins crowd out the real one (deposits-rust) | **open; a timeout only** | A request id is public, and the first 32 answers to it are kept until somebody waits. A wait under way takes each as it comes. Nothing forged is believed: every caller judges what it takes |

## Depositor and wallet attacks


| Attack | Status | Notes |
|---|---|---|
| Malformed and oversized descriptors | have (vector) | `descriptor_validity.json`; refusal-only rule |
| Replayed / duplicated requests, nonce reuse | have (vector) | `nonce_delivery.json` |
| Nonce window edge, a nonce replayed after its entry was garbage-collected, a nonce flood | have (2026-12) | `check-nonce-window.sh` (scenario `nonce-window`): expiry at tip+1008 commits and tip+1009 is refused `ExpiryBeyondWindow` (both bounds parsed from the refusal, else "proves nothing"); a byte-identical replay after its entry was dropped meets its own expiry, never a second commit; 40 transfers do not slow down. `nonce_window.json` +2 cases (13), cl and Rust. `devnet/hostile-wallet.lisp` gained `HOSTILE_NONCE` and an `exit` action |
| Dust exits and policy exits designed to cost the operator fees | idea | DEP-20 / DEP-21: exits pay their own fees |
| Mass dormancy or migration storms | idea | |
| A stranger's `TransferLock` under the ledger's tag makes a wallet reveal its preimage | fixed (2026-12, found by audit; `wallet-verify`, not run live) | A swap, a courier send and a bridge receive each waited for "a lock that pays us" in whatever a relay returned, then published the preimage in a plaintext `transfer_complete`. A lock signed by anyone did; the counterparty takes its own leg and the wallet is never credited. Wallets now read a ledger's **verified chain** (from the `LedgerOpen` the id derives from, each update authentic, by whoever could write it, cosigned at its tier's threshold, applying, breaking no rule; shared vector `verified_chain.json`, DEP-02 "A reader without a replica") and reveal only against a lock pending on it. Test `a_forged_lock_releases_no_preimage` (Rust), cl gate; cl a9193ce, Rust e636a92 |
| Anyone answers for the operator | fixed (the same) | A response was matched by its request's public event id alone, in the Rust wallet, the cl wallet and the web wallet: a made-up balance, a `make_offer` funding address of the attacker's (the user pays it on chain), a false exit or lock confirmation, a courier's deposit. A response counts only from the operator the verified chain names or the delegate its own advertisement names; a ledger whose chain cannot be built is UNVERIFIED and is sent nothing that moves value |
| The LNURL gateway hands a payer someone else's invoice, and publishes a zap receipt for a payment that never happened | fixed (Rust f3574c6; the new path has no test) | It served the first Kind 20102 that quoted its `make_invoice`, and took any Kind 9100 event tagged with a payment hash as the credit |
| A stranger's advertisement, `QuorumAddMember` or `DisputeAcquire` read as the ledger's | fixed (the same) | The newest Kind 39100 by anyone set fees, the delegate and `current_block`; a stranger's `QuorumAddMember` seated a cosigner; `ledger show` and `custody` named a stranger custodian |
| The web wallet shows "Received" for any event tagged with its deposit | fixed in part (Rust 8016921) | It now proves who opened the ledger and takes answers from that key or its delegate, but does not check the chain: after a custody change it refuses the new custodian and times out |
| What still reads the relay unverified | open | The hub's admin client takes any response (it learns the delegate only from an advertisement that may not exist yet); `deposits-tools` (`audit-balances`, `replay-ledger`, `legacy-recover`, `migrate-snapshot`, `discover`) and the explorer pages decode whatever is tagged |
| A courier locks 1 msat on leg 2 and claims leg 1 | open | Courier send does not check the leg-2 lock's amount |
| A leaked delegate key redirects a deposit | fixed (2026-12-16) | The wallets take a funding address only under the operator's own signature and a seated member's cosignature (DEP-10 §Offers). A delegate can make neither |

## Proofs from replayed state (DEP-22 draft)

| Attack | Status | Notes |
|---|---|---|
| A judge with corrupted state (double apply, gap, wrong baseline) publishing a proof that looks real | have (incidents) | Oct 30 23:33Z on F, Oct 31 fee baseline. Inject with a switch that perturbs one replica's state; expect refusals, never proofs |
| An operator whose item pointer skips an update (to hide a debit) | idea | DEP-22 item fork proof |
| An operator committing a wrong snapshot root when moving to v7 | idea | The last replay-judged conviction under DEP-22 |
| An operator pointing an item at an update on another branch | idea | Should surface as Equivocation |

## Who may ask (request authorization, 2026-12)

Every action a node answers over the relay, who may ask for it, and what enforces that. The code's copies
are `+request-rules+` (cl `src/node.lisp`) and `REQUESTS` (deposits-rust `node/request_auth.rs`); each is
read before anything is dispatched, an action missing from it is refused, and a test compares it with the
dispatcher (`inspect/request-auth-test.lisp`; `request_auth_tests.rs`). DEP-04 §Who may ask is the rule.
A sender is the key that signed the event, or the seal of a gift-wrapped one.

| Action | Who may ask | What enforces it | Was it enough? |
|---|---|---|---|
| `deposit_credit` (Rust) | the operator or its registered admin | sender; taken once, within 600 s of signing | **No: anyone.** Credited any amount up to reserves minus obligations to any deposit; members of both implementations cosign a credit that names no payment; the balance is spendable and exits like any other. Fixed |
| `quorum_add`, `_remove`, `_join`, `_begin`, `_upgrade` (Rust) | the same | the same | Sender yes (since the acquire-rotation branch); an old request could be sent again after a restart. Fixed |
| `bump`, `health_ping` (Rust) | the same | the same | **No: anyone.** A wallet sync, and a cosigned `FeeCollect(0)` on the ledger, per request. Fixed |
| `dormancy_offer`, `_accept`, `_notice`, `_credit` (Rust) | the operator's key | the same | Sender yes; replay as above. Fixed |
| `ledger_open`, `ledger_drop`, `admin_*`, `advertise_*`, `liquidity_*` (Rust) | the operator or admin, gift-wrapped | sealed sender; taken once, within 600 s | Sender yes; replay as above (`admin_buffer_drain` moves money). Fixed. `admin_resync_owned` never reached its handler: fixed |
| `custody_transfer_sign` (Rust) | nobody | removed | **No: anyone.** It signed any 32 bytes the requester sent with the operator key: ledger updates, cosignatures, vault spends, Nostr events (so every row above). Its "violation" check compared the wrong hash, so any ledger of two updates passed, and nothing called it |
| `cosign_offer`, `cosign_invoice` (both) | the ledger's current operator: its key, or one it attests (`v`/`va`) | sender or attestation; the offer names that operator; the member is seated and does not dispute it | **No: anyone.** The signature is DEP-06 evidence of the operator's debt, on an address or payment hash of the requester's choosing. Fixed. Rust also cosigned invoices for an operator it disputed, and offers for another ledger of an operator it knew; cl cosigned invoices without a seat. Fixed |
| `cosign_update` (both) | anyone | the update carries the operator's signature and is checked as any update; `catchup_gate.json` bounds the work | Yes |
| `consent_request` (both) | anyone | the ledger's history proves its operator; the seat binds nothing until its `QuorumBegin` | Yes. Open: each writes a `QuorumJoin` on the member's ledger |
| `rotation_sign`, `acquisition_sign`, `confiscation_sign`, `lottery_subset_attest`, `lottery_rearm_sign` (both), `forfeit_sweep_sign` (Rust) | anyone | the member rebuilds the transaction from the ledger's history and signs only its own rebuild | Yes |
| `cooperative_refund_sign` (Rust) | anyone | the same, and the reserves are seen never funded | **No**: a failed lookup counted as "never funded". Fixed |
| `lottery_reveal` (both) | anyone | a preimage counts only if it opens a commitment | **No (Rust)**: any request made the member publish its own preimage, before any confiscation confirmed, so whoever arms or proposes next picks the winner (DEP-06 Phase 3 forbids it). Fixed; what is kept is bounded |
| `theft_sign` (cl) | nobody | answered only under a red-team switch | Yes |
| `transfer_lock`, `exit_request`, `exit_cancel`, `pay_invoice` (both), `withdraw` (Rust) | the depositor | the operation's witness, one use (DEP-17), checked by every cosigner | **Not across ledgers: open, below** |
| `transfer_complete` (both) | who holds the preimage or scalar | the lock's completion script | Yes |
| `deposit_open`, `make_offer`, `make_invoice` (both), `quote_invoice` (Rust) | anyone | Rust: deny and allow lists, attestation; a receive witness where the deposit asks for one | Yes. Open: unpriced, so a stranger grows the ledger and the offer list |
| `complete_offer` (both) | anyone | the amount and address are read from the chain | Yes |
| `balance_query` (both), `offer_status`, `custodian_query` (Rust) | anyone | public data | Yes |
| `health_status` (Rust) | anyone, for "up"; the operator or admin for the rest | sender | **No**: relays, ledgers and pending invoices for anyone. Fixed (a bootstrapping operator times its candidates with it, so it still answers) |
| `resync` (Rust), `ledger_history` (cl) | anyone | a budget per ledger (64 ranges per 30 s) or per requester | Rust's was per range, of the requester's choosing, and grew without bound. Fixed |
| `delivery_embed` (both) | anyone | by design (DEP-12) | Open: each is one cosigned update on the member's ledger, unpriced |
| `request_route` (cl courier) | anyone | addressed; its leg is paid first | **No**: a second request for a hash replaced the first one's destination, so the payment failed. Fixed |

**Other events.** A Kind 9103 dispute notice (Rust; cl reads none) from anyone forked the ledger on every member that read it, at the
sequence it named, and before `grounded-arms-v7` the member went on to dispute. It now counts only signed by a seated member, and with
a proof to cite where arms need grounds. Kind 9101 proofs and 9100 updates prove themselves, except as below.

**Replay.** cl remembers the last 5000 event ids and takes nothing on the operator's word from the relay. Rust's memory of events is
rotated and did not outlive a restart; requests on the operator's word are now kept on disk for as long as they are fresh. An `l` tag is inside
the signed event, so a request for one ledger is none for another.

**Ports.**

| Port | Bound to | Who | Enough? |
|---|---|---|---|
| cl control socket (`src/daemon.lisp`): credit, quorum, vault, red-team switches | 127.0.0.1 | any process of any user on the host; no token | Only on a host of one's own. A web page could make a local browser POST commands to it: it now hangs up at the first line that is not one. Open: a token |
| Rust admin API (`admin_api.rs`) | 127.0.0.1:8765 (`--admin-bind`) | bearer token, file mode 0600 | Yes; `/` alone is open, and static |
| Rust metrics (`--metrics-port`, off by default) | 0.0.0.0 | anyone | Read-only, but public when enabled: should default to loopback |
| deposits-signer | Unix socket | an allowlist of node keys | Yes |
| bridge and htlc-agent status | 127.0.0.1 | anyone local, and any web page (`Access-Control-Allow-Origin: *`) | Read-only; `/deposits` and `/routes` tell a web page the agent's deposits and routes |
| deposits-lnurl | 0.0.0.0:3000 | anyone | Public by purpose; it holds no operator key |

**Open, for a ruling.**

| Attack | Status | Notes |
|---|---|---|
| A depositor's signature on one ledger, sent to another (both) | **open, shown** | The DEP-17 preimage names no ledger, and a deposit id is the hash of its descriptor, so one key has one deposit on every ledger. A payee sends the payer's `transfer_lock` to a second ledger and is paid twice. The wallets here use a new key for each deposit; nothing makes others |

**What a depositor signature that names its ledger would touch** (nothing of it is done).
A ledger id in the DEP-17 operation preimage, under a new ruleset (an argument, or preimage version 2):

| Where | Count |
|---|---|
| Encoders of the preimage | 3: cl `dep17.lisp`, `third_party/rust-miniscript` `calculus/encode.rs`, the web wallet's `vendor/dep17.js` |
| Builders of an operation to encode | cl 2 (`operation->dep16`, the receive operation in `dep16.lisp`), Rust 2 (`to_dep16`, `receive_op`), web wallet 4 |
| Production signers | cl 5 calls in `node.lisp`; Rust 5 (`ledger.rs` 2, `signing.rs` 2, `admin.rs` 1); web wallet 3 (`signOp`, `signOpAsWitness`, `signReceiveWitness`) |
| Production checks | cl 1 file (`conformance.lisp`, 5 calls: the ledger is at hand); Rust `Dep16Authorizer` (2 entry points, reached from 6 calls in `ledger_state.rs`, 2 request handlers and 1 tool) |
| Vectors that pin a sighash or a depositor signature | 16 `calculus/*.json`, `exit_settlement.txt`, `nonce_delivery.json`, the web wallet's 2 `sighash-pinned` tests. Under a ruleset gate none changes; each needs a new-form twin |

A wallet must know the ledger's ruleset before it signs, and a receive authorization, which is no ledger
operation, must name the ledger too. The check itself is one comparison; the gate and the three encoders are the work.

## Evidence made by others (2026-12)

| Attack | Status | Notes |
|---|---|---|
| An uncredited-payment proof made of nothing (both) | **fixed** | A stranger with a key of its own and a made-up txid had every member enter a punitive dispute against an honest operator, and was paid `amount_sats` from the vault. Now the offer's or invoice's cosigner must have been seated by the accused, and the payment is read from the verifier's own chain: in the named block, to the offer's address, before its deadline, at least `required_confirmations` deep at the proof's update. The amount owed is the chain's. A chain that cannot be read is no verdict: the proof is parked and judged again. DEP-06 §The cosigner, §The payment; `offer-evidence-test.lisp`, `offer_evidence.json`, `offer_confiscation.json` |
| The same by one seated member, with an offer (both) | **fixed** (2026-12-16, ruling 3) | It cosigned an offer its operator never made, for a payment of its own, or for one that happened between strangers: every member confiscated an honest operator's vault and paid that member 8,914 sats of it. The operator signs its offers now, and an offer it did not sign is no evidence. "Signed offers" below; `signed-offer-test.lisp`, `signed_offer_tests.rs` |
| The same with an invoice (both) | **fixed** (2026-12-16) | Run on a whole Rust node: a seated member cosigned an invoice its operator never made, with any preimage (a payment between two strangers gives one to both), and an honest member disputed the honest operator. "Signed invoices" below; `signed-invoice-test.lisp`, `signed_invoice_tests.rs` |
| Whoever paid an invoice that was credited convicts its operator (both) | **fixed** (2026-12-16; DEP-06, proposed) | Run on a whole Rust node: the payer cites an update from before the credit, and nothing tied that update to when the payment was known. No colluding member is needed: the invoice is genuine. Read on 2026-11-04 (docs/CHAOS.md) and left then |
| A spoiled copy makes a member forget a proof it keeps (both) | **fixed** (2026-12-16) | A proof that waits for an update or for the chain was kept under its proof hash, which covers neither signatures, nor the block, nor the proof update. Anyone who saw it could publish a copy with a false cosignature: refused, and the genuine one dropped with it. Run in both (`offer-evidence-test.lisp`, `offer_evidence_tests.rs`); kept by every term now |
| False proofs leave no room for a true one (both) | **fixed, one limit** (2026-12-16) | Proofs of every type that cannot be judged yet wait in one place, 32 to a ledger, so 32 false ones a stranger made (one true offer, payments that never were) kept a true one out, or took its place by needing less. After a set was full the member reads the ledger's proofs from the relays again each minute until it can judge them. Run on whole nodes in both (`offer-evidence-test.lisp`, `false_proofs_crowd_no_true_one_out`). The same crowd hid a true proof from the readers that asked a relay once: what a confiscation owes (Rust read the newest 200, cl the relay's one answer) and a confiscation's proof type (Rust, the newest 50). They read to the end now, 40 pages at most. **Limits:** more than 20,000 events, or more than a page of them stamped with the very second of the true one, still hide it; its sender must publish it again. A dropped proof is judged up to a minute late |
| Memory for proofs about ledgers nobody holds (both) | **fixed** (2026-12-16) | Anybody can open ledgers and name them in proofs. *cl* kept a contagion proof under whatever ledger it named, 32 to each. *Rust* fetched every ledger a proof named and held it for good, in memory and on disk, fetched each again in the background, and kept a time for each. Now both keep a proof only under a ledger they cosign, 32 proofs and 256 KiB to each; Rust holds at most 8 ledgers, and 64 MiB, for proofs alone. Run as a flood of 300 proofs, and 12 real ledgers, in both or where it applies (`offer-evidence-test.lisp`, `a_flood_of_strangers_ledgers_takes_bounded_room`) |
| A proof published before we cosign the ledger is lost (both) | **fixed** (2026-12-16) | Found with the one above: a proof about a ledger we do not cosign was dropped, and nothing looked for it when we came to cosign that ledger. Its proofs are read from the relays then. Run on whole nodes in both |
| Reading a crowd of proofs takes memory for all of it (both) | **fixed** (2026-12-16) | Every reader of a ledger's proofs held up to 40 pages of 500 at once, as large as a relay takes them: over 1 GB. They hold one page now, and the next waits until it is judged |
| cl: verdicts on vault spends, answers and arm manifests about any ledger, and log lines, kept for ever | **fixed** (2026-12-16) | Read, then run except the verdicts: 1,024 verdicts, by digest and not by the proof's text; answers and manifests of 64 ledgers we do not hold; the newest 50,000 to 100,000 log lines in memory (`node.log` has all). deposits-rust holds answers for a ledger only when there are any |
| A restart forgets the proofs that wait, and no node reads those published while it was down (both) | **open** | The subscription starts a few seconds (Rust) or a minute (cl) back, and what is loaded at the start is not taken for newly cosigned. Read, not run. Reading every ledger's proofs at the start would close it, at the price of judging old ones again |
| Proofs that come faster than they are judged (both) | **open** | They queue without a bound, like every other kind of event. Read, not run |
| One proof read two ways (cl and Rust) | **fixed** (2026-12-16) | A JSON key named twice, a missing or mistyped term, a migration's field beside an offer's, hex with a digit too many. "One reading" below; `proof_reading.json` |
| A payment recorded under another proof than the one that convicts (both) | **fixed** (2026-12-16) | Proof 11 asked whether *a* record named the payment. A participant could record a copy that shows nothing owed (an unsigned offer, another amount, an update too early), keep the true proof to itself until the residue was due, and convict the honest winner. The proof must be on record byte for byte. `unhonoured_obligation.txt` "late-unsigned-on-a-fork", "late-other-amount-on-a-fork" |
| An altered copy of an honest update as an `Equivocation` (both) | **fixed** | The operator's signature covers the cosignatures' bytes, not the `member_ledger_hash` beside each, which `content_hash` covers. Anyone could alter one and convict the operator of signing twice. The operator digests are compared now. DEP-06 §What a signature covers; `equivocation_detect.json` |
| An honest armer written into a fault (both) | **fixed** | The keys a dispute's grounds convict (DEP-03: out of the lottery) were read from the faulty update's cosigner pubkeys, and from any 64 bytes in a vault spend's witness. A disputant could rename a cosigner, or fill a rival's empty slot, in the copy its `DisputeEnter` carries. Only signatures that verify count. `lottery_accused.txt` |
| A stale cosignature (Rust; cl refuses the type) | **fixed; the type now convicts no one** | The verifier checked neither the cosignature nor the accused, and accused the **operator**: an old hash written beside 64 zero bytes had an honest operator's ledger confiscated (the end-to-end test did just that), and so did one member that declared an old hash. The accused is now the member that declared it, by a cosignature that verifies. A proof names one ledger, the operator's, so no ledger of the member's is at stake: to punish it needs a field, a ruling. And it needs a rule on time first: a member that cosigns and then advances its own ledger in the same block looks stale though it is not |
| A claim that deviates from an arm nobody signed (Rust; cl refuses the type) | **fixed; two cases cannot be judged** | Type 7 took any `DisputeArmed`, unsigned, in any key's name, beside any transaction on the chain: a stranger could have any operator's ledger disputed. The arm must now be the accused's and the claim its own. It also bound the claim to no arm, so a winner's honest claim of one ledger beside its older arm on another (or of an earlier round) read as a deviation: the arm must now be the one the claim's lottery was built from, which the claim's leaf shows (it holds that arm's `commitment_hash` for the claimant's key; DEP-03 §Claim transaction). And the claim is read in the named block of the verifier's chain, where before any block on the chain would do. Open, below: a sole participant's leaf holds no commitment, and a same-round re-arm that kept its commitment |
| A vault spend in a block it is not in (both) | **fixed, shown** | Proof 10 required the block it names on the chain, never the spend in that block, and judged the spend at that block's height. A confiscation is the rebuild as of its block (the eligibility cut), so a copy of a **real** confiscation's proof naming a block from before its arms rebuilt nothing, found no answer, and convicted the confiscation's honest signers, on a `QuorumChallenge` the accuser signed itself and dated as it liked (`node-test.lisp`: `(T NIL)` before the fix). A rung that was signed and never confirmed could be proven in any block too, where its `QuorumBegin` could not be found. The spend is now read from the verifier's own chain as a payment is: absent rejects, an unread chain is no verdict and the proof is parked and judged again; the answer is looked for at the chain's height. The members-of-a-dropped-rotation case I first suspected does not arise by itself: a member signs rungs only for a final `QuorumBegin` (DEP-03 §Rotation ordering) and holds the answer. All 81 recorded proofs (23 spends) name the block their spend is in. `vault_spend_anchor.txt` (`chain` lines), `vault_spend_tests.rs` |
| A copy naming a wrong block silences the right proof (cl) | **fixed** | The verdict cache for a vault-spend proof was keyed without its blocks, so a rejected copy answered for the genuine proof for ten minutes, and it was then dropped, not parked. The key holds the blocks; a rebuild's miss, cached by txid, no longer depends on a height the prover chose |
| A lapse judged where answers could not be read (both) | **fixed** | DEP-06 says no verdict, judged again. Rust logged the proof as rejected and counted it Ungrounded as a disputant's grounds; cl returned "unknown" and then dropped it. Both park it now |
| A second payment to an offer; an offer the operator forgot (both) | **fixed** | The evidence against an operator is its cosigned offer and any output paying the address by the deadline: no completion need be sent. Rust credited the first output it found and then held the offer completed (a second payment, a second output of one transaction), refused a completion of an offer it had marked expired, and watched pending offers only. cl kept offers in memory (a restart forgot them: "unknown offer"), credited one payment, and watched nothing. Each left a real payment uncredited and the proof of it true. Both now credit every qualifying output once, told apart by the ledger's `OnchainCredit`, keep the offer on disk, and watch every offer's address until 144 blocks past its deadline. DEP-10 §Completion; `offer-evidence-test.lisp`, `every_payment_an_offer_is_owed_is_credited_once` |
| A guilty cosigner writes itself out of its own grounds (both) | **open, shown** | Only a cosignature that verifies names a signer (the row above). So a member that cosigned a real fault spoils its own entry (its `member_ledger_hash`) in the copy its `DisputeEnter` carries: the operator's signature still verifies, the fault is still a fault, and that copy does not accuse it. Members that enter on its broadcast carry its copy. It keeps its place in the lottery of its own fraud unless some entrant carries the copy the operator published. `lottery-test.lisp` and `a_cosigner_that_spoils_its_own_entry_hides_from_that_copy_only` state it. Proposal below |

**A guilty cosigner hides: what would close it.** The cosignature's 64 bytes cannot be altered (the operator signed
them); only the pubkey and `member_ledger_hash` beside them can.

| Option | What it does | Cost |
|---|---|---|
| A. The operator digest covers each cosignature's pubkey and `member_ledger_hash` (recommended) | No altered copy verifies at all: this row, the forged equivocation and the renamed cosigner are closed at the root, and `content_hash` becomes safe to compare again | A new digest tag under a ruleset (DEP-18); every update signed under it. No wire change. Updates under earlier rulesets keep today's rules |
| B. A spoiled slot is tried under every seat | A slot that does not verify is tried under each key of the quorum governing the update, with the stated hash: a renamed cosigner is found again | Finds a changed pubkey, not a changed hash (the hash is the signed message, and nothing recovers it); needs no ruleset but only narrows the hole |
| C. Entrants carry the fullest copy | A member entering on a received proof looks the fault up by operator digest (its store, the relays) and carries the copy on which most cosignatures verify | No format change; closes it wherever one honest entrant can find the published copy. Policy, so a colluding set of entrants is not bound by it |
| D. Grounds must carry a copy whose every cosignature verifies | The spoiled copy is no ground | Rejected: an operator adds one junk cosignature to its own fault and no copy of it is ever a ground |

**Offers: what the signed range settled, and what is open.** The operator signs the offer's minimum and maximum (below).

| Question | Now | Open |
|---|---|---|
| A payment below the offer's minimum | Not credited (DEP-10), and no evidence (DEP-06): a verifier reads the signed minimum. Before, a payer sent dust to an offer's address and the honest operator was convicted | - |
| A payment above the maximum, or more payments than the operator reserved room for | Credited up to the maximum and as the room allows (next section); a proof of it stands whatever the maximum | Ruling 7 (v10): an offer owes at most its maximum in total. The verifiers can read it now and do not use it |
| The amount of a credit | Any `OnchainCredit` that names the output answers the proof, for any amount | With ruling 7: min(value, what is left of the maximum) |
| What the confiscation pays | The output's full value on the chain | With ruling 7, the same cap |

### An offer paid again and again (2026-12-16; found by review; limited by policy, the rule open for a ruling)

Every output that pays an offer's address by its deadline is owed its own credit, up to the offer's maximum each
(DEP-10 §Completion), and uncredited it convicts (DEP-06). A promise holds the maximum once. So whoever holds one
offer pays it until the credits fill the reserves, then once more. The operator cannot credit that payment (DEP-05),
and it is honest.

*Run on whole nodes* (cl, mock chain; reserves 15,600 sats, collateral 23,400, three members; the reviewer's
`offer-repeat.lisp`, then through the confiscation and the lottery). A stranger took one offer for 7,800 sats, half
the room, and paid it four times. The operator credited two; the proofs of the other two verify; 3 of 3 members
entered a punitive dispute; the confiscation paid 30,720 sats to the lottery and 7,714 to the payer's own script
(one of the two payments: a proof that arrives after a member has entered draws no second record); a member won
and holds the ledger, the payer's 15,600 sats of balance on it. The same with the payer one of the three members:
the same outputs, and it is one of three in the lottery.

| | A stranger | A member |
|---|---|---|
| Lays out | the room R in payments it keeps as balance (it can exit it), and one more payment E it gets back from the confiscation less 86 sats and fees | the same |
| Gains | nothing: it costs fees to take an honest operator's ledger and collateral from it | a place in the lottery for the collateral less E: about (C - E) / n for n armers, and the ledger with it. E need only reach the offer's minimum. Two colluding members of three win two times in three |
| The operator | keeps the coins it was paid (R + E), loses the vault (R + C) and its ledger: C - E, and its business | the same |

*What is built* (both implementations, `offer-repeat`; no judgment changes). DEP-06 judges that an `OnchainCredit`
names the output, not its amount (the row "The amount of a credit" above). So a payment the room cannot hold in
full is credited what the room holds, and one it cannot hold at all 1 msat, out of a slack of 1000 msat that no
promise and no credit of the operator's own may take. The room a payment may use is what every other open promise
leaves. cl gate "an offer paid past the ledger's room is credited what the room holds, and convicts no one" (five
payments: 7,800,000, 7,799,000, 1, 1, 1 msat; no proof verifies; no member disputes), Rust
`an_offer_paid_past_the_room_is_credited_what_the_room_holds`.
What it leaves: (1) the slack is 1000 such payments, each a transaction of at least the offer's minimum that the
payer does not get back unless the operator returns it; past them the payment convicts as before (the gate's last
check); (2) the uncredited part stays with the operator, owed back by hand: logged, not refunded, not judged, so
an honest payer who pays twice by mistake depends on the operator, and a dishonest operator may keep it; (3) it
stands on the amount of a credit not being judged, which the signed range would change.

*Options for the rule.* The eleven recorded uncredited-payment proofs are eleven offers paid once each, on ledgers
whose first ten updates hold no `OnchainCredit` at all (five regtest ledgers read; the signet one's base file was
not found, same scenario and sequence): none changes verdict under any option.

| | (a) an offer is owed its maximum in total; the excess is no fault | (b) what cannot be credited must be refunded on chain; only failing that is a fault | (c) one payment per offer |
|---|---|---|---|
| A payer's honest mistake (pays twice) | loses what passes the maximum to the operator, as a single payment above the maximum does today | loses fees only | as (a) or (b), whichever the later payments get |
| What a dishonest operator gets away with | keeping the excess. It cannot make an excess: a payment of its own to the address is credited to the payer's deposit, so filling an offer costs it the maximum | at most a fee it may deduct, if the rule bounds it | **with (a): theft.** It sees the payer's transaction, confirms a minimum payment of its own first, credits that, and keeps the payer's. So (c) needs (b) |
| Judged from the chain and the ledger alone | yes: the credits on the ledger that name the offer's `funding_address`, at or before the proof update, total the maximum, or the proof's payment is owed min(value, what is left). Needs the maximum in the evidence, which no member signs today | needs a record: a ledger operation naming the refund (payment, refund outpoint, block), read from the verifier's chain as a payment is. A new operation | "first" needs an order: height, then position in the block; one block read per proof |
| A ruleset | yes, with the offer format | yes, and a new operation | yes |
| With the signed minimum and maximum | **is the same change**: the digest gains the range, a credit must be min(value, what is left of the maximum), and the confiscation pays that | independent of it; the amount to refund is the uncredited part | needs it for the amount |
| The operator's room | exactly what a promise already holds: one maximum per offer, so an honest operator always has room | none needed, but a refund that does not confirm in `service_response_blocks` convicts: fees and a wallet path become part of staying honest | as (a) |

*Not an option:* "no room is a defence" (a payment that would not fit at the proof update convicts no one). It needs
no format, but an operator fills its own room with a credit to itself before each payment (members cosign a credit
that names no payment) and keeps every deposit.

*Recommended:* **(a), in the ruleset that signs the offer's range**, so one change settles the minimum, the amount of
a credit and the total; the excess SHOULD be returned and (b) can be added later as the judged form of that. Until
then the policy above stands in for it.

**Signed offers (built 2026-12-16, both implementations).** The design written down here for v10, brought forward by
ruling 3. Rust's offers already carried an operator signature, over a text of their own (`DEPOSIT_OFFER:...`) that
no member, verifier or wallet checked; cl's carried none.

- *What is signed.* The operator: `tag("deposits/offer/v2")` over `ledger_id`, `offer_id`, `deposit_id`, the address,
  `deadline_block`, `min_sats` and `max_sats`. The member: `tag("deposits/offer_cosign/v2")` over that digest, the
  operator's key and signature, and its own tip, so both name one set of terms. `make_offer`'s answer, `cosign_offer`
  and the evidence carry `min_sats`, `max_sats` and `operator_signature`. Vectors: `signed_offer.json`,
  `offer_evidence.json`, `offer_confiscation.json` (a member's fork has an unsigned one on record: the same bytes
  confiscate), `unhonoured_obligation.txt`.
- *Who may sign.* The key that operates the ledger, and no delegate. A leaked delegate key can still answer wallets,
  ask members in the operator's name, and withhold or repeat offers the operator did make; it can no longer make one a
  member cosigns or a wallet pays. Until now every honest member cosigned any address it asked for.
- *Who checks it.* The member before it cosigns; the wallets before they show the address (cl, the Rust CLI, the web
  wallet), with the range they asked for and the deadline; and one function in each implementation
  (`check-offer-signatures`, `check_offer_signatures`) for every reader of evidence: a received proof, the grounds of a
  `DisputeEnter`, what an armer records, the confiscation, the residue, what a member holds a winner's reserves to, and
  proof 11. An unsigned offer is invalid, never "no verdict": nothing parks it.
- *An offer is kept before it is sent.* The signature leaves the operator with the request to cosign, and any member it
  ever seats can cosign the offer after that, answered or not. cl kept an offer only once it was cosigned; a payment to
  one nobody had answered for would have convicted it. It is saved first now, holds its room and is watched. (Rust did.)
- *Recorded history.* Ten unsigned offers are in recorded evidence, two on each of five regtest ledgers (4230c3dd,
  f0f92443, e01262f0, 9eafd734, 56e4d915), one payment of 50,000 sats that the confiscation paid and one of 400 left as
  residue; none on signet. They are listed by digest and judged as they were (DEP-06 §The offer,
  `recorded_offers.json`). The 120 recorded copies and forks of those ledgers fold to the same states as before. The one
  proof 11 among them (56e4d915) is refused as before: its accused had begun no quorum.
- **Open: an eleventh.** Regtest ledger ad3a565e was confiscated (3734d641, height 94844) on an unsigned offer of 400 sats whose
  proof is dated 2026-12-16 19:06 EST, after the list was made: regtest still ran builds that sign no offers. Both
  implementations refuse the spend now ("the operator did not sign the offer"), so whoever signed it stands accused. Its digest
  is 8c74b25162aedb70fd7f281c74d4c9166f0384ad3cdc8f063cbea898a4e1cc2c; with it listed, cl's judge excuses the recorded spend
  (run). A second scan of both relay logs found no other: eleven unsigned offers in regtest's proofs, none in signet's. Until the
  last old node stops there can be more, so the scan is due again just before the restart.
- *Departures from the design.* (1) It had old offers judged by the ruleset governing the ledger at the payment's height.
  The ruling puts this under the current ruleset, so the line is the list: a height would leave every stranger's payment
  before it open to the attack for ever. (2) The fold still reads a record of an unsigned offer, so a replay does not
  depend on the list; it adds nothing to what is owed. (3) The signed minimum narrows what convicts already; the maximum
  does not (ruling 7, v10).
- *Offers open at the upgrade.* Unsigned ones are evidence of nothing from then on, so none can convict an honest
  operator. Both operators still keep them, credit what is paid to them and hold room for them (tests "an unsigned offer
  open at the upgrade", `an_unsigned_offer_open_at_the_upgrade_is_credited`). **A depositor can lose by it:** if the
  operator does not credit a payment to such an offer, made before the upgrade or after, nothing convicts it, and a
  confiscation for another cause does not pay it. The exposure is each unsigned offer until its deadline (144 blocks by
  default, at most 1008 where the operator keeps the default limit) and whatever was paid to one and is uncredited when
  the members upgrade. Letting the offers run out first removes it. Between an upgraded node and one that is not,
  `cosign_offer` fails: no new offers until both are.
- *Left open.* A regtest scenario run before the deploy makes new unsigned evidence that is not on the list: scan again
  before deploying. The web wallet takes the ledger's opener for its operator (it reads no chain), so it refuses every
  offer of a ledger that changed hands; and the fraud proof it builds by itself is in no format a verifier reads, though
  it now keeps what a true one needs. An operator and a member together can still make any offer, which is the
  operator's own debt.

**Signed invoices (built 2026-12-16, both implementations).** The same attack and the same answer as for offers, and a
second hole behind it.

- *What is signed.* The operator: `tag("deposits/invoice/v2")` over `ledger_id`, `payment_hash`, `deposit_id` and
  `amount_msat`. The member: `tag("deposits/invoice_cosign/v2")` over that digest, the operator's key and signature, and
  its own tip. Vector: `signed_invoice.json`. No list of old invoices is kept: no recorded ledger holds a Lightning proof
  (regtest and signet scanned whole: signet has none, and regtest's only hits are the name of the type in an error message of five node logs).
- *Who checks it.* The member before it cosigns; the operator, of the member's answer; every wallet before it shows or
  pays a BOLT11, which must ask for the signed hash and amount itself (cl, the Rust command line, the web wallet's five
  callers, the LNURL gateway); and one function for a received proof, a `DisputeEnter`'s grounds and the confiscation.
- *What dates a payment.* A preimage does not say when it was learned. The proof's hash holds the preimage, so an update
  the accused signed with that hash in it is later than the payment, and the proof update must be a window later still:
  `credit-terms` of the ledger's terms and no depth, so six at least. `payment-known-height` (cl) and `payment_known_height` (Rust) hold all of the
  dating, so that another anchor can take its place. An embedding on another ledger counts for nothing: neither
  implementation ever checked that a causal link came after what it linked to.
- *The anchor (option A).* `OP_RETURN "DEP6" ‖ root`, the root a proof's leaf or that of a tree of them. It dates the
  payment at its block's height on the judge's own chain, and the cited update must be `max(service_response_blocks, 12)` blocks
  later: so the anchor is as deep as any network asks of a payment when it first convicts, without a depth of its
  own to agree on. Reorganised away it is no evidence, and named in its new block it is the same proof again. A silent
  chain is no verdict. `offer_evidence.json` (24 cases, six trees), and on whole nodes in both.
- *One judgement.* Rust asked a broadcast for an embedding and a `DisputeEnter` carrying the same proof for none; cl
  entered on no Lightning proof and took any as grounds. Both judge the evidence alone now, and cl enters. The code that
  walked embeddings and causal chains is gone: no type needed it.
- *What answers a proof.* A credit of the signed deposit, for the signed amount or more. Before, any credit of the hash
  did, to whatever deposit and of whatever size, and the debit of a payer on the same ledger.
- *Looked at for the same gap.* What is owed at a confiscation and as residue takes offer evidence only, with the
  operator's signature; refunds are rebuilt from the ledger by whoever signs them; an `InvoiceCredit` is the operator's
  own word and its depositor's where the deposit asks for one. Nothing else rests on a member's signature alone.
- *Invoices open at the upgrade* are unsigned: credited as before, evidence of nothing, gone within the hour. DEP-10 tells
  an operator with real money to drain first.

| Left open | |
|---|---|
| **A first depositor's cost** | With option A (this branch, awaiting a ruling) the proof's hash may be in a Bitcoin transaction instead of an update of the accused's, so neither a balance nor the operator's help is needed. It costs an on-chain fee, or a share of one: a tree anchors any number of proofs, and anybody may send it. A theft smaller than that is not worth proving. Nothing anchors for others yet, and no wallet builds the proof |
| **A stolen Lightning payment is not repaid** | `ObligationRecord` holds on-chain payments only. The operator loses its collateral and its vault, and the depositor whose payment it was gets nothing of it. Both implementations agree; the gate `signed-invoice` states it. A ruling is awaited |
| An operator that signs nothing more | Nobody can cite an update of it. The ledger expires, which is a respectful dispute: its collateral goes back to it and the payment is on no record. The same for a payment on the chain |
| A deposit closed with an invoice or offer open | Could not be credited, and would convict. Only the operator closes a deposit, and no node does. Read, not run |
| The load-test bot (Rust `deposit-bot`) pays its own invoices unchecked | It pays from one of its own deposits to another |
| **No wallet or tool made a Lightning proof** (both) | Closed for the command-line wallets. From the kept `make_invoice` answer and the payer's preimage, `invoice_proof` (Rust) and `invoice-proof` (cl) make the proof, refuse one no member would take, and print the 36 bytes to put in an OP_RETURN, which any Bitcoin wallet can send. `invoice_proof publish` and `publish-proof` check the confirmation themselves (Rust asks the Esplora server it is given, cl its own bitcoin node) and refuse without one; they cite the accused's latest update, judge the proof as a member does, and publish it only if it convicts. The preimage is in the proof file (mode 0600) and in the published proof, and in no output or error. Tests: `the_wallet_proves_a_payment_never_credited`, and the gate "the wallet makes the proof, checks its anchor itself, and publishes it when it convicts"; both end with the members' dispute |
| **A wallet took a read the relays did not finish for the whole ledger** (both; found by the whole-node test) | Where a chain already verifies from what was read before, a relay that is down or slow changed nothing in what `LedgerView` and `wallet-ledger` say. An accusation made then misses a credit in what was not said: the members refuse it, and the preimage is public. Both proof commands now refuse unless the relays answered in time (`is_current`; the fifth value of `wallet-ledger`), and say "published" only once a relay gives the proof back. The other commands still do not say so: a balance or a withdrawal may rest on yesterday's ledger. Open, read only |
| The same, what stays | The web wallet makes no such proof. Rust's wallet believes the Esplora server it is told to ask: one that lies makes it publish a proof the members refuse on their own chains, which convicts nobody but shows the preimage. A preimage given as an argument is in the shell's history and in `ps`; both read it from stdin instead with `-`. cl's one-shot wallet keeps no invoices: whoever does not keep the `:answer` it prints has no evidence. cl's command line was run on its refusals only; the gate calls the functions behind it |

**One reading (2026-12-16, both implementations).** The reference refused a proof that names a JSON key twice and cl took
the last of the two, so one message was two proofs. The evidence of an `ObligationRecord` is read by the fold: there one
message would have been two ledgers. Looking for the rest of it found more of the kind. cl read a missing or mistyped
term as nothing; chose between an offer's evidence and a migration's by whether a key was there, so a key the reference
ignores changed cl's verdict; and its `hex->bytes` dropped an odd last digit and took a sign or a space for a digit, so a
signature of 129 digits verified here and not there. The reference read a struct from an array, which cl does not, and
refused a whole broadcast for a malformed embedding that nothing is judged by. Both read by one strict form now
(`json->proof`, `OneReading`), whose rule is DEP-06's and whose vector is `proof_reading.json`.

*Depth, numbers and bytes (2026-12-16).* Compared then: 61,141 texts, by hand and by mutation, as a broadcast and as the
evidence of an `ObligationRecord`. Before: 327 of 25,141 read differently, each enough to fork a ledger when a member
records it. The reference refused 128 levels and cl took them; 1.7976931348623159e308 and 10^309 were numbers here and not
there, 1e-400 the other way; bytes that are no UTF-8 were text here; and what is not ASCII had another hash, or none, here. Now
both refuse any number that is not whole, from 0 to 2^64-1 and in digits, at any depth (which also ends cl's quadratic
reading of long ones), and no text differs.

*Text in a ledger.* Looking for the cause: `bytes->ascii` took a byte for a character, so cl applied an update whose reason,
descriptor or address was not UTF-8 and the reference refused it: two ledgers, for an operator that signs one such update. cl
decodes strictly now. The other way, the reference took a `QuorumBegin`'s list of member ledgers that is cut short or
no UTF-8, and cl did not: strict there too. And an offer's address of more than 255 bytes was signed with its length
modulo 256 there, and refused here: no evidence in either. Vector: `proof_reading.json` (`records`, `operations`).

*What is recorded holds none of it.* Read from the relay logs of both networks, every update and proof, whether a ledger took it
or not: 329,718 regtest and 8,966,412 signet updates, 4.8 million texts in their operations (those of batches too), their member lists
and manifests. Each text is UTF-8 and no list is cut short, so strictness here refuses no recorded update. Of 191,945 proofs, 12 regtest
ones are refused: six fuzzed equivocations at sequence -1 or 2^80, three that are no JSON and three nested beyond reading.
None on signet. The recorded verdicts of five regtest ledgers are the same in both implementations.

Still open, read only: the reference skips a public key it cannot read in a `QuorumBegin`'s members, and cl keeps its bytes;
whether a fold then differs was not run.

**Type 7: what is still open.**

| Case | Today | Options |
|---|---|---|
| A sole participant's claim | Its leaf holds a key and no commitment, so no evidence ties it to an arm: the proof is rejected, and a sole winner's deviation goes unproven | The proof carries the confiscation (or the fork from its `DisputeEnter` to the arm), and the verifier rebuilds the lottery output the claim spends; or the sole leaf commits to the arm (a script change) |
| A same-round re-arm that kept its `commitment_hash` | DEP-03: the latest arm of the round is the declaration. The proof carries one arm; an earlier one of the same round with the same commitment and another pledge still convicts. Whether either implementation re-arms with the same commitment is not checked | The verifier holds the won fork (it is the ledger's history after the claim) and takes the round's arm from it by `round-arm-of`, when the proof is presented on that ledger; elsewhere the proof carries the fork's arms |
| cl | Refuses the type, as before | cl needs the verifier before it can act on one |

**Smaller, open.**

| What | Notes |
|---|---|
| A causal link's `member_ledger_hash` is not checked against the source ledger's history (Rust) | Closed 2026-12-16: no proof rests on a causal link any more, and the code is gone. The censorship proof (DEP-11, DEP-12) is not a proof type in either implementation; it will need this |
| `operator_id` parity is in no digest (both) | BIP-340 verifies x-only, and `content_hash` and `chain_hash` do not cover the parity byte: a copy with it flipped has the same hashes. Verdicts fail closed. What a store keyed by `content_hash` keeps when it sees both is not checked |
| A payment proven after a member armed (both) | Its `ObligationRecord` is below no `DisputeArmed`, so the confiscation does not pay it; only the winner's residue credit does |
| A debt vouched by a member since replaced (both) | The proof convicts (the cosigner was seated by the payment), but the fold accepts an `ObligationRecord` only for a cosigner in the quorum at the fork point, so it cannot be recorded |
| A payment after the operator's last update (both) | The proof needs an update of the accused's at least `service_response_blocks` after the payment. An operator that stops signing is reached by expiry, not by this proof |
| The Electrum backend (Rust) | Sees 2016 blocks back: older evidence is "no verdict" there for ever, never a verdict |
| Lightning embeddings (cl) | Closed 2026-12-16: the verifier dates the payment itself, and cl enters on type 2 ("Signed invoices" above) |
| `OnchainFulfill`'s txid byte order (both) | Not verified against the chain by either; `OnchainCredit` was (and Rust recorded the display order before 2026-12) |
| `deposits-wallet` prints a raw-order txid (`payments.rs:1879`) | Cosmetic, and confusing beside an explorer |
| `complete_offer` parameters (Rust) | DEP-10 names `offer_id`, `txid`, `vout`. Rust requires `amount_sats`, ignores it and `vout`, and credits every output of `txid` that pays the address; cl takes `vout`. The same payments are credited; the request differs |
| Three recorded `DisputeDereliction` proofs | Found in the 2026-12 rescan, not judged again under the new rules |
| The lightning invoice digest does not name the operator (both) | Closed 2026-12-16 ("Signed invoices" above) |
| The type-3 end-to-end test has not run since it was rewritten | `deposits-test` `fraud_proof_stale_cosig` (`#[ignore]`) asserts that a forged stale cosignature arms nobody. It needs the docker cluster of `./bin/setup.sh 3` (bitcoind, electrs, two relays, the node daemons); without it the test prints "skipping" and passes, which is all it did here (no docker on this host) |
| A signer of a rung whose `QuorumBegin` cannot be found | Proof 10's answer rests on DEP-03 §Rotation ordering: a member signs rungs only for a final `QuorumBegin`, and so holds the answer. Both `rotation_sign` handlers refuse one that is not final (read 2026-12). A member that loses its replica, with the relays' copies gone, has no answer left: its rung is safe now only because it must also be in the block the proof names |
| The offer watch over Electrum sees no spent payment | Fixed for bitcoind and Esplora in both implementations (2026-12): the watch reads each new block once and matches it against every watched address (no `scantxoutset`, which flushed the chainstate under `cs_main` and stalled `getblockcount` 13 s on regtest; no call per offer; a payment spent before the watch looked is credited; persisted height, 24 blocks a pass, rescan from the fork). The Electrum protocol serves no block, so Rust over Electrum still asks the index for the unspent outputs of each offer, once per offer per block, and misses a payment spent before it looked. `blockchain.scripthash.get_history` would see it |
| A credit a reorganisation took back | The watch rescans from the fork and credits what the new chain pays, but an `OnchainCredit` already on the ledger for a payment the reorganisation removed stays (as it did before). `CLD_MIN_CONFS` (cl) delays the watch; Rust credits at one confirmation |
| An offer made before its height was recorded (cl) | Offers saved before this change have no `:created`; the watch takes them as a difficulty period (2016 blocks) older than their deadline, and only when no scan is on record. One made longer before its deadline than that, already paid and unscanned, is missed |


### One payment credited twice (2026-12-16; found by review; fixed)

| Finding | Status | Notes |
|---|---|---|
| A wallet names its payment (`complete_offer`) as the operator's watch reads the block: two `OnchainCredit`s for one output, both cosigned (both) | **fixed** | "Credited already?" and the room were read before the append lock (cl) or the ledger's actor (Rust) and never again. Four overlapping callers made four credits of one 3000-sat payment in cl; seven of eight payments were credited twice in Rust. An honest wallet does it by accident. Now decided and committed as one step: cl builds the credit under the append lock (`append-operation`'s `op-fn`), where it reads the history it extends, the room and the offers; Rust takes a lock per ledger (`credit_lock`) before it reads. cl gate "a payment named by its wallet as the watch reads it is credited once" (the wallet's request through the handler, twice, with two watch passes; then a crash between the credit and the offer's record), Rust `a_payment_named_as_the_watch_reads_it_is_credited_once`; both fail without the fix |
| The other ways a credit is made | checked | The operator's own credit (cl control socket, Rust `deposit_credit` and buffer fill): its promise room is now read under the same lock. A winner's residue credits: the check and the commits under the fork's lock (cl) or `credit_lock` (Rust). A `MigrationCredit` resolves its accept and an `InvoiceCredit` consumes its payment hash, so the fold refuses a second one under the lock already. Two watch passes at once (cl) shared a scan state and its file: one at a time now |
| A repeated outpoint is **not** made invalid | by design | Recorded ledgers were seeded with hundreds of credits naming one outpoint, and no rule reads a repeat |
| A member cosigning the second credit | **policy, built** (never judged) | A member cosigns no `OnchainCredit` that names a funding address when the history it holds already credits the same output to the same address (also inside a `Batch`). A credit that names no address, which is how the control socket and the seeding scripts credit, is not looked at, so seeding keeps working. It reads only the history the member holds in memory. cl `repeat-credit-refusal`, Rust `Ledger::repeat_credit_refusal` |

### Two smaller differences (2026-12-16)

| Finding | Status | Notes |
|---|---|---|
| Terms of 0: deposits-rust convicted on a payment that confirmed after the proof update | **fixed** | A seated member may declare `service_response_blocks` 0. Rust's `saturating_sub` read a payment confirmed above the proof update's signed height as "0 blocks later", and 0 is not less than 0; cl's difference is signed and refused it. `offer_evidence.json` "terms of none" (two cases; Rust failed one before the fix). The migration and custody-change comparisons had the same subtraction; fixed by reading, no vector. Neither implementation nor the spec has a floor on the terms: with 0, a payment in the proof update's own block convicts in both |
| A ledger over its reserves completes no transfer | **open** (both, as the rule is written) | A `TransferComplete` is judged against reserves though it raises nothing. On a ledger already over (a `MigrationCredit` is not held to the rule; a history from before cl held an `InvoiceCredit` to it) the recipient's completion is refused, its preimage is out, and the lock times out back to the payer. cl `inspect/reserve-test.lisp` (whole nodes, the reserves set under what is owed by hand), Rust `a_ledger_over_its_reserves_completes_no_transfer` (conformance). Dropping the check for `TransferComplete` changes a rule: needs a ruling and a scan |

### A Lightning payment refunded while in flight (2026-12-16; found by review; fixed in deposits-rust, cl was sound)

DEP-10 §Operator-direct pay: the operator locks, pays over Lightning, then fulfils or fails the lock. A payee can
hold an HTLC for as long as the route's timelocks allow. deposits-rust released the lock meanwhile, so a depositor
paying its own hold invoice got the money back on the ledger and then took the payment too, at the operator's cost.
The rule now (DEP-10 step 5): a lock is released only on a definitive failure of that payment hash on the Lightning
node's record. A timeout, a transport error, an unknown status or a height never releases one.

| Finding | Status | Notes |
|---|---|---|
| Refund on any error of the pay call | **fixed** (Rust) | `pay_invoice` committed `InvoiceFail` on any error but "already initiated", its own 30 s HTTP timeout included; LND's pay call blocks while an HTLC is held. Proven by the reviewer on a whole node with a fake LND; now `ln_settle_tests.rs` scenario 1. |
| Refund at `timeout_height` while in flight, or with the node unreachable | **fixed** (Rust) | The sweep released any lock past its timeout that was not SUCCEEDED, and every such lock when `list_payments` failed. Scenarios 2 and 3. |
| A failed part read as a failed payment | **fixed** (Rust, CLN) | `listsendpays` lists every attempt; the first entry for the hash decided. A payment is now decided over all its entries, and a CLN attempt counts as failed only 180 s after the newest (between two attempts of one `pay` every listed attempt has failed). |
| Forgotten read as never sent | **fixed** (Rust) | A node may prune its payments. No record releases a lock only if the operator never saw one (kept on disk, `wallet/ln_payments_seen.json`) and the lock's timeout, set past the invoice's expiry, has passed. The operator's `lightning release` no longer takes "no record" for "not in flight" without `--force`. |
| Two locks for one payment hash | **fixed** (both, at the operator); **open** in the state machine | A node pays a hash once. cl: a second `pay_invoice` for an open lock (a new nonce, as a wallet retrying does) was locked again; the ledger keeps one open lock per payment id, so after the payment settled the first lock's amount stayed locked for good (gate `ln-settle`, seen before the fix: 8,000 sats locked, one lock; 4,000 left locked with none). Rust after the fix above: the node's refusal of the second send left a lock that the first payment's record would have fulfilled, a second debit. Both now refuse before locking: a hash with a lock open on any ledger of the operator, or that its node holds as in flight or paid; and nothing is locked while the node cannot be asked. Neither state machine refuses the second `InvoiceLock` itself: a rule for a ruling. |
| Self-pay in two updates | **fixed** (Rust); cl has no self-pay | An invoice of the operator's own was settled as `InvoiceFulfill` then `InvoiceCredit`, the pending invoice deleted first, with an all-zero preimage when the node gave none. Run on the old code: with a credit that fails, the payer is debited 4,000 sats, the payee credited nothing, the answer says "succeeded" and the invoice is gone; with no preimage the fulfil is refused by conformance, the lock stays and the invoice is gone. Now one `Batch` (fulfil with the real preimage, and the credit), the invoice dropped after it commits, refused before locking when it cannot be settled so. cl sends such a payment to its Lightning node like any other, which fails it: nothing debited, nothing credited. |
| Routing not capped on LND and CLN | **fixed** (Rust) | DEP-10 step 3 caps routing at the depositor's fee budget; only the LDK backend passed a cap. |
| A stale FAILED taken for a retry's | **fixed** (Rust) | A retry of a failed payment whose dispatch got no answer: the node's FAILED may be the old attempt's. It decides nothing until the node shows the retry, or the lock's timeout has passed. |
| The bridge pays with no timelock bound | **fixed** (Rust `deposits-bridge`, branch `ln-settle-2`; not run live) | Pay direction: the wallet's `TransferLock` to the bridge has a timeout, the bridge's Lightning payment had no CLTV limit tied to it, and the bridge gave up looking for the preimage after 30 s and claimed once. A payee that held it past the lock took the refund and the payment. Now the payment is sent with its timelock ending 18 blocks before the lock's timeout (LND `cltv_limit`, CLN `maxdelay`), not at all through a backend that cannot bound it (the LDK sidecar: the quote is refused) or into too short a window, followed on the node's record to a preimage or a failure, and claimed until the ledger's chain shows the lock completed or refunded. The margin was 6 at first: an HTLC unresolved at its expiry is resolved on chain, and 6 blocks leave a payee that goes there a few slow blocks from both. DEP-10 §Pay said there was no CLTV-ordering constraint in this direction; corrected. |
| The bridge cancels its hold invoice by height | **fixed** at the bridge; the rule **open** for v10 | Receive direction: two blocks past the transfer's timeout the bridge cancelled the upstream HTLC without seeing a `TransferFail`. No rule voids a `TransferComplete` after `timeout_height`. Now cancelled on the ledger's `TransferFail` only; a late reveal settles the HTLC still held; the settle is retried until it lands (it gave up after five attempts, about 15 s). What stays: a completion later than the node holds the HTLC, at the bridge's cost, which only the rule can close. |
| A forged `TransferLock` makes the bridge pay an invoice | **fixed** (the same; `node::bridge_tests`, whole bridge, quorum of three, fake LND) | The bridge took any update under the ledger's tag as the ledger's: its signature was not checked, nor that it was on the chain. Quote an invoice of your own, publish a lock signed by anyone, be paid. The worst of these, and it needed no timing. The bridge now reads the verified chain, as wallets do |
| A forged `TransferFail` makes the bridge release an HTLC | **fixed** (the same test) | The same reader, opened by cancelling on the `TransferFail`: the wallet forges the fail, the HTLC goes back to its accomplice the payer, the wallet completes the lock |
| A forged answer ends a claim | **fixed** (unit) | The bridge took a response by its request's public event id, from any key: "success" to its `transfer_complete` and it stopped claiming. Answers decide nothing now; the chain does |
| A lost answer to `transfer_lock` locks again | **fixed** (unit) | Every poll (3 s) that got no answer signed a new lock with a new `transfer_id`; the wallet's one preimage completes them all, each at the bridge's cost, against one HTLC. Now one signed operation, on disk before it is sent, sent again as it stands; the chain is asked for a lock of ours behind the hash before one is signed; its `expiry` is no later than its timeout, so it cannot be recorded once the HTLC is gone |
| LND lets go of a held HTLC before the bridge's lock ends | **fixed** (unit) | LND cancels an accepted hold invoice `holdexpirydelta` blocks before the HTLC expires: 12 by default, 18 from v0.21. The bridge's lock ended 6 before the expiry, so a reveal in the 6 to 12 blocks between was paid for by the bridge. The hold plugin on CLN: 3. Now counted from where the node lets go (`LND_HOLD_EXPIRY_DELTA`, `CLN_HOLD_EXPIRY_DEADLINE` for nodes set otherwise: a bridge on an LND set above 18 must say so). The defaults are from the projects' documentation, not measured here |
| The bridge assumes how long an HTLC is held | **fixed** (unit) | A backend that gave no expiry had the tip + 12 assumed. Now no lock is made; nor with fewer than 6 blocks for the wallet to reveal in |
| A quote asked again forgets a payment that is out | **fixed** (unit) | `quote_invoice` (anyone may ask) overwrote the hash's entry, and swept every entry older than ten minutes, in flight or not: after a restart nobody claimed. A second lock for the hash was then claimed with the first one's preimage, the second wallet paying for an invoice already paid. One pay per hash now; a payment the node already holds claims no later lock |
| The bridge on CLN never claims | **fixed** (unit, fake socket) | `get_payment_preimage` read `listinvoices` only, so a payment CLN made never gave its preimage: paid, and followed for ever |
| The payee takes the routing fee it likes | **fixed** | No fee cap on the bridge's payment: LND's default is 5%, the bridge's fee 0.5%. Capped at the service fee. With the default fees (200 msat + 50 bps) small payments often find no route under it; before, they were paid at a loss |
| The bridge's state is not on disk before it pays | **fixed** (unit) | A state file that could not be written was logged and the payment sent; one that did not read was started over, its swaps forgotten; not synced; two writers could land in the wrong order; two bridges could run on one. Now nothing irreversible is sent before its state is synced, an unreadable file stops the start, and the file is locked |
| A wallet that locks twice for one invoice pays twice | read only | The preimage that claims the first lock is public and claims the second for the bridge. DEP-10 tells wallets not to; no rule |
| The bridge's reader grows with the ledger and with junk | **open** | The whole chain is replayed when something new is read, and a stranger's updates signed past the tip make each read a full one. It costs time, not money, until a read takes longer than the margins. Not measured on a large ledger |
| The Rust courier acts on unverified updates | **open** | `htlc-agent` decodes 9100 events as the bridge did: a forged leg 1 makes it lock leg 2 with its own funds, and leg 2 completes with the sender's own preimage. Read, not run. The cl courier acts on updates its node applied |
| A paid invoice never credited on LND or CLN | **fixed** (Rust; branch `ln-settle-2`) | `auto_credit_received_payments` read `list_payments`, which on LND (`/v1/payments`) and CLN (`listsendpays`) holds only what the node itself paid. Run on a whole node with a fake LND: an invoice LND holds as SETTLED was not credited, and uncredited it convicts an honest operator. The credit now reads the node's invoice records (`invoice_states`: LND LookupInvoice, CLN `listinvoices`, LDK its payments list), wants the invoiced amount to have arrived, and is decided and committed under `credit_lock`. |
| An invoice dropped by the clock | **fixed** (Rust) | A pending invoice was dropped 600 s past its expiry whatever the node said (I reported "on a 20 s old snapshot" at first: the grace of 600 s was already there, so the window was a payment still held then). It is kept now until the node says settled, or cancelled or expired with nothing held; never because the node could not be asked. |
| cl forgot its invoices at a restart | **fixed** (cl) | `node-invoices` lived in memory only. Run on a whole node (gate `ln-settle`): an invoice paid while the operator was down was never credited. Now `invoices.sexp` in the data directory, loaded with the ledgers; an invoice is dropped only when credited, or long expired with the Lightning node answering that nothing was paid. A status error for one invoice no longer ends the pass for the rest. |
| cl: an error answered after the HTLC went out | **narrowed** | cl takes any answer from cl-payments other than pending as "refused before sending". It now releases only if cl-payments then has no live record of the hash. cl-payments records a payment after it offers the HTLC, so an error between the two still reads as never sent: a cl-payments matter. |

What a depositor sees while a payment is held: "pending", for as long as the payee holds it (LND allows routes up to
2016 blocks of timelock by default). `timeout_height` on an `InvoiceLock` does not free it, and no rule lets the
depositor or a member force the release or convict the operator for it: DEP-11's timeout rule is for a
`TransferLock`. A recovery pays `balance`, which counts locked funds, so an operator that is exited with a payment
out pays it twice; nothing a depositor can bring about alone.

## What a reader takes off a relay (wallet reads, 2026-12)

A relay returns whatever anyone published under a ledger's tag, and a response is matched to its
request by an id that is public. A reader with no replica (a wallet, a gateway, a tool) builds the
chain first (DEP-02 §Co-signing, A reader without a replica; `nd:verified-ledger`, the reference's
`deposits_core::chain`; vector `verified_chain.json`) and takes an answer only from the operator
that chain names (DEP-04 §Wallet trust path).

| Attack | Status | Notes |
|---|---|---|
| A forged `TransferLock` makes a swap, a courier send or a bridge receive publish its preimage | have | `inspect/node-test.lisp` "wallet reads"; reference `wallet_verify_tests.rs` |
| Anyone answers a wallet's request (a balance, a funding address, a confirmed exit) | have | same gates; `wallet-request` counts the chain's operator, or the addressed agent |
| A stranger's advertisement names itself operator or delegate | have | the advertisement taken is the one the chain's operator signed |
| An ousted operator goes on answering after a dispute moved the ledger | have | `wallet-ledger` reads the chain afresh before each request |
| `make_offer` answered with the attacker's funding address (a leaked delegate key suffices) | have | `wallet-check-offer`; reference `offer_vouched`; web wallet `offerFault`: the operator's signature on the offer, and the member's cosignature |
| A courier forwards 1 msat, or a lock about to lapse, and takes leg 1 with the reveal | have (reference) | reference wallet checks recipient, amount, script and timeout; cl has no path that reveals by itself: `wallet-verified-lock` returns amount and timeout for its caller to judge |
| LNURL gateway serves a stranger's invoice, or a zap receipt for a tagged event | have (reference) | `deposits-lnurl` `verified_tests` |
| A cosigned update that breaks a rule: the reference's replica applies it, ours refuses it | **open, ruled** | ruled 2026-12-16: the reference will refuse as we do (DEP-02 "An update that breaks a rule", proposed; its `REFUSE-APPLY.md`), next release. Until then the two hold different states for such a ledger; the reference member no longer cosigns on it, keeps that across a restart, and publishes the proof. The confiscation is the same bytes either way: vectors `confiscation_rule_break_{pending,later}.txt` |
| Our replica keeps part of a refused update (a refused `TransferLock` left its pending transfer behind) | have | `lg:apply-update-atomically` on every live fold; `inspect/harness.lisp` refuses the first updates of every operation type after their whole fold and compares the full state (all 36 types across the suite); `inspect/rule-break-test.lisp` |
| A stranger's update at sequence 0 under a ledger's id: `custody-of` took the first operator from whichever sequence-0 update came first | have (found by review, 2026-12-16) | One event on the relay and an honest confiscation no longer rebuilt: a lapsed challenge of it convicted its signers. The origin is now the signer of the `LedgerOpen` the id derives from (`ledger-open-in`), inside `custody-of`; a spent vault is read from the ledger's own chain among the relay's updates (`chain-of`), where a stranger's `LedgerOpen` and `DisputeAcquire` had named another operator's vault. **This was incomplete:** `chain-of` still believed a stranger that forked off with its own `DisputeEnter`, `DisputeAcquire` and copied `QuorumBegin`; fixed by sweep-3 (below). Gate `reader-poison`, vector `reader_poison.json` shared with Rust (`Custody::of`, the confiscation vectors with the stranger's update added) |
| A copy of an update with a key's parity byte flipped: same content and chain hash, signatures verify, the key is not the seated one | have (found by review, 2026-12-16) | Kept, banned or deduplicated by chain hash, the copy stood in for the update: `verified-ledger` stopped short (a cosigner's copy), `wallet-ledger` kept the copy and never took the update, `hold-update` held the copy. Now by whole encoding; where the state refuses an update's signers a copy at the same chain hash is asked in its place, so copies cost no exclusion; a replica does not hold a copy of a seated key. Same gate and vector. Rust: the reader's chain, `LedgerView`, the event store, the early updates, and a door on arrival. No recorded signet ledger names a key with both parity bytes |
| A ledger with no advertisement: the reference answers with a delegate key, and a wallet took a delegate only from the operator's advertisement | have (regtest 1216-smoke4, 2026-12-16) | A ledger just opened had none: every wallet dropped its node's answers and said "timeout". The answer now carries the operator's signed word for the key that signed it (DEP-04 Delegated responders, kind 9115), which `wallet-request` takes; an answer it does not take is named in the error, not a timeout. Gate `delegate`, vector `delegated_response.json` (the reference's real response content) |
| Other places that pick one update out of a set strangers can add to | **open, partly closed** | Two read-only sweeps (2026-12-16) listed candidates in both implementations. Closed: the confiscation judges, whole-ledger relay reads, `relay-tip-seq`, the reference's `current_vault`, `rearm_feerate` and `lottery_armer_set`, and (sweep-3, below) every migration read of a ledger not held. Not yet triaged: the recovery CLI and the rest of the two lists |
| A junk-signed update on the relay naming an honest key as its signer | closed (cl; reader-poison-2) | cl's whole-ledger relay read (`ledger-updates-from-relays` with no window) checked no signature. One junk-signed `DisputeEnter` "by" an honest member turned a judge's verdict on a lapsed challenge of an honest confiscation into a conviction; a junk-signed sibling "by" the operator cut the judge's chain. The read now keeps only authentic updates (remembered), and the judge (`judged-updates` in `rebuilt-confiscation-p` and `dispute-view`) drops any other whoever hands them over. deposits-rust's fetchers already authenticated. Gate `reader-poison`, "a junk-signed update on the relay changes no confiscation verdict". |
| The accused signs a second update beside its chain after the confiscation | closed (both; reader-poison-2) | The judge's chain was "from the `LedgerOpen` by hash links until it forks", so one more operator-signed update at or below the fork point, signed at any time, stopped it short and an honest confiscation no longer rebuilt. The chain is now found from the dispute: back by hash links from the update the `DisputeEnter` at the last fork point chains to (`dispute-view`; deposits-rust `base_to_fork_point`). Members build on their own replica, which is that chain. Shared vector `confiscation_sibling.txt` (nine siblings: below, at and above the fork point; dated before the dispute, between arms and confiscation, after it). **Open:** when the entries at the last fork point chain to different updates there, the old forward walk still decides. |
| A stranger's `DisputeEnter` naming a lower sequence moves the fork point (deposits-rust) | closed (reader-poison-2) | `Custody::fork_point` took the lowest `last_valid_sequence` of anyone's entry at or above Q. A stranger's entry one below made the authorised_confiscation and rule-break vectors' honest confiscations not rebuild. A seated member's entry now names it (`Custody::seated`); others' only when no member entered. cl reads the last fork point from seated entries the same way. **Open:** Q itself is still picked by the highest entry of anyone (`dispute_scope`, vector `lottery_recovery_voters.txt` case `stale_enter_below_q_takes_no_part` pins a non-member's entry picking it), and a seated member can still lower the fork point with a late entry whose block height it declares itself. |
| Which `QuorumBegin` a dispute is about (Q) is picked by the highest entry of anyone | **open, needs a rule** | `dispute_scope` / `dispute-scope` take Q as the `QuorumBegin` governing the highest `last_valid_sequence` among every disputant's `DisputeEnter`, and a disputant is any key that is not the operator. Shared vector `lottery_recovery_voters.txt`, case `stale_enter_below_q_takes_no_part`, pins a non-member's entry picking Q. **What one attacker gains today:** nothing while the chain has no `QuorumBegin` above the real dispute's fork point. Where it has one (a re-establishment, or a rotation the operator signed after the dispute began), a stranger's own `DisputeEnter` naming a sequence above it moves Q there; every real entry is then below Q and out of scope, so the lottery set is empty (claims and subset attestations stall) and a judge reads the confirmed confiscation as not rebuildable from the scope; the old every-entry reading is tried second and still rebuilds unless custody changed. It costs the stranger one signature and no collateral. **Options:** (1) *seated first*: Q is the `QuorumBegin` governing the highest entry of a signer seated in the quorum its own entry falls under; anyone else's entry picks Q only when no seated entry exists. Closes the stranger; changes the pinned vector case (a stale member entry would win over a newer non-member one), so the outsider-acquirer path needs its own rule. (2) *grounded first*: an entry picks Q only if its grounds verify against the chain at the sequence it names (an outsider with a real proof still counts). Closes the stranger without unseating outsiders, but makes Q depend on proof verification, which a judge without the replica cannot always do. (3) *bonded*: an entry picks Q only once its fork carries a `DisputeArmed` with a confirmed pledge. Costs the attacker a pledge that the dispute can take. **Recommended: (3) with (1) as tie-break**: an armed entry is public, chain-anchored state every judge reads alike, and it prices the attack; not built. |
| A seated member's late `DisputeEnter` with a block height it declares itself | **fixed (both; branch fork-point, 2026-12-16, ruling 12)** | Signed after an honest confiscation confirmed and dated before it, naming a lower sequence, it moved the fork point and the confiscation was no longer the rebuild. With an arm manifest the dispute is now the one its arms chain to (DEP-03 §Arm manifests: `named-dispute`, deposits-rust `manifest_scope`), for the builder, the voter and the judge, under every ruleset. Vectors `confiscation_entries.txt` (`lower_after_own` flipped to excused; the same with an arm on it), `confiscation_newcomer.txt` (a member that had not entered; a five-member quorum), each judged with the late updates read first and last. Whole nodes: deposits-rust `a_late_entry_and_a_flood_of_manifests_convict_nobody`. A judge that finds no manifest still reads every entry, and then challenges rather than convicts. **What a manifest can leave out:** an armer, which needs a recovery threshold of signers to accept; an honest voter refuses a set without an armer it counts. Below the threshold colluders gain nothing. **Left:** the shape and the accused (next row but two). |
| A late arm at a sequence the manifest names, or four below it | **fixed (both; branch fork-point, 2026-12-16)** | A manifest named an arm as `(armer, seq)`, and a member can sign another there afterwards; in cl four late arms beside its chain also pushed a named arm past the four-arm bound. A manifest now carries each arm's operator digest (ruleset-v10's format), and the bound counts back along the named arm's own chain. Vector cases `arm_at_the_named_sequence`, `arms_below_the_named`. **A manifest without digests** cannot be used against one with them: the judge needs one set that rebuilds the spend, so publishing more takes nothing away (tested beside a flood). Alone, it names the counted arm, else the lowest digest, which a member can grind: a confiscation whose only manifest has none can still be attacked by one of its armers, until a signer that holds its arms publishes it again with digests. cl does when the spend is challenged, deposits-rust when its watch sees the spend. No recorded arm shares its sequence with another (1,257 on regtest). |
| A flood of arm manifests hides an honest signer's | **fixed (both; branch fork-point, 2026-12-16)** | cl kept a ledger's newest 32, whoever sent them; both read a relay's newest few hundred answers. 32 messages from anyone, then one late entry, and the honest signers stood to be convicted; after a restart the same from the relay. Each key the ledger's chain has seated or been operated by is now asked for by author with a bound of its own (64), everyone else sharing one (32). The store of answering updates had the same fault. Answers are signed by the operator key (deposits-rust used its delegate's). Tests: `confiscation-vote-test.lisp`, deposits-rust's flood test, which fails without the bound. **Left:** a relay that drops or withholds an honest signer's events, as for the arms themselves. |
| When a signer publishes its manifest | **fixed (both; branch fork-point, 2026-12-16)** | Found on the way. deposits-rust: a voter queued its manifest and rebuilt it later from its own view, which a late entry breaks, so a hostile proposer could be the only publisher; at the one-member tier the proposer broadcast with none published; a failed publish was never tried again. cl: anyone's manifest naming a spend's txid stopped a signer publishing its own, and answering a challenge passed on every manifest held, a stranger's included, under its own key. A signer now publishes the set it checked when it signs. |
| A late entry with a proof changes the shape or the accused | **open (both; pinned in `confiscation_newcomer.txt`, `open late_punitive`)** | The shape and the accused are read from every counted entry, because a guilty majority could otherwise leave out the proof against itself. So after an honest respectful confiscation, the old operator signs one update that skips a sequence, one member of its quorum signs an entry carrying that proof and dates it before, and the confiscation should have been punitive: its signers stand to be convicted. It costs the operator its signature and a conviction, and takes one colluding member; it gains them no sats, only the honest signers' collateral lost. An entry without a verifying proof changes nothing. **Dating the entry by its arm's pledge does not close it:** a pledge is only an outpoint the arm names, so a late arm names any coin confirmed long before (the pinned case does), and a member holding the proof but no coin would be ignored. Options with the coordinator. |
| A seated member that enters first, honestly dated, naming a low sequence | **open, blocks the release (found 2026-12-16, branch fork-point); options wanted** | **Depositors lose money.** Run in cl on live nodes, a ledger at 8 owing 8,000 sats that owed 2,000 at 6: one seated member enters first naming 6, two name 8. Every member then reads fork point 6, and the honest ones build and sign a confiscation anchored there. If the low member wins, its own fork becomes the ledger: it owes 2,000 and the second depositor (6,000 sats) is not in it. Seen in the expiry case under yield-evidence-v9 (all three entries judged grounded: nothing asks that the named sequence be the last valid one) and in a punitive one under balance-anchor-v6, where the low member won a 38,434 sat lottery. If an honest member wins, its fork still owes 8,000. Only a sequence at or above Q can be named. Not tested: whether anything records the missing credits as residue. |
| The accused operator erases deposits by signing an old sibling | **open, blocks the release (found 2026-12-16, branch fork-point); rule wanted** | The operator signs a second update at an old sequence s (after the QuorumBegin in effect), with no cosignatures. It is a valid `Equivocation`, and DEP-06 "Where it forks" sends every member that acts on it to s-1, under a chain the quorum cosigned beyond it. **Run in cl** on live nodes: a ledger at 8 owing 8,000 sats, every update from 7 cosigned by all three members, a sibling at 7 with no cosignature; all three honest members entered at 6, all judged grounded, and each one's fork owes 2,000 sats with the second depositor (6,000) not in it. So the deposits are gone whoever wins. Cost: one operator signature and its collateral; with a member colluding, that member may win the vault without those debts. deposits-rust chooses the same sequence (shared vector `dispute_entry.txt`): read, not run. It follows that "an entry counts only if its ground holds at the sequence it names" closes nothing. |
| The respectful confiscation's amount when entries name different sequences | **fixed (both; branch fork-point, 2026-12-16)** | DEP-06 §Authorised confiscation: the obligations are the state at the dispute's fork point. On the same bytes, entries naming 6 and 8, cl built 8,000 sats to the lottery (its replica's tip; in a judge's view, the last fork point) and deposits-rust's judge rebuilt 2,000 and called cl's spend not rebuildable, so its honest signers stood to be convicted. deposits-rust's judge was right, but its builder took the amount from its own fork's state and its voter replayed to a sequence the proposer sent: two Rust nodes would have signed a spend their own judge refuses. All now use the fork point. Shared vector `confiscation_respectful_spread.txt` (`inspect/gen-confiscation-spread.lisp`): cl fails it without the fix. deposits-rust's builder and voter were only read at first; whole nodes now confiscate over entries naming 6, 8 and 8, with the low member proposing and with a high one, and the test fails with either old amount put back (`named_dispute_tests.rs`). Each implementation signs the other's proposal and builds the same bytes (`confiscation_proposal.json`). Before this nothing had run a deposits-rust confiscation vote at a threshold above one. |
| Entries of seated members at the last fork point that chain to different updates there | **proposed rule, not built** | Today the old forward walk decides (the chain stops where it forks), so the accused plus one colluding member can still void a confiscation. Proposed (DEP-06, awaiting a decision): a judge excuses a spend that rebuilds from any branch a seated entry names, provided every update on that branch conforms and carries its cosignatures at the tier threshold; builders keep building on their own branch. Recorded on regtest: ledger 0588521b (ref6) has two copies of one cosigned `OnchainCredit` at the fork point itself, same content hash and cosigners, different signatures; its one entry names one of them. |
| A re-signed copy of the update at the fork point | covered by the walk; **no vector** | Regtest ledger 0588521b (ref6 its operator) holds two copies of the cosigned `OnchainCredit` at sequence 8, the fork point: same content hash, height and cosigners, different signature bytes, so different chain hashes. The old judge stopped at 7. It is the only instance known; none could be made from test keys (signing is deterministic, and in cl dropping a cosignature changes the content hash), so no shared vector holds one. |
| Test-only origin switch (`custody::SYNTHETIC_ORIGIN`, `*synthetic-origin*`) | **open, next release** | Stays for this release: tests and five shared vectors use synthetic chains whose first update is not the `LedgerOpen` their id derives from. Next release: regenerate those vectors and fixtures from real ledgers and remove the switch from both implementations. No production path sets it. |
| Weak check in the `rule-break` gate (`replica_state.json`): "handed the fault... the replica is at the sequence before it" | **open, next release** | It would also pass if the scratch node ignored the updates altogether. Strengthen it: show that the node took the updates below the fault (its tip moved) and that the same node takes the fault's sequence when the update there conforms. |
| Hub admin client takes any Kind 20102 that quotes its request | **open** | the daemon answers under its delegate key, which the hub learns only from an advertisement that may not exist yet; Register must carry it |
| `deposits-tools` (`audit-balances`, `replay-ledger`, `legacy-recover`, `migrate-snapshot`, `discover`) read unverified updates | **open** | a recovery or migration run against a hostile relay rebuilds what the relay says |
| Explorer pages show relay contents as the ledger | **open** | display only; no banner says so |
| Web wallet proves only who opened a ledger, not its chain | **open** | after a custody change it refuses the new custodian; a relay's credit is reported as unverified; an offer must carry the opener's signature, its cosigner is not checked against the quorum |
| A relay withholds the newest updates from a reader | idea | the chain read is true but stale; a reader cannot tell, short of asking several relays |

### What one key, or one member, made others believe (sweep 3, 2026-12-16)

Run on whole nodes in both implementations, each failing without its fix: cl gate `sweep-3`, deposits-rust
`sweep_3_tests.rs` and `swept_migration_tests.rs`. Shared vectors `migration_evidence.json` (23 cases of the rule) and
`stranger_custody.json`. The rule is DEP-06 "The migration"; one function in each applies it everywhere
(`fr:migration-fault`, `fraud::migration_fault`).

| Attack | Status | Notes |
|---|---|---|
| A stranger makes itself custodian of a ledger its reader holds no replica of | **fixed (both)** | Its own `DisputeEnter`, `DisputeAcquire` and a copy of the `QuorumBegin`, published. The chain read ended with the stranger's updates or lost the operator's. Now an acquire moves custody only when our chain upholds it, and the rest is folded with every cosignature and rule checked (`relay-chain`, `relay_chain`) |
| A stranger frames an honest receiver with a migration of its own | **fixed (both)** | It signs a notice carrying the receiver's real accept and a `QuorumBegin`, on any ledger id, and pays the vault 400 sats. Every member disputed a receiver that had credited its real migration. Now the pair must satisfy the rule and stand on the source ledger's verified chain |
| The source's ledger withheld from relays, so that a dishonest receiver is never judged | **fixed (both), one limit** | No verdict, the proof is kept, and it may carry the source's updates (`source_chain`). **Limit:** a watcher attaches them only up to 40,000 hex characters, since relays refuse events over about 70 kB. For a longer chain somebody has to put the updates on a relay the members read; nothing does that by itself |
| One member invents a migration in an `ObligationRecord` | **fixed (both)** | 400 sats paid to the vault and a claim of 9,000: the confiscation paid the member 8,914 sats. A record now counts only by the rule; one that fails is passed over, and the confiscation is still built. Honest records are paid once, whatever stands beside them |
| A record or a credited outpoint whose output is at another script | **fixed (both)** | Swept as an input, it would leave a confiscation nobody can sign. Only outputs at the disputed vault's script are swept. The record form is tested in both; the credited outpoint by reading |
| Members cosign a `MigrationCredit` of invented evidence | **fixed (both)** | The operator could credit deposits nobody paid for, or end its accept with nothing credited while the migration was on its way. Members now apply the rule and, where the accept names its source, read the source's chain. Run in cl; in deposits-rust the refusals are by reading |
| Proof 11 on a re-signed pair naming a swept output | **fixed (both), by reading** | Anyone could re-describe a real migration with other amounts and accuse the winner. The rule's condition 9 binds the pair to the vault moved in the same transaction |
| A source operator signs two versions of its own migration, amounts moved between accepted deposits | **open, low** | By reading. Never above the accepted total, and only the source's own operator can do it. The first version in the order of the cut counts, so judges agree |
| One seated member names a stranger's payment in an offer it cosigned | **fixed (both, 2026-12-16)** | The member paid nothing: it cosigned an offer the operator never made, naming an address somebody else was paid at. The evidence must now carry the operator's signature over the offer (DEP-10). Run on whole nodes in both: cl gate `sweep-3`, deposits-rust `an_operator_is_not_convicted_of_a_payment_between_strangers` |
| The accused signs a `QuorumBegin` of its own beside its chain, and a key it seats enters on it | **fixed (both; DEP-03 "Which `QuorumBegin` governs")** | Both implementations took the operator's latest by signer and sequence. One message, cosigned by nobody and signed at any time, governed the dispute: the honest, confirmed confiscation no longer rebuilt, even with its arm manifest held, and the lapsed challenge convicted an honest signer. In cl proved on the whole judge (gate `reader-poison`). In deposits-rust proved on whole nodes with the message sent during the dispute: the members still built and confirmed the confiscation, then each judged it unauthorised (`a_quorum_begin_signed_during_the_dispute_stops_no_confiscation`). cl's builder was never misled, since it reads its own replica. Now only what the quorum in force cosigned is on the chain past a `QuorumBegin`, and the spend's witness settles between two whole chains. Shared vector `confiscation_strange_quorum.txt` (19 siblings); under the old reading seven fail in cl, and in deposits-rust six |
| A member's entry that does not chain to the update it names, or members who enter on an update nobody cosigned, drop an honest later `QuorumBegin` | **fixed (both; DEP-03 "Which `QuorumBegin` governs", rule 2)** | The rule that a `QuorumBegin` more members entered beside than on is not of the chain counted every entry whose links do not pass it. (1) An entry appended to its signer's own fork, or made by a node that was behind, names a sequence and not which update; it counted as beside the very `QuorumBegin` it named. Found on regtest ledger b19e890e by reading every recorded dispute on 2026-12-16, before any release: there a judge that held only ref6's updates, without the two entries made on that `QuorumBegin`, dropped it; a judge reading the relay did not, and its confiscation bb272714 is excused by deposits-rust with and without this rule. (2) The accused signs an update beside the later `QuorumBegin`, cosigned by nobody, and more members than had entered on it enter there: the same, by intent. Now an entry says where its signer stands only if its parent is the operator's update at exactly the sequence it names, and it stands beside only on an update the quorum in force cosigned. **Open, as before:** a threshold that really cosigned two branches; there the members' entries decide between them, and the v10 work covers it. Vector `entry_chains.txt` (17 cases, 7 wrong before, the same 7 in both). |
| A cl node that does not follow the disputed ledger can judge no ground that rests on another ledger | **fixed (cl)** | Its judging view (`dispute-view`) had no relay, so such a proof was "not judged yet" for good, the honest confiscation was never found rebuildable, and its lapsed challenge would convict the signers; deposits-rust read the ledger. A view now reads through its node's relays, for a seated member's entry, and for anyone's whose arm declares a pledge worth the floor and on our chain (arming is open to all; read for members only, twelve recorded honest confiscations with a non-member's arm stayed unexcused in cl, 935a73e4 and eleven others). A bare signature makes nobody read anything, and a coin named under many keys is read for as one, each key in turn, so naming an honest stranger's coin delays it and cannot shut it out. At most 16 ledgers in a first pass, those its nested disputes rest on among them. Past the limit, and whenever a read was cut short or failed, that ground is not judged yet. **Open until `wip-no-verdict`:** the spend's judge (`rebuilt-confiscation-p`) still turns a ground "not judged yet" into a plain no, so the watch can accuse on one when a challenge lapses, as before. Each pass past the limit may read twice as many as the last, after twice the wait (from 30 s), so a proof that can be judged is judged in the end, as in deposits-rust, which has neither: a limit on the verdict would have made the two read one proof differently. One entry so costs a judge some 32 ledgers a minute at most. **No number bounds the total:** a proof names one spent ledger, whose dispute has one counted entry a member, each with a proof of its own, and so on down; each is a ledger whose vault was really spent. The most any recorded regtest dispute rests on is 8. Found by judging every recorded spend (regtest): 2f1df2e0 (ledger 0045ffa8) and ce300fcd (00bc1bac) were unexcused by this fault alone, bb272714 (b19e890e) by it and the next. **bb272714 cost an honest member a vault: "A false conviction on regtest", below.** Nobody was accused over 2f1df2e0 or ce300fcd: the relay holds no proof or challenge of either. Gate: lottery-test, "what a judge reads for an entry's proof". |
| A `DisputeEnter` signed after a confiscation confirmed unmakes it, in cl | **fixed (cl; older than `sweep-3`)** | DEP-03 §When the set is final: an entry signed above the spend's block takes no part. deposits-rust dropped them before it judged a confirmed spend and cl's `rebuilds-p` did not (its reading by manifest did). 0225e213, in the lottery of regtest c5d4449f's confiscation c5143ec6 (block 62185), entered again at 62200, at the sequence of its first entry and on a proof, which puts it first: its arm went with the entry it stood on, and cl did not excuse the spend. Any member of a lottery could do that to the others on purpose, where no manifest was published. Nobody was accused over it: the relay holds no proof or challenge of it. Vector `confiscation_entered_after.txt`. |
| cl loses an entry made at or below the sequence it names | **fixed (cl)** | A member whose node was behind entered at 10 naming 12. `dispute-scope` and `dispute-view` kept only what is past the sequence named, so its entry went and its arm had no grounds; deposits-rust counts both, as DEP-03 has it (the counted entry is the signer's, whatever its sequence). The one confiscation of that ledger was built from exactly that arm: excused by Rust, never by cl, at any version tried. Vector `confiscation_appended_entry.txt`. |
| Anyone republishes the chain's updates with a cosigner's parity byte flipped, so that they count as uncosigned | **fixed (both) before it was released** | A fault in the first form of the rule above, found by testing it: the copy verifies and has the genuine update's chain hash, and took it off the chain. Cosigners are counted by x-only key. Same vector (`parity_copies`, which failed in both, in cl only with the copy read first; and `parity_copies_of_the_entries`) |
| The accused signs an update past the fork point that nobody cosigned, and one seated member enters on it | **fixed (both; same rule)** | Found while fixing the row above. The entry named a higher fork point, and in about two runs of three the honest confiscation no longer rebuilt. Same gate and vector (`member_on_an_update_past`, `stranger_on_an_update`) |
| An operator signs two whole chains before its first quorum, and members enter on both | **open, narrow** | A spend of the vault or the reader's own replica settles which is meant. With neither, a reader takes the one more of its own members entered on, so an outsider asked before any confiscation exists can read the other. It needs a majority of cosigners for both chains |

**Recorded history (read-only).** The governing-`QuorumBegin` rule was run in cl over the six regtest confiscations named
below: each still rebuilds, and the same spend with one output altered does not. Nine `DormancyAccept`s, none without `source_ledger_id`. Of nine recorded migrations
eight satisfy the rule to the satoshi on the recorded chain, with their 30 `ObligationRecord`s and 7
`MigrationCredit`s; none carried a premium. The ninth (signet before its reset, ledger f3297395: 5 records, 1 credit)
is not checkable: its transaction is not in the blocks we hold. The six regtest confiscations that swept a recorded migration
(ledgers 4230c3dd, 614ad205, f0f92443, e01262f0, 9eafd734, 56e4d915) were each judged whole in cl, from the recorded
events and blocks: each still rebuilds byte for byte, with the old judge and with the new, and the same spend with one
output altered does not. No recorded `DisputeEnter` rests on a migration proof.

### Events of a stranger's under a ledger's tag (2026-12-16; branch `stranger-events`)

Anyone may publish an update event under any ledger's `d` tag. Gates: `inspect/stranger-events-test.lisp`
here; in the reference `a_strangers_events_stop_nobody_following` (`reader_poison_tests.rs`, a live node
on a relay) and `a_batch_inside_a_batch_is_refused_at_any_depth` (`tlv_codec.rs`).

| Attack | Status | Notes |
|---|---|---|
| One event that does not decode (empty, not base64, cut, a huge declared length) under a ledger's tag makes every read of that ledger fail: nobody catches up on it or judges a spend of it | fixed here | `ledger-updates-from-relays` and `relay-updates-of-type` decoded unguarded; such an event is now passed over. The reference already passed over them |
| An update whose message is thousands of batches, one inside the other, aborts the process | fixed in both | The nested batch was refused only after it was decoded, so every level cost a stack frame. In the reference 3,000 levels (under 48 KB, one event) overflow a 2 MiB stack and abort the process; here 12,000 exhausted the heap. The inner discriminant is now read first |
| A stranger's `QuorumBegin`, dated last, hides a member's own quorum from it | fixed here | `quorum-names-us-p` took the newest of any author; it now takes each author's latest |
| A membership the relays could not tell is remembered as "not ours" for six hours | fixed here | `refollow-if-member`: an error is no answer |
| An event tagged with one ledger and signed for another | have | The id inside the signed update decides; same gates |

## A false conviction on regtest (2026-11-25, explained 2026-12-16)

Two cl faults above (a view with no relay; an entry made below the sequence it names, lost) left honest
confiscations unexcused. One was bb272714, of ledger b19e890e's vault, signed by 02a41759 alone and confirmed
at 56144. From the nodes' logs (regtest-devnet, UTC) and the relay:

| Time | Node | Log line or event |
|---|---|---|
| 00:29:58 | cl cld364 | `VAULT SPEND CHALLENGED: b19e890e's reserves were spent by bb27271485338c54, anchored at 360e24855493b849, and nothing we hold answers it; challenging (1 signers)` |
| 00:34:55 | Rust ref6 | `b19e890e's spend bb27271485338c54 rebuilds from its arm manifest (1 arms)`; ref2 to ref5 the same at 00:39:53 |
| 00:39:52 | cl cld364 | five UnauthorizedVaultSpend proofs (lapsed form, published by 3d42a6c1) against 02a41759's ledgers 8f95a95f, a7ce99b7, c0e0f8ab, c92fad43, d4cc2d4d |
| 00:39:53 | cl cld1, cld2 | `contagion: 02a41759 signed an unauthorised spend of b19e890e's vault; disputing its ledger d4cc2d4d`; 0a54bb9c, bc1b18b8, cdf7a7f8 and e5da052c enter there |
| 00:39:53 | Rust ref2, ref3, ref7 | `Fraud proof rejected`: ref7 `the spend is answered`; ref2 and ref3 `no such QuorumBegin on the spent ledger` |
| block 56236 | | 3f0e3cf8 spends d4cc2d4d's vault, by the lottery of those four; e5da052c acquires the ledger (00:45:58) |

The member lost its ledger to a proof deposits-rust refused. Run again over the recorded relay and blocks
(`inspect/recorded-watch.lisp`), merge9's cl watch does all of it: holding the ledger, it challenges the spend
as it confirms, with the same log line; owing a lapsed challenge, it accuses 02a41759; and a node that holds
nothing believes the accusation. With both faults fixed it finds the spend answered, proves nothing, and
refuses the accusation (`the spend is answered`). With only the relay read fixed it still does all three, so
at cld364, which held the ledger, it was the lost entry. **Inferred, not run:** that the code of that day
failed for the same reason as merge9's.
3f0e3cf8 in turn is excused by neither implementation, now or on merge9's Rust: its grounds were false.

## Infrastructure attacks

| Attack | Status | Notes |
|---|---|---|
| Malformed proofs | have | `fuzz-proofs.lisp` |
| Relabelled updates | have | `attack-relabel.sh` |
| An equivocating relay: different views to different nodes | idea | Needs per-node event policy in beacon |
| A hostile relay for one ledger: REQs answered CLOSED, one member's events reordered, one member censored | have (2026-12) | `check-hostile-relay.sh` (scenario `hostile-relay`). Beacon fault rules gained REQ refusal (`req`, `tagval`, `p`, `kind`, `until`): the matching REQ is answered `["CLOSED", sub, msg]`. PASS = >= 80% of transfers commit in each phase, and full recovery within 300 s. cl-nostr f05d1c1: a CLOSED fetch ends at once (it waited out its 5 s timeout) and a CLOSED live subscription is reopened on the next 20 s sweep (it stayed dead until reconnect). **Open, Rust**: nostr-relay-pool 0.37 ignores CLOSED, so a fetch still waits its full timeout; the 60 s global subscription refresh bounds the live case. The regtest relay must be restarted to load the REQ rules; the scenario refuses to run ("proves nothing") against a relay that ignores them |
| Cosign-request amplification: requests one to four updates ahead of every member, from a stranger key | have (2026-12), fixed | `check-catchup-amplify.sh` (`catchup-amplify`), driver `redteam/catchup-spam.lisp`. Each request ahead was one relay fetch on the member's cosign lane in both implementations (cl: any gap, after a tip-wait of up to 10 s; Rust eb7bbb0: 1-4 ahead, its cooldown reset by every still-stale request). Fixed in both: fetch only when 1 <= gap <= 4, one fetch per ledger at a time, one per 2 s per ledger; cl no longer waits for a tip more than 6 above its own. DEP-05 §Cosign Rounds "Catching up to answer", vector `catchup_gate.json` (cl node gate + Rust test). Requests cannot be authenticated before the update is checked: Rust operators publish under DEP-04 delegate keys, so the Nostr author proves nothing |
| Deeper invalid sibling branches for a live ledger | have (2026-12) | `check-invalid-branch.sh` (`invalid-branch`), `redteam/invalid-branch.lisp`: 20 stranger-signed branches, 12 deep, each opening with a DepositOpen of an open deposit, plus one forged under the operator's key; ref7 restarted so it reimports past them. cl takes none (operator signature + cosign threshold per update). Rust's reimport walk (`best_chain_from_genesis`) linked by previous_hash alone and excluded at most 16 failing updates (`REIMPORT_MAX_EXCLUSIONS`), so 17+ branches exhausted it every cycle. Fixed in Rust: signature-failing updates are dropped before the walk, and a child must share its parent's operator unless it is a DisputeEnter. **Residual**: a stranger's own DisputeEnter + DisputeAcquire branch is still linked (the walk prefers acquire branches); whether its author is a member is not checked there |
| A relay withholding challenge answers or DEP-14 revocations | idea | Data-availability limit; check that the windows absorb outages |
| Relay spam / DoS (flood of valid-looking events) | idea | |
| Eclipsing one node's bitcoind (feed it a stale or forked chain) | idea | |
| Differential fuzzing of encodings between cl and Rust (TLVs, descriptors, commitments) | idea | Every cross-impl divergence so far was found by hand or by a soak |

## Trust-model attacks (DEP-21 and beyond)

| Attack | Status | Notes |
|---|---|---|
| TEE class break: a platform's attested seats signing theft | have (sim) | `analysis/zeroday_sim.py`, `attest_sim.py` |
| Stolen verifier or trust-root key | idea | DEP-14 revocations, DEP-21 endorsements |
| Identity fork after an enclave handoff | idea | DEP-21 §8 |
| Endorsing one codebase under two source names to dodge `max_per_source` | idea | DEP-21 open question 6 |

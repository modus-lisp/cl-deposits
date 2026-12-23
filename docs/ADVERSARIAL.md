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
| **One armer takes the lottery for itself.** Where one signature spends the vault (from `quorum_expiry + 720` for a quorum of two to four, from + 4032 for any), the signer names only its own arm | **open (2026-12-16; needs a rule, v10)** | Judges excuse it: omission is the threshold's choice (DEP-03 §Arm manifests, 4). Run in cl: with three arms on the relay a fellow armer and an outsider both excuse the lone lottery, also one built in the block the thief armed in, nine blocks before the first honest builder. Proofs can't be left out, so a member they convict can't do it. Until then: members that dispute an expiry early confiscate by majority with everyone in. **What still lets a dispute start, or stand unfinished, past + 720:** deposits-rust's members waited 720 blocks before disputing (cl's: 3; DEP-05's 144 for both is on branch `expiry-wait`); every honest member down from the expiry on; relays that can't show a member its copy of the ledger is current, or a damaged copy (neither disputes on one); too few members up for a majority; members that entered with no coin to pledge; and relays that don't finish a read, over which an honest node now proposes and signs nothing while a thief doesn't wait. The last is the price of the next row: an honest node that confiscated over part of a dispute was convicted. Designs compared: REVIEW.md 15 |
| **A member that was down confiscates over its own arm alone** | **fixed (cl; branch `dispute-catch-up`, 2026-12-16)** | A node's subscription starts a minute before it does, and its catch-up took the operator's updates only. What the others entered and armed meanwhile was never fetched; past + 720 nobody else signs, and it built alone. Regtest 466c0c31 (ledger 3db3cc36) and deec8c47 (94b054a5), both by 023d42a6, which was accused over them: the judges were right, since a fellow's entry carried a proof and the spend was not the dispute's. Now a node reads the dispute whole before it proposes or signs (`read-dispute`), and at each watch pass what was published on the ledgers it holds since its last finished read (`read-missed`: entries, arms, yields, acquires, proofs, challenges, answers, manifests, reveals), which covers a restart and a lost connection alike. A read that did not finish proposes nothing and signs nothing, and the log says since when. Gate `missed`. Run once against a real relay killed and started again: the read is cut while it is down, and the node reconnects and reads what was published meanwhile |
| The same in deposits-rust | **fixed in part it had (2026-12-16)** | It read the dispute from the relay before every build and vote, but the library answers `Ok` with a part when its time runs out, a relay drops or none is connected, so half a dispute passed for the whole. A proof sent while it was down was never seen at all. `fetch_dispute_whole`, `read_missed_proofs`; tests `missed_tests.rs` |
| Hide members' arms behind a flood | **fixed (both, for building and voting; 2026-12-16)** | Rust's walk stopped after four pages with nothing of the ledger's in them; and with two relays, paging below the oldest event of either skipped what the other had between. Each relay is walked by itself; past the pages allowed, the members' events are asked for by name |
| **One garbled update stops every judge.** A stranger signs a `DisputeEnter`, `QuorumBegin` or `DisputeAcquire` whose body does not decode and publishes it under the ledger's tag | **fixed (cl; branch `manifest-kept`, 2026-12-17)** | Live on merge9 until then. A judge took the type from the first bytes and then read the fields: it failed, a spend it failed on counted as unanswered, and when the challenge lapsed the honest signers were convicted. Confiscating was not affected. Now such an update has no type for a judge. deposits-rust decodes first and was not open to it. Gates `reader-poison` (18 cases through the lapsed-challenge verdict, six fail without the fix), Rust `an_update_that_does_not_decode_stops_no_judge` |
| **One member stops a confiscation with an acquisition that never landed.** An armer signs a `DisputeAcquire` of a claim nobody has seen and a `QuorumBegin` past it | **fixed (cl; branch `manifest-kept`, 2026-12-17)** | Live on merge9 until then. A judge settles custody on the chain first; cl's builder and voters did not, so the dispute each of them read had passed to the signer, its own arm was none of it ("no arm"), and nobody confiscated at any tier: one colluding member saved a thieving operator until + 8064. Now what a builder, a voter and an answering member read is settled as a judge's (`settled-updates`). deposits-rust settled already. Gate `reader-poison` (no confiscation with the fix undone in both reads; either alone is enough), Rust `a_claim_that_never_landed_seats_nobody_a_builder_counts` |
| **A stranger cuts the read a confiscation waits for** (reading a dispute whole came with `dispute-catch-up`, so this was never live) | **fixed before it landed (both; 2026-12-17)** | Events of a megabyte each, so that a full page never arrives in time, or hundreds dated into the second of a member's arm, which a relay's limit then leaves out. Now a read asks for few events first, more while they come quickly, and no more than worked once one was cut; a second that fills a page is asked for again, and one that holds more than a relay gives makes the read go by its parties' names. Found by the author of `short-reads-node`. Gates `missed`, Rust `a_page_that_cannot_arrive_is_asked_for_in_parts`, `a_second_that_fills_a_page_is_read_or_owned_up_to`. A seated member that publishes without end under its own key is read up to 10,000 events or 32 MB (nine times the most any key published on one ledger on record), and then its arm counts for nothing for builder and voters alike; its entry still gives the shape. Gates `missed` "a member that floods...", Rust `a_member_that_floods_the_dispute_loses_its_arm_and_stops_nobody`. Read by a node that was down, a flood can hide a punitive entry of its author's: the confiscation then has the other shape, which is what `late_punitive` (below, open) does without any flood. A flood also makes each read slower |
| **Flood one side only, so that builder and voters never agree.** A member past the limit has no arm (DEP-03 §Arm manifests item 4), and it chooses who sees the flood: by relay, or by deleting and filling again between two reads | **open (both); branch `arms-exchange` closes it** | A voter that saw no flood refuses a proposal without the flooder's arm; in deposits-rust one that did see it refuses a proposal with it (probed, 2026-12-17). Every pass can be made to fail, until one signature is enough. Nobody is convicted. An entry hidden from the builder does the same. Decided: the limit ends the reading and takes no arm away, and builder and voters send each other the entries and arms the other lacks |
| **A stranger's flood hides a deposits-rust member's entry and arm**, and the read still passes for whole | **fixed with `whole-answers` (2026-12-17)** | A member's updates are asked for by its operator key, and deposits-rust published them under its messaging key: with 26,000 copies of one arm from a stranger, all four members' reads finished with nothing, and one arm of three was found, the one copied. Now a node publishes every update it signs under its operator key. What it published before stays hidden unless it is of a live fork of its own, which it publishes again at a start. The limit on one member's events counts what its key published, never whose update is inside. Gate `missed` ("copies of a member's arm…"), Rust `copies_a_stranger_publishes_count_against_nobody` (one arm of three without the change) |
| **A flood hides a whole dispute from a judge** | **open where no signer's answer is published; `short-reads-node`** | cl's judge asks a relay once, unpaged; deposits-rust's stops after four pages with nothing of the ledger in them. On a relay that gives 500 at a time, 3,000 events hide the dispute, and a judge with a replica of the ledger convicts an honest signer unless somebody answered the challenge. The same flood of answers does not hide an honest answer. A judge that never saw the ledger gives no verdict (cl; not tried in Rust). Gate `missed` ("a flood that hides the dispute from a judge…"), Rust `a_flood_that_hides_the_dispute_convicts_nobody_who_answered` |
| **An honest confiscation loses its manifest, and its signers are convicted.** A colluding armer signs a second arm, dated inside the window, after the spend confirmed | **fixed for new builds (both; branch `manifest-kept`, 2026-12-16)** | Without the manifest no judge rebuilds the spend (§Backdated arms). Both kept it in memory only and published it once; cl's builder published it after it broadcast, as did both proposers of a re-arm. Now whoever signed keeps the event on disk before the spend can be broadcast, looks for it on each relay hourly and sends it again where it is missing, and sends it with the answer to a challenge. A judge challenges before it convicts, as before. What stays open: every signer losing its disk and the relays theirs. Gate `manifest-kept`, Rust `manifests_tests.rs` |
| A colluding threshold leaves a proof against one of its own out of the confiscation | decision 17 would allow it, at tiers of two signers or more | The proof does not go away. A non-conforming update, an unauthorised vault spend and a dereliction convict each signer on every ledger it operates, by proofs of their own that no confiscation is asked about (both). **Not an equivocation:** nobody sends one after a cosigner that signed both updates, so for that fault alone the member would lose nothing. (Read, not run) |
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

### Honest confiscations that judges refuse (regtest, 2026-12)

Each was built by the rules of its day, and its signers stand accused. They are permanent cases of the recorded
comparison (`recorded-verdicts.sh`, `honest/regtest.txt`).

| Spend | Ledger | Accused | Why it is refused | Excused |
|---|---|---|---|---|
| `c57e78a0bc91be3d…` | aa5bdc01 | 023d42a6 and 024cd869, on their ledgers c0573b85 and 4d51315f | The third armer's later arm (seq 13, its pledge confirmed four blocks after the spend) hides the one it was built from, and its builder never published a manifest | with a manifest naming the three arms at 12, which anyone may publish; the relay has none |

**Refused rightly: the builder's fault** (ruled 2026-12-17: both judges stay strict, no list of exceptions). `honest/regtest.refused.txt`;
the comparison fails if either judge excuses one.

| Spend | Ledger | Accused | What its builder did | Can today's builders |
|---|---|---|---|---|
| `c25946c600965c68…` | c0e0f8ab | 02a41759 and 02c1e295, on 13 ledgers | deposits-rust, November: the anchor of sequence 6, from a third member's older entry with no proof, and what is owed at 8 from its own fork (1,000 sats, where 6 owes none). No one reading has both | no: both at 8. Shared proposal `confiscation_unproved_entry.json`, which each implementation builds and signs the same |
| `8f85e70f591504e1…` | 7cc761db | 02a41759 and 02c1e295, on 36 ledgers | the same | the same |
| `466c0c315051aa0f…` | 3db3cc36 | 023d42a6 | confiscated over its own arm alone after it had been down | no: it reads the dispute whole first (gates `missed`) |
| `deec8c47355ed9ef…` | 94b054a5 | 023d42a6 | the same | the same |
| `cb8c96d5b17a3917…` | e138fc4b | nobody | took two armers that had entered on a third member's acquisition whose claim never landed | no: gate `reader-poison`, Rust `a_claim_that_never_landed_seats_nobody_a_builder_counts` |
| `bb07fb61e245d50e…` | 4aae4f61 | nobody | left out an armer it held accused by a vault spend that today's rules do not count among the dispute's grounds | **no test of its own yet** |

`3734d641` (ad3a565e, nobody accused) is another matter: its proof rests on an offer its operator never signed, made after
the list of recorded offers was drawn up, and it goes on that list.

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
| A lottery winner withholds its rotation (adversary switch `:withhold-acquisition-rotation`) | **known-open; needs a ruling** (RUN 6, 2026-12-23: run, and sized on the record; decision 62 option (g)) | Nothing punishes it: the claim output is under its key alone, so there is no vault to confiscate. The old quorum may still dispute it (DEP-06 proof 11's rule), which moves the record but not the funds |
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

### After an expiry: who can take the vault, and when (2026-12-17; branch `expiry-wait`)

deposits-rust members waited 720 blocks past an expiry before they disputed it, cl members 3. At 720 one
signature opens the vault of a quorum of up to three members. Both wait 144 now (DEP-05 "The wait before
an expiry dispute"), bounded by the quorum's own tiers. Run on whole nodes: deposits-node
`expiry_wait_tests.rs`, `inspect/expiry-wait-test.lisp`; vectors `expiry_dispute_wait.json`,
`confiscation_first_rung.json`, `late_rotation.json`.

| Finding | Status | Notes |
|---|---|---|
| **One silent member of three takes the vault alone at + 720** | **open (ruling 29, v10); now a race, before it was certain** | Cause: the silent member. It arms and withholds its signature, and the majority is three of four voters, so the other two cannot confiscate before + 720. There it signs alone, and leaving the others out is policy, not a fault (DEP-03 §Arm manifests, 4; ruled 2026-11-15), so every judge excuses it. With the old wait of 720 the others had not even entered. Now they hold a spend ready over every arm and send it with the block that opens the tier, at the highest rung whose extra fee is at most a twentieth of the vault. Measured in process over one mempool, 100 races each: they win all against a thief that starts at its first rung, 70 against its highest, 10 when it also looks for the block ten times as often. Not run: a thief that raises its spend with a child transaction (its lottery output is its own at once), or goes to a miner |
| The same with more members | open, derived from the tier rules, not run | The members that can block a majority are always as many as + 720 asks for: 2 of 4 or 5, 3 of 6 or 7, 4 of 8. Below that number a silent member races only from + 4032, where one signature is enough for every size |
| Two outsiders a lottery winner seated, both one attacker's, stay silent | open (decisions 29 and 30), computed from the leaves, not run | With the one former member the operator has two signatures of three and cannot rotate; from + 720 each outsider can take the vault alone, in a race with the honest keys. The collateral per seat prices it, the thief keeps that money. One outsider does the same when a former member is down. docs/REVIEW.md 16 |
| **The operator alone can spend the vault at + 720 (up to three members) or + 4032** | **open (ruling 29, v10)** | DEP-03 says it is excluded from Tiers 0-2; the scripts of both implementations hold its key there. Checked with cl-consensus's interpreter for 1 to 8 members, and by a whole-node run: with members on the old wait it takes all of it, its collateral included. Members that wait 144, none of them silent, have confiscated by then: what is owed goes to the lottery, the rest back to the operator. What is left to prove is an `UnauthorizedVaultSpend`, at once, against its other ledgers only. With a silent member the honest ones have not confiscated, and they do not outbid the operator's spend, which they cannot tell from its rotation |
| **A Rust member confiscated before the arm window closed** | **fixed, Rust (node test); cl was sound** | It proposed in the pass it entered in. Where one signature is enough, the member that started first took the vault alone: any ledger 4032 blocks past its expiry (720 for up to three members) when its members start. Found by running that case for the final rehearsal, whose own runs had never reached it. Signers in both implementations still do not check the window themselves (read, not run) |
| A prepared spend could outbid the operator's late rotation | have, both | The rotation spends the same vault and pays less. A member reads the mempool's spend (`gettxspendingprevout`) and gives way to anything but a confiscation at its tier; when it cannot read it, it gives way too. Neither daemon saw an unconfirmed spend before |
| A peer's early entry, or anyone's `QuorumExpired` proof, shortened the operator's time (Rust; the proof in cl too) | fixed, both | Each member keeps its own wait whatever prompts it |
| An operator late by 150 or 700 blocks, its members in the dispute since + 145 | have: it keeps its ledger | cl, Rust, and a mixed quorum under a cl operator; nothing was confiscated meanwhile. A Rust operator with cl members is not run |

### A lost rotation completed late, on signet's data (2026-12-16; branch `rung-finality-3`)

Five of signet's twelve soak ledgers (B, D, H, J, L) have a recorded rotation none of whose rungs ever
confirmed. On isolated copies of signet the release candidate could not complete three of them, and members
confiscated the vaults of two that did complete, one and two blocks after they confirmed.

| Finding | Status | Notes |
|---|---|---|
| A member refuses the rungs of a `QuorumBegin` it holds: "empty replica" (deposits-rust) | **fixed, Rust (node test)** | The rungs were judged on the window of history kept in memory (50 000 updates), which began past the `QuorumBegin`. It is completed from the log. The same for a migration into a deep ledger |
| ... then: "the QuorumBegin does not extend our replica" | **fixed, Rust (node test)** | Found by the independent review. The `QuorumBegin`'s parent is held as another cosignature variant, allowed when we hold that `QuorumBegin`, but it was looked for in memory only |
| A winner's acquire binds nowhere on a ledger 50 000 updates past its last rotation (deposits-rust) | **fixed, Rust (node test); found by reading** | The vault it is judged against was looked for in memory. The member would have followed the deposed operator and gone on cosigning for it. cl reads its history from the cold store (read, not tested) |
| **Members confiscate the vault a late rotation just made, on that rotation's own expiry** | **fixed as member policy, both (node gates, shared vector `expiry_wait.json`)** | DEP-05 §"After a late rotation". They wait `service_response_blocks` after the block that confirmed a recorded rotation, and while none has, as long from when they first found so. The second height is kept in memory: a member that restarts waits that part again, which delays only that member. No verdict changes, so members that do not wait can still take the vault |
| **Members sign a confiscation of a vault made after their dispute's fork point** (cl) | **fixed, cl (node gate, shared vector `confiscation_later_vault.txt`); Rust was sound** | cl's `confiscate` and `confiscation_sign` took whichever vault now held the reserves. Both judges call that spend no confiscation, so every signer stood to be proven against (`UnauthorizedVaultSpend`). Seen on ledger L, where the proposals failed only for want of a signature that counts |
| Members propose and sign confiscations of vaults they are no member of | **fixed, both** | Harmless on chain (the script has no such key); a proposal counted the proposer's signature and then failed to verify, every minute |
| An operator stalls its members with one `QuorumBegin` after another | **have; bounded** | Each takes the quorum's cosignatures at the tier then open, and its expiry is above its own height and at or below every `membership_until` consented to (`quorum_expiry.json`, both validators). So a series ends with the commitments members signed, and two waits. Where no member declared a `membership_until`, or the operator may re-establish alone (Tier 3, 8064 blocks past expiry), one long `QuorumBegin` gives it the same time without any series |
| An operator's dispute from below a rotation kept in the mempool (cl) | **open, with P1** | The C3 hold (docs/REPLICA-GAPS.md) has no bound: cl neither arms nor signs while no rung confirms. deposits-rust targets the older vault |
| A rung signature that comes after its round (cl) | **fixed, cl (node gate)** | A round waits 30 s, and the next began again from the operator's signature alone: a slower member was never counted. deposits-rust kept them, but waited out its backoff (up to an hour) before counting; the answer now ends it |
| A confiscation ladder kept being sent after another's confiscation had settled | **fixed, both** | |
| Two processes of one deposits-rust node on one data directory | **open** | Nothing stops it. Seen for 25 s in a rig by a faulty stop script; nothing was signed twice. The upgrade plan checks for it |
| A proof's catch-up thread that ended at once was kept as running (cl) | **fixed, cl (node gate)** | It made a gate fail now and then, put down to load |
| A member of a confiscated ledger never follows the winner (Rust) | fixed (2026-12) | Its walk of the relay, newest first, ended at its own tip or at 50 pages or 120 s, and on signet's soaked ledgers it never reached the winner's branch whole, so seven winners got no consent from any Rust member. It ends now at a branch one and the same `DisputeAcquire` names: signed throughout by its author, standing on an update we hold (or on a variant of it with other cosignatures that the walk has too), binding on our own vault there. Tests `only_the_winners_branch_ends_a_walk`, `a_member_holding_another_variant_of_the_fork_point_follows_the_winner`. Limits: two or more variants in a row below the fork do not link, and the member stays behind as before; no test names a genuine lottery claim of another ledger |
| A replica replaced by the beginning of itself (Rust) | fixed (2026-12); happened on signet | The rebuild took any fetch that held the `LedgerOpen` for the whole ledger. On F the relay gave the first 12 423 of 722 081 updates (republished late) and the newest, nothing between, and ref6 installed the 12 423 in memory and on disk (2026-12-15 22:11Z; seen again on ref7 in a rehearsal). A cut member refuses every cosign as stale. The rebuild now includes what we hold, and a chain that leaves ours replaces it only by an acquire binding on our own vault at that point, or, custody not moved, by reaching as far. Tests `a_replica_is_never_cut_to_the_beginning_a_relay_returns`, `only_a_bound_acquire_lets_a_shorter_chain_replace_a_replica` |
| A failed rebuild costs the log its beginning (Rust) | fixed (2026-12), read in the code, not seen | The old view was dropped and its append cursor forgotten before the rebuild; when that failed or timed out, the view came back without the cursor, and the next save wrote the file anew from the 50 000 updates in memory. In between, a consent request could import its 40-update prefix as the ledger. The view now stays until it is replaced, in place |
| Any rewrite that shortens a ledger's log | kept, both (2026-12) | Whatever the reason, the updates a new log lacks are set aside first: `<id>.jsonl.cut-<first>-<last>-<hash>` (Rust; with the new log they make the old one exactly, tested), the whole old file in `superseded/` (cl, where a load that stopped at one damaged entry rewrote the file without the good ones behind it, and a file that did not load was deleted when the relay showed us in no quorum). The new file is fsync'd before it takes the name. Nothing deletes what is kept. Read only: a log whose superseded `State` rows are stripped while another process appends to it could lose that append |
| A rebuilt replica its own actor does not write to (Rust) | **fixed (2026-12); seen in a rehearsal** | A rebuild put a new replica in the map while the ledger's actor went on applying to the old one: the member took the same updates every 5 s and stayed where it was, refusing every cosign as stale. Winners of A, G and K waited for such members. The replica is replaced in place now (the test asks that it stays the same object) |
| A cosignature thrown away by the node that asked for it (Rust) | **fixed (2026-12)** | An operator waiting for an offer's or an invoice's cosignature read the same queue as its main loop: whichever came first had the answer, and the wait discarded others' answers it took. 9 of 67 runs of the `request_auth` tests on four cores failed so, 0 of 90 since. Both take the answer filed under their request's id |
| A member's `DisputeEnter` on the winner's chain, to keep the winner from being followed | closed (both; gates 2026-12) | On regtest 0d3cffdf the winner's own old build entered an expiry dispute on its own winning fork, which then never counted as settled, so it never took the ledger. Another member doing it on purpose, at the acquire, one below it, and at the winner's `QuorumBegin`, as an expiry dispute and as fraud with no proof, stops nothing: the winner is seated, the others cosign, and one that comes late follows. Gates: cl acquire, "another member's DisputeEnter on the winner's chain"; Rust `a_members_dispute_on_the_winners_chain_stops_nobody_following_it`. Ledgers that already have the shape are not repaired. |
| A deposed operator goes on operating its dead branch (both) | open, for a later release; what it can do with it is checked | Rust: signet F (ref4), regtest 0d3cffdf, d4cc2d4d and efec0449. cl: cld4 on G. It asks for cosignatures that are refused or time out. Wanted: it steps down once the winner's acquire binds. Meanwhile, with a former member cosigning for it and its branch longer than the winner's: no wallet takes its answer, its advertisement or its offer as the ledger's, whether the wallet knew the ledger before or comes late; and a payment to an address it sells after the acquire is no debt of the winner's, by proof 4, by an `ObligationRecord` dated before the acquire, or by proof 11 (the proof needs an update of the ledger's before the acquire dated `service_response_blocks` after the payment, and there is none). Gates: cl acquire, "a deposed operator that goes on"; Rust `a_deposed_operator_that_goes_on_is_nobodys_operator`, `a_deposed_operator_that_goes_on_sells_nothing_of_the_winners`. In w7 (2026-12-17) ref4 also advertised F again at its start, beside the custodian, and asked its old quorum every 30 s (81 timeouts in an hour). Looked at for this release and left: the check at hand (`cosign_policy::refusal_for`) is a member's, and stops at any member's dispute; before an operator's own commits it would let one member stop an honest ledger. What is needed is the winner's acquire judged binding against the operator's own vault, on a fork it holds |
| One `DisputeEnter` by anybody hides the winner's acquire from a reader with no replica | **fixed (both, 2026-12)** | At a fork a reader follows the branch that carries a `DisputeAcquire`. Both implementations looked for it down the first child only, so a `DisputeEnter` that any key can publish on the winner's chain below its acquire, read first, hid it, and the reader went on with the deposed operator's branch wherever that one was longer and cosigned: a wallet then took that operator's answers and funding addresses as the ledger's. What was cosigned before the dispute and cut off by it is such a branch, so no colluding member was needed. A node rebuilding a replica walks the same way. The walk now folds every branch, each update judged once where it stands (next row; DEP-02 "A reader without a replica"). Vector: `verified_chain.json`, "the same, its deposed operator's longer branch cosigned, a stranger's DisputeEnter below the acquire"; Rust `a_strangers_enter_below_the_acquire_hides_it_from_nobody`. `deposits-node archive` had its own copy of the walk and now uses the same one; the one in `node_cli/nostr_commands.rs`, which only prints, is as it was. |
| Forged custody changes win the walk of a reader with no chain view | **fixed (both, 2026-12), but for a member of the disputed quorum** | The walk chose a branch first and validated it after, stepping around 64 refusals at most and settling for what came before the next. 66 `DisputeAcquire`s the deposed operator signed itself on its own branch, or 66 strangers' `DisputeEnter` and `DisputeAcquire` at or near the fork point, left a wallet with the deposed operator, or short of the custody change, shown as verified. deposits-rust also replayed an acquire with no armed dispute below it as if it moved custody (cl refused it), so there one was enough. Both walks now fold every branch from genesis and judge each update once where it stands (its author, its cosigners, its dispute state, that it applies and breaks no rule): what is refused lends a branch no length and no acquire, and there is nothing to exhaust. Nodes with a chain view already left out, before the walk, every acquire their own chain does not uphold. Vector: `verified_chain.json`, its last four cases. |
| A member of the disputed quorum forges a custody change for a wallet | **open, for a ruling** | A member may enter and arm alone, and whether its claim is real only the chain says. A wallet with no chain view takes a false acquire of one member's, on a healthy ledger or beside the true winner's (the longer of the two, and the forger writes as many updates as it likes). It then asks that member for addresses. Options: the wallet checks the claim transaction wherever it has an explorer; two acquires of one dispute make the ledger UNVERIFIED to it; the other participants' `DisputeYield`s, which name the claim, decide. Run beside the true winner's (Rust `verified_ledger`, a longer forged branch: the wallet took the forger); on a healthy ledger only read. |
| A majority for two updates at one sequence | **open, for a ruling** | DEP-05 §Lifecycle says an operator cannot get one, as a member that signed one refuses the other. Neither daemon refuses: each signs whatever extends its tip until one of them is committed (Rust `cosign_seq_gate`, cl `handle-cosign`; both run before the fix of the `cosign_update` row above). Only `deposits-signer` does. **The rule would stop honest ledgers.** Both daemons drop a draft whose round fails and give its sequence to the next operation (read). On signet's logs, rounds that failed with at least one cosignature in hand: ref3 at 1,815 sequences, ref2 532, ref7 378, ref5 353, ref4 107 (newest 900 MB of each log). With three members, one that signed the dropped draft and one that is down or silent leave no majority for anything else, for good. **And it promises less than it says**: two majorities of three share one member, so one colluding member gives the operator both; only an operator alone is stopped. Waiting some blocks before signing the second helps nobody: the operator withholds the first for as long. Without the rule, an operator can commit two updates at once and show each to one person; both carry its signature, and any node that sees both publishes the proof and disputes. Recommended: drop the sentence, keep `deposits-signer`'s rule for the operator's own signature, and let it cosign again at a sequence (never below it) |
| An honest confiscation judged a theft on a long ledger (Rust) | **fixed (2026-12)** | Memory keeps a ledger's newest 50,000 updates. The confiscation judge (`judge_updates`) read those and the relay's: where the relay's copy did not link back to the start it had no `LedgerOpen`, and called the confiscations of soak ledgers A and C (signet copy, 231 log lines over two runs) not rebuilt from public state. The next steps are a challenge and, if nobody answers it, proofs against honest signers; none was seen. The judge now reads its own log when the relay's copy does not reach the start (`whole_replica`). The same limit, read in code and fixed with it: the check of a rotation's answer and of a lapsed challenge, both as watcher and as judge of another's proof; answering a challenge of a rotation older than the window; telling a ledger's own parties from strangers when challenge answers are kept (64 each, so strangers could crowd out an honest answer); the vault watch, which saw no vault, and so no theft, once the `QuorumBegin` had left memory; a dereliction judged without the older part of the dispute. Gates: `a_judge_reads_its_log_past_the_updates_kept_in_memory`, `a_theft_is_seen_past_the_updates_kept_in_memory`, `a_rotation_past_the_updates_kept_in_memory_answers_its_spend`, `a_lapse_proof_against_an_old_rotation_is_refused`, `a_challenge_of_an_old_rotation_is_answered_from_the_log`. The dereliction change has no gate of its own. cl reads its cold store in all of these (read: `spend-answered-p`, `vault-watch-targets`). |
| Proofs a node cannot check on a long ledger (Rust) | open, read only | StaleCosign, QuorumExpired, Equivocation and the non-conforming proofs are still judged on the newest 50,000 updates (some from a checkpoint). Accepted for this release (coordinator, 2026-12-17). What they need and do not find is an error, so a true proof about something older is not acted on; nobody honest is convicted. Reading the log for every proof would let a stranger make a member read gigabytes by sending junk, which the uncredited-payment, vault-spend and dereliction proofs already allow. The fix wanted, for all of them: read the log only for a proof whose own signatures and named accused check out first. |
| A dispute over misconduct did not arm from below a later `QuorumBegin` (cl) | **fixed before release** | The rule that such a dispute never takes the later vault also kept it from arming; merged with `repeat-proof`, that gate failed. Only a dispute on the expiry ground waits now; one over misconduct arms, and proposes and signs nothing against that vault |
| The time a receiver has to credit a migration, worked out from the updates in memory (Rust) | **fixed** | Its terms are its members' `service_response_blocks`, recorded when they were staged. deposits-rust looked for them in the ledger's newest updates, which are all memory holds of a long one, and else took the usual 72 blocks: a receiver whose members had asked for more was disputed early. Found where `rung-finality-3` and `sweep-3-rulings` met. cl-deposits reads the whole ledger. Both are run with one update in memory: gate `sweep-3`, "the window is the receiver's own terms"; deposits-rust `a_receiver_that_credits_nothing_is_convicted_on_its_sources_chain` |
| A judge with no verdict yet keeps what it read, whole (Rust) | open, read only | Since `no-ledger-no-verdict` a question that waits for a dispute's outcome is kept with the updates it was first asked on, up to 64 of them. Since the row above those can be a whole log: 1 to 2 GB in memory for a soak ledger, for the watch, the lapse and a proof each. It takes a spend of that ledger's own vault on the chain, so a stranger cannot cause one. Wanted: keep the custody and dispute updates only. |
| Which replicas were cut | checked (2026-12-16) | From the logs of every deposits-rust node (a rebuild that left fewer updates than it found): signet 135 rebuilds, one cut, ref6's F; regtest 4819, 11 left shorter, all following a custody change, none cut. By tips: no cl base replica is cut on signet |

### Before signet restarts (2026-12-16; branch `restart-ready`)

| Finding | Status | Notes |
|---|---|---|
| **A member leaves a lottery it is still in, on a confiscation that never confirmed** (cl) | **fixed, cl (node gate); Rust sound by reading** | `confiscations.txt` listed whatever confiscation a retired fork held, confirmed or not: 17 of 111 entries on signet name transactions in no block. `lottery-output-spent-p` read "bitcoind has no such output" as "claimed", so cld2 yielded a lottery one block after its confiscation. A fork's confiscation is now listed once confirmed, and an entry counts while the chain holds its transaction, asked whenever the list is read; a bitcoind that does not answer empties nothing. The output counts as spent only where its transaction is confirmed. deposits-rust's `known_confiscation_txids` is only ever inserted into. Its durable `lottery_completed` marker has one writer, the claim pass; a whole-node test finds none written while the confiscation is in the mempool, and its other grounds (a binding claim, a landed lottery without us, a lost draw) rest on confirmed transactions by reading |
| **A vault could be stolen and no member would dispute it** (cl), where the ledger had one of those false entries | **fixed, cl (node gate)** | The worst of these: a confiscation that never confirmed excused a real theft. `reserves-confiscated-p` took the spent vault as the listed confiscation's doing, so no member disputed a spend that nothing authorised. The gate runs the theft beside a false entry: on the old source no member disputes it |
| **A member never disputed the ledger whose vault was stolen, and its log said it had** (deposits-rust) | **fixed, Rust (node gate that fails without it); cl was sound** | The proof handler lets an `UnauthorizedVaultSpend` through, then `arm_dispute` refused because the vault is spent, and returned Ok: "armed" in the log, a dispute notice published, and other members watched for not acting. It concerns a proof that names the robbed ledger itself. The member now enters, and does not arm: no vault is left. A dispute declined is now a different answer from one entered, for every caller. A punitive dispute already open carries the theft's |
| A theft, or any proof, arriving while our own un-armed expiry dispute stands at the same sequence (deposits-rust) | **fixed, Rust (node gates); cl was sound, and now has a gate for the theft** | deposits-rust refused every punitive entry there ("cannot be appended to it"), so whoever had first disputed the lapsed quorum could act on no proof. The expiry dispute now gives way and yields, naming the entry that superseded it (DEP-06 "What a yield must say", 4), as cl's did. It is put back when that entry cannot be made, and its log stays on disk until the new one is written. An expiry dispute that **has armed** keeps its place and carries the proof, in both: an arm is acting on it (DEP-19 §6), and it has a pledge. **Left, deposits-rust:** a member with no proof of its own, only another member's cited one, still does not replace its expiry dispute; it does once the proof reaches it. With the separate `deposits-signer` the entry is refused (it signs a sequence of a ledger once, whatever the parent), and the expiry dispute stays |
| **A winner's claim that falls out of the mempool loses the vault** (both) | **fixed, cl and Rust (node gates)** | A node is done with a lottery once its claim is broadcast and its acquire signed; a claim evicted, or reorganised out, was never sent again. The claim is now kept before it is broadcast, and sent again while it is unconfirmed. The Rust test fails without the resend |
| A member whose own ledger's quorum is silent gives no winner an answer (deposits-rust) | **fixed, Rust (node gate)** | It records its `QuorumJoin` on the ledger it was asked at. In the rehearsal two of ref6's three ledgers had quorums that did not cosign: each request there waited 30 s, went unanswered, and held the next behind it (43 of 77). With the fix, in a clean run on a copy of signet: 32 asked in its first stretch, none timed out, 24 granted, 8 told why not (one "not yet", granted later; seven over 181ac61d, next row). Those two ledgers' quorums are silent there because none of their members runs in the rehearsal (5408419c: cld2, cld3, ref2, ref3, ref7); whether they answer on signet was not looked at. The join goes on another ledger of ours, named in the answer, which both implementations put in the `QuorumAddMember`. One seat, one join: none is tried elsewhere while the first may still be recorded, and one we hold is used again |
| A ledger whose winner never had its first `QuorumBegin` cosigned seats no more reference members | **cause found, old software; open for the ledgers it left** | 181ac61d is cld18's now. ref6 won it before that, on 2026-11-15, and 80 s later published its `QuorumBegin` (seq 19) with no cosignature; ref6 now vouches for nothing on it (DEP-05 "Lifecycle") and refuses cld18's every request: 30 in the two-hour rehearsal. All 8 uncosigned `QuorumBegin`s on signet, of 204, are ref6's, on 8 ledgers; all eight are among the sixteen that `ref6-archive.sh` moves aside before the restart, cld18's copies of 181ac61d included. On regtest 85 of 1,451 are uncosigned: winners' first ones, by deposits-rust operators, published up to 2026-12-13; all 54 winners' first ones since 2026-12-16 are cosigned. (An earlier count here read only part of the relays' stores.) Whether a cl member consents there: branch `decoder-fuzz` |
| **A separate `deposits-signer` refuses what the node needs signed** (deposits-rust) | **open; fix before a real network uses it** | It signs one update at a sequence of a ledger, whatever the parent, so a punitive dispute cannot take the place of our own expiry dispute, and the node then stays out of it. No signet or regtest node uses it: every one signs in its own process |
| Strangers fill the places where a member follows an asker's custody (deposits-rust) | **narrowed** | Anyone can name any ledger we hold. A place is held for 6 s at a time, the pages read staying for the next turn; a ledger takes one place however many ask; askers about one ledger wait for the one walk. With many deep ledgers under dispute honest askers still wait longer |
| Catch-up on a deep ledger never finished (deposits-rust) | **fixed, Rust (tests; measured on a copy of signet)** | An up-to-date replica read 50 pages, 240,000 updates, with every signature checked on one async worker, past its 120 s, and began again from nothing. Signatures are checked on up to eight threads; a walk cut short keeps its checked pages for the next; three deep walks run at once; and a walk ends below our tip's block time, but only while our chain shows the vault of our latest `QuorumBegin` unspent. Kept pages are never installed: only a walk that ran to its end hands anything over |
| An update republished with an old timestamp while a walk is paused | **covered by the next walk; a slow clock is open** | The resumed walk does not read again what it has read. A finished walk keeps nothing, so the next starts from the newest. **Left:** an operator whose clock is more than a day slow: its update lies below where a member stops, until the vault is spent or the operator sends it again |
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
| A courier locks 1 msat on leg 2 and claims leg 1 | fixed | The sender takes only a leg 2 of at least what the courier's answer offered, behind the agreed script, with blocks left, and no longer than its own lock (`AgreedLock::forwarded`); the offer is judged before leg 1 is locked |
| A leaked delegate key redirects a deposit | fixed (2026-12-16) | The wallets take a funding address only under the operator's own signature and a seated member's cosignature (DEP-10 §Offers). A delegate can make neither |

### A lock under an id that is taken (2026-12-17; found by review; fixed as policy, the rule waits for decision 41)

A pending transfer, invoice lock, withdrawal or exit is kept by one id. The first three are what the depositor
signed, and everybody can read them. Vector `pending_ids.json`; gate `pending-ids`; in deposits-rust `pending_ids_tests`.

| What goes wrong | Now | How it was found, how it is held |
|---|---|---|
| **A second lock of the same id takes the first one's place.** Mallory locks 1 msat under Alice's pending `transfer_id`: Bob's preimage is refused, and after the timeout what Alice locked stays locked for good. The same with `withdrawal_id`. Operator and members of both implementations took it, and no judge objects | **fixed as policy.** The operator does not build such an operation and no member cosigns it, each operation of a `Batch` judged after those before it. The refusal names the deposit that holds the id. An honest majority is enough. Up to v9 it is no fault | RUN by the reviewer on whole nodes in both; RUN here with the check in: a stranger's, the depositor's own, two at once, in a batch, over the relays, and a hostile operator against each member |
| **A payment hash is paid twice.** Lock 1, fulfil 1, lock 2, fulfil 2 of one hash, put past the request handler by the operator: every member cosigned it and the deposit was charged twice (its wallet signs a second lock when told "temporary failure") | **fixed as policy**: no member cosigns a lock for a hash that an `InvoiceFulfill` on that ledger has paid. One whose lock failed stays payable. A ledger that has such a pair goes on and nobody is accused. Both operators' request handlers refused it already | RUN in the reviewer's order, operator hostile and members honest, in both: with the payment in memory, out of memory, and after a restart |
| **The preimage of somebody's invoice for 1 msat** (deposits-rust only). An invoice the operator issued is paid from another deposit of the same ledger without Lightning. It was found by its payment hash alone, so a payer with an invoice of its own making, with that hash, for 1 msat, was given the real preimage; the payee got 1 msat and its invoice was gone | **fixed**: the locked amount must be the invoice's. 1 msat, one less and one more are refused, and nothing is locked. This is the only path that credits inside the ledger; the node issues no invoice without an amount, and the fee comes on top of the amount | The theft was READ, not run; the refusal is RUN against a fake Lightning node (`ln_settle_tests`, 9a') |
| **One payment locked and paid twice with a transfer.** `bridge-pay` locks a `TransferLock` to the invoice's hash. Asked again with a new id because the first answer was lost, the operator and members took a second lock of the same deposit, and one preimage completed both | **fixed as policy** (DEP-09 "One lock for a hash", vector `hash_locks.json`): one deposit has one lock to a hash, transfer or invoice, and none to a hash it has paid for within 1008 blocks. Another deposit's lock never counts, so nobody can be kept from paying. **Limit:** a completed transfer is remembered only as far back as a node has its updates in memory; to keep all would take an entry for each of signet's millions | RUN on merge9 as it was, whole operator and three members, in both: both locks committed and completed, the payer out 2,000,000 msat for a payment of 1,000,000. RUN with the rule: refused by the operator and, with that hostile, by each member; a stranger first, a failed lock, a timed-out one, two at once, a ledger read from its file |
| **A stranger asks a courier for a route to the same hash** | **sound** since the courier keeps its routes (batch 3), in both. Behind the sender it is refused; before the sender, the sender is refused with nothing locked and asks with a new secret. A finished route was kept 7 days from its request, less than the 1008 blocks after its completion for which members now refuse a second leg: **now 28 days** | RUN in Rust on a whole courier and two ledgers, both orders (`a_strangers_route_for_the_same_hash_takes_nobodys_place`) and in cl (gate `courier`) |
| **A `pointlock` nobody could claim** (deposits-rust only). Every node advertised it while its `transfer_complete` took only a preimage: a courier was given its secret and not paid | **fixed** in batch 3: it takes the scalar. **Not advertised** until a route over a cl and a Rust ledger has been run, so wallets refuse `--ptlc` until then | RUN in Rust: cosigned by three members, completed with the scalar, and with nothing else |

**What a member remembers.** The hashes paid, not the ledger. cl keeps them beside the record and reads only what is
new; the first question after a start reads the `InvoiceFulfill`s and `Batch`es of the file, nothing else. Rust keeps
those of the updates it drops from memory, filled when the ledger is loaded, and looks through the ones in memory.
About 100 bytes a payment (estimated). Transfers are not kept: signet's 3.7 million locks cost nothing, and its relay
holds no invoice payment.

**Does a depositor gain by it?** RUN on whole Rust nodes with the check switched off and the second lock put past the
request handler, which refuses a `withdrawal_id` it has seen: after the operator paid 40,000 sats on chain, a second
lock of 1,000 msat took the id. The fulfilment is never recorded. The depositor has the coins, and its balance is as
before, 90,000 sats, of which 40,000.5 can never be spent again. The operator is out 40,000 sats, and the ledger owes
them still. On cl a fulfilment after it charged 2,000 msat of a withdrawal of 1,000,000.

**What frees the money?** Nothing we found in either implementation: the amount leaves `locked_balance` only with its
own entry, and that is gone. READ: a deposit with something locked cannot be closed, spun out or migrated.

**Recorded ledgers** (both relays' event logs of 2026-12-17, read-only): no collision. Regtest 586 locks on 407
ledgers; signet 3,666,385 transfer locks and 380 exit requests.

**An operator with a majority of its members** can still do it under v9, and nobody can prove a fault. READ: it gains
nothing by it. The amount stays an obligation that its reserves must cover. To cheat a courier together with the
sender it does better to refuse the completion until the timeout, which gives the sender the money back.

**Open.** *Taking an id first.* Requests can be read on the relays, so a stranger who sees one can lock its id before
it, and the depositor must pick another. It costs the stranger 1 msat and the fee each time. Branch `pending-id-v10`
ends it: the id is the hash of the lock's terms. *Holding a payment hash.* Whoever knows one can make an invoice of
its own with it and hold that payment at its own node; until it ends this operator cannot pay the real invoice. That
is so without our rule, because a Lightning node pays a hash once (DEP-10, "Who gets the hash").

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
| `cosign_update` (both) | the ledger's current operator: its key, or one it attests (`v`/`va`) | as `cosign_offer`, once the replica has caught up; `catchup_gate.json` bounds that work | **No: anyone.** The request carries no signature of the operator's (this table and DEP-04 said it did). A stranger's draft at the next sequence was cosigned by every member. A member whose key a separate `deposits-signer` holds signs one update a sequence and keeps that on disk: it refused the operator's own there for good, and the ledger stood still (run on whole nodes, 2026-12-17). Members with the key in the process, and cl's, signed both. Fixed |
| `consent_request` (both) | the operator it names: its key, or one it attests (`v`/`va`) | as `cosign_update`; the ledger's history proves that operator; what is written is bounded (`consent_bounds.json`) | **No bound.** Anyone could open ledgers and ask for a seat in each, or ask again and again in a real operator's name: each ask wrote a `QuorumJoin` on the member's own ledger (a sequence, and a round of its quorum's cosignatures) and an unknown ledger was kept in memory and on disk. No collateral is tied up: nothing reads a join for money. Fixed: one join per ledger in 144 blocks, 8 per asker, 32 in all for ledgers with no vault confirmed, 128 in all, counted on the member's ledger; a ledger whose quorum seats the member is always served. Left open: a ledger refused later on (its quorum past expiry) is still kept, as is any ledger sent with a valid history while there is room; and whoever pays for 128 small vaults, or opens 32 ledgers, keeps new askers (of the same kind) waiting a day at that member. And the counts are of one ledger of the member's: where a join goes on another because the first takes none (both) or its quorum keeps it waiting (deposits-rust), the next has counts of its own. So a member that operates n ledgers can be made to write up to n times as much in a day: n x 8 for one asker, n x 128 in all; accepted 2026-12-17, n is small |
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
| `request_route` (both couriers) | anyone | addressed; its leg is paid first | **No**: a second request for a hash replaced the first one's destination, so the payment failed. Fixed |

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
| The same with an invoice (both) | **open** | A seated member cosigns an invoice its operator never made, with a preimage of its own. The digest (`deposits/invoice_cosign`) holds nothing of the operator's. cl enters no dispute on a Lightning proof; Rust does once it is embedded. The same change would close it: the operator signs the payment hash, deposit and amount, the member that signature. Read, not run |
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
full is credited what the room holds, and one it cannot hold at all 1 msat, out of a slack (1000 msat then, 1,000,000 since) that no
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

**Type 7: what is still open.**

| Case | Today | Options |
|---|---|---|
| A sole participant's claim | Its leaf holds a key and no commitment, so no evidence ties it to an arm: the proof is rejected, and a sole winner's deviation goes unproven | The proof carries the confiscation (or the fork from its `DisputeEnter` to the arm), and the verifier rebuilds the lottery output the claim spends; or the sole leaf commits to the arm (a script change) |
| A same-round re-arm that kept its `commitment_hash` | DEP-03: the latest arm of the round is the declaration. The proof carries one arm; an earlier one of the same round with the same commitment and another pledge still convicts. Whether either implementation re-arms with the same commitment is not checked | The verifier holds the won fork (it is the ledger's history after the claim) and takes the round's arm from it by `round-arm-of`, when the proof is presented on that ledger; elsewhere the proof carries the fork's arms |
| cl | Refuses the type, as before | cl needs the verifier before it can act on one |

**Smaller, open.**

| What | Notes |
|---|---|
| A causal link's `member_ledger_hash` is not checked against the source ledger's history (Rust) | The link's cosignature must verify (fixed), but the hash it declares is not looked up. Type 2 and the censorship proofs rest on links |
| `operator_id` parity is in no digest (both) | BIP-340 verifies x-only, and `content_hash` and `chain_hash` do not cover the parity byte: a copy with it flipped has the same hashes. Verdicts fail closed. What a store keyed by `content_hash` keeps when it sees both is not checked |
| A payment proven after a member armed (both) | Its `ObligationRecord` is below no `DisputeArmed`, so the confiscation does not pay it; only the winner's residue credit does |
| A debt vouched by a member since replaced (both) | The proof convicts (the cosigner was seated by the payment), but the fold accepts an `ObligationRecord` only for a cosigner in the quorum at the fork point, so it cannot be recorded |
| A payment after the operator's last update (both) | The proof needs an update of the accused's at least `service_response_blocks` after the payment. An operator that stops signing is reached by expiry, not by this proof |
| The Electrum backend (Rust) | Sees 2016 blocks back: older evidence is "no verdict" there for ever, never a verdict |
| Lightning embeddings (cl) | cl verifies none, so it declines to enter on type 2 |
| `OnchainFulfill`'s txid byte order (both) | Not verified against the chain by either; `OnchainCredit` was (and Rust recorded the display order before 2026-12) |
| `deposits-wallet` prints a raw-order txid (`payments.rs:1879`) | Cosmetic, and confusing beside an explorer |
| `complete_offer` parameters (Rust) | DEP-10 names `offer_id`, `txid`, `vout`. Rust requires `amount_sats`, ignores it and `vout`, and credits every output of `txid` that pays the address; cl takes `vout`. The same payments are credited; the request differs |
| Three recorded `DisputeDereliction` proofs | Found in the 2026-12 rescan, not judged again under the new rules |
| The lightning invoice digest does not name the operator (both) | A member's cosignature on an invoice binds no operator. Closed by the design above |
| The type-3 end-to-end test has not run since it was rewritten | `deposits-test` `fraud_proof_stale_cosig` (`#[ignore]`) asserts that a forged stale cosignature arms nobody. It needs the docker cluster of `./bin/setup.sh 3` (bitcoind, electrs, two relays, the node daemons); without it the test prints "skipping" and passes, which is all it did here (no docker on this host) |
| A signer of a rung whose `QuorumBegin` cannot be found | Proof 10's answer rests on DEP-03 §Rotation ordering: a member signs rungs only for a final `QuorumBegin`, and so holds the answer. Both `rotation_sign` handlers refuse one that is not final (read 2026-12). A member that loses its replica, with the relays' copies gone, has no answer left: its rung is safe now only because it must also be in the block the proof names |
| The offer watch over Electrum sees no spent payment | Fixed for bitcoind and Esplora in both implementations (2026-12): the watch reads each new block once and matches it against every watched address (no `scantxoutset`, which flushed the chainstate under `cs_main` and stalled `getblockcount` 13 s on regtest; no call per offer; a payment spent before the watch looked is credited; persisted height, 24 blocks a pass, rescan from the fork). The Electrum protocol serves no block, so Rust over Electrum still asks the index for the unspent outputs of each offer, once per offer per block, and misses a payment spent before it looked. `blockchain.scripthash.get_history` would see it |
| A credit a reorganisation took back | **bounded** (ruling 2) | A payment was credited at one confirmation (Rust; cl at `CLD_MIN_CONFS`, default 1), and an `OnchainCredit` on the ledger for a payment a reorganisation then removed stays. Now a payment is credited, and its credit cosigned, at the network's depth (DEP-10 §Depth: 6 mainnet, 3 signet, 1 regtest), and nothing is appended before, the `DepositOpen` included. A reorganisation deeper than that still leaves a credit for nothing |
| An offer made before its height was recorded (cl) | Offers saved before this change have no `:created`; the watch takes them as a difficulty period (2016 blocks) older than their deadline, and only when no scan is on record. One made longer before its deadline than that, already paid and unscanned, is missed |


### One payment credited twice (2026-12-16; found by review; fixed)

| Finding | Status | Notes |
|---|---|---|
| A wallet names its payment (`complete_offer`) as the operator's watch reads the block: two `OnchainCredit`s for one output, both cosigned (both) | **fixed** | "Credited already?" and the room were read before the append lock (cl) or the ledger's actor (Rust) and never again. Four overlapping callers made four credits of one 3000-sat payment in cl; seven of eight payments were credited twice in Rust. An honest wallet does it by accident. Now decided and committed as one step: cl builds the credit under the append lock (`append-operation`'s `op-fn`), where it reads the history it extends, the room and the offers; Rust takes a lock per ledger (`credit_lock`) before it reads. cl gate "a payment named by its wallet as the watch reads it is credited once" (the wallet's request through the handler, twice, with two watch passes; then a crash between the credit and the offer's record), Rust `a_payment_named_as_the_watch_reads_it_is_credited_once`; both fail without the fix |
| The other ways a credit is made | checked | The operator's own credit (cl control socket, Rust `deposit_credit` and buffer fill): its promise room is now read under the same lock. A winner's residue credits: the check and the commits under the fork's lock (cl) or `credit_lock` (Rust). A `MigrationCredit` resolves its accept and an `InvoiceCredit` consumes its payment hash, so the fold refuses a second one under the lock already. Two watch passes at once (cl) shared a scan state and its file: one at a time now |
| A repeated outpoint is **not** made invalid | by design | Recorded ledgers were seeded with hundreds of credits naming one outpoint, and no rule reads a repeat |
| A member cosigning the second credit | **policy, built** (never judged) | A member cosigns no `OnchainCredit` that names a funding address when the history it holds already credits the same output to the same address (also inside a `Batch`). A credit that names no address, which is how the control socket and the seeding scripts credit, is not looked at, so seeding keeps working. It read only the history the member held in memory until the next row. cl `repeat-credit-refusal`, Rust `Ledger::repeat_credit_refusal` |
| **One payment credited twice once its credit has left memory** (both; read by `rung-finality-3`) | **fixed, shown** | Rust keeps 50,000 updates in memory, cl `*history-retain*`; "credited already?" read those. Run on whole nodes with a small window: a dishonest operator's second credit was cosigned by every member (both); an offer's payment claimed again was credited again by the honest operator (Rust always; cl when the offer's own record lacked the credit, as after a crash before it was saved). The other way round, a payment the watch had noted as owed looked uncredited for ever and stopped the ledger (Rust limit 72 instead of 172). cl reads its index of credits, which spans the file; Rust's ledger remembers the output, address and sequence of each credit it drops (`Ledger::drop_history`, the one place history is cut), and a restart reads them from the log. State and verdicts do not change. About 150 bytes a credit (by size, not measured): 337,191 updates of a signet ledger hold 335, so some 0.1 MB at 700,000 updates, and 100 MB were every one a credit. A log an old binary had cut on disk cannot say what it lost. cl `credit-window-test.lisp`, Rust `credit_window_tests.rs`, both across a restart, both fail without it |
| The same for a Lightning payment, a migration, a transfer | checked, sound | Their memory is the state, not the window: credited payment hashes, the accept, the pending lock. A second `InvoiceCredit` of a hash, a second `MigrationCredit` of an accept and a second `TransferComplete` of a lock are refused by a cosigner and proven as faults, in both: `fault_search.json`, `reserve_rules.json`. A second `OnchainCredit` of an output is no fault in either, by design (above), and that is in the vector too |

### Two smaller differences (2026-12-16)

| Finding | Status | Notes |
|---|---|---|
| Terms of 0: deposits-rust convicted on a payment that confirmed after the proof update | **fixed** | A seated member may declare `service_response_blocks` 0. Rust's `saturating_sub` read a payment confirmed above the proof update's signed height as "0 blocks later", and 0 is not less than 0; cl's difference is signed and refused it. `offer_evidence.json` "terms of none" (two cases; Rust failed one before the fix). The migration and custody-change comparisons had the same subtraction; fixed by reading, no vector. The terms themselves have no floor (v10), but offer evidence now reads terms shorter than a credit takes as that time (next section) |
| A ledger over its reserves completed no transfer | **fixed** (ruling 8) | A `TransferComplete` was judged against reserves though it raises nothing. On a ledger already over (a `MigrationCredit` is not held to the rule; a history from before cl held an `InvoiceCredit` to it) the recipient's completion was refused, its preimage was out, and the lock timed out back to the payer. DEP-05 §Obligation Limits no longer judges it. `reserve_rules.json` chain `over` (a ledger taken over its reserves by conforming updates: the transfer completes, a credit of 1 msat does not; the old cl convicts the completion), cl `inspect/reserve-test.lisp` (whole nodes), Rust `a_ledger_over_its_reserves_completes_a_transfer`. Scanned read-only with the old rule: signet's event log (7,358,774 distinct updates of 264 ledgers, 3,662,364 TransferCompletes) and regtest's (75,017 of 2,317 ledgers, none), every branch replayed: no completion on a ledger over its reserves, so no recorded verdict or state changes. 2,010 updates whose ancestors the logs do not hold were not replayed. A member from before this still refuses such a completion and may prove it non-conforming |
| A credit made after an accept had lapsed convicted its operator (deposits-rust) | **fixed** | `verify_non_conforming_update` applied the fault with no height set, so the state machine read 0: a reservation long expired was still held, and a conforming `InvoiceCredit` into the room it had freed was judged over the reserves. The replay and the cosigner read the update's height; cl did too. `apply_with_verifier` now sets it. Found by `reserve_rules.json` chain `over`, whose writer judges every update both ways |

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
| The bridge's reader grows with the ledger and with junk | **fixed** (Rust; branch `courier`) | Every update read had the whole chain judged again. Measured on signet's `cld2` ledger (842,107 updates, read-only copy), one more update cost 149 ms at 2,000 updates, 820 ms at 10,000, 3.67 s at 40,000; it now costs 0.11, 0.16 and 2 ms. `deposits_core::chain::Reader` judges what follows the tip on the state there, and the ledger anew only for a branch or a hole left by a key the ledger once seated (backed off to 16 min). A stranger's updates cost no judging and past 1,000 are not kept. Sixty random piecewise readings of each shared vector case equal the one-shot judgement (`reader_poison.rs`). Starting still verifies every signature once (16 s at 40,000). **Open:** a seated member can force one whole reading per forged branch; cl's `wallet-ledger` still judges the whole chain whenever it reads something new **Since the merge with `rung-finality-3`** the reader (`chain_reader.rs`) makes its choices with that branch's walk (`valid_steps`: each update judged once, on the state below it) and only saves it work. It remembers a refusal by the update's whole encoding, never by chain hash (a parity copy has the hash of the update it was made from), and only refusals by what the hash commits to: the state below. The import, which also leaves out what its own bitcoin chain denies, keeps no memory. Which branch wins is chosen again at every walk, in the order the updates came. `a_reader_that_follows_is_one_that_reads_it_all`: after every piece of every reading it equals a whole reading: 12 sets (the four of forged custody changes, 66 strong, and 8 random trees of 60 updates by the operator, members and a stranger, with altered copies), 5 orders each, 7 seeds, 33,474 pieces. It found one fault in the new reader before it was committed: a genesis first seen as an altered copy left its author out of the keys that count. `what_was_refused_is_not_judged_again`: forged branches once judged, and a deposed operator's branch however it grows, cost no walk. One more update costs 0.16 ms at 2,000 and 1.5 ms at 20,000 |
| The Rust courier acts on unverified updates | **fixed** (branch `courier`; `node::courier_tests`, whole courier, two operators, quorum of three) | Proved first: a stranger's signed `TransferLock` made the old `htlc-agent` lock leg 2; the receiver claimed it and the courier was out 3,987,898 msat with nothing on the source ledger. It now forwards only against a leg 1 pending on the verified chain. See "Programs that act with their own money" |
| A paid invoice never credited on LND or CLN | **fixed** (Rust; branch `ln-settle-2`) | `auto_credit_received_payments` read `list_payments`, which on LND (`/v1/payments`) and CLN (`listsendpays`) holds only what the node itself paid. Run on a whole node with a fake LND: an invoice LND holds as SETTLED was not credited, and uncredited it convicts an honest operator. The credit now reads the node's invoice records (`invoice_states`: LND LookupInvoice, CLN `listinvoices`, LDK its payments list), wants the invoiced amount to have arrived, and is decided and committed under `credit_lock`. |
| An invoice dropped by the clock | **fixed** (Rust) | A pending invoice was dropped 600 s past its expiry whatever the node said (I reported "on a 20 s old snapshot" at first: the grace of 600 s was already there, so the window was a payment still held then). It is kept now until the node says settled, or cancelled or expired with nothing held; never because the node could not be asked. |
| cl forgot its invoices at a restart | **fixed** (cl) | `node-invoices` lived in memory only. Run on a whole node (gate `ln-settle`): an invoice paid while the operator was down was never credited. Now `invoices.sexp` in the data directory, loaded with the ledgers; an invoice is dropped only when credited, or long expired with the Lightning node answering that nothing was paid. A status error for one invoice no longer ends the pass for the rest. |
| cl: an error answered after the HTLC went out | **narrowed** | cl takes any answer from cl-payments other than pending as "refused before sending". It now releases only if cl-payments then has no live record of the hash. cl-payments records a payment after it offers the HTLC, so an error between the two still reads as never sent: a cl-payments matter. |

What a depositor sees while a payment is held: "pending", for as long as the payee holds it (LND allows routes up to
2016 blocks of timelock by default). `timeout_height` on an `InvoiceLock` does not free it, and no rule lets the
depositor or a member force the release or convict the operator for it: DEP-11's timeout rule is for a
`TransferLock`. A recovery pays `balance`, which counts locked funds, so an operator that is exited with a payment
out pays it twice; nothing a depositor can bring about alone.

## Searching a ledger for a fault (2026-12-16)

| What | Status | Notes |
|---|---|---|
| A fee nobody owes, cosigned by a majority, was found by no search (deposits-rust) | **fixed** | `find_non_conforming_update` and `find_non_conforming_cosignature` kept the state before an update for a list of types only, and judged the rest without it. Missing from the list: `FeeCollect` (window and cap), `TransferComplete` (witness, balances), `TransferFail` (balance), `QuorumUpgrade` (unknown or undeclared ruleset). The verifier took a proof of each. What it cost: a member that was online was safe, since the cosigning check and the live apply judge with the state before (it refuses, and it disputes what the rest commit: whole-node test, passes with the old search too). But a ledger loaded from its log is replayed without judging, and there the search is all there is: it did not know where a dispute must fork, and a member asked to sign a confiscation that came without a proof found no grounds. Search and verifiers now judge by one function (`judge_in_place`), from a copy of the entries a rule reads (`LedgerState::before`, which names every operation, so a new one does not compile undecided). cl has no separate search: it judges each update it applies, catching up included, by what its verifier uses, and was right on every case. `fault_search.json`, both |
| What the wider search would newly report | none | Both event logs, read-only, every branch replayed in deposits-rust: none of signet's 3,662,364 TransferCompletes, 3,514 TransferFails and 1,211 FeeCollects, nor of regtest's 106 TransferFails, 502 FeeCollects and one QuorumUpgrade, breaks a rule, so nothing is raised that was not before. The search takes 22.6 s for 337,191 updates (a signet ledger), 26.2 s before: it no longer copies the state for each lock. Updates whose ancestors the logs lack (1,470 signet, 540 regtest) were not judged |

## Deposit depth (ruling 2, 2026-12-16)

A deposit is credited and cosigned at `D` confirmations (6 mainnet, 3 signet, 1 regtest). Both judges already counted from the payment's confirming block; the wait comes out of those blocks. Gates: cl `inspect/deposit-depth-test.lisp` (whole nodes at 6), Rust `deposit_depth_tests.rs`, shared `offer_evidence.json`.

| What | Status | Notes |
|---|---|---|
| No member looked at the chain before cosigning a credit | **fixed** (both, policy) | A member of neither implementation read the chain for an `OnchainCredit` or a `MigrationCredit`: the operator alone decided when, and whether, a payment was there. A member now needs the output the credit names, at the address it names, worth the credit, `D` deep. Never judged: a credit made too early conforms and replays |
| A credit that names no funding address | **open** | It is the operator's own word (its own deposits, seeded ledgers) and is cosigned unseen, as before. An operator may so credit what never arrived, within its reserves. Refusing it needs a rule for what such a credit may be |
| An honest operator convicted for waiting | **fixed** | Terms shorter than the wait (`service_response_blocks` under 12 mainnet, 9 signet, 7 regtest) convicted an operator that waited as it must. Offer evidence is judged at `W = max(terms, D + 6)`, `D` from the offer's address. At the default 72 nothing moves: 66 blocks are left on mainnet. `offer_evidence.json` at `W` and `W - 1` on each network; the old judge fails six cases |
| Fast blocks, or a node asleep: the next thing it signed was the proof | **fixed** (both) | The evidence is any update dated `W` after the payment. An operator whose watch had not run, or whose members had not answered for the credit, signed a stranger's request and was convicted. It now credits first, and signs nothing dated at or past the due block of a payment it has not credited or may not have read. A payment it can never credit (no room, no slack) so stops its ledger, but for its quorum's operations, where it convicted it before; a `QuorumBegin` with a splice-in makes room |
| The credit itself past its due block | **open** (narrow) | When the chain jumps past the due block at once (a node down for the whole of its terms), the `DepositOpen` a first credit needs, or the first of two overdue credits, is itself dated past it and is the proof. One update cannot hold both: a `Batch` may not carry an `OnchainCredit` (ruling 1). Same exposure as before for a node down 72 blocks. Letting a batch carry a deposit's opening and its credits would close it: a ruling, and v10 |
| A backend that reads no whole block (Electrum), a cl node with no block reader | **open** | The signing limit needs the watch's place in the chain, which these do not have. They credit at the depth and are cosigned at it, but are not held back from signing past a due block |
| The operator's wait as an excuse | by design | Declining to credit buys nothing: from the due block it signs and is proved, or stops. The depth is the network's, not the operator's setting (`CLD_MIN_CONFS` no longer delays a credit) |
| A migration's deadline is the terms alone | **refused at the accept** | `UncreditedOnchainPayment` with migration evidence still counts the accept's governing terms. Under terms shorter than `D + 6` a receiver does not accept a migration and its members do not cosign one. The migration judge was not touched (`sweep-3`); an accept already standing under shorter terms when this is deployed could convict a receiver that waits. None is recorded on signet or regtest |
| Migrations are credited by hand | **open** (found) | `dormancy_credit` is an operator's command in both; nothing watches for a migration to credit, and the signing limit does not cover one. An operator that forgets is convicted as before |
| Splice-in at one confirmation | **fixed** (both) | DEP-20 §4 asked for DEP-03's depth; both took one. A rotation already recorded is rebuilt and signed whatever its splice-in's depth |
| cl took a new vault at `CLD_MIN_CONFS` | **fixed** (cl) | DEP-03's default is 6/3/1 and Rust asked it; cl asked 1. cl now asks the larger of the two. An operator with cl members waits as long as one with Rust members did |
| A stranger's update at sequence 0 makes a ledger look as if it had changed hands | **fixed (both, 2026-12-17)** | A dereliction proof is judged with every update the judge finds of the defrauded ledger, off the relays when it holds no replica. Anybody's update at sequence 0 counted as an opening by someone else, and what the accused member did before the `QuorumBegin` then no longer answered for it: a member with an earlier dispute of that ledger on record was convicted. **A condition for running any node: it convicts honest members.** Only the `LedgerOpen` that derives the ledger's id counts. A judge that holds the ledger was never open to it. Vector `dereliction_open.json` |
| A few forged answers make a stranger the "verified custodian" | **fixed (Rust, 2026-12-17; cl has no such command)** | `deposit verify-custodian` asked on the relay who holds the ledger, counted every answer whoever sent it, and printed the majority as `VERIFIED_CUSTODIAN`, for the depositor to compare an offer with. It reads the ledger's verified chain, and names nobody when that has an open end or a seated member disputes it. Past 200,000 events it stops, and says what to do instead; a short reading waits for decision 31 (`wallet-custody-read`). Vector `custodian.json`, for every reading |
| A stranger's acquire makes it "safe to create deposits" | **fixed (Rust, 2026-12-17)** | `nostr dispute status` took any signed `DisputeEnter` and `DisputeAcquire` under the tag: a stranger's acquire turned "do not deposit" into "it is safe". Only seated members dispute, only the chain changes hands, and the command no longer calls any ledger safe: one relay can hold a dispute back |
| One junk event makes the explorer say SOLVENT | **fixed (Rust, 2026-12-17)** | The audit took the highest sequence under the tag for the tip, skipped what failed, and judged what was left: a stranger's `LedgerOpen` at seq 1,000,000 read as a ledger that owes nothing (run in a browser on the old page). It audits the chain from the `LedgerOpen` that derives the id; without it, with an open end, or when the relay does not finish, the page says NOT VERIFIED. The module is rebuilt; the page's other figures are marked as published, not verified. `replay-ledger` had the same verdict from the same walk. What remains: the reserves are what the quorum signed for, and the page does not look at the Bitcoin chain; it says so |
| "Valid" from links alone | **fixed (Rust, 2026-12-17)** | `nostr validate` and the wallet's `ledger validate` checked only that each update names the one before: a stranger's chain was valid, and one stray update made a good ledger INVALID. Both judge the verified chain |
| The wallet calls deposits up to date that nobody answered for | **fixed (Rust, 2026-12-17)** | `sync` counts the offers that got no answer, and says so |
| A stranger's events hide a ledger from the recovery commands | **fixed (Rust, 2026-12-17)** | Each read one page: some 500 events under the tag, and the ledger's own were not in it. They read to the end, or refuse. `recovery confiscate` kept the first 64 bytes offered in a signer's name, so junk kept the member's signature out; each is verified first |
| A stranger's branch is archived as the ledger | **fixed (Rust, 2026-12-17)** | The archive walked links, preferring any branch with a `DisputeAcquire` or the deepest. It keeps the verified chain as the ledger and the rest as forks |
| One stranger's `DisputeEnter` stops a lottery | **fixed (Rust `fork-point-read`, 2026-12-17); release condition, with `short-reads-node`** | An entry that names an update nobody signed, or an arm on none, made every lottery pass of `deposits-rust` read the whole ledger: 1,209 updates instead of 8 on a ledger of 1,209. The claim, confiscation and reveal passes are cut off after 10 s. Worse, the whole read took the place of the one by operation, and it ends after 50 pages, newest first: on a longer ledger the `LedgerOpen` was gone and the winner's claim failed ("No LedgerOpen found"). Now exactly the updates named are asked for, a bounded number each pass, members' first, and a whole read is added to what was read. A node that armed on a ledger it holds no chain of (an outsider) read everything every pass with no stranger at all. cl works from the forks it holds: the same entries, one or a thousand, cost its lottery no read (`inspect/strange-entries-test.lisp`). *Open until `short-reads-node`:* the strangers' dispute events themselves are all read, so ten thousand still take too long |
| A stranger's advertisement takes a web wallet's seed | **fixed (Rust `explorer-markup-main`, `gateway-no-post`, 2026-12-17); release condition** | The gateway served the explorer's pages on the web wallet's host, and the wallet on every other; the wallet's seed is in `localStorage`, readable by every page of its origin; and the explorer put an advertisement's `fee_period_blocks`, and the `length` of its `quorum_members`, into the page as markup. Run for real through the gateway of `main` with a throwaway seed: opening `wallet.<base>/ledger#ledger=…&relay=…` sent the seed to the relay the link named. Each fix alone stops it: every value is escaped and each page's Content-Security-Policy names its one script; the explorer has a host of its own (`LNURL_EXPLORER_HOST`), and every name that had the wallet serves no page but the paused wallet's, which saves the stored wallet to a file (`explorer-own-host`; run with a wallet stored through the old gateway and the new one put in its place). *Remains:* with wildcard DNS the old gateway answered under any name; a seed stored over `http` is out of reach behind a proxy that turns all into `https`; it lies unencrypted in the browser's profile until its owner removes it |
| The request-payment page says "paid" to whoever says so | **fixed (Rust `explorer-markup-main`, 2026-12-17); release condition for the explorer** | Any event with the invoice's payment hash, or only its amount, turned the page to "paid": unsigned, and the payer has the hash. It now says that a credit was published and is not verified. With `sweep-6` (Rust `explorer-markup`) it says "paid" of a credit on the ledger's chain, verified from its first update before the invoice was asked for and followed from that tip (`deposits_audit::follow`), with the invoice's payment hash, to the deposit asked for, of at least its amount; not when the operator signed two updates at a sequence or a seated member disputes. A chain not read within 8 s says neither. *Remains:* the relay can hold a dispute back |
| Members cosign a deposit offer after their quorum has expired | **open, decision 35** | Neither implementation looks at `quorum_expiry` there. An operator that understates the height to a wallet with no explorer gets a fully cosigned offer out, and no member may cosign the credit until a new quorum sits |
| A prefix of a ledger id that two ledgers share | **fixed (Rust, 2026-12-17)** | The wallet took the first advertised ledger whose id starts with what the user typed, and its advertised fees: an id with the same first 8 digits takes some 4 billion tries. Two matches are now a question to the user; the advertisement is the operator's own; a whole id is looked up nowhere |
| An operator's offer carries a stranger's fees | **fixed (Rust, 2026-12-17)** | `deposit offer` read the newest advertisement by anyone and signed an offer with its fees. It reads the operator's own |
| The rest of the Rust list (picks by sequence, first or last among everybody's updates), read 2026-12-17 | **sound or low, as given** | *Sound:* a Rust `fork_point_update` that falls back to whoever signed at that sequence (its judges have refused by then: no collateral basis without the genuine `LedgerOpen`); `chain_through` without a check of its origin (only a proof against oneself gets through, and it is dropped); the event store's key, the yield verdict and the migration watch (closed by earlier branches). *Fixed on the way:* a confiscation's obligations over a ledger not read from its start are an error, not none; the search for a landed confiscation starts no lower than its vault (an arm signed at height 0 sent a bitcoind scan to the genesis block). *Open, cost only:* a stranger's `DisputeEnter` naming a sequence that does not exist makes each lottery pass read the whole chain (`missing_fork_points`). *Open, by nature:* the price feed is anybody's: a false height makes a wallet's requests refused, or hides from `open` that a quorum has expired, after which no member cosigns the offer; `wallet spread` deposits with whoever advertises, so one person with many ledgers gets many shares |
| cl's one-shot wallet takes no command as documented | **fixed (cl, 2026-12-17)** | `sbcl --script bin/cl-deposits-wallet.lisp KEYFILE ...` failed for every action: the arguments were looked for after a `--` the usage does not name. Found by running `prove-payment` against a relay, which its tests do not. Both forms work |
| No wallet could send a depositor's proof of an uncredited payment | **fixed in the cl and Rust wallets (2026-12-17); the web wallet sends none and says so** | Both have `prove-payment`: the proof from the saved offer and a payment an explorer or the user names, judged as a member judges it before it is sent, refused while it is too early or when the offer carries no signature to prove it with. cl `inspect/offer-evidence-test.lisp` (over the bus to members that dispute, record it, and pay it from the confiscation), deposits-rust `wallet_proof_tests`, vector `wallet_proof.json`. The web wallet also dropped every offer after a day, before its credit could be overdue; it keeps each for a year and shows it, and deposits-rust's `prove-payment --offer FILE` proves a payment to it. The Rust wallet kept only the last offer of a deposit; it keeps all. **Open:** a proof from the web wallet itself, and a payment to an invoice (type 2), which no wallet proves. An operator that signs nothing more cannot be proven to have left a payment out; its quorum expires instead. As found: DEP-06's type 1 proof is what makes an operator pay, and a member records it before it arms. The web wallet publishes a record of its own making: `uncredited_onchain` is no proof type, its evidence has neither the payment nor the signatures, and it needs a second, funded deposit to embed a hash the rules do not ask for. A node cannot parse it (tested). Marking it sent then reads a variable that does not exist. The Rust wallet stores the whole signed offer and never builds a proof from it; the cl wallet has none either. Only a node's operator can make one, by cl's `uncredited-offer-proof` control command. Once published under the ledger's tag a proof does reach every member that reads the relay |
| Members read the depositors' proofs once before arming, the newest page only, and take a failed read for none | **open (both; read)** | Rust `fetch_uncredited_payment_proofs` returns an empty list when the relay does not answer, and cl `record-obligations` ignores the error: either member then arms without the record. Anybody can publish newer events under the tag until the proof is past the page a relay returns (Rust asks for 200, cl for as many as the relay gives). A proof the member took in live is not lost so in cl, until it restarts |
| An amount in sats that does not fit in millisats wraps (deposits-rust, release builds) | **fixed (branch amount-overflow, 2026-12-17)** | `amount * 1000` in three requests: an invoice for some small rest of what was asked; an offer whose `max_sats` went past the operator's limit on one deposit, which is looked at when the offer is made and not again when its payment is credited; a withdrawal whose balance check asked for next to nothing (the ledger's own lock refused that one). Each is now refused as too large. cl has no such limit on an integer. deposits-rust `amount_overflow_tests`, shown to fail on the old code |
| The web wallet cried fraud six blocks after an offer ended | **fixed** | With no knowledge of whether the address was paid, while an honest operator had 66 blocks left. It waits 72 blocks past the deadline and says what it does not know. It does not read the ledger's own terms |
| A payment under the offer's minimum | **open** (read) | Neither credits it (DEP-10) and neither judge checks the minimum, which the evidence does not carry: a payer that underpays an offer could prove it uncredited. The signing limit does not see it either. Older than this change |
| Members from before this change | note | An old operator among new members asks too early, is told "not yet" until the payment is `D` deep, and asks again each block; on signet that is two blocks, on mainnet five. Its `DepositOpen` may come first. A new operator among old members: nothing changes, they cosign. Old judges convict earlier than new ones only under terms shorter than `D + 6`. A mix is safe at default terms |
| A ledger whose terms are already too short | note | Its offers are safe (`W`); it takes no migration. The floor on the terms is v10's |
| Signed offers (ruling 3) and the depth together | **holds** (both) | An offer is a debt from the operator's signature, which leaves it before any member answers. So the watch, the room held and the signing limit count every offer the operator signed, cosigned or not. Test in both: no member answers, the payment confirms on the offer's last block, and a member cosigns the offer while the payment is five deep. An update signed then proves nothing, the operator credits before it signs past its terms, and one that leaves the payment out is convicted 72 blocks on and not at 71. A payment under the signed minimum, provable before, is no evidence now |
| **A stranger stops, or convicts, an honest operator with 330 sats** (both) | **fixed** | `make_offer` signed an offer for any descriptor, "garbage" included. No member cosigns that deposit's opening, so the payment is never credited. Run on whole nodes. merge9 (cl): the operator, left to itself, signs on; the evidence verifies and 3 of 3 members enter a dispute (not run as far as the confiscation). With the signing limit (cl, Rust): it signs nothing past the due block, for anybody. Now the operator asks of an offer, of Rust's invoice for a deposit not open yet, and of `deposit_open`, what a member asks of the `DepositOpen` (one function each: `cf:descriptor-refusal`, `LedgerState::descriptor_refusals`), and takes 8192 bytes at most. cl gate "no small payment stops a ledger", Rust `ledger_stop_tests.rs`: both fail without the check |
| Which payments can stop a ledger | **tested** (both) | Signed on after each, with the operator left to itself for 80 blocks: below the minimum (owed nothing), above the maximum (credited the maximum), a second and a third to one offer, after the deadline (owed nothing), to a deposit closed since (opened again), to one somebody opened meanwhile on other terms. The limit counts offers the operator signed, the only ones that convict it: an offer from before 2026-12-16 for an impossible descriptor is tried for ever and stops nothing |
| cl and Rust disagreed on a descriptor | **fixed** (both) | Found by differential fuzzing, 432,000 texts. Rust's parser keeps the low 64 bits of a count, so `thresh(2^64 + 1, pk(K))` was valid there and not in cl: a Rust operator with cl members had the hole above. `multi(2^64 + 1, K)` was valid in both and meant one signature in Rust and none possible in cl, so the two could differ on who may spend (read, not run as a proof). A count is 0 to 2^32 - 1 now (DEP-16 §Descriptor validity), in `descriptor_validity.json` with 16 new cases. The comparison was run again after the last change to the check (the count read in 128 bits, so `-0` is 0 in both): 431,860 texts, 11,219 of them valid, no difference |
| A member stricter than the offers already signed | **closed** (both) | An operator seats no member whose `max_descriptor_bytes` is below 8192. Neither implementation declares one |
| Draining the slack | **limited by policy** (both, 2026-12-16; the coordinator's call) | A payment the room cannot hold is credited 1 msat out of the slack, and when that is gone, on a full ledger, one is owed and cannot be credited: it stops the ledger (before the signing limit, it convicted the operator). With 1000 msat that was 1000 payments, 330,000 sats. The slack is now 1,000,000 msat: 1,000,000 payments and 330,000,000 sats or more, beside their fees and whatever fills the room, for 1000 sats of room. A setting (`CLD_REPEAT_CREDIT_SLACK_MSAT`, `DEPOSITS_REPEAT_CREDIT_SLACK_MSAT`); DEP-10 "Slack" says what it buys. The log says `SLACK RUNNING OUT` at half, and each time what is left has halved. Gates `offer-evidence` (slack 6: said at 3 left, then at 1), Rust `promise_policy_tests`. Not tested: a million payments |
| The larger slack, on ledgers that had promised with the smaller one | **fixed** with it (both) | A ledger filled to within 1000 msat of its reserves would have credited an offer's first payment 999 sats short. A first payment that fits the reserves is credited whole. Tests: "the first payment whole, out of the slack", `a_slack_raised_after_a_promise_does_not_cut_it_short` |
| The larger slack, on a claim that cannot hold it | **fixed** with it (both) | A winner asked for a vault that holds the slack, and for a coin of its own when the claim could not: 1250 sats more on a claim that is 80% owed, and no rotation without that coin. It now goes without the slack when it has no such coin. Gate `acquire` ("a coin too small for the slack settles it without"), Rust `a_coin_of_ours_pays_what_the_claim_cannot_spare`; vector `winner_residue.json` (`amounts`), made again |
| A late payment counted against itself | **fixed** (both) | A payment whose credit failed when it was read, and was tried again more than 6 blocks past its offer's deadline, was held as a promise and not given that room back, so on a nearly full ledger it was credited short. Tests: "a payment credited after its offer closed is credited whole", `a_payment_read_after_its_offer_closed_is_credited_whole` |
| A debt nobody can credit, left to the winner | **open** (read only; a ruling) | A dishonest operator signs an offer for an impossible descriptor and is convicted on it. If its confiscation cannot pay the payment out, the winner owes it as residue, no member cosigns the deposit's opening, and proof 11 counts against the winner. The judges would have to hold that an offer for a descriptor no ledger may open is no evidence |

Recorded state: every `QuorumAddMember` on signet and regtest (both event logs, read-only) declares no `service_response_blocks`, so each ledger is judged at 72 as before and no recorded offer proof can change its verdict. The depth is asked only by the operator before it appends and by a member before it cosigns; replay, conformance and every other judge never read it.

### Programs that act with their own money (branch `courier`, 2026-12)

Each was asked: can a forged event or answer make it spend, sign or release anything?

| Attack | Status | Notes |
|---|---|---|
| A courier is stopped between the legs | **fixed**, both | Routes were in memory: stopped with leg 2 out, it never claimed leg 1. Routes and the signed leg 2 are now on disk before either goes out, the state belongs to one process, and one that does not read stops the program. Killed and restarted in `courier_tests` (Rust) and the gate `courier` (cl) |
| A lost answer makes a courier lock leg 2 twice | **fixed**, both | One signed operation per route, sent again as it stands; it expires 6 blocks after signing, so an operator that holds it back cannot land it once the receiver has gone |
| A courier stops claiming leg 1 | **fixed**, both | It claimed once (cl) or until an answer said so (Rust). Now until the chain shows leg 1 completed or refunded, past its timeout too |
| A repeated route request redirects a payment, or reuses a spent hash | **fixed**, both | Same terms: same route. Other terms, or a hash whose route has run: refused |
| A courier forwards a lock nobody asked it to route | **fixed**, both | It guessed a destination. DEP-13 now says: nothing |
| A Rust operator does not release a `pointlock` it advertises | **fixed** | `transfer_complete` read only `preimage`: every PTLC route through a Rust operator ended with both legs refunded, and a wallet that revealed `s` on a cl ledger had taken leg 2 from a courier that could not claim. Now `preimage` or `scalar`. Found by the PTLC route test |
| A cl courier cannot pay through a Rust operator | **fixed** (read; not run between the two) | It sent only the encoded operation and a fee of 0, which a Rust operator refuses; the receiver was never paid, and leg 1 waited out its timeout. Both forms are sent, with the deposit's fee; the same for the sender's leg 1, which also had too short a window for a Rust courier (144 blocks; now 288, DEP-13) |
| A swap maker pays first | **fixed** (`a_swap_maker_is_paid_before_it_pays`, whole maker) | `swap-listen` locked to whoever asked, and the asker holds the preimage: it claimed and locked nothing. Any deposit offered in a swap ad could be taken, for nothing, by anyone with a deposit on its ledger. The taker now locks first (DEP-13 "Who locks first") and the maker forwards with the courier's code. A taker of the older version waits for a lock that does not come, and loses nothing |
| A stranger answers a swap request, or advertises in a maker's name | **fixed** | The response's and the advertisement's signer were not checked: a stranger's answer named its own deposit and any fee; a forged ad had a maker serve terms it never set. An answer asking more than the ad is refused |
| A short id in a swap request stops the maker | **fixed** (read) | Ids a stranger sent were cut to 16 characters without a look at their length: a panic |
| A forged invoice answer has `deposit-bot` pay a stranger | **fixed** (`a_bot_pays_no_invoice_a_stranger_answers_with`, whole bot) | It signed an `InvoiceLock` for the hash, amount and fee of whatever first answered its `make_invoice` and `quote_invoice`: up to its whole balance. Now only the operator the verified chain names is heard, hash and amount come from the invoice itself and no more than was asked, and the fee is capped at 5 % and 10 sats |
| `transfer-simulator` funds a stranger's address | **fixed** by a guard | `--bootstrap` pays the address the first `make_offer` answer names. It can only mine its funding on regtest, and now refuses other networks. Its transfers run between its own deposits; a forged answer miscounts them |
| The LNURL gateway believes an ousted operator | **fixed** (unit) | It kept who operates a ledger for as long as it ran: after a custody change the old operator went on minting the invoices payers pay. It follows the chain now, at most 60 s behind. It holds no money |
| An advertisement or update dated ahead deafens a reader | **fixed**, both | A reader asked for what is newer than the newest event it had seen, and whoever signs an event dates it: one dated next year and it read nothing more. A bridge or courier then misses the reveal it must claim with. The mark is no later than now |
| The bridge's loop waits for ever on an LDK node | **fixed** (unit) | `ldk-server-cli` has no limit of its own: a call that never returned stopped the loop that settles every receive. 60 s now; LND and CLN had 30 s. A disk that does not return from fsync still stops the bridge, as it must not pay what it cannot record |
| A claim waits for the disk | **fixed**, both (unit, whole bridge on a slow disk) | Bridge and couriers wrote "claiming" to disk, synced, before they sent the claim, and the bridge wrote the preimage down before it settled the HTLC; in Rust on a thread its other swaps run on. A sync took 40 s on our own busy disk; one that outlasts the lock loses the payment. The node and the ledger keep the preimage, so a claim needs no record: it is sent first. Only what cannot be taken back (an invoice, a quote, a lock, a payment) waits for the disk, and waits alone. Open: cl's courier shares its node's thread and disk, so a disk that stops holds it up while a route is being registered |
| A payment's timelock is counted from a tip read before the write | **fixed** (unit) | Blocks that came while the disk was busy let the Lightning payment run that much longer than the 18-block margin allows. The tip and the lock are read again after the write |
| A wallet whose answer was lost cannot have its invoice | **fixed** (unit) | A bridge slower than the wallet's patience answered the second `issue_hold_invoice` "payment_hash already seen". The same request gets the same invoice while it is unpaid (DEP-04) |
| A relay that is away reads as a ledger with nothing new | **fixed** (Rust; whole reader, its connection cut) | The library answers a read over a lost connection at once with an empty list, and after an outage waits up to ten minutes before it connects again. Bridge, courier, swap maker and wallet read their ledgers so: blind to a lock or a reveal, and unaware of it. Now an error, retried every 5 s, and a read cut short does not move the cursor. Seen once (1 run in about 50, a busy disk): a wallet's payment went through, its claim was refused as "Pending transfer not found" and the ledger did not show it for 100 s, so it reported a failure and the test paid again. That this was a lost connection fits and is **not proved**; the wallet now says not to pay again, and whether the ledger could be read |
| A stranger answers the hub's, or the node CLI's, admin request | open | No money: the hub shows a false status or a false "opened", and `hub bootstrap` given a false ledger id sends the treasury's coins to an address of the node's own seed under that id, from where they can be recovered. The daemon answers under a key the hub has not been told; Register must carry it |
| Every start read and judged a ledger from its beginning, with all of it in memory | **fixed** (Rust; `a_start_goes_on_from_what_was_kept`) | Signet's ledger D (217f620a, 795,268 updates) took a bridge, courier or maker over 13 minutes and 5.9 GB at each start. The chain is checked once; the state below the newest 1,000 to 2,000 updates is kept on disk, the newest are judged again, signatures too, at each start. D: the first time off a relay 374 s and 334 MB, then 2.3 s and 275 MB at most, a new update 2 ms |
| The kept state is wrong, or of another chain | **closed** (Rust) | Thrown away, and all judged from the log: if its files do not fit together, were judged by other rules (`JUDGES`: to be raised with any change to what a reader takes), or the relay has another update than the kept tip at its sequence. An update nobody cosigned, written into it above the settled part, is refused. The settled part is trusted: whoever can write to the program's directory can make it believe a balance, as it can take its seed |
| A long ledger holds up the others at a first start | **fixed** (Rust) | Read one after another, all before the first was served, while locks on the others could lapse. Read side by side; after 20 s the program serves those that are read, and says of the rest that it cannot tell. While D was read for 374 s its other ledger was served from the 20th second. D itself is blind for that long, once |
| A gap on the relay reads as the ledger's end | **fixed** (Rust; `a_gap_on_the_relay_is_said_and_asked_for_alone`) | Two updates missing from signet's relay: the reader stopped there without a word, and a lock it did not see was "never made", so a courier would have locked a second time. It now says which sequences are missing, asks for those alone, and takes nothing it does not see for absent |
| One member has every reader wait for an update that does not exist | **fixed** (Rust, before it was merged; the same test) | Any member can sign an update far past the tip, on one nobody has seen. The first version of the gap check took it for a gap, and a program that sees one takes on nothing new on that ledger. Now only the operator's updates, or ones cosigned by a majority of the quorum, say that a ledger goes on. An operator can still have readers of its own ledger wait |
| A lock that ended in a gap is paid against | have (Rust; the same test, `leg_1_is_claimed_until_the_chain_says_so`) | While the ledger goes on unread, a lock that was pending before the gap counts as unread, not as pending: a bridge would pay an invoice, or a courier lock leg 2, against one that was refunded. What was already earned is claimed all the same, gap or not |
| Copies of a ledger's updates with cosigners' parity bytes flipped | have (Rust; `copies_of_a_ledgers_updates_cost_a_reader_nothing`) | They verify and have their updates' hashes. 426 of them over 146 updates: one walk with or without; published one by one they neither have the kept state thrown away nor get into the log |
| A crash while the log is written took the next update with it | **fixed** (Rust) | The next line was glued to the cut one, and the file of what was asked for had moved on: a reader then stood one short for good |
| Two programs on one data directory | have (Rust; `two_programs_on_one_directory_lose_nothing`) | A swap maker and a wallet command append to the same log; the state says how much of it was read |
| A stranger fills a reader's disk | open, known | A first read of a long ledger goes to disk as it comes, after the signatures are checked: an update a stranger signed for the ledger is kept there once. Bounded by what the relay holds |
| A lightning address gateway (`deposits-lnurl`) holds a whole ledger in memory | open | It has no data directory, so nothing to keep a state in: its first read of D is as it was. A zap's receipt no longer reads the ledger anew each time |
| A cheap courier that never forwards | open, known | Anyone can advertise the lowest fee, take leg 1 and do nothing: the sender's funds wait out the window (288 blocks). The wallet says so before it locks. Needs reputation, or an early release |
| A failed payment's lock is not released early | open, **needs a ruling** | DEP-09 ends a lock by its completion or its timeout, nothing else, so bridge, courier and maker cannot give one back that they know will not be used. Recommended for v10: a cancel signed by the destination deposit, the only party a completion pays |
| An operator and a receiver together complete leg 2 after its timeout | open | The same as the bridge's; RULINGS 10 (v10) closes it |
| DEP-13's fee formula contradicts its fee definitions | open, **needs a ruling** | "fee_out(A) + fee_in(B)", where fee_out is the cost of *sending* from a ledger: the courier sends from B. cl charges by the formula, Rust by the definitions. Harmless since senders go by the courier's answer; the estimate can be off |
| A courier whose claim an operator ignores does not go to the quorum | open | It asks the operator again until the chain shows leg 1 refunded. The wallet has `escalate`; the courier does not use it |

Windows between the legs differ (cl couriers keep 36 blocks, Rust 144): the courier's own risk, not a rule.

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
| The accused signs a second update beside its chain after the confiscation | closed (both; reader-poison-2) | The judge's chain was "from the `LedgerOpen` by hash links until it forks", so one more operator-signed update at or below the fork point, signed at any time, stopped it short and an honest confiscation no longer rebuilt. The chain is now found from the dispute: back by hash links from the update the `DisputeEnter` at the last fork point chains to (`dispute-view`; deposits-rust `base_to_fork_point`). Members build on their own replica, which is that chain. Shared vector `confiscation_sibling.txt` (nine siblings: below, at and above the fork point; dated before the dispute, between arms and confiscation, after it). Entries that chain to different updates: below. |
| A stranger's `DisputeEnter` naming a lower sequence moves the fork point (deposits-rust) | closed (reader-poison-2) | `Custody::fork_point` took the lowest `last_valid_sequence` of anyone's entry at or above Q. A stranger's entry one below made the authorised_confiscation and rule-break vectors' honest confiscations not rebuild. A seated member's entry now names it (`Custody::seated`); others' only when no member entered. cl reads the last fork point from seated entries the same way. **Open:** Q itself is still picked by the highest entry of anyone (`dispute_scope`, vector `lottery_recovery_voters.txt` case `stale_enter_below_q_takes_no_part` pins a non-member's entry picking it). |
| Which `QuorumBegin` a dispute is about (Q) is picked by the highest entry of anyone | **open, needs a rule** | `dispute_scope` / `dispute-scope` take Q as the `QuorumBegin` governing the highest `last_valid_sequence` among every disputant's `DisputeEnter`, and a disputant is any key that is not the operator. Shared vector `lottery_recovery_voters.txt`, case `stale_enter_below_q_takes_no_part`, pins a non-member's entry picking Q. **What one attacker gains today:** nothing while the chain has no `QuorumBegin` above the real dispute's fork point. Where it has one (a re-establishment, or a rotation the operator signed after the dispute began), a stranger's own `DisputeEnter` naming a sequence above it moves Q there; every real entry is then below Q and out of scope, so the lottery set is empty (claims and subset attestations stall) and a judge reads the confirmed confiscation as not rebuildable from the scope; the old every-entry reading is tried second and still rebuilds unless custody changed. It costs the stranger one signature and no collateral. **Options:** (1) *seated first*: Q is the `QuorumBegin` governing the highest entry of a signer seated in the quorum its own entry falls under; anyone else's entry picks Q only when no seated entry exists. Closes the stranger; changes the pinned vector case (a stale member entry would win over a newer non-member one), so the outsider-acquirer path needs its own rule. (2) *grounded first*: an entry picks Q only if its grounds verify against the chain at the sequence it names (an outsider with a real proof still counts). Closes the stranger without unseating outsiders, but makes Q depend on proof verification, which a judge without the replica cannot always do. (3) *bonded*: an entry picks Q only once its fork carries a `DisputeArmed` with a confirmed pledge. Costs the attacker a pledge that the dispute can take. **Recommended: (3) with (1) as tie-break**: an armed entry is public, chain-anchored state every judge reads alike, and it prices the attack; not built. |
| A seated member's late `DisputeEnter` with a block height it declares itself | **fixed (both; branch fork-point, 2026-12-16, ruling 12)** | Signed after an honest confiscation confirmed and dated before it, naming a lower sequence, it moved the fork point and the confiscation was no longer the rebuild. With an arm manifest the dispute is now the one its arms chain to (DEP-03 §Arm manifests: `named-dispute`, deposits-rust `manifest_scope`), for the builder, the voter and the judge, under every ruleset. Vectors `confiscation_entries.txt` (`lower_after_own` flipped to excused; the same with an arm on it), `confiscation_newcomer.txt` (a member that had not entered; a five-member quorum), each judged with the late updates read first and last. Whole nodes: deposits-rust `a_late_entry_and_a_flood_of_manifests_convict_nobody`. A judge that finds no manifest still reads every entry, and then challenges rather than convicts. **What a manifest can leave out:** an armer, which needs a recovery threshold of signers to accept; an honest voter refuses a set without an armer it counts. Below the threshold colluders gain nothing. **Left:** the shape and the accused (next row but two). |
| A late arm at a sequence the manifest names, or four below it | **fixed (both; branch fork-point, 2026-12-16)** | A manifest named an arm as `(armer, seq)`, and a member can sign another there afterwards; in cl four late arms beside its chain also pushed a named arm past the four-arm bound. A manifest now carries each arm's operator digest (ruleset-v10's format), and the bound counts back along the named arm's own chain. Vector cases `arm_at_the_named_sequence`, `arms_below_the_named`. **A manifest without digests** cannot be used against one with them: the judge needs one set that rebuilds the spend, so publishing more takes nothing away (tested beside a flood). Alone, it names the counted arm, else the lowest digest, which a member can grind: a confiscation whose only manifest has none can still be attacked by one of its armers, until a signer that holds its arms publishes it again with digests. Both do when the spend is challenged (tested in both, with a control: unanswered, the late arm leaves the spend unexcused). No recorded arm shares its sequence with another (1,257 on regtest). |
| A flood of arm manifests hides an honest signer's | **fixed (both; branch fork-point, 2026-12-16)** | cl kept a ledger's newest 32, whoever sent them; both read a relay's newest few hundred answers. 32 messages from anyone, then one late entry, and the honest signers stood to be convicted; after a restart the same from the relay. Each key the ledger's chain has seated or been operated by is now asked for by author with a bound of its own (64), everyone else sharing one (32). The store of answering updates had the same fault. Answers are signed by the operator key (deposits-rust used its delegate's). Tests: `confiscation-vote-test.lisp`, deposits-rust's flood test, which fails without the bound. **Left:** a relay that drops or withholds an honest signer's events, as for the arms themselves. |
| When a signer publishes its manifest | **fixed (both; branch fork-point, 2026-12-16)** | Found on the way. deposits-rust: a voter queued its manifest and rebuilt it later from its own view, which a late entry breaks, so a hostile proposer could be the only publisher; at the one-member tier the proposer broadcast with none published; a failed publish was never tried again. cl: anyone's manifest naming a spend's txid stopped a signer publishing its own, and answering a challenge passed on every manifest held, a stranger's included, under its own key. A signer now publishes the set it checked when it signs. |
| **One arm dated ahead of the chain convicts the honest signers.** A member enters a dispute and dates its only arm above the height at which the spend will confirm | **fixed (both; branch `fork-point`, 2026-12-17)** | Live until then, and the worst of this section: it needs one colluding member and no reorganisation. Builders and voters never compared an arm's height with their tip, so it was in the lottery; a judge counts nothing dated above the spend's block, could not rebuild the spend with its manifest or without, and the lapse convicted every signer. Run on whole nodes: at the one-signer tier in both, and in deposits-rust by a majority with no timelock, where three signers were convicted, two of them honest. Now a builder and a voter read the dispute as a judge would at their own tip, and wait for an entry dated up to six blocks above it that would change the fork point, the shape or the accused. No recorded spend was hit: none of the 9,374 (regtest) and 300 (signet) arms named in a confirmed spend's manifest is dated above it. A member's first entry only is waited for: entering again and again, each time a few blocks ahead, it could have renewed the wait until one signature was enough (vector `entry_ahead.json`). In cl it still could after that rule, because a node held one fork of a member and the later entry put the earlier one, and its arm, out of the reading; what is held aside is read now too. A quorum change dated + 720, built at + 719 and confirmed at + 720, moves no spend with a manifest (run in both; gate "a quorum change dated ahead moves no spend", on `arms-exchange` with the spend that is prepared at + 719 and sent at + 720 by one signature: its arms lie below the tip it was built at). A second entry dated below the update it follows is refused by a cl replica and taken by deposits-rust's; a judge reads it in both. What stays open: a reorganisation that confirms the spend below an arm's height. Gates `missed` ("nothing dated above our tip…", four checks fail without the fix), `confiscation-vote`; Rust `an_arm_dated_ahead_of_the_chain_is_in_no_lottery`, `an_entry_dated_a_few_blocks_ahead_is_waited_for`, `a_quorum_change_dated_ahead_moves_no_spend` |
| **One entry that a cl replica refuses has the two implementations start a dispute at different updates.** A member dates its `DisputeEnter` below the update it names | **fixed (cl; branch `arms-exchange`, 2026-12-17)** | Judges and deposits-rust's builders and voters read every authentic update; cl's builders and voters read what their replica had taken, and it takes no falling height. With the others entered at 6 and this entry at 8, cl's members started at 6 and never entered again, deposits-rust's at 8: in a mixed quorum nobody signs the other's proposal until one signature is enough. Nobody is convicted by it. What a member's fork refuses is now kept beside it and read. Gates `confiscation-vote` ("an entry our replica refuses…", two checks fail without the fix; each implementation signs the other's request, vectors `confiscation_backdated_entry.json` and `_cl.json`) and `missed` ("a quorum change dated ahead…"); Rust `an_entry_dated_below_what_it_follows_counts_for_everybody` |
| **The accused operator signs one more update, alone, and no majority confiscates** | **fixed (deposits-rust; branch `fork-point`, 2026-12-17)** | Live until then. A voter that looked for the ground of an expiry dispute wanted every entry to name the last update on the operator's chain, whoever stood behind it: one uncosigned update past the fork point made every entry stale, and every vote a refusal, until one signature was enough. Now an entry at or below the dispute's fork point is evidence. The same read gave up after four pages with nothing of the ledger in them, so a flood did the same; it now reads the dispute whole. cl's voter rebuilds from the dispute's reading and was not open to it. Gate `missed` ("an update the operator signs alone…"), Rust `an_update_the_operator_signs_alone_stops_no_confiscation`, `a_member_that_floods_the_dispute_loses_its_arm_and_stops_nobody` with a relay that gives 500 at a time (there a judge with no replica still reaches no verdict: the row on a judge's flooded read) |
| **A member pledges another's coin** | **open, a free ticket (both)** | Nothing compares the coins of two arms, or asks whose a coin is. An honest member is kept out by it in neither implementation (run in both): all are in the lottery and a judge excuses the spend. The colluder has a share in the draw at no cost. A lottery it wins with a coin it cannot spend is armed again 144 blocks after the confiscation, and it has four arms in a dispute; but see the next row. A rule that counts a coin once must ask for its owner's signature too, or it would keep the honest member out (decision 18) |
| **The drawn winner never claims, and nobody of an all-Rust quorum arms again** | **fixed on `rearm-on`** (deposits-rust; 2026-12-17; the default waits for `check-rearm-rust.sh` on regtest) | No hostile member needed: the winner's machine is gone after it revealed, or its pledged coin is. deposits-rust had every step of the later round (`drive_rearm`) and took none of them unless `DEPOSITS_REARM_DRIVE=1`, which only `check-rearm-rust.sh` set. It now drives them unless the setting is `0`. Run on whole nodes, both causes: the two others arm on their own, confiscate into the second round and claim. Rust `a_lottery_its_winner_cannot_claim_is_armed_again`, `later_rounds_are_driven_unless_turned_off`. A mixed quorum, recorded each way (`rearm_request.json`, `rearm_request_cl.json`): each signs the other's spend, makes the same one itself, and the one drawn makes the same claim, whichever implementation it runs (gate `rearm-mixed`; Rust `rearm_request_vector`) |
| **The drawn winner comes back once the others are arming again** | **holds** (2026-12-17) | Run on whole deposits-rust nodes, six ways. While their window is open it claims, and they stop. If its re-arm pass runs before its claim pass it arms the second round, gives up the first (as in cl) and has one chance in that draw: it loses a lottery it had won, nobody else loses anything. While the spend into the second round waits in the mempool, or after it confirmed, it doesn't claim. One that hasn't seen the waiting spend claims, and its claim pays more and replaces it: if the claim confirms, it has the money and the second round is void; if a miner took the second round after all, the late winner has published an acquisition for a claim that never confirms, which binds nobody. In each case one acquisition stands, it is the claim on chain, no signer is convicted for the confiscation, and the claim deviates from no arm its maker signed (the arm of another round isn't the one its leaf commits to). Rust `a_winner_that_comes_back_late_takes_what_is_still_there`; cl gate `rearm-mixed`, for cl's winner |
| **`WinnerCollateralDeviation` convicts nobody** | **open, needs a decision** (both; 2026-12-17) | deposits-rust's node reads the proof's `claim_txid` in reverse byte order when it fetches the claim (`verify_winner_collateral_deviation_onchain`), while the check after it compares the same field in display order: a claim that is on chain is "not on-chain", and the other order fails the comparison. Its tests call the check alone. Neither implementation makes such a proof, and cl has no check for one. So a winner that claims with a smaller coin than it declared, or leaves the coin out, is not punished. Found when a true claim was set beside its maker's arms What it leaves open, measured on whole deposits-rust nodes: of 49,000,000 sats in a lottery over a ledger covered at 60%, owing 2,000,000, the winner keeps 46,490,000, and its members cosign a vault at 20%. They hold the vault to the claim's output, not to what the claim should have paid, so only the floor (DEP-05) stops it: below that nobody cosigns. The deposits stay backed; the cover they were promised is gone, nobody can act on it, and a wallet sees only the smaller collateral in the new `QuorumBegin`. **By that a release condition.** Closed on `first-vault-floor` (question 36, lands only if ruled so): members hold an acquirer's first vault to the lottery's output plus the declared pledge, less the fees, and a winner that is short adds a coin. A smaller arm dated back counts as the least every participant needs; only a pledge beyond that can still be shrunk, which nobody was promised. A winner can still call 2% a fee, twice. The proof itself comes later. cl gate `acquire`; Rust `a_claim_short_of_the_lottery_gets_no_quorum_until_its_winner_makes_it_up`, `members_cosign_no_vault_short_of_what_the_claim_should_have_paid`. Neither touches the next row |
| **A winner claims as declared and then keeps all of it** | **open; needs a ruling** (both; run 2026-12-17) | The same as "withholds its rotation" above, with the money gone as well. The claim pays the winner's own key, so it spends the output where it likes, and the ledger never has a vault again: the depositors lose everything, and no proof type accuses the winner, its claim being conforming. One chance in as many as armed, in every dispute, and it risks nothing but its name. A working `WinnerCollateralDeviation` doesn't change it. Rust `a_winner_that_spends_its_claim_elsewhere_leaves_the_ledger_without_a_vault` |
| **A restarted deposits-rust node looks at a handful of its old disputes and never the rest** | **fixed on `rearm-on`** (2026-12-17) | Each unclaimed lottery was looked at again after a minute, and before those not seen yet. At the 13 s a visit took on regtest, 6 of 300 were ever visited in five hours. Now each is left until the height at which something can be due, or an hour. On a whole node with 200 old disputes the one with an open round is armed first, in a second, and the node's other tasks wait 31 ms at most. Rust `a_live_dispute_does_not_wait_for_hundreds_of_quiet_ones`, `a_restarted_node_with_hundreds_of_old_disputes_arms_the_open_round_first` |
| **A proof that starts where our own unarmed expiry entry stands costs a read of the dispute for every copy** | **fixed on `rearm-on`** (deposits-rust; 2026-12-17) | The entry is refused, as it must be, but only after the read: regtest, ref7, every two to three minutes. With a relay that doesn't finish answering each copy took 90 s, and anyone can send copies. The refusal comes first now. Rust `a_proof_our_unarmed_entry_stands_in_the_way_of_costs_no_read` |
| **A cl member that was away from the confiscation until after the second round's spend doesn't follow the lottery** | **open, minor** (2026-12-17) | It notes round 1 only while that output is unspent, so it finds no later round, and as a recovery voter its signature is missing for a third one. One that saw round 1, or is there for its arm window, follows. Seen in the gate `rearm-mixed` when a node was started on the later chain |
| A late entry with a proof changes the shape or the accused | **open (both; pinned in `confiscation_newcomer.txt`, `open late_punitive`)** | The shape and the accused are read from every counted entry, because a guilty majority could otherwise leave out the proof against itself. So after an honest respectful confiscation, the old operator signs one update that skips a sequence, one member of its quorum signs an entry carrying that proof and dates it before, and the confiscation should have been punitive: its signers stand to be convicted. It costs the operator its signature and a conviction, and takes one colluding member; it gains them no sats, only the honest signers' collateral lost. An entry without a verifying proof changes nothing. **Dating the entry by its arm's pledge does not close it:** a pledge is only an outpoint the arm names, so a late arm names any coin confirmed long before (the pinned case does), and a member holding the proof but no coin would be ignored. Options with the coordinator. |
| A seated member that enters first, honestly dated, naming a low sequence | **fixed (both; branch fork-point, 2026-12-16, ruling 13)** | It took every deposit cosigned since out of the ledger if it won: run on live nodes, a ledger owing 8,000 sats at 8 and 2,000 at 6. The dispute now forks from the highest entry on a chain its quorum stands behind (DEP-03 "Where a dispute starts"), so every sat cosigned before the dispute is owed whoever wins. The low entry cannot win from where it stands: its author enters again at the fork point, and then may. Vector `fork_support.json` (`one_low_entry`, `entered_again`); whole nodes: `fork-point-test.lisp`, deposits-rust `a_member_behind_enters_again_and_may_win`, `a_member_that_stays_behind_loses_and_holds_nobody_up_for_good`. |
| The accused operator erases deposits by signing an old sibling | **fixed (both; branch fork-point, 2026-12-16, ruling 13)** | One operator signature at an old sequence sent every member to the update before it, and all that was cosigned since was gone whoever won (8,000 sats owed, 2,000 left). A member whose own chain is cosigned through its tip now forks from its tip (DEP-06 "Where it forks", vector `dispute_entry.txt` `forkpoint-cosigned`), and an entry on the uncosigned sibling names nothing (`fork_support.json` `uncosigned_sibling`). Three honest members on live nodes each owe 8,000 afterwards, in both implementations. |
| The respectful confiscation's amount when entries name different sequences | **fixed (both; branch fork-point, 2026-12-16)** | DEP-06 §Authorised confiscation: the obligations are the state at the dispute's fork point. On the same bytes, entries naming 6 and 8, cl built 8,000 sats to the lottery (its replica's tip; in a judge's view, the last fork point) and deposits-rust's judge rebuilt 2,000 and called cl's spend not rebuildable, so its honest signers stood to be convicted. deposits-rust's judge was right, but its builder took the amount from its own fork's state and its voter replayed to a sequence the proposer sent: two Rust nodes would have signed a spend their own judge refuses. All now use the fork point. Shared vector `confiscation_respectful_spread.txt` (`inspect/gen-confiscation-spread.lisp`): cl fails it without the fix. deposits-rust's builder and voter were only read at first; whole nodes now confiscate over entries naming 6, 8 and 8, with the low member proposing and with a high one, and the test fails with either old amount put back (`named_dispute_tests.rs`). Each implementation signs the other's proposal and builds the same bytes (`confiscation_proposal.json`). Before this nothing had run a deposits-rust confiscation vote at a threshold above one. |
| Entries of seated members that chain to different updates | **fixed (both; branch fork-point, 2026-12-16, ruling 11)** | The chain used to stop where it forked, so the accused and one member could void a confiscation. A judge now excuses a spend that rebuilds from any branch a counted entry chains to, if every update on it since its `QuorumBegin` conforms and is cosigned at the threshold. Without that condition the accused writes a branch that makes a theft rebuild: `fork_support.json` `a_branch_for_a_theft`, `a_cosigned_theft`, `a_cosigned_fault`; each fails with the condition taken out. **If a threshold really cosigned two versions** (`both_branches_cosigned`): builders take the branch with the higher entry, then the lower chain hash. A deposit on both is owed. One only on the other branch is owed nothing by the winner: in the vector its 6,000 sats, had the other branch won. Every member that cosigned both is convicted by the pair. |
| **A colluder proposes before the arm window closes, and the honest members sign a lottery of it alone** (found by review 2026-12-22 on merge9, cl 8b54afa) | **fixed (both; branch `sign-after-window`)** | DEP-03 §Signing: a voter signs "after the arm window closes". Only the builder's own drive waited for that; no voter checked. Three members, the operator equivocates, the accomplice arms at once, the two honest members have entered and not yet armed: at 1002, five blocks before the close at 1007, the accomplice proposes and both sign a lottery of one participant. deposits-rust signs only once its own fork is armed, so there an armed member signed a proposal that left out a member still in its window (the recorded `confiscation_proposal.json` was itself made four blocks early, by a builder from before the wait, and every voter of both signed it; its height is now 1018, once the window has closed). Now a voter refuses "not yet" until two blocks before the close as it counts it: from the entries it holds, and never before its own entry's window has passed. An entry's signer chooses its date, so a backdated one closed the window early; an entry the voter has not read only closes it later. Gate `sign-window` (fails 6 of 11 checks without the fix, 2 without the own-entry bound); Rust `a_member_signs_no_confiscation_before_the_arm_window_closes` (fails on merge9). Re-arm rounds were already safe in both: a voter rebuilds the round only from a window closed at its own tip, opened from the lottery output's block (`rearm-round-window`, `rearm_round_window`; vector `rearm_windows.json`, "while it is still open, no spend is due"). **The split, ruled (decision 50, option b, 2026-12-22):** cl let a member that entered and had not armed sign; deposits-rust refused it ("Not armed for this dispute"), so where a tier needs every member (tier 0 of three needs 3 of 4) nothing was confiscated before + 720, and the two signed different confiscations. Now any member that entered signs, armed or not, in both; the arm window is what protects one that will arm. Vector `confiscation_unarmed_voter.json` (deposits-rust's proposal; its unarmed member signs in both): gate `confiscation-vote`, Rust `a_member_that_entered_and_did_not_arm_signs` (fails with the old rule). **Left:** at a one-member tier the accomplice needs no voter; it is the "One silent member" row's race |
| Holding a finished update back until the arm window is over | **bounded (both; branch fork-point, 2026-12-16)** | Found while testing the rule above. The operator keeps a cosigned update from the honest members, one colluder enters on it after their window closes, and it alone may win. Nobody signs for it: not while they lack the update, nor, once it is out, for `dispute_arm_blocks` after they first saw it, which is when they enter again. A member whose entry names an update the relays lack publishes it. Releasing updates one by one does not stall for good: two waits in one dispute, on disk, so a restart neither ends nor renews one. Two is enough below the threshold: each withheld update needs a cosigner that holds the one before. It is a voter's policy, no verdict. deposits-rust `a_withheld_update_shuts_nobody_out`, `updates_released_one_by_one_stall_nobody`; cl `fork-point-test.lisp`. **Left:** at a one-member tier there is no second voter to refuse. That tier opens 720 blocks after expiry for a quorum of up to three members, 4,032 blocks after for a larger one. **The wait began too late (fixed 2026-12-17, both).** A voter noted what it had seen only when asked to sign. Since nobody proposes before the arm window has closed, the others waited for a member left behind through a second window, 12 blocks in all. Its own pass notes it now. Gate `fork-point`; Rust `the_time_to_enter_again_counts_from_when_it_is_seen` |
| An entry appended to its signer's own fork names a later sequence | **fixed (both; branch fork-point, 2026-12-16)** | Found by comparing the recorded disputes (regtest 4a5801778ac070e2, ref6): both implementations appended a second `DisputeEnter` to the fork they had, and its `previous_hash` is then the signer's own update. The first version of the new rule counted no such entry and fell back to the member's older one, of an earlier quorum, so a builder would have read a vault long spent; a judge still excused by the old reading. Such an entry now names its sequence on any supported chain its fork starts from, and wins only if no deposit moved since that start; otherwise its signer enters again. `fork_support.json` `appended_past_a_deposit`, `appended_beside_one_at_the_tip`, `appended_past_establishment`. Neither implementation appends one any more. |
| A credit short of its cosignatures when the fault happens | by the rule | The update is without effect (DEP-02), so the fork point is the one before it: `fork_support.json` `short_of_its_threshold`, 8,000 owed and the 5,000 not. The depositor was never promised it as a credit. What it does hold is the offer: with a member's cosignature on that, the payment is recorded as owed from an `UncreditedOnchainPayment` proof (DEP-06 Confiscation obligations). That last step is read, not run from this state. |
| An operator and a confiscation threshold that agree on a lower fork point | **open until a later ruleset (ruling 13)** | A judge still excuses the lowest sequence a counted entry names, so that confiscations made before the rule stay excused. A threshold can therefore sign one built there, and the deposits cosigned above it are lost; nothing convicts them for it. Honest voters refuse (`confiscation_proposal_before.json`, both). At a one-member tier (from 720 blocks after expiry with up to three members, else 4,032) that threshold is one member. v10's list: end this reading for ledgers under the new ruleset. |
| A node from before the rule judges a confiscation made under it | **upgrade together** | A judge that knows manifests by the arms they name (part 1) excuses it when every named arm's entry is at the fork point. It does not when it finds no manifest and a lower entry stands, nor when a named arm entered before an establishment update (`establishment_after_expiry`). A judge from before that reads every entry always, so one low entry is enough for it to challenge, refuse the answer and publish a proof against honest signers. No confiscation should be built under the rule while such a node judges. The other way is safe: upgraded judges excuse what old nodes build, and do not sign it. |
| A live dispute left undriven for a pass (cl) | fixed (2026-12-16) | `node-test.lisp` "entering never waits for a running drive": `drive-disputes :parallel t` went on to the re-arm pass, which takes each fork's lock for a moment, and a drive slot skips a fork whose lock is taken. The gate failed at random and was put down to a loaded machine. In the watch, where the two are separate steps, the same meeting cost a live fork a minute of its arm window (read). A slot now waits up to 2 s for the lock, then leaves the fork for the next pass: gate "a drive slot waits a moment for a fork's lock". |
| Gates that could not fail | fixed | `confiscation-vote-test.lisp` never called `(report)`, so it exited 0 whatever failed; the first `fork_support.json` check sat after the report and never ran. Both were then seen to fail. Each rule above was broken in a copy and its test seen to fail. |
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
| An accept that names no source | **closed (both; RULINGS.md 15)** | Any ledger could stand for its source, so the proof's "source ledger" was whichever one the accuser brought. Refused at the receiver's door, by its members, by the source and by its members; never evidence of an uncredited migration. The fold still takes one: 9 recorded accepts, none without the field. Proof 11 does not ask for it: there the accused is the winner, the debt is to depositors, and the vault moved in the same transaction shows whose migration it was. Gate `sweep-3`, `offer_evidence.json`, deposits-rust `an_accept_that_names_no_source_is_refused` |
| A source pays a migration and keeps its `QuorumBegin` to itself until the receiver's deadline has passed | **fixed (both; RULINGS.md 16)** | The receiver cannot credit what it cannot read, and the proof convicted it for that. A `MigrationCredit` at any sequence now answers the proof, and a member enters only one response window (the receiver's `service_response_blocks`) after it could first judge it; that height survives a restart. The accused, shown the proof, puts the source updates it carries on the relays and credits the migration, again at each block until it can. A `DisputeEnter` is judged on the chain it forked from, so nothing signed later undoes one; a co-member's dereliction runs from one window later (`migration_dereliction.json`). Gate `sweep-3`; deposits-rust `a_receiver_answers_a_migration_kept_from_it`, `a_late_credit_answers_the_proof` |
| A receiver credits nothing until it is shown a proof | **open by the ruling, bounded** | It costs the receiver nothing and gains it one more window: its deadline, then up to 72 blocks (its own terms) from the first proof its members could judge. Each migration allows it once. Meanwhile the depositor's balance is gone from the source's ledger and not yet on the receiver's. The sats are in an output at the receiver's vault script, which a confiscation sweeps and pays to it |
| A member enters on a migration proof at once, without waiting, or forks from below a credit | **sound** | Its entry is grounded by its own fork point, but it stands alone: a confiscation needs a majority of the voters, and members that wait, or see the credit, do not enter |
| A source operator signs two versions of its own migration, amounts moved between accepted deposits | **open, low** | By reading. Never above the accepted total, and only the source's own operator can do it. The first version in the order of the cut counts, so judges agree |
| One seated member names a stranger's payment in an offer it cosigned | **fixed (both, 2026-12-16)** | The member paid nothing: it cosigned an offer the operator never made, naming an address somebody else was paid at. The evidence must now carry the operator's signature over the offer (DEP-10). Run on whole nodes in both: cl gate `sweep-3`, deposits-rust `an_operator_is_not_convicted_of_a_payment_between_strangers` |
| The accused signs a `QuorumBegin` of its own beside its chain, and a key it seats enters on it | **fixed (both; DEP-03 "Which `QuorumBegin` governs")** | Both implementations took the operator's latest by signer and sequence. One message, cosigned by nobody and signed at any time, governed the dispute: the honest, confirmed confiscation no longer rebuilt, even with its arm manifest held, and the lapsed challenge convicted an honest signer. In cl proved on the whole judge (gate `reader-poison`). In deposits-rust proved on whole nodes with the message sent during the dispute: the members still built and confirmed the confiscation, then each judged it unauthorised (`a_quorum_begin_signed_during_the_dispute_stops_no_confiscation`). cl's builder was never misled, since it reads its own replica. Now only what the quorum in force cosigned is on the chain past a `QuorumBegin`, and the spend's witness settles between two whole chains. Shared vector `confiscation_strange_quorum.txt` (19 siblings); under the old reading seven fail in cl, and in deposits-rust six |
| A member's entry that does not chain to the update it names, or members who enter on an update nobody cosigned, drop an honest later `QuorumBegin` | **fixed (both; DEP-03 "Which `QuorumBegin` governs", rule 2)** | The rule that a `QuorumBegin` more members entered beside than on is not of the chain counted every entry whose links do not pass it. (1) An entry appended to its signer's own fork, or made by a node that was behind, names a sequence and not which update; it counted as beside the very `QuorumBegin` it named. Found on regtest ledger b19e890e by reading every recorded dispute on 2026-12-16, before any release: there a judge that held only ref6's updates, without the two entries made on that `QuorumBegin`, dropped it; a judge reading the relay did not, and its confiscation bb272714 is excused by deposits-rust with and without this rule. (2) The accused signs an update beside the later `QuorumBegin`, cosigned by nobody, and more members than had entered on it enter there: the same, by intent. Now an entry says where its signer stands only if its parent is the operator's update at exactly the sequence it names, and it stands beside only on an update the quorum in force cosigned. **Open, as before:** a threshold that really cosigned two branches; there the members' entries decide between them, and the v10 work covers it. Vector `entry_chains.txt` (17 cases, 7 wrong before, the same 7 in both). |
| A cl node that does not follow the disputed ledger can judge no ground that rests on another ledger | **fixed (cl)** | Its judging view (`dispute-view`) had no relay, so such a proof was "not judged yet" for good, the honest confiscation was never found rebuildable, and its lapsed challenge would convict the signers; deposits-rust read the ledger. A view now reads through its node's relays, for a seated member's entry, and for anyone's whose arm declares a pledge worth the floor and on our chain (arming is open to all; read for members only, twelve recorded honest confiscations with a non-member's arm stayed unexcused in cl, 935a73e4 and eleven others). A bare signature makes nobody read anything, and a coin named under many keys is read for as one, each key in turn, so naming an honest stranger's coin delays it and cannot shut it out. At most 16 ledgers in a first pass, those its nested disputes rest on among them. Past the limit, and whenever a read was cut short or failed, that ground is not judged yet. **Open until `wip-no-verdict`:** the spend's judge (`rebuilt-confiscation-p`) still turns a ground "not judged yet" into a plain no, so the watch can accuse on one when a challenge lapses, as before. Each pass past the limit may read twice as many as the last, after twice the wait (from 30 s), so a proof that can be judged is judged in the end, as in deposits-rust, which has neither: a limit on the verdict would have made the two read one proof differently. One entry so costs a judge some 32 ledgers a minute at most. **No number bounds the total:** a proof names one spent ledger, whose dispute has one counted entry a member, each with a proof of its own, and so on down; each is a ledger whose vault was really spent. The most any recorded regtest dispute rests on is 8. Found by judging every recorded spend (regtest): 2f1df2e0 (ledger 0045ffa8) and ce300fcd (00bc1bac) were unexcused by this fault alone, bb272714 (b19e890e) by it and the next. **bb272714 cost an honest member a vault: "A false conviction on regtest", below.** Nobody was accused over 2f1df2e0 or ce300fcd: the relay holds no proof or challenge of either. Gate: lottery-test, "what a judge reads for an entry's proof". |
| A `DisputeEnter` signed after a confiscation confirmed unmakes it, in cl | **fixed (cl; older than `sweep-3`)** | DEP-03 §When the set is final: an entry signed above the spend's block takes no part. deposits-rust dropped them before it judged a confirmed spend and cl's `rebuilds-p` did not (its reading by manifest did). 0225e213, in the lottery of regtest c5d4449f's confiscation c5143ec6 (block 62185), entered again at 62200, at the sequence of its first entry and on a proof, which puts it first: its arm went with the entry it stood on, and cl did not excuse the spend. Any member of a lottery could do that to the others on purpose, where no manifest was published. Nobody was accused over it: the relay holds no proof or challenge of it. Vector `confiscation_entered_after.txt`. |
| cl loses an entry made at or below the sequence it names | **fixed (cl)** | A member whose node was behind entered at 10 naming 12. `dispute-scope` and `dispute-view` kept only what is past the sequence named, so its entry went and its arm had no grounds; deposits-rust counts both, as DEP-03 has it (the counted entry is the signer's, whatever its sequence). The one confiscation of that ledger was built from exactly that arm: excused by Rust, never by cl, at any version tried. Vector `confiscation_appended_entry.txt`. |
| Anyone republishes the chain's updates with a cosigner's parity byte flipped, so that they count as uncosigned | **fixed (both) before it was released** | A fault in the first form of the rule above, found by testing it: the copy verifies and has the genuine update's chain hash, and took it off the chain. Cosigners are counted by x-only key. Same vector (`parity_copies`, which failed in both, in cl only with the copy read first; and `parity_copies_of_the_entries`) |
| The accused signs an update past the fork point that nobody cosigned, and one seated member enters on it | **fixed (both; same rule)** | Found while fixing the row above. The entry named a higher fork point, and in about two runs of three the honest confiscation no longer rebuilt. Same gate and vector (`member_on_an_update_past`, `stranger_on_an_update`) |
| A consent request carries the asker's own chain under another ledger's id | **fixed (cl)** | `operator_ledger_id` is the asker's word, and its `ledger_history` was installed, and saved, as our replica of that ledger; everything that reads "our replica if held" then trusted it. The history must now open that id. Gate `sweep-3`, "a consent request plants no replica". In deposits-rust by reading only: its consent handler imports a linked chain from the `LedgerOpen` |
| A stranger advertises an operator's ledger with its own delegate key, fees and reserves address | **fixed (deposits-rust)** | At every start the operator refreshed "its" ad from the newest one anyone had published and signed that, so wallets took the stranger's answers as the operator's. The same read set the operator's fee floors for new deposits. It now reads only ads its own key signed, and who answers and where the reserves are come from its ledger. Node test `an_operator_signs_no_strangers_ad_for_its_ledger`. An operator that takes over a ledger now starts from its own terms, not its predecessor's. cl builds its ad from its own state: sound |
| A stranger's update makes an honest ledger look broken to somebody running `recovery start`, `agree` or `prepare` | **fixed (deposits-rust)** | The commands signed a dispute at a sequence the stranger chose. A gap in one page of updates did the same, and `prepare` found every ledger broken at sequence 1. They now read the verified chain, and only a rule break or a second update of the operator's is a fault. Test `only_the_operators_own_fault_is_one`, over `verified_chain.json` |
| A stranger's arm names a member's coin, so that the member refuses to sign for it in a cooperative refund | **fixed (deposits-rust)** | The signer and `recovery refund` read pledged coins from every arm published, the last one winning. They now read the lottery's participants. Test `an_excluded_arm_takes_no_participants_coin`. cl has no such request |
| An outsider calls its depositors' money its own stake, and is seated in the new quorum | **fixed (both; DEP-06 "Whom it seats", 2026-12-17)** | What it has at stake was read from the newest `QuorumBegin` it signed on each ledger advertised as its, with no `LedgerOpen` and no chain. It could copy its real vault's `QuorumBegin` into ledgers that do not exist, reserves 0 and collateral all of it, and each id counted the whole vault again. The ledger's whole chain now proves it, read only where the lead shows something at stake, and a vault counts once at the least any ledger shows. Outsiders alone never reach the new vault's threshold, so this bought a seat, not the vault. cl `inspect/acquire-test.lisp`, deposits-rust `a_stake_is_what_the_ledgers_own_chain_declares` |
| One update at a huge sequence keeps an equivocation from ever being judged | **fixed (deposits-rust, 2026-12-17); cl never had it. The top number is refused in both (DEP-02)** | To see which updates belong to a ledger, deposits-rust's equivocation judge went through every number from 0 to the highest sequence in the history, and that history holds everyone's updates. A stranger's one signed update at 2^64 - 2 (or the accused's own) and the judge never answered. A node that gathers evidence of an equivocation hands it all the relays hold of the ledger (`fetch_equivocation_inline_evidence`; run on a whole node: no answer in 20 s on the old code), so an equivocating operator kept itself from being convicted, and the task that asked hung. It now walks the sequences it was given updates at. cl's `bound-hashes` walks the updates. Nothing refused an update at 2^64 - 1 either, where `sequence_number + 1` leaves the range in deposits-rust (four entry points of its judge were run with one in the history: none panicked or wrapped; the other sums are only read). Decoding now refuses it in both, for an update and for the five operations that name a sequence (a stranger's `DisputeEnter` with that `last_valid_sequence` overflowed `settled_by_custody_change` by reading, while a member decides whether to cosign), vector `sequence_bounds.json`. An arm's `seq` in a manifest is only compared, printed and published again, in both (read). deposits-rust `a_huge_sequence_holds_up_no_judge`, `an_equivocation_is_found_beside_a_huge_sequence` |
| One consent request takes a cl member's memory | **fixed (cl, 2026-12-17); deposits-rust never had it** | A consent request names the asker's tip, `ledger_sequence`. Where the asker has a dispute fork of the ledger, cl caught that fork up to the number it was given, and a relay read names every sequence in its range, a string each: one request naming 2^64 - 2 asked for 18,446,744,073,709,551,605 of them (the test stops it there; no node's memory was filled). A fork's catch-up now goes by windows of 200 while each adds something. Both implementations refuse a `ledger_sequence` no ledger can have, in `consent_request` and `acquisition_sign`, before anything is read: cl ignored what was no integer, deposits-rust what did not fit 64 bits, and it added 1 to the highest. The other requests that name a sequence or a range are bounded (read). cl `inspect/acquire-test.lisp`, deposits-rust `a_request_names_no_sequence_a_ledger_cannot_have` |
| A member dates a fork back, with a payment on it, and the winner stands convicted of not crediting it | **fixed (both, 2026-12-16; ruling 14, DEP-06 §Residue)** | Any member's fork that held an entry, a record and an arm after it counted as "on record before the acquire". Forks are not cosigned, so a member that took no part in the lottery could sign one afterwards under old heights; the winner had never seen it and the proof held. A winner now owes what is on its own chain and what is beneath an arm its lottery drew among, as the leaf its claim reveals names them: `previous_hash` must lead from the arm to the record and on to the entry. One key's several arms with one commitment count only for what is beneath each. Shared vector `unhonoured_obligation.txt` (`late-backdated-on-a-fork`, `late-beneath-an-uncounted-arm`, `late-on-a-gapped-fork`, `late-on-a-second-fork`, `late-on-both-forks`); on whole nodes cl `inspect/winner-residue-test.lisp`, deposits-rust `a_winner_owes_what_is_beneath_the_arms_its_lottery_counted`. **What remains, as ruled:** a participant can take its own record out of the count by signing a second fork, so a depositor only it recorded can lose to a winner it colludes with. A lottery of one shows only the winner's key, and a subset's leaf only those that revealed, so nobody else's record binds there. |
| A stranger enters the dispute on a proof nobody can judge | **fixed (both; DEP-03 "Only a member's entry counts")** | One signed message, by a key with no seat, at any time, dated as it likes: a `DisputeEnter` whose proof is about a ledger nobody holds. Its grounds are never judged, and one unjudged ground stopped the whole reading of the dispute. **Run on the old cl code, whole nodes:** the members still confiscated; a judge that never followed the ledger did not excuse the honest, confirmed confiscation; and a lapsed challenge of it convicted an honest signer. **Run on the old Rust code, whole nodes:** published before the confiscation, it stops it outright: three members in agreement built nothing in sixty passes (`grounds not judged yet`), so an operator keeps its vault from them with one message from a throwaway key. DEP-06 already said that only a member enters a dispute, and neither implementation asked it of an entry's grounds (both did of the fork point). Now an entry by a key the disputed vault's `QuorumBegin` does not seat gives neither shape nor accused, and an arm on one whose grounds cannot be judged is left out, under `strict-lottery-v8` and later; before it, the hole stays, so that no recorded confiscation changes. Who may arm is unchanged (the pledge rule, not ruled). Whose entry counts, judged directly in both and in any order: not a member staged after the `QuorumBegin`, one it left out, the deposed operator, the custodian, nor a parity copy of a seated member's, which displaces nobody. A lapsed challenge was judged directly; the watch that would publish it was not run. A spend that no rule builds is still not excused beside such an entry. Gate `unjudgeable-entry`; deposits-rust `a_strangers_entry_nobody_can_judge_convicts_no_signer`; vectors `confiscation_unjudgeable.txt`, `dispute_entrants.txt` |
| One message ends an accusation, or the wait of a proof (both) | **fixed (both)** (2026-12-17, branch `parked-in-fault`) | A proof's hash leaves out things it is judged by. An uncredited migration waits out its accused's window under that hash, and the refusal of any proof with it ended the wait: the accused sent the true proof again with a spoiled `source_chain`, and no member disputed. Proofs parked because the chain did not answer, or a replica was behind, were told apart by the same hash: a copy refused took the true one with it (six fields of an offer's evidence in Rust), and one that came first kept it out (`proof_sequence`). Nothing read such a proof again. Now only the proof held ends its wait, parked ones are told apart by every field, and the copies of one hash have one place of the 32 together, four at most, and displace nothing (DEP-06 §The migration, §Judging a proof). Tests, every field the hash leaves out, before and after the true one: `a_spoiled_copy_ends_no_accusation`, `a_spoiled_copy_ends_no_proofs_wait` (2 of 8 and 7 of 20 lost on the old Rust, 8 of 16 of the second in the old cl), `sweep-3-test`, `offer-evidence-test`. **Open:** four false copies sent before a true proof keep it out while it cannot be judged, and 32 other false ones can put it out: closed by reading the relays again (`signed-invoices`). Found by reading a merge |
| An armer that does not reveal takes the records beneath its arm out of what the winner owes | **accepted with ruling 14** (read; our own winners pay it all the same, tested in both) | The claim's leaf names the members that revealed (a subset's leaf) or nobody (a sole participant's), so no judge can ask for what stands beneath another arm. **Not touched by it:** a migration the confiscation swept, and a recorded payment to a single-key deposit large enough to be an output: the confiscation pays those from the vault for every arm in its cut, before anyone reveals. **What can be shed** is residue only: payments to deposits of any other descriptor, of whatever size, and those too small for an output. **Who gains:** the winner, whose new reserves need not credit it; the depositor loses the payment. **Which payment is beneath that arm alone:** one whose proof reached no revealing member before it armed, since each member records what it has verified: the depositor told one member only, or only in the last blocks, or the silent member found it and told nobody. **At most:** each up to its offer's `max_sats`, and together what the operator could promise (DEP-10), so up to the ledger's whole free reserves. **What it costs:** little. The silent arm gives up its chance in the lottery, and the claim by subset needs the recovery voters' attestation. Its armer share it can keep: a subset may claim from block 72, the share can be swept from block 144, and until then its owner takes it back by revealing on the chain. So two arms of one person can decide, once the others have revealed, to let one of them fall silent. A depositor is safe from it by sending the proof to every member: any one that reveals with it on record binds the winner. cl `inspect/winner-residue-test.lisp`, deposits-rust `the_winner_credits_what_only_a_silent_arm_has_on_record` |
| One unpaid migration is accused once for each update its accused signs (both) | **fixed (both, 2026-12-17)** | A waiting accusation was filed under its proof's hash, which covers `proof_update`, and any of the accused's later updates makes another proof of the same fault: each had a window and an entry of its own, without a bound. It is filed under the fault now (the receiver's ledger, the source's notice and its `QuorumBegin`), with the first window; entries an older build wrote are filed again when they are read, the earliest window kept. Where the proof held brings no source chain and the source cannot be read when the window closes, there is no verdict and it stays held (tested in both). DEP-06 §The migration; cl `inspect/sweep-3-test.lisp` |
| An accusation or a parked proof dropped unjudged (both) | **fixed (both)** (2026-12-17, branch `parked-in-fault`) | A member down for 144 blocks past an accusation's window, or whose chain did not answer then, dropped it on its next pass without judging it: it is held until it is judged. And a parked proof past its hour was dropped, unsaid, when another was parked, though it waited for a chain that did not answer. Tests: `an_accusation_is_held_until_it_is_judged`, `a_proof_waits_out_a_chain_fault`, `sweep-3-test`, `node-test`. Rust also cut the first 16 characters off an accusation's empty event id once it had armed on it, which ends the process or its task (read, not run) |
| A member alone at the one-signer tier confiscates in the wrong shape | **fixed (cl)** | The proposer took the confiscation's shape from its own `DisputeEnter`, not from the dispute. Voters refused it wherever a tier needs two signatures; at the one-signer tier (720 blocks past the expiry, for three members) nobody looked, and a member that had entered for the expiry spent alone in the respectful shape of a dispute another member had proved punitive. No attacker is needed. **Run on the old code:** no judge excused the spend, and the lapsed challenge convicted its honest signer. The proposer now reads the shape as its voters do. deposits-rust always did (`grounds.respectful()`). Beside an entry nobody can judge, cl now waits as deposits-rust does, until the row above is settled. The spend a member holds ready for that tier (2026-12-17) had the same fault in cl when the two came together: it takes the dispute's shape now, and the gate convicts it with the old call. Gate `proposer-shape` |
| A participant does the same after the confiscation, dated before it | **conviction fixed (both); the stall open (options with the user, decision 21)** | The same proof, signed by a seated member that armed and lost. Run in cl on the old code and beside the fix above: a fresh judge does not excuse the honest confiscation, and the lapsed challenge convicts an honest signer. It needs no help from the operator, so it is cheaper than the row below on a late entry with a proof, which said an entry without a verifying proof changes nothing. By reading, one such entry before the confiscation stops a builder for ever |
| A relay withholds a spent ledger, so that a true proof of its theft is "invalid" | **fixed (both, 2026-12-16)** | A `DisputeEnter` whose ground is an `UnauthorizedVaultSpend`, judged by a member whose replica or relay lacks the spent ledger, or holds it short of the `QuorumBegin` the proof names. Both called the proof invalid (cl always; deposits-rust when it held nothing of the ledger and the spend is anchored, or when it held it short), and kept that answer. A proof received on its own was parked and judged again in both; a ground was not. **Who gains: the thief.** The honest entry loses its grounds, its arm is left out, and a dispute that was punitive reads as respectful, which returns the accused its collateral; and members whose relays differ refuse each other's confiscations. One relay withholding one ledger was enough. DEP-06 §Judging a proof already said "MUST NOT treat the proof as invalid". Every other ground whose history needs are not met is no verdict too, as for a received proof (a member seconds behind lost an honest entry's grounds for good). Vector `spent_ledger_held.txt`, judged through each node's own handler: fails on both old codes |
| A judge that lacks an entry's evidence convicts the honest signers of a confiscation | **fixed (both, 2026-12-16)** | DEP-03 gives such a judge no verdict; both implementations took "cannot be judged" for "does not rebuild", so the lapsed challenge was proven. Now the challenge stays owed and is judged again. **What a cheat can hide by withholding evidence:** nothing the rules would not build. The judge supposes each unjudged ground good and bad; a spend that is the confiscation under neither is proven as before (tested: the same spend with one satoshi moved). Left: signers who know an entry is proven and build the respectful shape anyway stay without a verdict until its evidence is found, and nothing else: the judge tries each outcome that differs (the shape, and which members stand accused: at most 256 for a quorum of 7), however many entries there are. A first form stopped at 8 entries: one member has one counted entry, or two beside a manifest, so nine of one member's hid nothing, but four colluding members of seven, enough to sign a theft in the first tier, could have hidden it for good (never merged; vector `unjudged_outcomes.txt`). Gate `unjudgeable-entry`; deposits-rust `a_ground_the_judge_cannot_judge_is_no_verdict` |
| The watch accuses honest signers of a spend the judge could not judge | **fixed, shown on whole nodes (both, 2026-12-16)** | A node that follows the ledger and keeps the vault watch, an honest confiscation, and beside it one member's entry the node cannot judge. The old cl watch challenged, the challenge lapsed, and it published a proof against each of the three honest signers. Now it challenges, publishes nothing at the lapse, keeps the challenge owed, and in cl finds the confiscation on the next pass once it can judge the entry; a spend no reading builds still has all its signers accused. Same test in both: gate `unjudgeable-entry`; deposits-rust `the_vault_watch_accuses_nobody_of_a_spend_it_cannot_judge`, where the old Rust code accuses the three honest signers too |
| A stranger's arm the judge cannot judge | **fixed (both, 2026-12-16)** | Until only members' arms count, a stranger's arm is drawn among when its ground holds. A judge that could not judge the ground dropped the arm and convicted the honest signers. The first form of no verdict tried members' entries only, so it did not cover this. Now every such ground is taken as good when no reading fits. Judged with and without a manifest in cl; fails with the change switched off, and on the old Rust code, whose judge counts three armers where the signers drew among four |
| A chain that does not answer drops an honest armer | **fixed (both, 2026-12-16)** | **cl:** `bitcoin-cli-pledge-fn` read a failed call as "no such output", and a block it could not get (pruned, or a call that failed) as a block without the spend. The armer was left out, and once the snapshot was six deep that verdict was kept until a restart. One failed call was enough for a judge to call an honest confiscation none, and for a builder or voter to leave an honest member out of the lottery (shown, the row on failed calls) and refuse the others' proposal. **Rust:** the chain's error was passed up and then counted as "not its confiscation". Now the chain not answering is its own condition: a judge has no verdict, a builder and a voter try again, and nothing is remembered. A judge with no updates at all, or whose judging task failed, has none either (Rust; by reading). Gate `unjudgeable-entry`, with a bitcoind that fails call by call (five of its seven checks fail on the old code); deposits-rust `a_pledge_the_chain_does_not_answer_for_is_no_verdict` (the old Rust judge answers "no confiscation" there) |
| A failed call to bitcoind hides a theft, or leaves an honest member out | **fixed, shown on whole nodes (both, 2026-12-16)** | The same fault wherever the chain is asked. **Lottery:** three members, their chains failing some calls at random. The old cl code at one call in ten left an honest member out of the lottery (2 drawn among, not 3); now all three are in at one in ten, one in eight and one in five. Rust never left one out, since it passes the chain's error up, but a proposer whose reading failed sent its proposal all the same, with an empty arm manifest, and every voter refused it, two minutes lost each time; it now waits and proposes when it has read them. A voter whose reading failed was asked again only with the next proposal, two minutes later, and a vote rests on some forty readings, so at one failed call in twenty a Rust confiscation could take hours. A call that fails within two seconds is now asked again up to three times, 50 to 500 ms apart, in both (a broadcast is not). Same test, at one in twenty and one in five. **Watch:** cl moved its scan past a block it had not read, and a theft in it was never seen; Rust stopped for good at such a block, and every theft after it went unseen. Both now wait at it, still report what they find above it, pass it only once it is 288 deep (what a pruned node keeps) and then say so, and wait at any depth for a chain that does not give its tip either. **Proofs:** "no such block" and "no answer" were one answer in Rust, so one failed call refused a true `QuorumExpired` or lapse for good, and dropped an owed theft as reorganised out. Rust read an unanswered height as 0 in two places: its dispute entry was then anchored at no block, which gives it no grounds, and its own pledge seemed unconfirmed. Gate `chain-unread`; deposits-rust `members_whose_chains_drop_calls_leave_nobody_out`, `a_block_not_read_hides_no_spend` |
| A bitcoind that is syncing, or stuck, is believed | **fixed (both; DEP-06 "A chain view that is not today's", 2026-12-16)** | It answers every question without an error, from a chain long past, and neither implementation looked: payments and pledges made since do not exist there. Now a node asks `getblockchaininfo`, and holds back from judging, entering, arming, confiscating and signing a confiscation while bitcoind lacks blocks it has headers of, is in its first sync, has been silent for 2 minutes, or has a newest block over 3 hours old (or 2 hours ahead) by the host's clock, which the log line says may be the thing that is wrong. While it lacks blocks or is silent it refuses to cosign too. In the other cases not: an old tip can be a slow hour for everyone, bitcoind calls itself in first sync after a restart on a day-old chain, and the height rule (DEP-02) already refuses a draft that is not near our tip. On regtest the age and the first sync say nothing; tested with a tip three days old. It tells the operator at once and every ten minutes. Same cases tested in both, and a whole node that waits and then goes on: gate `chain-unread`, deposits-rust `a_node_whose_chain_is_syncing_holds_back`. **Open:** a bitcoind fed a false chain by its peers is not noticed unless that chain is also old; and Rust nodes on an Esplora or Electrum backend are told only of silence, as those report no headers |
| What has no verdict is never looked at again, and nobody is told | **fixed (both, 2026-12-16)** | Each thing that waits is asked again: an owed vault spend and the block the scan waits at on each pass of the watch, a parked fraud proof every minute, a confiscation on each pass of the drive, a Rust proposal after two minutes. Each is logged when it begins to wait, when its reason changes, and every hour, and is listed with its age and reason by cl `(:waiting)` and Rust's health status. **What still ends unjudged:** a parked proof is dropped, and the drop logged, after its time to live, unless our own chain is what it waits for. Challenges of our own spends are answered and disputes yielded on other paths than the watch's scan; Rust ran the answers after the scan, behind a bitcoind that hangs, and now runs them first (by reading) |
| New entries put off a verdict for good | **fixed before it landed (both, 2026-12-16)** | In the first form of "no verdict" the outcomes of unjudged grounds were tried on the evidence of the moment, on a thread of their own. One more entry, from anybody and dated as it likes, made that other evidence, and the trying began again: one message a minute hid a theft for good. Now each asker (the watch, the watch at the lapse, a proof received) is answered on what was published when it first asked; what came since can still excuse the spend. Test in both, gate `unjudgeable-entry` (its three thefts stay without a verdict on the first form) and deposits-rust `new_entries_do_not_put_off_a_verdict`, which fails with the change switched off. **What it costs at most:** 256 readings, each of up to 2^8 subsets of at most eight arms. In release with seven members: 2 s with no stranger's arm, 7 s with one, 34 s with four, which is the peak. Past eight strangers' arms nothing is tried without a manifest, as no rebuild has more than eight arms there; without that stop it was 6 s for ten, 19 s for fifty and 72 s for two hundred, so it grows with their number and does not double. With a manifest the arms are those it names. **A restart** forgets when the judge was first asked and what it had tried, so the work begins again once for each restart, on what is published then, and not for each message. **Junk published before the theft** is tried like any other: a spend no reading builds is proven, with nine unjudgeable entries already there. But a majority that confiscates in the shape or with the accused of an unjudgeable entry of its own is left without a verdict until that entry's evidence is found, so for good if there is none: that needs the signatures of a whole tier, and is decision 21, open |
| An accusation stands in our own cut after its answer came | **fixed in cl (2026-12-16); open in both for the dispute itself** | An answer rebuts a lapsed challenge however late. cl kept the verdict on a DisputeEnter's proof for good, so an entry entered on a lapse stayed grounded there after the answer had come, while deposits-rust judges it each time: the two would have built different confiscations. Now a verdict on a lapsed proof stands for 60 s. Gate `unjudgeable-entry`. A watch that had proven the lapse marks the spend answered and proves no more. A node that entered a dispute on such a proof has no way out of it: a yield must name a lost lottery, a re-established quorum, an exclusion or its own later entry (DEP-06), and "my ground was answered" is none of them. Its entry confiscates nothing, being ungrounded, but while its fork stands it refuses to cosign for an honest operator. That is what DEP-05 asks: "there is no retraction" (ruled 2026-11-10), written before a ground could be answered late. **Open, decision 28:** a fifth yield reason that names the answer; or, until then, cosigning while the ground stands answered, built and tested in both on branch `proposed-answered-ground` |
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
| The gates tested other libraries than the ones we pin | **fixed (2026-12-17)** | With `deps/` empty, ASDF took the eight pinned libraries from another checkout without a word, up to 82 commits past their pins: so it was in 46 worktrees, and most cl results of that week are evidence for those libraries only. `inspect/pinned-libs.sh`, run first by `run-all.sh` and `mutate.sh`, refuses a tree whose submodules are empty, at another commit or edited, and one where any system loads from a checkout outside it (Quicklisp and SBCL's own aside) |
| An operator pays one withdrawal again at each pass | **fixed (deposits-rust, 2026-12-17)**; cl pays no withdrawals (DEP-20 makes them optional) | The payment was broadcast first, then the quorum asked to cosign its `OnchainFulfill`, and only then was it marked paid. The periodic task is cut off after 10 s, so one slow or absent cosigner was enough: three passes made three payments (`withdraw_once_tests.rs`, run on the old code). The signed transaction is now synced to disk before it is broadcast and is the only one ever broadcast; the daemon and the `withdraw` command share that file under a lock; one an older build left `Locked` is not paid until the operator says it was not (`withdraw complete --never-paid`). No recorded node, signet or regtest, has a withdrawals file. The cut-off passes also left one `OnchainFulfill` each in the ledger's queue, all recorded when the quorum came back: the queue drops those now |
| A withdrawal is recorded as fulfilled before it confirms | **open: with decision 32** (read) | DEP-10 §Withdrawal step 3 says on confirmation; deposits-rust records `OnchainFulfill` right after the broadcast, so the depositor may have neither the deposit nor the coins while fees are high (it pays 2 sat/vB and never bumps; it does broadcast it again now). And nothing ever records an `OnchainFail`: a withdrawal cancelled by its operator leaves the deposit's funds locked for good |
| A withdrawal's miner fee is debited at a thousandth | **open: the user's decision 32** (read in both) | `OnchainLock.amount` is in millisats, `fee_sats` in sats, and both ledgers lock and debit their plain sum: a fee of 500 sats takes 500 millisats from the deposit, and the operator bears the rest. A change of balances, so it needs a ruleset |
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
| **Large events hide an honest signer's challenge answer, and it is accused of theft** | **fixed, both; DEP-06 "A read cut short found nothing out"; gate `confiscation-vote`, deposits-rust `whole_read_tests`** | 32 answers of a stranger's, or the thief's own flood, outlast the time a read has. deposits-rust asked for everyone's answers in one request and took what came in 10 s for all there is. Here the strangers' were read first and a cut read of a member's was passed over: the watch pass then accused; a judge of someone else's proof reached no verdict, so a stranger could hold off every one. Now each party's are read by themselves and to the end, or there is no verdict; a party's own flood is its own loss |
| **32 answers by anybody leave a judge without a replica with no verdict on a theft, for good** | **fixed, both; found 2026-12-17 on regtest's recorded spend 3f0e3cf8 (its ground rests on b19e890e, 412 answers); vector `answer_parties.json`, gate `confiscation-vote`** | Our own fix of the row above made it: whom a judge asks for by name was read from its replica of the spent ledger only. A judge with none (a member of the thief's other ledgers, or one that judges a proof another entry rests on) knew nobody, and then more answers than the 32 it reads of everyone are "cannot tell". The thief, or anyone, can publish 32. Who sat on the ledger is read from the chain the relays give as well. deposits-rust had the same read in its proof path; it mostly fetches the spent ledger first, so its recorded run did not show it (read, not run) |
| An update of ours hidden the same way, and we sign another at its sequence | **fixed, both (gate, tests)** | Before a yield both nodes ask the relays what we signed there, and took a cut read for "nothing there"; so did deposits-rust's ten recovery commands that sign, which ask the first configured relay alone |
| **An honest signer's own answers bury the one that matters** | **fixed, both; DEP-06 "A read cut short found nothing out"; gate `confiscation-vote`, deposits-rust `whole_read_tests`** | A judge read the newest 64 answers of each signer, about whatever spend. A stranger challenges it over 70 old spends (deposits-rust answers each once), or over one 65 times (here every repeat was answered): an event each. An answer now carries its spend in a tag `x`, a judge reads those to its spend apart, and a repeat with nothing new to say is answered once an hour here |
| A stranger publishes a signer's own old updates as "answers" | **fixed, both (gate, test)** | What was kept was counted by who signed the updates, so these pushed the signer's real answer out of the bound. Counted by who published them now. On the old cl code the order a judge read in saved it, but not one that heard them live. Vector `challenge_answer_tags.json`: a tag missing, wrong, and on an answer in parts |
| A signer is flooded with challenges and never hears the one it must answer | **fixed, deposits-rust (test)** | One read of 10 s; now read to the end, from the last read on, at most 4096 open ones kept. cl hears challenges live; those published while it was away: `manifest-kept` reads them after a restart |
| A co-member is accused of sitting out a dispute it entered | **fixed, both (gate `nodes`, test)** | deposits-rust took a cut read for "did not act"; cl went by what it had heard itself and never asked. Both ask the relays for the accused's DisputeEnter and DisputeArmed by its operator key, under which a node now publishes its own (DEP-19; deposits-rust used its messaging key), and accuse nobody while that does not finish; what the accused heaps on top hides only its own. **So does whoever judges the report:** a judge that had not heard the entry convicted too; now it asks, and has no verdict until it knows. A flood by the accused, or by anyone else, holds off no verdict (gates: both). deposits-rust publishes every update of its own under its operator key now, and once, at its first start, every entry and arm it signed before and the newest `QuorumBegin` of each ledger it operates (DEP-04). **Left:** until a deposits-rust node has started on that build, a flood can hide its entry: upgrade every node |
| `deposits-signer` signs whatever the daemon hands it | **open, found 2026-12-17 (read, not attacked); older than the release, for the one after** | The operator's key never leaves the signer (DEP-04), but the signer is sent a bare 32-byte digest and the daemon's word for what it is. See §The remote signer, below |
| A colluder's many arm manifests push an honest signer's updates out of its bound | **fixed (cl; gate `confiscation-vote`)** | A set that also names arms the cut drops rebuilds the same spend, so a disputant with a few such arms can make any number; cl answered each challenge with every one it held, under its own key, 64 of which hid its updates from a judge. It publishes one. deposits-rust builds its own set and publishes that. **Many challenges of one spend,** each with another anchor: cl answers by spend and content, once an hour; deposits-rust once. When a hostile disputant adds an update between challenges, each answer holds all the earlier ones held, so the newest is enough (100 in the gate) |
| A lapsed quorum is disputed on a read cut short | **fixed, both (gate `nodes`, test)**; the sequence these trust is reworked on `sweep-5` | A stranger's large updates hid the operator's next one, so it was "not behind". deposits-rust reads what is at the next sequence to the end, however many passes it takes, and past 2,000 events or 32 MB judges on those |
| A relay withholding challenge answers or DEP-14 revocations | idea | Data-availability limit; check that the windows absorb outages |
| Relay spam / DoS (flood of valid-looking events) | idea | |
| Eclipsing one node's bitcoind (feed it a stale or forked chain) | idea | |
| Differential fuzzing of encodings between cl and Rust (TLVs, descriptors, commitments) | idea | Every cross-impl divergence so far was found by hand or by a soak |

## Trust-model attacks (DEP-21 and beyond)

| Attack | Status | Notes |
|---|---|---|
| TEE class break: a platform's attested seats signing theft | have (sim) | `analysis/zeroday_sim.py`, `attest_sim.py` |
| Stolen verifier or trust-root key | idea | DEP-14 revocations, DEP-21 endorsements |
| A watch pass skips the drive of a dispute it queued | fixed (cl, branch `drive-race`; cause proved, not an attack) | `drive-disputes :parallel` queues a fork for a drive slot and then runs `drive-rearms` on its own thread, which takes the same drive lock; a slot that came just then found it held and dropped the fork until the next pass, a minute later (3 of 23 runs of the gate "entering never waits for a running drive" on a busy machine; branch `no-ledger-no-verdict` saw it 8 times in about 100, the lock held by the pass in `drive-rearms` each time it was traced, and 0 in 120 with `:rearms nil`). Now a slot waits up to `*drive-lock-wait*` (2 s; the commit of branch `fork-point`, carried unchanged), and one that still finds the lock taken leaves the fork marked: whoever re-armed it queues it again when it lets go, so no length of re-arm costs a pass. Gate "a drive slot waits a moment for a fork's lock, and leaves a fork whose lock stays taken": on the old code it fails every time (3 of 3 runs), and the old flaky gate passes 120 of 120. A drive that finds another DRIVE at work on the fork still leaves it, as before: that one is doing the work |
| Identity fork after an enclave handoff | idea | DEP-21 §8 |
| Endorsing one codebase under two source names to dodge `max_per_source` | idea | DEP-21 open question 6 |

## The remote signer: what it protects, and what it could (note, 2026-12-17; read, not attacked)

**What a hijacked daemon can do today.** `deposits-signer` keeps the seed. It answers whoever completes the
handshake on its socket, and a hijacked daemon does.

- Any BIP-340 signature under the operator's key. `SignOp::Bip340` carries a 32-byte digest; the role and the
  purpose beside it are the daemon's word. So: any Nostr event, any cosignature, any offer or delegation, a
  rung of a confiscation, and a second update at a sequence already signed, which costs the operator its
  collateral. The one rule the signer has, no sequence at or below the last, is asked only of a request
  that calls itself an update or a cosignature. One that says `NoLedger` passes.
- Any ECDSA signature: `SignOp::Ecdsa` takes any sighash for a wallet key, so the wallet can be emptied.
- Read what is sent to the operator's key (`Ecdh`, `Nip04SharedKey`), take the delegate key
  (`IssueNostrSecret`), and learn a dispute's lottery preimage before its reveal (`DeriveLotteryPreimage`).

It can't take the key. Once the daemon is clean again nobody else can sign, but everything signed meanwhile stands.

**What the signer would have to be sent.** The thing itself, from which it makes the digest:

| Asked for | Sent |
|---|---|
| an update of its own | the update without its signature; the signer makes `operator_digest` |
| a cosignature | the operator's signed update and the member's own ledger hash |
| a Nostr event | kind, tags, content, time; it makes the id, and refuses a kind it doesn't know |
| an offer, a delegation, an invoice attestation, consent | the structure, under its own tag |
| a vault or wallet input | the transaction, the input's number, every prevout, the leaf |

No request with a bare digest is left, or the rest is worth nothing. This changes the signer's wire format, so
the daemon and the signer have to be upgraded together.

**What it could then enforce by itself,** from a small file of its own:

1. **Never a second update at one sequence of one chain.** It keeps, for each chain it signs on, the last
   sequence and digest: the same digest again is signed, another one is not. This is the rule that makes a
   separate signer worth having: equivocation is the fault that costs everything and that nobody else can commit
   for the operator. Two things to settle first. A member's dispute fork is a chain of its own, and one
   member may rightly hold several forks of one ledger with updates at the same sequences, so the rule goes by the chain
   (the update before, by hash), and what two forks of one member may share has to be written down from DEP-06. And the file must survive a restore: from an old copy
   the signer would sign a sequence again, so it has to refuse until it has caught up.
2. The same of cosignatures: one update cosigned at each sequence of another's ledger.
3. Never an update that enters a dispute on a ledger it operates (DEP-06 §Enter).
4. Only the kinds of event it knows, and a Kind 9100 only around an update it would sign or has signed.
5. Wallet spends: a limit for each day, and a change output checked to be its own.

It still couldn't judge what needs the chain or other ledgers: whether an update's balances are right, whether a
confiscation is the one the rules rebuild, whether a payment came in. For those a hijacked daemon can still have
it sign one wrong thing at each sequence, though never two.

## What a winner owes: the confiscation's whole arm set (proposal for v10; nothing built)

**Today (ruling 14).** A winner must credit the records beneath the arms its claim names. An arm that did not
reveal is not named, so what it alone has on record binds nobody. One person with two arms can decide that
after seeing who else revealed.

**Proposed.** The winner owes the records beneath every arm in the set the confiscation was built from. On its
own that is no better; it needs a second part, a commitment to the set.

**Can an armer load a made-up debt onto an honest winner?** Two cases (read, not tested).

| Record | Today | Whole set, no commitment | Whole set, committed |
|--|--|--|--|
| Signed before the confiscation, beneath an arm in it | The winner verifies it, as every record: the operator's signed offer, a member's cosignature, a payment on the chain. An operator and one member can make a true one at no cost, since the operator pays its own address. To bind the winner they reveal that arm, or broadcast the proof so that others record it: both are free | the same; silence no longer avoids it | the same |
| On a second fork, signed after the confiscation with the first arm's commitment and an old height | Counts for nothing: a record must be beneath every arm the key signed with that commitment | **Yes.** A punitive confiscation's bytes do not change with the residue, so a set naming the second arm rebuilds it too and is as valid. Counting either fork convicts an honest winner of a debt it never saw, which ruling 14 closed. Counting only what both have lets the silent armer sign an empty second fork and shed the debt after all | No. The digest of the first arm is fixed, and by its hash links everything beneath it |

**The commitment.** The confiscation carries an `OP_RETURN` with the fork point's anchor (DEP-03 §On-Chain
State Anchor). From v10 that would hold a tagged hash of the anchor and the set, each arm as (armer key,
sequence, operator digest), in the set's order. It adds no bytes to the transaction. Every signer already
receives the set before it signs. Only one set then rebuilds a confiscation. A re-arm spend would need the same
for its round's set. Anything that finds the fork point by reading the anchor has to learn the new form.

**When the set is not available.** The judge has no verdict, for or against the winner, and keeps the
accusation. The proof would carry the set and the updates from the named arm back to its entry, so one honest
holder is enough; a hash on the chain makes them checkable whoever sends them. If every signer keeps the set
back, nobody is convicted and the depositor is no better off than today. An honest participant must not be
surprised later by a set it never had: it should not claim a lottery until it holds the set and each arm's
updates back to the entry. It loses its place by waiting, which a threshold of signers could use against it.

**Recommended:** both parts together in v10, or neither. Until then the SHOULD in DEP-06 §Residue, and a
depositor's proof that reaches every member.

## Updates a relay refused or lost (2026-12-17)

Signet's relay lacked seq 794553 and 794558 of ledger D (217f620a), and five of its 264 ledgers had such
gaps. Whoever read D without a replica stopped at 794552, with no word of why. Read in signet's logs: from
05:52:25 UTC on 2026-12-12 the soak's network chaos had the relay refuse 17% of ref3's events for 809 s;
ref3 committed 794553 at 05:55:12 and logged it as published. The relay's refusal was not looked at.

| What goes wrong | Now | How it is held |
|---|---|---|
| A relay refuses an update, or the connection goes before it is through: it was counted as published and never sent again (both) | **fixed (both)**. Kept until each relay confirms it and sent again, the same event, after 5 s, 10 s ... 1 h; at most 2,000 and 16 MB for a relay | `outbox` gate, `outbox.rs`; a relay that loses a sixth of the events and refuses a sixth: 120 updates, 40 to 45 not taken, all there 5 s after it stops, each once. cl also over a websocket against `devnet/relay.py` with a drop rule (by hand, not in the gate) |
| What was lost before that, or while the node was down | **fixed (both)**. The operator asks each relay by sequence, 100 at a time, at the start and every 5 minutes, remembers on disk how far it is whole, and sends what is missing to that relay alone | `relay-gaps` gate, `heal.rs` `gap_tests`: the two of D go out once, nothing else does, and what was found whole is not read again |
| Rust's hourly heal read back the newest 500 pages. Of D, 249,000 updates: it took the 545,000 older ones for missing and published the oldest 500 of them again every hour, for good. It never came to the two that were missing | **removed** | `only_what_is_missing_goes_out_and_once`. What it published is still on signet's relay |
| A read that was cut short taken for "the relay has nothing": a slow relay has the node publish everything again | **closed (both)**. Nothing is sent that was not missing from two finished reads. cl: a subscription the relay CLOSED is not a finished one. Rust: the library can end a read early without saying so, when its queue overflows | a read cut at each of 12 places: no copy goes out |
| A stranger, or the old heal's copies, fill a relay's answer, and what is behind them seems missing | **closed (both)**, at the cost of one copy for an update somebody else published under a heap of events: asked by sequence alone and by our own key, then published once | `a_full_answer_is_not_the_whole` |
| A relay that says yes and keeps nothing, or refuses for good | **bounded (both)**: 100 updates a pass, 500 unsettled at a time, each again after 10 minutes, doubling to 6 hours | 3 days against such a relay |
| A relay that lets go of old events, or was wiped | **kept as it was (Rust), new (cl)**: the first 100 sequences are asked for every hour; one missing there has all of the ledger checked. A loss in the middle of a part already found whole, with the beginning still there, is **not** found | `a_relay_that_lets_go_of_the_oldest_gets_them_back` |

Measured (Rust) on D's 795,268 recorded updates, against a local test relay: 499 s of reading in nine passes of at
most 60 s, so about 40 minutes at one pass in 5; two events sent, 794553 and 794558; the pass after that took 37 ms
and sent nothing. cl's was not measured on a ledger of that length.

Open:

- A member's dispute fork has no gap search. Its entry and arms are kept until confirmed, across a restart too
  ("What is sent once", below); what else it signs there is kept while the node runs.
- The gap search is the operator's. One that is gone, or wants its ledger unread, leaves the gap; a member that is
  asked to cosign past it asks for it, a wallet can only say so.
- `deposits-node archive`'s backfill still compares with a whole read of the relay and takes a cut one for an answer
  (read, not tried). It runs by hand only.

## A build with a call to nothing in it (2026-12-17)

| What goes wrong | Now | How it is held |
|---|---|---|
| A name our pinned library does not have is only a warning to the compiler, and every start, every gate and the deploy scripts silenced warnings. cl's `merge9` had two such names in `bus-each` from batch 1 on: the build loaded, and reading what was missed while away and sending kept arm manifests again would have failed on every real relay | **fixed**. One way to build, `bin/load.lisp`, for nodes, wallet, deploy scripts and gates. A build of ours with a call to nothing, an unbound variable or a wrong keyword is not started; its compiled files are deleted, and files that were compiled with warnings silenced are not used | gate `compile` (compiled from nothing, the pins only, every warning of our own files, under the gates' SBCL 2.6.8 and the nodes' 2.2.9); it fails on c57c366 |
| A special variable bound above its `defvar` is a lexical one: `*entering-again*`, since 2255b3e (batch 2). A member whose second entry was appended to its own fork (every build before 2026-12-16) never entered again, and stayed out of the draw | **fixed**; found by the same gate. **Left open:** a member that had armed before it appended is helped by chance or not at all. Its new entry must be at a higher sequence to replace the appended one; at the same one the lower hash counts. Only disputes entered before 2026-12-16 can hold such an entry | `fork-point`: without it 2 of 3 may win, not 3 |
| With two relays, one of them gone, every `bus-fetch` of cl failed instead of reading the other; a subscription made meanwhile reached only the relays before it | **fixed**. A read is of the relays that are there, as in `bus-each`; one that goes during it, or none, makes it a cut one | gate `nostr-bus`, over sockets to two `devnet/relay.py` |
| `bus-unsubscribe` did nothing on a real relay (only `stop-node` calls it) | **fixed** | the same gate |

No gate had run any of `src/nostr-bus.lisp` against a relay: publish, subscribe, fetch with a relay connected,
`bus-each`, `bus-ready-p` and `wait-for-bus`. The soak had, with one relay.

Both open ends of this section (an answer on a relay that is gone; a relay not there at the start) are closed below.

## What is sent once (2026-12-17)

| What goes wrong | Now | How it is held |
|---|---|---|
| **One lost event convicted an honest member.** The relay refuses a member's `DisputeEnter` once; it counted as published; every judge that had not heard it took the member for derelict, and its own vault could be confiscated | **fixed (both)**. Entries, arms, proofs, reveals, rotation rungs, challenges, answers and manifests are kept until each relay confirms them, on disk, also for a relay that is not there | shown convicting in both (Rust: merge9; cl: the same send as merge9's, in the gate), and not with the fix: `lasting-events` gate, `an_entry_the_relay_refused_once_convicts_nobody`; a relay that refuses 20 and loses 20 of 120 of every kind |
| An answer waits behind a backlog of updates | **fixed (both)**: what has a deadline first, then other events sent once, then updates; the same order backwards for what falls out when too much waits | 2,000 updates waiting, all due |
| An answer lost once, where the public record alone does not excuse the signer | **fixed (both)**. It took a second loss to convict: the judge has to lack the `QuorumBegin`, an arm or the manifest as well | `a_signer_whose_first_answer_is_refused_is_not_convicted`; cl's side is the same send, and not run over a whole confiscation |
| A challenge lost once: nobody who could answer heard it, and it lapsed all the same | **fixed (both)**: sent until confirmed, and its window counts from a relay's confirmation | gate `lasting-events`; Rust by reading and the watch's own test |
| A verdict on somebody's silence while a relay that may hold its answer is gone | **fixed (both)**: it waits, at most half of our own `dispute_response_blocks` for each verdict, and says for which relay. One gone for longer is named once a day, and nothing waits for it | vector `relays_gone.json`; over sockets in both |
| cl: a relay that was not there when the node started was never tried again (Rust's library does) | **fixed**: every minute | both, with the relay coming up last |

Open:

- **A challenger that never publishes its challenge.** Nothing in a lapsed proof shows that anybody could hear the
  challenge. The accused hears the proof itself, and neither implementation answers that. Read, not tried.
- A relay that is connected and never finishes a read, or drops the connection at each question, holds off every
  verdict on silence for good, as before: the wait above is only for one that is gone.
- A confiscation grounded on such a verdict waits with it.
- A command line tool still waits for one relay's word and keeps nothing.

Open: an answer that only a relay now gone has is not seen, and a judge does not wait for that relay (as before, in
`bus-each`). A relay that could not be reached when a node started is not tried again until the next start.

## One witness, judged differently by the two programs (2026-12-17)

A ledger's witness is a list of byte strings; the two programs bound them to a descriptor's obligations each in its
own way. cl put every 64-byte item under every key and then found the last one under each of them, so no
descriptor that needs two signatures could be satisfied. One honest spend from an `and(pk(A),pk(B))` deposit, on a
ledger run by deposits-rust, made every cl member dispute it, and a lost dispute takes the honest
operator's collateral. Any depositor can open such a deposit. A release condition was looked for as text in
cl (`sha256(` or `pointlock(` anywhere), so `pk(bob)` could never release a transfer, and
`and(pk(bob),sha256(H))` was released without Bob.

**Fixed.** DEP-16 §The stack says which item goes to which obligation, both programs do it, and
`witness_binding.json` is the shared vector. cl evaluates a release condition as any other descriptor (DEP-09).
Gate `vectors` (inspect/witness-binding-test.lisp): the vector, and on whole nodes one spend by two keys and one
release by a key. On the old code three members of three dispute the ledger. Beside the vector, 36,000 random
descriptors with random witnesses were judged by both without a difference; what Rust couldn't read then
(heights, balances and the like) was left out of those. `inspect/compare-witness.sh RUST-TREE [SEED]`
runs 4,500 of them again.

What changed in each program, and whether an update that its nodes took becomes invalid:

| | Before | Now | Taken before, invalid now |
|---|---|---|---|
| Two or more signatures | cl: only the last item counted, under every key | each key gets its own | no: cl refused, now takes it |
| A release by `pk`, `multi`, or a compound one | cl: refused, or released by the hash alone | evaluated | **yes**: a compound one released by its hash alone |
| `ripemd160(H)` | cl: compared with hash160 | ripemd160 | **yes** |
| One item for two obligations (one preimage under two hash functions, a preimage that is also a scalar) | cl: counted for both | the first that it fits | **yes** |
| Text after `pk(K)` | cl: ignored | does not parse | **yes**; `DepositOpen` has refused such a text since descriptor validity |
| `tr(K)` | cl: BIP-340 | ECDSA, as any key of a deposit | **yes** |
| A quotient below zero, `pct`, `bps` | cl: rounded down | towards zero | either way |
| Paths | cl: rooted at the body | at the descriptor | either way |
| `match` on what is no symbol | cl: the `else` branch | can't be evaluated | **yes** |
| A name (`with`) as key or hash | Rust: no target | its value | no: Rust refused, now takes it |
| `tr(K)` by its key | Rust: no target, refused | a target | no |

None of it is on record. The 20,169,210 updates of signet, all its resets, and the 108,354 of regtest hold only
deposits `pk(K)`, witnesses of one item and releases `sha256(H)`. No recorded verdict changes.

**How much work a witness may ask for** (branch `work-limits`, decision 43). Until `multi-key-witness` cl gave up
after 100,000 steps and deposits-rust never did, so one long descriptor was authorized by one and fraud to the
other. `multi-key-witness` alone leaves both without any limit: whoever opens a deposit, or sets a release
condition, decides what it costs every member and every judge, and the spend comes again at each replay. **So the
answer to decision 43 is a condition for any node.** Proposed, and built here: over 1,000 trials of an item, or
100,000 steps, and the witness authorizes nothing, in both programs and as a rule of DEP-16 in place of an
operator's policy. The vector has a case just below and one just above, for trials by hash and by signature and
for steps of each cost.

Open: the request `transfer_complete` of Rust takes only `sha256(...)` (read, not tried), so a wallet can't ask
for another release there, though the ledger would take it.

## One event from a stranger that ends a node (2026-12-17)

| What goes wrong | Now | How it is held |
|---|---|---|
| Rust cut ids for its log, and for a ledger's tag, as `&text[..16]`. That panics inside a character and beyond the end, in the main task, and the process ends. A fraud proof whose `accused` is no key, an update whose `d` tag has a character across byte 16, a request for such a ledger id: each ended every Rust node that read it, at the default log level. The proof and the request did so again at every start: a node asks for what is dated from five seconds ago on, the date is the sender's, and relays take one some minutes ahead. The update with the strange tag ended whoever was running when it came, each time it was sent. About 1,300 places in the workspace had this form | **fixed** (Rust `no-slice-panics`). `short`, `tail` and `x_only` cut where a character ends. `clippy::string_slice` is an error in the workspace, and a test runs it; `bin/cut-text.py` rewrites what a merge brings. Behind it, a panic while an event is decoded loses that event, which is logged once with its id. The layer is only round code that changes nothing and holds no ledger's lock: what a half-done change leaves is worse than a stop | `strange_text_tests.rs`: a node beside strange text in events of 17 kinds, then started again beside what the relay kept, dated ahead. On the old code five kinds end it, two of them at the second start too. `no_string_slices.rs` |
| A transfer whose release script is `sha256(`, the payer's to choose, was cut `[7..len-1]` when it was completed: a range that ends before it starts | **fixed** there too | the lint; not run on a node |
| Every reading of a ledger's state by a deposit's descriptor (`balance`, `height`, …) was `unimplemented!()` in Rust, and a predicate with too few arguments was indexed past its end. The first withdrawal from such a deposit ended every node that judged it, and again after a restart; so did a transfer's release condition `after(1)`, which any depositor may choose | **fixed** (Rust `contain-unjudged`). Arguments are counted first, a reading we don't have is remembered, and the evaluation is then no verdict: grounds to refuse a cosignature, never to convict | `unjudged_tests.rs`, two whole nodes; both fail on the old code |

cl has not the first fault. `subseq` beyond the end of a text is an `error`, and both lanes handle an event inside
one `handler-case` that logs it and goes on; what the relay's own thread does before that (`fast-event-ledger`)
asks for the length first. The reviewer's wave of strange events went past cl's nodes without harm. What isn't an
`error`, a full heap or stack, ends the lane. Started with `--non-interactive`, as our scripts do, the whole
daemon then ended and said so in `death.log`. Started without it, the lane's thread waited for a terminal and the
node went on without it, cosigning or applying nothing, and said nothing. **Fixed**: the daemon switches the
debugger off itself (`bin/last-words.lisp`, gate `last-words`), so it always ends. Nothing starts it again but
whoever runs it. The one known way to fill a stack from outside, deep nesting, is refused (gate `stranger-events`).

**Open, proposed: a limit on how far ahead an event may be dated.** Neither program has one. A node subscribes
to what is dated since shortly before it started (5 seconds in Rust, 60 in cl), and the date is the sender's: an
event dated a year ahead comes back at each start, and whatever it costs is paid each time. Proposal, for both and
for DEP-04: what a node hears live (requests, answers, and notices that make it look again) it ignores when it is
dated more than 900 seconds ahead of its clock. That is the limit our relays have in
`config/strfry.conf`, though nobody is bound to run ours. It must not apply to what is read by name: an
update, a proof or a challenge answer counts whatever its date, or two nodes whose clocks differ would judge one
chain differently, and a date chosen by its author could hide an update from some of them.

Only read, not tried: other indexing and arithmetic in Rust outside the decoders. Its release profile has no
`overflow-checks`, so arithmetic there wraps in silence.

## A seat nobody consented to, and one party seated twice (2026-12-23)

Found by the reviewer (a4b3b9, run in cl on f199bc3: a QuorumAddMember whose `quorum_member_signature` is 64 zero
bytes is cosigned by every member; a second QuorumAddMember naming the same key in its other parity, 02 against 03,
leaves "next quorum 2 keys, distinct by x 1").  Read in both programs and the spec; the recorded data counted.  No
fix is built: both are rule changes and wait for the user (decisions 59 and 60).

**What the consent signs, and who checks it.**  No DEP says.  DEP-05 §Joining says only that "the operator takes a
consent that carries the member's consent signature"; DEP-02's field table lists 46 under QuorumBegin
(`quorum_member_sig`), not under QuorumAddMember, where both programs carry it.  Both programs check the consent
once, in the operator's wait for the answer (cl node.lisp, the `consent-ok` of the request; Rust node/mod.rs
`ConsentWait::consented`): BIP-340 under the member's x-only key over
SHA256("COLLATERAL_CONSENT" || operator's 33-byte key || the ledger id as 64 ASCII hex).  Neither the fold, a
cosigner nor a reader checks it, so the operator alone decides what the field holds.  The message binds the operator
and the ledger, not the terms, not `membership_until`, no expiry, no nonce: it is the same message every time.  It
does not replay across ledgers or to a custodian (another operator key), but it replays onto any QuorumAddMember the
same operator writes on the same ledger, with any terms, for ever: **under (a) an operator that once held a member's
consent on a ledger can seat it again after its membership ended or after it was removed, without asking.**  The
member's own QuorumJoin, which runs out, is not consulted by anyone who reads the seat.

A second signed object exists: the optional `member_response` (288) with `member_signature` (290), BIP-340 over the
tagged hash "deposits/quorum-member-response/v1" of a blob that binds member key, operator key, operator ledger id,
chosen ruleset, `member_ledger_id` and the terms.  Rust has `validate_quorum_add_member_blob` (deposits-core
operation_validation.rs) checking the blob against the loose fields, but only its unit tests call it, and it passes
when the blob is absent.  cl stores the blob and checks nothing.

**On record** (cl scan of every QuorumAddMember in /mnt/lisp/wt/gates-next/recorded, deduplicated by chain hash):

| | QuorumAddMember | consent verifies | 64 zero bytes | other, not verifying | blob present / verifies |
|---|---|---|---|---|---|
| regtest, 854 ledgers | 17,730 | 7,280 | 10,447 | 3 | 7,280 / 7,280 |
| signet, 85 ledgers | 5,928 | 5,343 | 585 | 0 | 5,343 / 5,343 |

Every zero consent but 18 is written by a key that is not the ledger's opener, after a DisputeEnter on that ledger
(regtest 10,429, signet 585): the arm forks of the lottery, where each arming member stages the others with a zero
consent (Rust node/dispute.rs `arm_dispute`, also `recovery_rebuild_quorum_add` and acquire_rotation's helper); it
stages the members of its OWN ledgers' quorums.  Of the 18 others (regtest only), 17 are the same arm-fork seats on a
ledger the arming key itself opened: Rust 02a417593a (delegate a8114066) entering disputes on its own ledgers
a7ce99b7e7b8dc66 (2026-11-12), 8f95a95f5d4083e3 and d4cc2d4d2e951b6f (2026-11-14), before "the accused never
disputes itself"; 1 is by a non-opener before any DisputeEnter (not traced).  The 3 others (regtest f90972a6dd320cbf seq 52,
eaa5483184a686b2 seq 31, 559bb810771084b5 seq 22) verify under no operator key the ledger ever had, against neither
the ledger id nor the member's own ledger id (explained below).  So (a) as a fold rule makes every
arm fork on record rule-breaking, 11,035 seats in all; it needs the arm fork's own seating either exempted (the fork
is not a quorum anyone asked into) or given a real consent.

**One party, two seats.**  Seats are upserted by a 33-byte compare (cl `(remove … :key #'member-pubkey :test
#'equalp)`, Rust ledger_state.rs `find(|m| m.pubkey == *quorum_member)`), so 02x and 03x are two members of one
party, who holds both votes.  DEP-02 asks for cosignatures "from distinct quorum members"; whether two parities of
one x are distinct is not said.  RUN still owed: a QuorumBegin promoting the doubled seat (thresholds, voter count,
the vault script's key list, the lottery), and a member seated without consent or under its flipped form (does its
node know it is seated, can it be charged with dereliction).

**Options for 59 (the consent):** (a) a QuorumAddMember is rule-breaking unless 46 verifies under `quorum_member`
over the COLLATERAL_CONSENT message, checked by fold, cosigner and reader: what both programs already collect, but
it breaks the 11,035 arm-fork seats on record unless they are exempted, and leaves the terms and re-seat replay
open; (b) the blob (288/290) required and checked against the loose fields: binds the terms, but every
QuorumAddMember without one becomes non-conforming, so it needs a ruleset version, and the re-seat replay stays
unless the blob carries an expiry or the seat must match a live QuorumJoin; (c) both.  Coordinator recommends (a)
now, (b) in v10.  **Options for 60:** seats upserted and compared by x (helper `same-party-p` /
`acceptance::same_party`, branch judge-undecodable), a second QuorumAddMember of the same x replacing the first;
or refused as rule-breaking.  Either changes the fold for a chain that already holds both parities.

*Run in cl (seat-consent on merge9 85a3b7e; the script is a scratch run, not a gate yet).*  Each seat below
carries a zero consent and a member-response blob its member never signed (zero `member_signature`): without
a blob a seat declares no ruleset and DEP-18 refuses the QuorumBegin (RULESET-UNSUPPORTED-BY-MEMBER), and cl
checks no blob signature, so the forged blob is all it takes.

- *One party, two seats (02x and 03x), at a first QuorumBegin* of 4 honest members and the twin: staged 5, the
  QuorumBegin is taken, cosigned by the 4 honest members (none asked about the twin).  The active quorum is
  5 keys, 4 distinct by x.  The vault is built for 6 voters with the twin's x twice: tier 0 is 4 of 6 keys,
  tier 1 2 of 6, tier 2 1 of 6.  On chain one x-only key in two slots of a CHECKSIGADD sum is filled by the
  same signature twice, so the twin's party alone is tier 1 (read from the script's key list, not spent on a
  script interpreter).  At the lapse the party disputes and arms once, from its one node; the armers are 4.
- *A stranger seated without being asked* (zero consent, forged blob): staged, QuorumBegin taken, cosigned by
  the 4 others, the stranger's key in the vault.  Its node holds no copy of the ledger and its log never
  names it: it does not know it is seated.  A dereliction charge (DEP-19 §6) needs the member's own
  cosignature on a visibility update after the disclosure, which a node that does not know never makes, so it
  cannot be charged (read from `make-dispute-dereliction-proof`/`verify-dispute-dereliction`, not run); but
  its key is one of the vault's and its absence counts against every tier.
- *A real member seated only in its flipped form (03x):* the same, plus: its node checks membership by 33
  bytes and does not see itself seated; it cosigns nothing (a credit after the QuorumBegin is cosigned by the 4
  others) and at the lapse opens no fork, enters and arms nothing, while its x-only key is in the vault.
- *A winner staging keys of its choosing on its chain between DisputeAcquire and QuorumBegin* (its own
  flipped key and three strangers, zero consents, forged blobs): every one is taken.  The cl winner's own
  rotation did not seat them, but only because the strangers had no collateral (they fail
  `outsider-collateral-floor`; "only 2 of its former quorum and 0 operators with ... collateral"): once an
  outsider with collateral consents, it unstages all four before its QuorumBegin (seq 21, the two former members
  and the outsider).  *Corrected 2026-12-23:* cl's `live-consents` takes a staged seat's `membership_until` as
  its consent, as Rust's does.  RUN 4b: a winner's chain carries one stranger WITH collateral, staged with a zero
  consent and never asked: the honest cl winner seats it (QuorumBegin seq 13: the stranger and the two former
  members), its former members cosign, and the stranger's node never saw a consent request.  Nothing else stops it: no rule binds
  a fork's or a winner's staging to the quorum at the fork point, the lottery reads only the `DisputeArmed`
  keys (x-only) and the judge's voters the QuorumBegin at the fork point, neither reads a fork's
  QuorumAddMembers, and DEP-06's "Whom it seats" is the winner's own MUST: the members it seats cosign its
  first QuorumBegin, as for a ledger's first, and a replica replays the chain.  A winner that keeps its
  stages seats keys it holds and cosigns its own QuorumBegin (by the text and the first run's mechanics; a
  modified winner is not run).

*Where the recorded consents that verify under nothing came from.*  All three are Rust acquirers re-seating
after a DisputeAcquire (operators 02a417593a on f90972a6dd320cbf seq 52, 02c1e295f3 on eaa5483184a686b2 seq 31,
026b351562 on 559bb810771084b5 seq 22; they send from delegate keys and wrote the zero arm-fork seats, which cl
never writes), on 2026-12-16 between 07:57 and 19:01 UTC, in redteam rotation worlds ("genesis:cld1877:redteam-
redteam-rotation-..."), before Rust ba2f785 (2026-12-16 22:24 UTC, "takes only the member's own answer").  Two
are another party's consent: seq 52 names member 021d9694a0 under 02cdf7a7f8's consent, seq 31 names
02e5da052c under 02a417593a's own consent, each over the right operator and ledger; the third verifies under
no key on that ledger.  Their member-response blobs name the right operator and ledger and verify.  So an old
Rust winner asking several members at once recorded whichever consent answered a request id: the bug ba2f785
fixed (its consent wait now checks the signature under the asked member).  Not rerun.

**Decision 62 (with the user): whom a dispute winner may seat.**  Today nothing but the winner's own code
limits it (above, RUN 4).  Options, and what each breaks:

- (a) A winner's first QuorumBegin may seat only members of the quorum at the fork point, and parties whose
  consent verifies: the member-response blob (288/290) under the seated key, naming the winner as operator and
  this ledger, its terms matching the QuorumAddMember.  On record (cl scan of every winner's first QuorumBegin
  after its DisputeAcquire): regtest 140, of which 3 break, the three crossed consents above (f90972a6dd320cbf
  seq 53, eaa5483184a686b2 seq 33, 559bb810771084b5 seq 23: the seat's blob is not under the seated key); 60
  seats outside the fork-point quorum, 57 of them with a verifying blob.  Signet 8, none break, no outsider.
  Rust `arm_dispute` keeps working (its fork seats are unstaged before the winner's QuorumBegin in both programs);
  Rust's and cl's winners already collect a blob from every outsider, and the reader's check is new code in both.
- (b) As (a), and a fork stages nobody: a QuorumAddMember between a DisputeEnter and the fork's DisputeAcquire is
  rule-breaking; the winner seats after acquiring.  Breaks Rust `arm_dispute`'s staging (it must stop), and every
  arm fork on record carries such seats: 11,014 seats (regtest 10,429, signet 585), plus the 17 on self-disputed
  ledgers.  They would need the ruleset to date the rule (a new ruleset, the forks on record judged under theirs),
  or they become non-conforming forks.  It removes the one place zero consents are written.
- (c) As now: a winner that keeps its stages seats keys it holds and its own second key, cosigns its own first
  QuorumBegin, and holds the vault's every tier (RUN 5 below, and `inspect/seat-spend-run.lisp` for the spend).

*Run: the doubled seat's tier, spent* (`inspect/seat-spend-run.lisp`, cl-consensus's interpreter, the code that
validates blocks; 6/6).  Operator and four members, the first seated again in its other parity: tiers 4 of 6,
2 of 6 from expiry+720, 1 of 6 from expiry+4032.  At expiry+720 that member's one key, its signature in both of
its slots, spends the vault alone; one block earlier CLTV refuses it; the same member alone on the vault without
its second seat (2 of 5) is refused, and so is any other single member on the doubled vault.  Now, at tier 0,
the operator, the twin and one member (3 of 5 parties) fill 4 of 6.  Rust builds byte-identical vault scripts for
both quorums (deposits-rust seat-consent, `deposits-core/tests/seat_doubled_vault.rs`: the two script pubkeys
equal cl's), so the verdict is Rust's vault's too.  Rust has no script interpreter; regtest's
`testmempoolaccept` is off limits.

*Run: a winner that keeps its stages* (`inspect/seat-run.lisp` RUN 5, 4/4).  The winner's consent collection
is replaced for it alone: it stages its own key in the other parity and two strangers whose keys it holds, with
zero consents and blobs signed by nobody, and signs their cosignatures itself; the rest is the honest code.  Its
QuorumBegin (seq 13) seats exactly those three, cosigned by them.  The two former members hold that QuorumBegin
on their replicas, log no refusal, and after a dispute pass open no new dispute (their latest DisputeEnter is
the old one, seq 7).  The vault (47,778 sats) is spent at tier 0 (3 of 4) by the attacker's keys alone to its own
address, accepted by the interpreter.  Rust's reader takes the same chain: every update `may_follow` (author and
cosigners) and folds, leaving those three seated (`deposits-core/tests/seat_sock_chain.rs`, on the chain RUN 5
writes with SEAT_CHAIN_OUT).  Not run: a wallet's view, a Rust winner doing it, and whether any judge objects to
the vault spend afterwards (a spend by the vault's whole quorum is no confiscation to judge).

*Gates that fail today (awaits decisions 59, 60, 62).*  `seat_consent.json` (cl `inspect/gen-seat-consent.lisp`
writes it; byte-identical in deposits-rust `deposits-core/tests/vectors/` and the spec's `vectors/`): three chains
as a relay returns them, a seat with a consent and blob that verify under nothing (59), one party in two seats
(60), and RUN 5's winner (62).  `today`: a reader with no replica (cl `verified-ledger`, Rust
`chain::verified_ledger`, what a wallet uses) takes every update of all three; cl and Rust agree (cl
`inspect/seat-consent-test.lisp`, Rust `seat_consent_today_as_cl`).  `ruled`: nothing from the named seq on is
taken, and no vault it takes seats one party twice: 5 failures in each program today, the same 5 (cl gate not in
run-all; Rust `seat_consent_ruled`, `#[ignore = "awaits decisions 59, 60, 62"]`).

*What the others say about the winner's tier-0 spend* (RUN 5, the spend mined): a former member's judge,
`rebuilt-confiscation-p`, says "no confiscation" (it is no rung of the ladder); a wallet with no replica still
takes the ledger, the attacker's quorum seated (`verified-ledger` true).  An UnauthorizedVaultSpend (unanchored
form) built against each key in the witness, the winner and both strangers, each presented on that key's own
ledger, verifies on a former member's node.  So the theft is provable by anyone, after the fact, against every
signer; it is punitive and reaches only collateral the accused hold in vaults of their own ledgers, which a sock
holds none of and which the winner chooses (in RUN 5 none).  It returns nothing to the depositors of the vault
taken.  Not run: a Rust winner doing it itself (the Rust reader is run on the cl chain).

*Under (a), "the quorum at the fork point".*  The members the QuorumBegin in force at the dispute's fork point
seats (DEP-06 §Phase 4: after an earlier acquire, the custodian's QuorumBegin, whose members are its quorum; Rust
`LedgerState::quorum_at_fork`, cl `acquisition-candidates`' FORMER: the latest QuorumBegin below the acquire),
less the winner itself and every operator the ledger was taken from, both compared by x-only key (today both
programs bar them by 33 bytes, so a winner's own flipped key passes: RUN 5).  A dispute between an acquire and the
custodian's first QuorumBegin confiscates nothing (no vault, no voters, DEP-06), so it has no winner to bind.
When too few former members consent, (a) changes nothing that is done today: three or more seat a quorum by
themselves; one or two are completed to three by outsiders with verified collateral (under (a) their consent must
also verify, which every outsider's already does, since both programs' members return a signed blob); none seats
nobody and the winner retries.  The last is a freeze today as well: until its QuorumBegin the winner holds the
claim output under its one key, with no tier and no clock (the rotation is due within `service_response_blocks`
of the acquire, but nothing enforces it on chain), the ledger can cosign nothing, and the old quorum's one power,
to dispute the custodian, has nothing to confiscate.  (a) does not cause it; it is the case "no former member
answers" of decision 62, and its only way out is the winner seating outsiders, which (a) keeps.

*Run: a Rust winner doing it itself* (deposits-rust seat-consent `run_a_winner_that_staged_its_own_keys`,
acquisition_tests.rs, whole Rust nodes on the test net).  The winner has recorded since its acquire three
QuorumAddMembers with a membership far ahead and a zero consent: its own key in the other parity and two
strangers (real nodes, which were never asked; their blobs signed with their keys, as the attacker holding them
would).  Its own, unmodified rotation, with two former members: it counts the staged stranger as a live consent
(`live_consents`/`without_consent` read only `membership_until`), drops its own flipped key and the other
stranger, and seats the stranger beside the two former members: the plan funds that vault and the claim is spent
into it.  The first pass timed out (0 of 2 cosignatures) because the former members had not caught up; caught up
and asked, a former member cosigns, and the winner's next pass records the QuorumBegin seating 0373d4811e, the
stranger that never consented, cosigned by both former members.  So in Rust no modification is needed for a
seat nobody consented to: a winner's chain that carries one is enough, and the honest members cosign it.  cl's
winner does the same (RUN 4b; corrected 2026-12-23, an earlier line here said it differed).  The full sock
quorum (every seat the attacker's) is not reached by the unmodified Rust winner: it fills only the seats its
former members leave short of three.  A Rust winner whose consent collection is replaced, as cl's RUN 5, is not
built (it needs a hook in acquire_rotation.rs).

**Decision 62, continued (2026-12-23): fresh keys the winner holds, with valid consents.**  Under (a) a seat
needs a consent that verifies, and a key the winner generated signs one as readily as a stranger does.  What
(a) leaves, from code read and from the record (cl scan `qb62f`, every winner's first QuorumBegin after its
DisputeAcquire, on the recorded relays, read-only):

1. *What an outsider must have today.*
   - The floor: `outsider-collateral-floor` (cl) / `outsider_collateral_floor` (Rust) =
     `min_member_collateral` if the operator set one, else ceil(claim_sats x 1000 / 3) msat.
     The vault is the claim output whole but for the fees, so the floor is about V/3 per outsider.
   - Where it is measured: on the outsider's own ledgers. For the newest QuorumBegin of each, it is what that
     vault's output holds beyond the declared reserves, at most the declared collateral.
   - A former member was seated earlier, under the deposed operator's `min_member_collateral`. Nothing
     relates its stake to this vault.
   - Who checks the floor: only the winner. In cl, `operator-collateral` has one caller, `stage-quorum`'s
     `worth`. In Rust, `operator_collateral` is called only in `stage_acquisition`.
   - Who does not check it (read):
     - the cosigners, in `check-reserves-outpoint` / `check_new_vault`, read no seat's collateral;
     - the fold, the reader (`verified-ledger`, `may_follow`) and the judge read none either.
   - So a hostile winner skips the floor, and socks cost nothing. RUN 5 seated three keys that operate no
     ledger at all; it was cosigned by them and taken by every reader.
2. *Socks that do hold the floor's collateral* (read, not run). Nobody else needs them to; this is the
   case where the winner pays anyway.
   - The size of the attack:
     - a quorum of 3 is 4 voters (the operator and 3 members), and tier 0 is 3 of them;
     - so one former member and two socks, with the winner, take tier 0. That is the shape the honest
       algorithm itself produces when only one former member consents;
     - three socks take every tier.
   - What is at stake: about 2V/3 with two socks, about V with three.
   - The UnauthorizedVaultSpend proof verifies against every key in the witness (RUN 5). It is presented on
     each accused's own ledger, and only a member of that ledger's quorum may enter it (DEP-06 "Only a
     member enters").
   - It is punitive: the whole of that ledger's vault goes to its lottery among its own members, the accused
     excluded (strict lottery). The lottery winner takes over that ledger and its depositors.
   - So the depositors of the vault taken recover nothing, in every case.
   - If the socks' ledgers have quorums of the attacker's keys, nobody honest can enter. Collateral reached
     is 0 (the attacker's keys hold tier 0 of those vaults and can move them any time). The thief nets V.
   - If their quorums are honest and all of it is confiscated, the thief nets V − 2V/3 = V/3 with two socks.
     With three socks it nets about 0, less the winner's own collateral on its own ledgers, if their quorums
     are honest.
   - V includes the winner's own pledge (the claim spends it as input 1). What the depositors lose is
     V − pledge.
   - Cheaper than any seat (read, DEP-03 "Output 0 of a lottery claim pays the winner's own address"):
     - until its QuorumBegin, the winner holds the claim output under its one key, and can spend it
       anywhere without seating anyone;
     - spending it is no vault spend, so UnauthorizedVaultSpend does not apply, and DEP-06 says no ground
       yet covers a custodian that never rotates;
     - only an exit it then fails to honour is provable (UnhonouredObligation, proof 11). That proof reaches
       the winner's collateral on its own ledgers, by the same route as above.
   - Every seat rule below therefore closes the theft only together with a rule on the claim output.
     Examples: the claim output must go to a script the former members hold, or the winner's own stake must
     cover V.
3. *Can the winner seat more outsiders than former members, or replace willing ones?*
   - Under (a), yes. RUN 5 seated no former member at all.
   - A former member that is not seated is not asked to cosign. It has no proof type for "not seated", and
     the record shows neither whom the winner asked nor who answered (a consent not given leaves nothing).
   - DEP-06 "Whom it seats" sets out the winner's own procedure:
     - former members first;
     - outsiders "fill exactly the seats missing to the smallest valid quorum (3), never more";
     - "Outsiders alone MUST NOT reach the new vault's tier-0 threshold".
   - It gives a former member no right anyone else can enforce.
   - Its threshold counts outsiders without the winner. With one former member, the winner and its two
     outsiders are 3 of 4: tier 0.

Options beyond (a)-(c), measured on the record. The record counts:
- Regtest: 140 winner first QuorumBegins.
  - 86 dated before 2026-12-15, the date of the rule "it never seats itself". All 86 seat the winner itself,
    the same 33 bytes, as do signet's 8 (all before that date). Any validity rule against self-seating
    needs the ruleset to date it.
  - 54 since; 60 outsider seats, all in these 54.
- Signet: 8, all earlier, with no outsider.
Options:
- (d) *The text as written, made checkable:*
  - the rule: a winner's first QuorumBegin seats at least one member of the quorum at the fork point
    (x-only, the winner excluded), and outsiders only up to 3 less the former members seated (none when
    three or more are seated);
  - what breaks: 4 of the 54. They hold 13 of the 60 outsider seats, all on 2026-12-16 04:24-05:34
    (07048e9f seq 17: 1 former + 4 outsiders; 75395b59 seq 16 and b0ce9871 seq 11: no former, 3 outsiders;
    fcdff9a3 seq 21: 2 former + 3 outsiders). The time fits a Rust winner seating its arm-fork stages
    before ba2f785's consent check (read, not proven per ledger);
  - what it does not stop: one former member and two of the winner's keys take tier 0, because the winner
    says the others did not answer, and nobody can show otherwise.
- (d') *(d), and the winner's keys never reach tier 0:*
  - the rule: the winner plus its outsiders stay below the new vault's tier-0 threshold, which needs two
    former members in a quorum of 3;
  - what breaks: 16 of the 54, holding 37 of the 60 outsider seats. That includes the 12 honest rotations
    in which one former member was completed by two outsiders;
  - what it costs: a ledger with one consenting former member cannot rotate, so its claim output stays
    under the winner's one key (the freeze, and the cheaper theft above);
  - what it does: the winner's own keys alone no longer spend at tier 0. They still reach the later tiers
    from expiry+720 (DEP-03).
- (e) *Outsiders' collateral covers the vault:* the outsiders' verified collateral together is at least V,
  so a theft through them costs at least what it takes.
  - It is checkable only by a node with a chain view, the way the winner checks the floor today: cosigners
    could check it; the fold and a wallet could not.
  - It still returns nothing to the depositors. The collateral is confiscated on the socks' ledgers, by
    their own members, to their own lottery, and is reached only if those quorums are honest.
  - On the record, the default floor is V/3 per outsider, so every first QuorumBegin with one or two
    outsiders (23 + 12 = 35 of 54, by shape) falls short unless those outsiders happened to stake more.
    Their actual stakes are on chain and were not read, so this count is by the default only.
- (f) *What the user's line suggests:* keep every former member that consents, and never let the winner's
  keys be a majority. The first half cannot be checked, because a consent not given leaves no trace. The
  second half is (d'). Closest to the text is (d). The only option that changes the thief's arithmetic
  is (e). None closes the theft while the claim output is the winner's alone.
Recommendation (the ruling is the user's):
- (d') as a cosigner's SHOULD now, with (e) checked by cosigners as a SHOULD, so honest members refuse the
  cheap forms.
- The claim output put under the former members' tier before the seat rules are made validity, since
  until then the winner needs no seat to steal.

**Decision 62, the claim output (2026-12-23): a winner that never rotates.**

*RUN 6* (`inspect/seat-run6.lisp`, cl, not a gate). The world:
- The ledger lapses. Its vault holds 15,600 + 23,400 sats, and the depositor is owed 3,000 sats, 1,000 of them
  asked out as an exit.
- Its two former members confiscate it, respectfully. The lottery output is the obligations, 3,000 sats; the
  rest goes back to the deposed operator.
- One former member, the winner, claims it, with the adversary switch `:withhold-acquisition-rotation`.
What happened, block by block:
- Block 1115: the acquire.
- Block 1116: the claim. Its inputs are the lottery output (3,000) and the winner's pledge (50,000). Output 0 is
  V = 48,000 sats and pays the winner's key path alone (checked).
- Block 1118: the winner spends output 0 to an address of its own (47,500 sats).
- The rotation is due by block 1187 (service_response_blocks 72).
- Checked at the deadline −1, +1, +144, +1,008 and +4,032 (block 5219):
  - every node runs its dispute, rotation, expiry and watch passes;
  - no QuorumBegin follows the acquire, and no former member opens any new fork;
  - neither former member's log mentions the ledger after the theft;
  - each former member holds the ledger under the winner, with a quorum of 0.
- A depositor's wallet with no replica (`verified-ledger`):
  - takes all 11 updates, with the winner as operator and a quorum of 0;
  - shows 1 pending exit and a balance of 3,000,000 msat;
  - asking the winner gives "we took custody of this ledger and are establishing its new quorum; retry",
    from then on.
- Which proof applies, and when: none, ever.
  - UnhonouredObligation (proof 11) requires `proof_update` "after the accused's first `QuorumBegin` since the
    acquire". DEP-06 says "None is due before that `QuorumBegin`, so the quorum the dispute ended never has
    one to judge".
  - The unpaid exit is due "by its next rotation" (DEP-20 §3), which never comes.
  - `quorum_expired` against the custodian is barred (DEP-06: "A former member MUST NOT enter a
    `quorum_expired` dispute against a custodian that has not yet begun a quorum").
The thief's net in this world:
- It keeps V = 48,000 sats, which is its own 50,000 pledge back (less the fees) and the depositors' 3,000.
- Collateral of the winner's that anything reaches: 0. No proof exists, so its own-ledger collateral is
  never touched.
- Confiscated: nothing, so nobody receives anything.
- Recovered: the depositors recover 0 of 3,000.
- In a punitive confiscation (fraud, not a lapse) the lottery output is the whole vault less the fee (DEP-03
  `confiscation-outputs`), and the theft is that.
Rust: read, not run.
- The rules are the same: no proof ground; the `quorum_expired` bar is shared through
  `acquisition_quorum.json` `expiry_ground`; and the claim's output 0 goes to the winner's address.
- Rust has no `withhold` adversary switch.

*RUN 7* (`inspect/seat-run7.lisp`, cl): socks that do hold the floor, on ledgers with an honest quorum.
The world:
- The winner seats one former member and two keys of its own. Each sock has a ledger with the floor's
  collateral, about V/3 = 16,000,000 msat, beside as much in reserves: a 32,000-sat vault each.
- The socks' quorum is the robbed ledger's two former members and one more honest node.
- The socks' consents and member-responses are valid, signed by their own keys, so the new cosigner check
  passes them.
What happened:
- Its QuorumBegin (seq 15) seats the former member and the two socks, cosigned by the socks.
- The new vault is 47,778 sats, tier 0 3 of 4. The winner and its two socks spend it at once to the winner's
  address, and the interpreter verifies the spend.
- An UnauthorizedVaultSpend proof against each sock is dispatched to its ledger's members.
- Both sock ledgers are disputed (contagion) and confiscated punitively:
  - each vault goes whole, 31,434 sats after the fee, to that ledger's lottery;
  - the lottery is claimed by an honest member, who takes over the sock's ledger (025bf8b9 and 0288b4bb).
- The robbed depositor still has 3,000,000 msat on a ledger whose vault is gone. It recovers 0.
- Net for the attacker here: −61,000 sats. It gained 3,000 sats of depositors' money (the rest of the vault
  was its own pledge) and lost two vaults of 32,000.
- With quorums of its own keys on the sock ledgers, nothing is confiscated and it nets the 3,000.
- Unexpected and not explained: `operator-collateral`, read by the winner, gave 0 for both socks. It does not
  matter here, since the hostile winner skips that check.

*What a winner put up to be in the lottery at all* (DEP-03 §Eligibility snapshot):
- `replacement_collateral_amount ≥ obligations × collateral_ratio + claim_fee_floor`. That is relative to
  what the ledger owes, not to V.
- The claim then spends that pledge into output 0, the winner's own address. So at the moment of theft the
  pledge is not at stake; it is part of what is taken.
- Its own ledgers' collateral is reachable only by a proof, and no proof covers this.
Recorded lotteries (`lot-scan`, read-only, every DisputeAcquire):
- The vault is the fork-point QuorumBegin's reserves plus collateral: the most a lottery output can carry,
  which is the punitive case.
- The pledge is the winner's last DisputeArmed's `replacement_collateral_amount`.
- "Own" is the collateral in the latest QuorumBegins of the winner's other ledgers.
| | signet | regtest |
|---|---|---|
| acquires (ledgers, winners) | 54 (53, 17) | 683 (662, 137) |
| vault, sats: min / median / max | 49,951,244 / 50,000,000 / 50,000,000 | 1,014,778 / 50,000,000 / 50,993,734 |
| pledge, sats: min / median / q3 / max | 1,000,000 / 1,000,000 / 5,000,000 / 195,494,652 | 995,330 / 1,000,000 / 5,000,000 / 104,983,718 |
| pledge / vault: median | 0.02 | 0.02 |
| winner's own-ledger collateral: median (0 for) | 0 (29 of 54) | 24,993,000 (230 of 680) |
| pledge + own < vault | 46 of 54 | 332 of 680 |
| reachable from the winner by any proof if it never rotates | 0 in every case | 0 in every case |
So a member with 1,000,000 sats pledged (2%) and no ledger collateral of its own won 50,000,000-sat vaults, and
29 of signet's 54 winners had nothing on their own ledgers at all. Nothing relates what a winner put up to V.

*Is it known, in the spec's words?*
- DEP-06 §Phase 4, "The acquirer's rotation" (ruled 2026-12-16): "Until it rotates, the winner holds the
  reserves alone, under one key, on a ledger with no quorum. So a custodian MUST record the `QuorumBegin` ...
  within `service_response_blocks` of its `DisputeAcquire` ... No proof or dispute ground yet covers a
  custodian that misses it." DEP-06 proof 11: "(None is due before that `QuorumBegin`, so the quorum the
  dispute ended never has one to judge.)" DEP-03: "Output 0 of a lottery claim pays the winner's own address
  but is the ledger's custody". The register here: "A lottery winner withholds its rotation ... known-open;
  needs a ruling ... Nothing punishes it: the claim output is under its key alone, so there is no vault to
  confiscate."
- So the spec states the window and that nothing covers it ("yet"). It does not accept it as a trust
  assumption.
- The design documents say otherwise. WHITEPAPER: "theft requires a quorum majority". FAQ: "if quorum members
  themselves are dishonest or do not reassign reserves in a timely manner, the quorums on their own ledgers
  will find out, and confiscate their collateral and reassign their reserves". No proof type does that today,
  and a winner with no ledger of its own has no such quorum.
- What is new here is the size, not the hole: one key holds the whole of what the confiscation moved, for as
  long as it likes, behind a 2% pledge it gets back.

*Option (g): the claim's output 0 pays the former quorum's vault, not the winner's address.* This is a
consensus change to the claim and to binding: a new ruleset, v10-sized.
- Output 0's script is the DEP-03 vault script with the winner as operator and, as members, the quorum at the
  fork point less the winner, the deposed operator and every accused key (x-only), at `quorum_expiry` = claim
  height + the usual term. Tier 0 is a majority of the operator and those members; the minority tier opens at
  +720, the single tier at +4032, and the operator alone at +8064.
- The winner's first QuorumBegin spends it at tier 0, so the former members who sign it decide who is seated.
  Outsiders and socks need their signatures, and the theft needs a majority of former members, as everywhere
  else in the protocol.
- When former members are gone, the tiers open as for any vault: two of them, or one after 720, or one after
  4032; and the winner alone after 8064 (about 8 weeks).
  - That is the same freeze-or-take trade as a lapsed vault's today. After 8064 a winner with no former member
    left can still take it, but only after the depositors have had 8 weeks of a vault on chain that they can
    see.
  - A depositor-exit path before +8064 would need its own design.
- What it breaks:
  - the claim shape and every rule that reads output 0: "Identify the coin on chain", the pledge bar, binding
    (§"An acquire binds once its claim confirms"), `claim_descent`, `check-claim-vault`, and the vault value
    rules (the vault *is* output 0, or descends from it with a tier-0 spend);
  - `acquisition_sign` (the lapsed-vault move);
  - the residue's room;
  - the shared vectors `acquisition_quorum.json`, `winner_residue.json` and `offer_confiscation.json`, and the
    claim builders in both programs;
  - every claim on record would be judged under its own ruleset.
- What it fixes: RUN 6 (no single-key window) and RUN 5/7 (no seat without a former majority).
- Lighter alternatives, which do not fix it:
  - a new proof, "custodian missed its rotation", against the winner's own ledgers. It reaches only what RUN 6's
    table shows a winner holds, often 0, and returns nothing to depositors;
  - a pledge relative to V. It is spent into the same single-key output, so it is still at stake only if output
    0 is bound.
Recommendation (the ruling is the user's): (g), as the v10 change. Until then, the spec and the FAQ should say
that a lottery winner is trusted with the vault from its claim until its QuorumBegin.

### Seat consent as node behaviour (2026-12-23; lands with decision 62)

*Proved:* both programs' winners took a staged seat's `membership_until` as its consent. cl's
`live-consents` did this as Rust's `live_consents` / `without_consent` did. So a stranger with collateral,
staged on the winner's chain with a zero consent and never asked, was seated: RUN 4b (cl) and
`run_a_winner_that_staged_its_own_keys` (Rust). Neither program's cosigner checked the seated parties.
*Fixed, in both, as node behaviour (SHOULD, DEP-05 §Joining and DEP-06 §Phase 4 "Whom it seats"):*
- A winner counts as consent only a stage whose consent signature verifies. This is the answer it took,
  kept on the chain with its `QuorumAddMember`, so a consent from an earlier pass still counts and is not
  asked again (cl `seat-consented-p` / `stage-consented-p`; Rust `deposits_core::seat_consent::seat_consented`,
  `acquisition_checks::stage_consented`).
- Asked to cosign a custodian's first `QuorumBegin`, a member refuses, before reading the vault, if a
  seat is the custodian's own key by x-only key (the winner sat in the quorum at the fork point, so its
  03 twin passed that test: found by the Rust test) and unless each seated party meets one of two conditions:
  - it is of the quorum at the fork point: the `QuorumBegin` in force below the acquire, compared by x-only key;
  - its latest stage since the acquire carries a consent and a member-response that verify for this operator
    and this ledger.
  (cl `acquisition-seat-refusal` / `acquired-begin-seat-refusal` in `check-reserves-outpoint`; Rust
  `acquisition_seat_refusal` / `acquired_begin_seat_refusal` in `check_new_vault`.)
*Tests* (each fails without its fix, checked by stubbing the consent check to true):
- cl `inspect/seat-consent-node-test.lisp`, 8 checks: no unconsented seat; an honest rotation over several
  passes still seats three; the member's refusal.
- Rust `run_a_winner_that_staged_its_own_keys`, now an assertion test.
- The shared vector `seat_consent_check.json` (11 consent cases, 7 refusal cases), byte-identical in cl, Rust
  and the spec, with `deposits-core/tests/seat_consent_check.rs`.
*Still open:*
- This stops RUN 5's twin seat but not its socks: keys a winner holds can each sign a valid consent and
  member-response (the vector records a twin's own consent as verifying). That is decisions 60 and 62.
- Nothing here changes validity. A reader still accepts such a `QuorumBegin`.
- Open, read and not run (from the wallet agent, 2026-12-23): both winners' candidate filters bar the
  winner and the deposed operator by 33 bytes (Rust `candidates`, cl `acquisition-candidates`). The
  winner's own 03 twin passes that filter, while the cosigner refusal now compares by x-only. Only the
  winner's own secret can sign a consent for its twin, so no outsider can use this. The fix is to compare
  by x-only in both, as node behaviour. It was left out of seat-consent while its suites ran on these
  heads.

## A fault the member never disputed (2026-12-22)

Rust's `batch_rules` and `fault_search` tests failed once in two or three runs of the lib, more often with the
hidden-challenge tests beside them. The cause was the node, not the fixture: `handle_ledger_update` handed a
cosigned update to the ledger's actor and only then read the ledger to judge it, at the next sequence alone. When
the actor applied it first, the check found it applied and passed over it. The member never disputed a fault its
quorum had cosigned, and that is what dereliction convicts.

| Way in | Rust before | Rust now | cl (run) |
|---|---|---|---|
| Live, the check reads the ledger first | disputed | disputed | disputed |
| Live, the actor applies it first | **not disputed** | disputed | the refusal is the apply: no such order |
| Read off the relay (`deliver_update`: catch-up, a cosign request's history) | **not disputed** | disputed | disputed |
| A catch-up (`apply_updates_to_ledger`, the re-import) | **not disputed, not even noted** | disputed | disputed (`catch-up-all` after missing it) |
| A gap before it that closes | disputed (the update came again through `handle_ledger_update`) | disputed | disputed |
| A header that breaks DEP-02 §Block height and hash (a height below its predecessor's) | **noted, not disputed** | disputed | disputed |
| Noted, then a restart before the dispute | **not disputed**: the replica is past it and nothing applies it again | disputed when the node starts (`faults_not_disputed`, from `<id>.rulebreak`) | disputed: cl never applies the update, so the catch-up after the restart refuses it again and reports it |

Rust now judges where the replica applies an update (`DepositsHandler::found_cosigned_fault`, called by the actor
and by `apply_updates_to_ledger`) and the node disputes what it sends (`Node::dispute_cosigned_fault`); the check
in `handle_ledger_update` is gone. Tests: `batch_rules_tests::a_fault_*` and `a_header_fault_is_disputed`, five of them fail without the change;
cl's `dispute-on-fault` gate (its header case needs `:cosign-blind` to sign a header too, which it now does).

Review of the first version (2026-12-22), Rust only (cl never applies a fault, so it keeps no notes):

| Attack | Before | Now |
|---|---|---|
| One note per ledger, the lowest ever, never cleared: a wrong note at an honest sequence hid a real fault above it from the start sweep, and the member refused every cosign above it for good (`cosign.rs`, run by the reviewer) | **open** | **fixed**: every fault is noted with its update's hash, judged from the history before anything is done; a note the history does not prove is dropped and logged, the replica repaired, its other notes judged again. `a_wrong_note_below_a_real_fault_hides_nothing` |
| A replica with holes notes faults (`apply_updates_to_ledger` noted before its damage check) | **open** | **fixed**: a damaged replica notes nothing |
| The start's skips read the replica as it is now: colluders cosign a theft, then a rotation that leaves the member out (or confirm it, spending the vault), and a member that restarts in between never disputes | **open** | **fixed**: membership is that of the QuorumBegin the fault was signed under (`a_member_left_out_after_the_fault_still_disputes_it_at_start`); a spent vault, a lottery over or custody changed since stop only the arming and pledging, never the proof and the contagion (`stale_faults_noted_before_a_restart_are_proven_and_not_armed`) |
| `.rulebreak` files of builds that only noted (one sequence, no hash) | | judged on the first start like any other note; the file's old form still loads (`a_flagged_rule_break_survives_a_restart`) |

| A note whose update has left the replica's history was kept unjudged and still stopped cosigning above it, for good | **open** | **fixed**: looked for in the log on disk, then on the relays by sequence and hash (three tries); found, judged like any other; the relays answering without it, dropped and logged; the relays not answering, kept for the next start. `a_noted_fault_gone_from_the_history_is_judged_off_the_relays`, `a_noted_fault_nobody_holds_is_dropped` |

How an update leaves the history, read: the in-memory history is capped at 50,000 updates (`history_retain`), so on
a busy ledger every fault that old is gone from memory, though not from the log on disk; a ledger we stop holding,
or a log rewritten (a repair from the relay), takes it from disk too; and a custody change puts the winner's
updates at the sequences past the fork point, where the fault was, so the note's hash no longer matches what we
hold. The operator moves the first by publishing; the dispute's winner, another member, the last, but only after a
dispute, and cosign.rs stops refusing on a note once the ledger is forked. A stranger cannot take a noted update out
of our history. So no one but the operator, or our own wrong note, could stop our cosigning for an honest operator
this way, and that now has an end: the relay still holds the deposed operator's update by its hash.

| A real fault made to vanish: its update off our disk, then relays (the operator's and its colluders' to run) that answer without it, and the note dropped with no dispute and no proof | **open** with the relay search alone | **closed**: the update's bytes are kept beside the note when it is found (`ledgers/<id>.faults/<seq>-<hash>`), judged from that copy first; only our own copy failing to prove a fault drops the note. `a_fault_whose_update_is_gone_from_history_and_relays_is_still_disputed` (history without it, every relay event lost, a restart: disputed) |

Read, not found: a path by which a relay's answers remove an applied update from our history. Repairs from the relay
fill holes (and a damaged replica now notes nothing); the re-import appends. The copy makes it moot. Notes of older
builds have no copy and still rest on the relay search.

Second review, of batch5a (Rust 620330f), fixed on `fault-notes-keyed` (Rust 67bccee); cl keeps no notes (it never
applies a fault update, and its catch-up refuses it again after a restart):

| Gap | Fix | Test (fails on 620330f) |
|---|---|---|
| Notes keyed by sequence alone: a second update noted at one sequence was never recorded (its kept copy was, and nothing judged it); the first dropped, the real fault at that sequence was forgotten | a note is (sequence, hash); a hashless one gives way to a hashed one; a start takes a note for every kept copy; a drop names its note | `two_notes_at_one_sequence_are_both_kept` (the reviewer's `review_two_notes_at_one_sequence`) |
| A kept copy was checked against its file name, not its ledger | it must be the ledger's (a fork's notes, its parent's) | `a_kept_copy_of_another_ledgers_update_is_not_read` |
| A hashless note (older builds) off the relays took the first authentic update at its sequence; the operator signing two there, the honest one dropped it | every authentic update there that proves a fault becomes a note with its copy; dropped only when the relays answered whole and none proves one | `a_hashless_note_is_judged_against_every_update_the_relays_hold_at_it` |

## The line of spends whose outcomes are tried (2026-12-22)

When a spend of a vault turns on grounds a judge cannot judge yet, the judge tries what they can come to (up to 256
rebuilds) on a thread of its own, one spend at a time, and has no verdict until then. Both programs kept one line
for the whole process: at most 64 waiting, and a 65th of anybody's was refused a place and got "no verdict" until a
place freed. What a spend is judged by (the entries, their grounds, the arm manifests, the tip until six deep) was the
key, so one spend took a new place for every entry published on its ledger and every block: measured (Rust, the old
code, `named_dispute_tests` world), one spend held 10 places after 10 rounds of two entries and a block, 30 after 30,
one a round, without end. The open questions beside it (64, the one longest not asked making way) let others push a
judge's question about our own vault out, so that it was asked anew on what came since.

| Who | What they could do | Now |
|---|---|---|
| A party to any ledger we judge (its operator, a member, an entrant), with entries we cannot judge | fill the 64 with one or two spends, a new place per entry and per block | **one place for one spend (both)**: a newer question of a spend takes the older one's place where it waits |
| Someone running throwaway ledgers of their own | fill the 64 with their spends; a theft of a vault we are seated on then has no verdict for as long as they keep asking | **at most 4 of one ledger, 64 of strangers' in all; a spend of a vault we are seated on goes before every stranger's and is never refused a place (both)**; its open question is never the one that makes way |
| A stranger who seats us on a vault of theirs, to jump the line | (new with the priority) | **refused (both)**: seated is read off our own replica only (its quorum names us and the spend takes its vault's outpoint), never a relay's copy |

Tests: Rust `outcome_queue_tests.rs` (three, each fails with its part of the change taken out) and
`a_member_is_seated_on_the_vault_spent_and_a_reader_is_not`; cl `outcome-queue` gate (the same three, each fails so
too, and who is seated on a confiscated vault: a member, not a reader, not the operator that holds the ledger; the
last fails without the membership test).

Review of the first version (2026-12-22):

| Attack | Before | Now |
|---|---|---|
| A stranger sends its own evidence (a proof built on what it chose) for the spend of our vault: it took our question's place where it waited, inherited "seated", ran as ours, and ours was never tried; repeated before each turn, our vault's verdict starved (cl run by the reviewer, `vq-attack.lisp`: our evidence's verdict NIL, the attacker's THEFT) | **open (both)** | **fixed (both)**: a question gives way only to a newer one of the same kind (ours, from the vault watch; a stranger's, from a proof), only once before it is tried, and only our own question of a vault we are seated on goes first. Rust `a_strangers_question_of_our_spend_takes_neither_our_place_nor_our_turn`, `a_question_gives_way_once_before_it_is_tried`; cl `outcome-queue` gate |
| "Seated" read the latest QuorumBegin's quorum: a member left out of a rotation was not seated on a theft of the old vault before the rotation confirmed (both); one added in the rotation was seated on it (cl) | **open** | **fixed (both)**: a member of the QuorumBegin whose vault (or rung) the spend takes. Rust `seated_is_the_quorum_of_the_vault_spent_not_the_latest`; cl the same gate, over a real rotation |

Still open, and to go in the release notes: strangers' spends still wait behind each other, so 64 junk ledgers, each
spend needing 256 slow rebuilds, refuse an honest stranger's spend a place and hold its theft without a verdict for
that long. Only our own vaults have priority.

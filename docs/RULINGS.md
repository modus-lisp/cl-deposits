# Protocol rulings

Decisions by the protocol's owner, newest first. The DEP text is the rule; this is the record of what was decided and where it lands. A change marked "proposed" in a DEP or in ADVERSARIAL.md that is listed here is confirmed.

## 2026-12-16 (sixteen decisions, all as recommended)

**This release (under the current ruleset):**

1. **Batch contents.** A `Batch` may carry only `DepositOpen`, `InvoiceCredit`, `InvoiceLock` and `InvoiceFulfill`. (DEP-02)
2. **Deposit depth.** An on-chain deposit is credited, and its credit cosigned, at six confirmations on mainnet and fewer on test networks. The matching floor on `service_response_blocks` comes with v10.
3. **Signed offers.** The operator signs each offer, minimum and maximum included, and an offer it didn't sign is no evidence against it. Approved for v10 and brought forward the same day by the maintainers: without it, one seated member can convict an honest operator with a payment between strangers, and be paid from its vault.
8. **Transfers over the reserves.** `TransferComplete` completes on a ledger that is over its reserves: it raises nothing owed. After a scan of the recorded ledgers; it goes with v10 if any recorded verdict or state would change.
11. **Entries on different branches.** A confiscation is excused if it rebuilds from any branch a counted entry chains to, provided every update on that branch conforms and carries its cosignatures at the tier threshold.
12. **What judges a confiscation.** Only the entries its own arms belong to, as its arm manifest names them. Each arm in a manifest carries its operator digest, which identifies one signed arm.
13. **Where a dispute starts.** The highest sequence named by a counted entry whose chain up to it conforms and is cosigned at the threshold, with the four conditions on branch `fork-point`. An uncosigned second version of an update never moves it back. An operator colluding with a confiscation threshold can still choose a lower one until a later ruleset ends the old reading.
14. **What a lottery winner must honour.** Payment records on its own chain, and those beneath an arm the claimed lottery counted.
15. **`source_ledger_id` in a migration accept.** An accept without it is refused, and is never evidence against the operator.
16. **A late `MigrationCredit` answers the proof.** Judges wait one response window from when they first saw the accusation.

**Ruleset v10 (its own gate and rollout):**

3. **What an operator signs:** its signatures cover the cosigners' keys and `member_ledger_hash`. (The other half of this decision, signed offers, moved to this release; see above.)
4. **Two armed entries** (arms behind two `DisputeEnter`s of one dispute) exclude the member.
5. **The four-arm bound** counts per round, not per dispute.
6. **A rung confirmed mid-dispute:** the winner records a `RotationConfirm` before its acquire.
7. **Offers** owe at most their stated maximum in total, however often paid. Refunding the excess is a SHOULD.
9. **A second lock** for a Lightning payment that already has one open is invalid, after a scan of the recorded ledgers.
10. **Completing a locked transfer** at or after its `timeout_height` is invalid, after the same scan.
- Also for v10, from 13: end the old reading that lets a colluding threshold pick a lower starting point.
- Idea for v10, not ruled (with proposed decision 27, two updates at one sequence): **a cosigner names the other drafts it signed at that sequence.** A member that cosigns Y after X puts X's digest into what it signs, next to its `member_ledger_hash`, so the operator cannot show Y without showing that X exists. Holes: (1) it warns whoever is shown Y, never whoever was shown X first. (2) The one member two majorities share can collude and say nothing; that takes one member with an odd quorum. (3) It has to be under the cosigner's signature and the operator's digest, or the operator strips it. (4) The member must remember its drafts across restarts, or it leaves one out in good faith. (5) Most such notes will be honest: on signet's logs up to 3,185 sequences on five nodes had a round that failed with a cosignature in hand. A reader can only take one as "wait, and look for X", never as a fault, and a member must not be punished for one left out.
- For v10 (with proposed decision 22): **a wallet checks its explorer.** Each transaction that upholds a custody change comes with a merkle proof to a block header, and the header with its work (on a signet, its signature) and its place in the best chain. A lying explorer with a member of the quorum could then no longer pass that member off as the custodian. It needs no new ledger rule, only the wallets.

**Earlier the same day:** a member that signs two conflicting arms is excluded from that dispute's lottery (v10).

**Member policy, not a judged rule (the maintainers' call, open to objection):** once a recorded rotation completes, members wait `service_response_blocks` from its confirmation, once per recorded `QuorumBegin`, before acting on the quorum-expiry ground.

## 2026-12-22: 17 to 27, 29 to 45, 47, 48, 50 and 51, all as recommended

The owner accepted every recommendation in the table below except 28, 46 and 49, which are still open. Rows
47, 48, 50 and 51 were put to the owner in conversation and are added here:

| | Question | Ruled |
|---|---|---|
| 47 | A dereliction proof whose dispute the accused was never shown (`dereliction-heard`) | The judge publishes the entry and the original proof at first sight; the accused has its own `dispute_response_blocks` from then, and an entry of its own at any time before the confiscation clears it |
| 48 | An answer to a spend challenge that comes after the confiscation | A signer is excused if its own ledger holds a `QuorumChallenge` of that spend, cosigned at height H, and the confiscation confirmed at or after H + w; whoever cosigns a `QuorumChallenge` publishes it. With it, 45's window starts at the judge's own cosigned record |
| 48, reopened the same day | The excuse as ruled also excuses signers who ignored an answer that came in time: nothing dates an answer. Held back, not built | Proposed (c′): answers are recorded on the answerer's own ledger too, and an answer record dated at or before H + w defeats the excuse; whoever cosigns it publishes the answer. Ruled as (c′) with the dates widened by t, below |
| 50 | Who signs a confiscation | Any member that entered, armed or not; nobody before the arm window has closed (`sign-after-window`) |
| 48 (c′), ruled | The same question again; replaces (c) above, which was accepted and reopened the same day. The owner: "48: c' seems right - slow but eventually correct." | Answers are recorded and dated on the answerer's own ledger (`QuorumChallengeAnswer`, DEP-02 type 48), and whoever cosigns a challenge record or an answer record publishes it. A signer of a confiscation resting on a lapsed challenge is excused iff its own cosigned `QuorumChallenge` of the spend is dated H, the confiscation confirmed at or after H + w + 2t + 1 (t = 6), and no answer record is dated at or before H + w + t. An honest judge signs such a confiscation only at a tip of H + w + 2t + 1 or later, having read no answer. Built on `hidden-challenge` (DEP-06 §Spend challenge; vector `answer_excuse.json`) |
| 51, ruled | When a lottery winner's time to claim starts, and what a gap beneath a counted arm is. The owner: "51: no point waiting if it doesn't help." | The winner's time counts from the judge's first sight of a record beneath a counted arm, which the judge publishes: one T per winner and payment. A gap beneath a counted arm is no verdict; the winner claims regardless and keeps room for it. 33's "an honest winner should not claim until it holds the set" changes to that. The room has no cap yet (open, in the register) Built (cl f43a712, deposits-rust 194ee6b, spec 5799745) and NOT landed, 2026-12-24: it is the lottery's, which is to be replaced. |

## The table as it was put (28, 46 and 49 still wait)

None of these is decided. The recommendation is what the branches named here build or assume; none of it lands
before the ruling.  "v10" means it would come with the next ruleset, `confirmed-vault-v10`.

| | Question | Recommended |
|---|---|---|
| 17 | Is an honest confiscation still right for its own manifest's arms if a proof turns up later? | Yes, only at tiers of two or more signers |
| 18 | Who may take part in the lottery for a vault? (v10) | Members of the governing quorum, each pledging its own coin, counted once |
| 19 | What dates an unpaid Lightning credit? (`lightning-anchor`) | A Bitcoin anchor |
| 20 | Are Lightning depositors repaid from a confiscation? (v10) | Yes |
| 21 | An entry whose evidence can't be judged yet (depends on 17) | Ignored until it can be |
| 22 | How does a wallet confirm a takeover? (`wallet-contested-custody`) | Through an explorer; without one the ledger is unverified |
| 23 | Size of one update when cosigning | 64 KiB at most |
| 24 | An offer whose descriptor no ledger may open (`proposed-24-descriptor-evidence`) | No evidence |
| 25 | The courier's fee formula (DEP-13) | As deposits-rust has it |
| 26 | Early release of a failed payment (v10) | Yes |
| 27 | DEP-05's sentence on cosigning two updates at one sequence (`two-updates-proposed`) | Drop it |
| 28 | The reason a `DisputeYield` gives; changes the ruling of 2026-11-10 | Option A of three; needs its own answer |
| 29 | The vault's spending tiers (v10; REVIEW.md) | Option 3 |
| 30 | Outsiders seated by a new owner | At most one of three |
| 31 | Which updates must a wallet check? (`wallet-custody-read`) | Only those that decide custody |
| 32 | New withdrawals of the old on-chain kind | Nodes stop accepting them |
| 33 | What a lottery winner owes (v10; ADVERSARIAL.md, "the confiscation's whole arm set") | The records beneath every arm, with the set committed to in the confiscation's `OP_RETURN` |
| 34 | Does the operator sign each Lightning invoice? (`signed-invoices`; `slow-proofs`, `arm-after-read` and `loop-free` build on it) | Yes |
| 35 | Deposit offers at or past `quorum_expiry` (`offer-past-expiry`) | Members refuse to cosign; one cosigned late stays evidence |
| 36 | An acquirer's first vault (`first-vault-floor`) | At least the lottery's output and the declared pledge, less fees |
| 37 | What stops a lottery winner from keeping everything? (v10; REVIEW.md, entry 17) | The old quorum signs the claim, which pays the new vault; it may draw again from 144 blocks; a winner claiming alone after 1008 without a proper vault is punished |
| 38 | Does a depositor's signature name the network as well as the ledger? (v10) | Yes |
| 39 | Reopening a closed deposit (v10; until then members may refuse) | Not before every signature accepted on it has expired |
| 40 | Descriptors that read what neither implementation records | Rust gets heights and balances, as DEP-16 requires; rolling windows, spending by path and a bare `pk_h` are refused at the `DepositOpen` |
| 41 | A lock under an id that is pending already (v10; members refuse one now; `pending-id-v10`) | Non-conforming, and the id of a transfer or withdrawal is the hash of the lock's terms, so nobody can take it first |
| 42 | A dispute entry names an update that isn't on any relay: a judge without a replica (`short-reads-node`) | No verdict, for this release; for v10 a proposal that the accused supplies it in a set time |
| 43 | The work limit when evaluating a descriptor (DEP-16) | A rule, no local policy: 100,000 steps and 1,000 trials |
| 44 | How long does a verdict that rests on silence wait for a relay that is gone? (DEP-06; `lasting-events`) | Half of `dispute_response_blocks`, 72 blocks at most |
| 45 | From when does a judge count the time for an answer to a spend challenge? (`hidden-challenge`) | From its own first sight of the challenge or of the proof, never from the date the challenger wrote |
| 46 | The shares of a forfeited vault for the armers (DEP-06 contradicts itself and DEP-03) | No shares: the section goes, and the command that builds such a spend (`no-forfeit-shares`) |

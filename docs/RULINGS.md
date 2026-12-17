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

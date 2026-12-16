#!/usr/bin/env python3
"""inspect/gen-yield-claim-witness.py: writes the claim_witness cases of inspect/vectors/yield_evidence.json
(DEP-06 "What a yield must say", reason 1 under confirmed-vault-v10) from the real claims of
inspect/vectors/acquire_author.json (gen-acquire-author.lisp).  The vector's other cases are left as
they are.  Run from the repository's root: python3 -I inspect/gen-yield-claim-witness.py"""
import hashlib, json, struct

V = "inspect/vectors/"
V9, V10 = "yield-evidence-v9", "confirmed-vault-v10"


def sha2(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def parse(raw):
    """A segwit transaction as the vector writes one: txid, inputs with their witness, outputs."""
    at = 0

    def take(n):
        nonlocal at
        at += n
        assert at <= len(raw)
        return raw[at - n:at]

    def var():
        n = take(1)[0]
        return n if n < 0xfd else int.from_bytes(take({0xfd: 2, 0xfe: 4, 0xff: 8}[n]), "little")

    version = take(4)
    assert take(2) == b"\x00\x01"
    start = at
    inputs = []
    for _ in range(var()):
        txid, vout = take(32)[::-1].hex(), struct.unpack("<I", take(4))[0]
        take(var())
        inputs.append({"txid": txid, "vout": vout, "sequence": struct.unpack("<I", take(4))[0]})
    outputs = []
    for _ in range(var()):
        take(8)
        outputs.append(take(var()).hex())
    body = raw[start:at]
    for i in inputs:
        i["witness"] = [take(var()).hex() for _ in range(var())]
    txid = sha2(version + body + take(4))[::-1].hex()
    assert at == len(raw)
    return {"txid": txid, "inputs": inputs, "outputs": outputs}


authors = {c["name"]: c for c in json.load(open(V + "acquire_author.json"))["cases"]}
cases = []


def case(name, source, yielder, verdicts, targets=(), pledges=(), arm_round=1, heights=None, yield_height=120, bare=False):
    """SOURCE's claim named as lost_to by YIELDER, under v10 and v9: VERDICTS their (verdict, why)."""
    s = authors[source]
    txs = [parse(bytes.fromhex(t["hex"])) for t in s["txs"]]
    claim = next(t for t in txs if t["txid"] == s["claim_txid"])
    if bare:
        for i in claim["inputs"]:
            i["witness"] = []
    heights = heights or [100 + 5 * n for n in range(len(txs))]
    for rs, (verdict, why) in zip((V10, V9), verdicts):
        cases.append({
            "name": f"{name} ({rs})", "ruleset": rs, "reasons": {"lost_to": s["claim_txid"]},
            "fold": "accept", "verdict": verdict, "why": why,
            "yield_height": yield_height, "arm_round": arm_round,
            "yielder": {"xonly": yielder, "targets": list(targets),
                        "pledges": [{"txid": p.split(":")[0], "vout": int(p.split(":")[1])} for p in pledges]},
            "vaults": s["vaults"],
            "txs": [{"txid": t["txid"], "height": h, "inputs": t["inputs"], "outputs": t["outputs"]} for t, h in zip(txs, heights)],
            "dispute": {"reason": "non_conforming_update", "last_valid_sequence": 10},
            "quorum_begins": [], "participants": [], "ledger": "1d" * 32, "fork_enter_seq": 11, "enters": []})


def author(source):
    return authors[source]["author"][2:]


def pays(source):
    s = authors[source]
    return next(t for t in map(parse, (bytes.fromhex(t["hex"]) for t in s["txs"])) if t["txid"] == s["claim_txid"])["outputs"][0]


VALID, OWN, NOT = ("valid", "valid"), ("invalid", "own-claim"), ("invalid", "not-a-claim")
WAIT, EARLY = ("pending", "unconfirmed"), ("invalid", "early")

# the two abuses of declared addresses: one claim, the winner's, paying a loser's target_reserves
odd, odd_loser = "own claim paying a loser's address, with no collateral", "that loser, whose address it pays"
case("the winner's claim pays the target_reserves the loser declared: the loser's honest yield",
     odd, author(odd_loser), (VALID, OWN), targets=[pays(odd)])
case("the winner names its own claim, which pays an address it did not declare",
     odd, author(odd), (OWN, VALID), targets=["5120" + author(odd)])

full, loser = "own claim, every participant revealed", "another's claim: a loser names the winner's"
pledge = authors[full]["declared_pledges"]
case("a loser names the winner's claim", full, author(loser), (VALID, VALID), targets=authors[loser]["declared_targets"])
case("a loser whose later arm declared the collateral the winner's claim spends",
     full, author(loser), (VALID, OWN), pledges=pledge)
case("the winner names its own claim, paying and spending what it declared",
     full, author(full), (OWN, OWN), targets=authors[full]["declared_targets"], pledges=pledge)
case("the claim's witness is unknown to the judge: no verdict yet", full, author(loser), (WAIT, VALID), bare=True)
case("an unconfirmed claim: no verdict yet", full, author(loser), (WAIT, WAIT), heights=[100, None])
case("a claim confirmed after the yield was signed", full, author(loser), (EARLY, EARLY), yield_height=104)

subset = "own claim through a revealer-subset leaf"
case("a revealer-subset claim: its winner names it", subset, author(subset), (OWN, VALID))
case("a revealer-subset claim: the other revealer", subset, author("the other revealer"), (VALID, VALID))
case("a revealer-subset claim: the one that withheld", subset, author("the one that withheld"), (VALID, VALID))
sole = "sole participant: own claim"
case("a sole participant names its own claim", sole, author(sole), (OWN, VALID))
case("another names the sole participant's claim", sole, author("sole participant: another's"), (VALID, VALID))

r2 = "later round: own claim of round 2"
case("a round-2 claim: its winner names it", r2, author(r2), (OWN, VALID), arm_round=2)
case("a round-2 claim: a loser of round 2", r2, author("later round: a loser of round 2"), (VALID, VALID), arm_round=2)
case("a claim of a round before the yielder's arm: the round is read first",
     full, author(full), (("invalid", "earlier-round"),) * 2, arm_round=2)
case("the voters' recovery leaf pays a participant: no claim",
     "the voters' recovery leaf pays a participant: no claim", "02" * 32, (NOT, VALID))

path = V + "yield_evidence.json"
v = json.load(open(path))
mark = " `claim_witness`: "
v["_doc"] = v["_doc"].split(mark)[0] + mark + (
    "cases of the same form for lost_to under confirmed-vault-v10 (ruled 2026-12-16), each also under "
    "yield-evidence-v9, with the claims of acquire_author.json: `witness` is an input's stack (hex, [] when the "
    "judge's chain gives none). Under confirmed-vault-v10 the last lost_to check reads the claim's input-0 "
    "witness and neither `targets` nor `pledges`: unconfirmed (pending: no witness), not-a-claim (spent through no "
    "claim leaf), own-claim (its claimant is the yielder's xonly). Generated by cl-deposits inspect/gen-yield-claim-witness.py.")
v["claim_witness"] = cases
with open(path, "w") as o:
    o.write(json.dumps(v, indent=1, ensure_ascii=False) + "\n")
print(f"wrote {len(cases)} cases")

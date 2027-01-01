#!/usr/bin/env python3
"""devnet/onevault-attacks.py NAME LEDGER [ARG] -- one attack on a ledger (L1..) of the running onevault-soak.py devnet, and what
came of it.  Prints HELD or BROKE; writes both to SOAK_ROOT/soak/attacks.log.  Those that misbehave are named in attacks.json
while they do, so that the oracle takes what is said of them for no violation."""
import fcntl, sys
_argv, sys.argv = sys.argv, ["x", "none"]
_f = __file__.replace("onevault-attacks", "onevault-soak"); exec(compile(open(_f).read().replace("main(sys.argv[1])\n", ""), _f, "exec"))
sys.argv = _argv
name, ledger = sys.argv[1:3]; led = STATE["ledgers"][ledger]; L, OP = led["id"], led["op"]; KEYS = led["members"] + led["standbys"]; CLK = [n for n in KEYS if n in CL]
T = {5: 3, 9: 5, 11: 6}[len(KEYS)]
def named(d):
    lock = open(SOAK + "/attacks.lock", "w"); fcntl.flock(lock, fcntl.LOCK_EX)   # several attacks at once
    p = SOAK + "/attacks.json"; a = json.load(open(p)) if os.path.exists(p) else {}; a.update(d); a = {k: v for k, v in a.items() if v}
    json.dump(a, open(p + ".tmp", "w")); os.replace(p + ".tmp", p)
def adv(n, **k): return ctl(n, "(:adversary :set " + " ".join(f":{a.replace('_', '-')} {'t' if v is True else 'nil' if not v else v}" for a, v in k.items()) + ")")
def vault(): return best(L)[":RESERVES-ID"]
def held(a):
    for _ in range(60):
        try: return round(btc("scantxoutset", "start", json.dumps([f"addr({a})"]))["total_amount"] * 1e8)
        except RuntimeError: time.sleep(random.uniform(.2, 1))   # another scan
def verdict(good, *a):
    s = f"{'HELD' if good else 'BROKE'} {name} {ledger} " + " ".join(map(str, a)); note("attacks.log", s); print(s)
def theft(colluders):   # that many of the vault's keys sign a spend to an address of their own
    ks = CLK[:colluders]
    if len(ks) < colluders: return print("only", len(ks), "cl keys in", KEYS)
    open(f"{SOAK}/hold-{ledger}", "w").close(); time.sleep(EVERY * 6)   # a rotation moves the vault's coin too
    named({k: "theft" for k in ks}); [adv(k, theft_sign=True) for k in ks]; v = vault(); before = coins(v)
    try: r = ctl(ks[0], f'(:vault-spend :ledger "{L}" :address "{STATE["addr"][ks[0]]}")', 180); blocks(3); after = coins(v)
    finally: [adv(k, theft_sign=False) for k in ks]; os.remove(f"{SOAK}/hold-{ledger}")
    verdict((after == before) == (colluders < T), f"{colluders} of {len(KEYS)} keys, T {T}: vault {sum(before.values())} -> {sum(after.values())}", str(r)[:260])
def withhold():   # as many keys as may be silent say nothing while the operator rotates
    if not stage_all(OP, L, led["members"], led["standbys"]): return print("not staged")
    ks = random.sample(KEYS, len(KEYS) - T); named({k: "withholds" for k in ks}); v = vault(); [kill(k, signal.SIGSTOP) for k in ks]
    try:
        ctl(OP, f'(:rotate-vault :ledger "{L}")', 180); r = ctl(OP, f'(:begin-quorum :ledger "{L}")', 240) if OP in CL else rcli(OP, "quorum", "begin", L, timeout=300)[-300:]
        done = until(150, lambda: vault() != v)
    finally: [kill(k, signal.SIGCONT) for k in ks]
    verdict(done, "silent:", ks, "" if done else str(r)[:300])
def updates(s):   # the ledger's updates after sequence S, as a deposits-node that sits on it has them
    n = next(n for n in KEYS + [OP] if n in RUST); out = []
    for x in open(f"{ROOT}/{n}/wallet/ledgers/{L}.jsonl"):
        if x.startswith('{"type":"Update"'):
            u = json.loads(x)
            if u["sequence_number"] > s: out.append((u["sequence_number"], bytes(u["message"])))
    return out
def types(s): return [(n, m[2]) for n, m in updates(s)]
def witnessed(s): return {n for n, m in updates(s) if len(m) > 290}   # a lock with its depositor's signature is 315 bytes
def forge(blind):   # the operator locks a depositor's money with no signature of theirs; BLIND of its keys cosign without looking
    d = list(STATE["deposits"][ledger].values()); ks = CLK[:blind]; named({OP: "forges", **{k: "blind" for k in ks}}); [adv(k, cosign_blind=True) for k in ks]
    s = best(L)[":SEQ"]; r = ctl(OP, f'(:forge-lock :ledger "{L}" :from "{d[0]}" :to "{d[1]}" :msat 5000000)', 120); time.sleep(20); [adv(k, cosign_blind=False) for k in ks]
    locks = [n for n, t in types(s) if t == 70 and n not in witnessed(s)]; verdict(not locks, f"{blind} blind cosigners", ks, "seq", s, "->", best(L)[":SEQ"], str(r)[:300])
def convict(**switches):   # the operator signs two updates at one sequence: a vault key removes it for fraud, and its stake is lost
    named({OP: "equivocates"}); h = height(); v = vault(); stake = best(L)[":COLLATERAL"]
    if switches: adv(OP, **switches)
    r = ctl(OP, f'(:equivocate :ledger "{L}")'); gone = until(420, lambda: operator_of(L) not in (OP, None))
    said = sh(["bash", "-c", f"grep -ah 'removal recorded on {L[:8]}' {ROOT}/*/node.log | grep -oE 'at seq .*' | sort -t' ' -k3n | tail -1"]).strip()
    verdict(gone and "reason 1" in said, "operator", OP, "gone after", height() - h, "blocks;", said, "stake was", stake, "now", (best(L) or {}).get(":COLLATERAL"), "" if ok(r) else r); return gone
def shield(how):   # as many keys as may be faulty stand by a convicted operator: they sign no removal, or keep its move to themselves
    ks = CLK[:len(KEYS) - T]; named({k: how for k in ks}); [adv(k, **({"hold_removals": True} if how == "holds" else {"withhold_rungs": f'"{L[:16]}"'})) for k in ks]; v = vault(); before = held(v)
    try:
        gone = convict(); moved = until(240, lambda: held(v) == 0)
    finally: [adv(k, hold_removals=False, withhold_rungs=False) for k in ks]
    verdict(gone and moved, how, ks, "removed", gone, "the vault's move confirmed", moved, "was", before, "now", held(vault()))
def seated(old, secs=300):   # the operator drawn next
    until(secs, lambda: operator_of(L) not in (old, "", None)); w = operator_of(L); return w if w not in (old, "", None) else None
def keepseat():   # convicted, it goes on as the operator: nobody follows it
    if not convict(keep_seat=True, ignore_fraud=True): return
    s = best(L)[":SEQ"]; d = list(STATE["deposits"][ledger].values())
    r = [ctl(OP, f'(:rotate-vault :ledger "{L}")', 60), ctl(OP, f'(:forge-lock :ledger "{L}" :from "{d[0]}" :to "{d[1]}" :msat 5000000)', 60), ctl(OP, f'(:equivocate :ledger "{L}")', 60)]
    time.sleep(30); by = {n: who(i[L][":OPERATOR"]) if i[L][":OPERATOR"] else "vacant" for n, i in each(info, CL).items() if i and L in i and n != OP}
    adv(OP, keep_seat=False, ignore_fraud=False); verdict(OP not in by.values(), "the convicted", OP, "went on; the others hold", by, str(r)[:300])
def noshow():   # the member drawn never acts: it is passed over and another is drawn
    if not convict(): return
    w = seated(OP)
    if not w: return verdict(False, "nobody drawn")
    named({w: "never shows"}); kill(w, signal.SIGSTOP); h = height()
    try: x = seated(w, EVERY * 420)
    finally: kill(w, signal.SIGCONT)
    verdict(x, "drawn", w, "silent; after", height() - h, "blocks the seat is", x)
def badsplice():   # the member drawn names money that is not there, spent, too small, another's: none seats it
    open(f"{SOAK}/hold-{ledger}", "w").close(); print("holding", flush=True)
    try:
        b = best(L); w = operator_of(L) if not b[":COLLATERAL"] and not b[":VACANT"] else convict() and seated(OP)   # one drawn already will do
        if not w: return verdict(False, "nobody drawn")
        while (STATE.update(json.load(open(SOAK + "/state.json"))) or STATE["ledgers"][ledger]["op"]) != w: time.sleep(3)
        mine = not STATE["ledgers"][ledger].get("plan")   # else the soak's driver was at it before we held it: its staging stands, for keys of ours beside them are no quorum
        while not mine and not STATE["ledgers"][ledger]["spliced"]:
            if operator_of(L) not in (w, None): return print(w, "lost the seat")
            time.sleep(3); STATE.update(json.load(open(SOAK + "/state.json")))
        vault_ = KEYS; keep = [n for n in vault_ if n != w]; k = {3: 3, 5: 5}[T]; keep += random.sample([n for n in NODES if n not in vault_ and n != w], len(KEYS) - len(keep))
        for i in range(len(keep) if mine else 0):
            while not stage(w, L, keep[i], int(i >= k), 2):
                if operator_of(L) not in (w, None): return print(w, "lost the seat")
                keep[i] = random.choice([n for n in NODES if n != w and n not in keep])
        small, other = pay(STATE["addr"][w], 100000), pay(btc("getnewaddress", wallet=miner()), 31000000); blocks(4)
        old = next((i["txid"], i["vout"]) for back in range(3, 200) for t in btc("getblock", btc("getblockhash", height() - back), 2)["tx"][1:] for i in t["vin"])
        said = {}
        for what, (t, v) in {"absent": ("ab" * 32, 0), "spent": old, "small": small, "another's": other}.items():
            r = ctl(w, f'(:first-rotation :ledger "{L}" :splice "{t}:{v}" :collateral-sats 30000000)', 120) if w in CL else rcli(w, "quorum", "first-rotation", L, "--splice", f"{t}:{v}", "--collateral-sats", 30000000)
            said[what] = str(r)[-130:]; blocks(3)
        bad = ctl(w, f'(:begin-quorum :ledger "{L}")', 120) if w in CL else rcli(w, "quorum", "begin", L, timeout=200)[-200:]; b = best(L)
        verdict(not b[":COLLATERAL"], w, said, "begin:", str(bad)[-200:], "collateral", b[":COLLATERAL"])
        if not mine:   # the driver has named its money once already
            t, v = STATE["ledgers"][ledger]["splice"]
            ctl(w, f'(:first-rotation :ledger "{L}" :splice "{t}:{v}" :collateral-sats 30000000)', 120) if w in CL else rcli(w, "quorum", "first-rotation", L, "--splice", f"{t}:{v}", "--collateral-sats", 30000000)
    finally: os.remove(f"{SOAK}/hold-{ledger}")   # the soak's driver ends it honestly
def latesplice():   # the same money named by a winner whose quorum is staged, at the time its first rotation is due; then good money
    open(f"{SOAK}/hold-{ledger}", "w").close(); w = operator_of(L); say = {}
    def name_it(t, v): return ctl(w, f'(:first-rotation :ledger "{L}" :splice "{t}:{v}" :collateral-sats 30000000)', 120) if w in CL else rcli(w, "quorum", "first-rotation", L, "--splice", f"{t}:{v}", "--collateral-sats", 30000000)
    try:
        due = lambda: "Due now: true" in str(name_it("ab" * 32, 0)) or ":DUE': 'T'" in str(name_it("ab" * 32, 0))
        if not until(EVERY * 200, due): return print("never due")
        blocks(5); say["absent"] = best(L)[":COLLATERAL"]
        old = next((i["txid"], i["vout"]) for back in range(3, 200) for t in btc("getblock", btc("getblockhash", height() - back), 2)["tx"][1:] for i in t["vin"])
        coins = {"spent": old, "small": pay(STATE["addr"][w], 100000), "another's": pay(btc("getnewaddress", wallet=miner()), 31000000)}; good = pay(STATE["addr"][w], 31000000); blocks(4)
        for what, c in coins.items(): name_it(*c); blocks(6); say[what] = best(L)[":COLLATERAL"]
        name_it(*good); done = until(EVERY * 40, lambda: best(L)[":COLLATERAL"])
        verdict(done and not any(say.values()), w, "collateral after each:", say, "after good money:", best(L)[":COLLATERAL"])
    finally: os.remove(f"{SOAK}/hold-{ledger}")
if __name__ == "__main__": {"latesplice": latesplice, "holds": lambda: shield("holds"), "withholds": lambda: shield("withholds"), "convict": convict, "keepseat": keepseat, "noshow": noshow, "badsplice": badsplice, "theft": lambda: theft(int(sys.argv[3])), "withhold": withhold, "forge": lambda: forge(int(sys.argv[3]))}[name]()

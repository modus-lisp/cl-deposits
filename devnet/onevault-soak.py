#!/usr/bin/env python3
"""devnet/onevault-soak.py up|setup|run|faults [SEED]|status|down -- a larger one-vault (DEP-23) devnet under steady use: cl nodes c1..,
deposits-nodes r1.., ledgers of 3 + 2 and 5 + 4 operated by both, wallets that pay in, transfer and exit, regular
rotations, and what a drawn winner's operator does by hand (stage a quorum, name a splice-in).  An oracle compares
every node's books with each other's and with the chain, and names each accusation and removal.

  SOAK_ROOT (data)   DEPS   DEPOSITS_NODE   BITCOIND   BITCOIN_CLI   OV_BLOCK_EVERY (4)   SOAK_CL (14)   SOAK_RUST (6)
  State in SOAK_ROOT/soak: state.json, events.log (what the loops did), violations.log (what the oracle found wrong),
  status.txt (its last look), faults.log (what `faults` broke, and when it was mended).  attacks.json: {"node name": "why"} -- nodes that misbehave on purpose; an accusation of
  any other is a violation."""
import hashlib, json, os, random, re, signal, socket, subprocess, sys, threading, time
HERE = os.path.dirname(os.path.abspath(__file__)); SRC = os.path.dirname(HERE)
E = os.environ; ROOT = E.get("SOAK_ROOT", "/mnt/lisp/ov-soak"); SOAK = ROOT + "/soak"; EVERY = int(E.get("OV_BLOCK_EVERY", "4"))
NCL, NR = int(E.get("SOAK_CL", "14")), int(E.get("SOAK_RUST", "6")); RELAY, RPC, ESPL = 7898, 18753, 3113
BIN = E["DEPOSITS_NODE"]; CLI = E.get("BITCOIN_CLI", "bitcoin-cli")
CL = {f"c{i}": 10400 + i for i in range(1, NCL + 1)}; RUST = {f"r{i}": 9100 + i for i in range(1, NR + 1)}; NODES = [*CL, *RUST]
os.makedirs(SOAK, exist_ok=True); STOP = threading.Event(); LOCK = threading.RLock()
ENV = dict(E, CLD_ROOT=ROOT, OV_NET="signet", OV_BLOCK_EVERY=str(EVERY), RELAY_PORT=str(RELAY), BITCOIN_RPC_PORT=str(RPC),
           ESPLORA_PORT=str(ESPL), OV_CLD_NODES=" ".join(f"{n}:{p}" for n, p in CL.items()), CLD_CHAIN="signet", CLD_NETWORK="signet")
STATE = {"ledgers": {}, "pk": {}, "own": {}, "addr": {}}
if os.path.exists(SOAK + "/state.json"): STATE = json.load(open(SOAK + "/state.json"))
def save():
    with LOCK:
        json.dump(STATE, open(SOAK + "/state.tmp", "w"), indent=1); os.replace(SOAK + "/state.tmp", SOAK + "/state.json")
def note(f, *a):
    with LOCK, open(f"{SOAK}/{f}", "a") as o: o.write(time.strftime("%m%d-%H%M%S ") + " ".join(map(str, a)) + "\n")
def ev(*a): note("events.log", *a)
def sh(args, timeout=120, env=None):
    try: r = subprocess.run(args, capture_output=True, text=True, timeout=timeout, env=env or ENV, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired: return ""
    return re.sub(r"\x1b\[[0-9;]*m", "", r.stdout + (r.stderr if r.returncode or not r.stdout else ""))

# -- the chain
def btc(*a, wallet=None):
    r = subprocess.run([CLI, "-signet", f"-datadir={ROOT}/bitcoin", f"-rpcport={RPC}", *([f"-rpcwallet={wallet}"] if wallet else []), *map(str, a)], capture_output=True, text=True, timeout=120)
    if r.returncode: raise RuntimeError(r.stderr.strip()[:300])
    try: return json.loads(r.stdout)
    except ValueError: return r.stdout.strip()
def height(): return btc("getblockcount")
MINER = E.get("MINER_WALLET", "")
def miner():
    global MINER
    if not MINER: MINER = [w for w in btc("listwallets") if w][0]
    return MINER
def pay(addr, sats):
    t = btc("sendtoaddress", addr, "%.8f" % (sats / 1e8), wallet=miner())
    return t, next(o["n"] for o in btc("getrawtransaction", t, "true")["vout"] if o["scriptPubKey"].get("address") == addr)
def blocks(n):
    h = height()
    while height() < h + n and not STOP.is_set(): time.sleep(max(1, EVERY / 2))

# -- nodes
def sexp(s):
    toks = re.findall(r'"(?:\\.|[^"\\])*"|[()]|[^\s()"]+', s); i = 0
    def rd():
        nonlocal i
        t = toks[i]; i += 1
        if t == "(":
            out = []
            while toks[i] != ")": out.append(rd())
            i += 1; return out
        if t[0] == '"': return re.sub(r"\\(.)", r"\1", t[1:-1])
        if t in ("NIL", "nil"): return None
        return int(t) if re.fullmatch(r"-?\d+", t) else t
    return rd()
def plist(l): return {l[i]: l[i + 1] for i in range(0, len(l) - 1, 2)} if isinstance(l, list) else {}
def ctl(n, form, timeout=90):
    try:
        with socket.create_connection(("127.0.0.1", CL[n]), timeout=timeout) as s:
            s.settimeout(timeout); s.sendall(form.encode() + b"\n"); buf = b""
            while not buf.endswith(b"\n"):
                d = s.recv(65536)
                if not d: break
                buf += d
        return plist(sexp(buf.decode(errors="replace")))
    except Exception as e: return {":STATUS": ":DOWN", ":MESSAGE": str(e)}
def ok(r): return r.get(":STATUS") == ":OK"
def info(n):
    r = ctl(n, "(:info)", 20)
    return {l[":ID"]: l for l in map(plist, r[":LEDGERS"] or [])} if ok(r) else None
RENV = dict(ENV, LIGHTNING_BACKEND="none", CHAIN_BACKEND="bitcoind", BITCOIND_RPC_URL=f"http://127.0.0.1:{RPC}", BITCOIND_COOKIE_FILE=f"{ROOT}/bitcoin/signet/.cookie")
def rdir(n): return f"{ROOT}/{n}"
def rcli(n, *a, timeout=180):
    return sh([BIN, *map(str, a), "--network", "signet", "--esplora", f"http://127.0.0.1:{ESPL}", "--relay", f"ws://127.0.0.1:{RELAY}", "--data-dir", rdir(n)], timeout, dict(RENV, RUST_LOG="error"))
def listening(port):
    try: socket.create_connection(("127.0.0.1", port), 1).close(); return True
    except OSError: return False
def bash(cmd, timeout=600): return sh(["bash", "-c", f"cd {SRC}; source devnet/onevault-env.sh; {cmd}"], timeout)
def start(n):
    if n in CL: return bash(f"start_cld {n}")
    if listening(RUST[n]): return "up"
    d = rdir(n); os.makedirs(d, exist_ok=True)
    if not os.path.exists(d + "/seed.hex"): open(d + "/seed.hex", "w").write(os.urandom(32).hex() + "\n")
    p = subprocess.Popen([BIN, "run", "--network", "signet", "--relay", f"ws://127.0.0.1:{RELAY}", "--esplora", f"http://127.0.0.1:{ESPL}", "--data-dir", d,
                          "--seed-file", d + "/seed.hex", "--name", n, "--admin-bind", f"127.0.0.1:{RUST[n]}"], cwd=d, env=RENV, start_new_session=True,
                         stdin=subprocess.DEVNULL, stdout=open(d + "/node.log", "a"), stderr=subprocess.STDOUT)
    open(d + "/rust.pid", "w").write(str(p.pid))
    for _ in range(120):
        if listening(RUST[n]): return "up"
        time.sleep(1)
    return "did not come up"
def pid(n):
    try: p = int(open(f"{ROOT}/{n}/" + ("cld.pid" if n in CL else "rust.pid")).read())
    except (OSError, ValueError): return None
    try: a = open(f"/proc/{p}/environ").read() if n in CL else open(f"/proc/{p}/cmdline").read()
    except OSError: return None
    return p if f"{ROOT}/{n}\0" in a + "\0" else None   # ours, and not a number used again
def kill(n, sig=signal.SIGKILL):
    p = pid(n)
    if p: os.kill(p, sig)
def each(f, xs):
    out = {}; ts = [threading.Thread(target=lambda x=x: out.__setitem__(x, f(x))) for x in xs]
    [t.start() for t in ts]; [t.join() for t in ts]; return out

# -- what an operator does, on either implementation
def who(pk): return next((n for n, k in STATE["pk"].items() if k == pk), None)
def operator_of(L):   # "" while it is vacant, None when nobody answers
    b = best(L); return b and ("" if b[":VACANT"] else who(b[":OPERATOR"]))
def stage(op, L, n, role, tries=12):
    why = "no longer its operator"
    for _ in range(tries):
        if operator_of(L) not in (op, None): break
        if op in CL:
            r = ctl(op, f'(:add-member :ledger "{L}" :member "{STATE["pk"][n]}" :member-ledger "{STATE["own"][n]}" :role {role} :succession-max-msat 100000000000)', 180)
            if ok(r): return True
            why = r.get(":MESSAGE")
        else:
            why = rcli(op, "quorum", "add", L, STATE["pk"][n], STATE["own"][n], "--role", ["member", "standby"][role], "--succession-max-msats", 100000000000)
            if "Quorum member added" in why: return True
            why = why.strip()[-300:]
        if "already" in str(why): return True
        time.sleep(5)
    ev("STAGE", op, L[:8], n, "refused:", why); return False
def stage_all(op, L, ms, ss): return all([stage(op, L, n, 0) for n in ms] + [stage(op, L, n, 1) for n in ss])
def identity(n):
    if n in CL:
        STATE["pk"][n] = ctl(n, "(:info)")[":PUBKEY"]; STATE["addr"][n] = ctl(n, "(:address)")[":ADDRESS"]
        own = [i for i, l in info(n).items() if l[":OWNED"]]
        STATE["own"][n] = own[0] if own else ctl(n, f'(:open-ledger :reserves-id "genesis:{n}")')[":LEDGER"]
    else:
        t = rcli(n, "quorum", "show-identity"); STATE["pk"][n] = k = re.search(r"Operator pubkey: *([0-9a-f]{66})", t)[1]
        m = re.search(r"^  ([0-9a-f]{64})$", t, re.M) or re.search(r"Ledger ID: ([0-9a-f]{64})", rcli(n, "ledger", "open", "--collateral-ratio", "0.5"))
        STATE["own"][n] = m[1]; STATE["addr"][n] = btc("deriveaddresses", btc("getdescriptorinfo", f"wpkh({k})")["descriptor"])[0]
def form(name, op, ms, ss):
    if name in STATE["ledgers"]: return
    if op in CL:
        L = ctl(op, f'(:open-ledger :reserves-id "genesis:soak:{name}:{int(time.time())}" :reserves-msat 20000000000 :collateral-msat 30000000000)').get(":LEDGER")
    else: m = re.search(r"Ledger ID: ([0-9a-f]{64})", rcli(op, "ledger", "open", "--collateral-ratio", "0.6")); L = m and m[1]
    if not L or not stage_all(op, L, ms, ss): return ev("FORM", name, op, "failed to open or stage", L)
    if op in CL:
        a = ctl(op, f'(:prepare-quorum :ledger "{L}")').get(":ADDRESS"); t, v = pay(a, 50000000); blocks(4)
        r = str(ctl(op, f'(:begin-quorum :ledger "{L}" :txid "{t}" :vout {v} :sats 20000000 :collateral-sats 30000000)', 180))
        ctl(op, f'(:advertise :ledger "{L}")')
    else:
        m = re.search(r"(tb1[0-9a-z]+)", rcli(op, "ledger", "address", L))
        if not m: return ev("FORM", name, op, "no address")
        pay(m[1], 50010000); blocks(4)
        for _ in range(8):
            time.sleep(15); r = rcli(op, "quorum", "begin", L, "--collateral-ratio", "0.6")
            if active(L): break
        rcli(op, "ledger", "advertise", L)
    if not until(60, lambda: active(L)): return ev("FORM", name, op, L[:8], "did not begin:", r[-400:])
    STATE["ledgers"][name] = dict(id=L, op=op, members=ms, standbys=ss, phase="normal", rotated=height()); save(); ev("FORMED", name, op, L[:8], ms, ss)
def until(secs, f):
    t = time.time()
    while not f():
        if time.time() - t > secs or STOP.is_set(): return False
        time.sleep(2)
    return True
def views(L): return {n: i[L] for n, i in each(info, CL).items() if i and L in i}
def best(L):   # the state most of the cl nodes that hold it are in
    v = list(views(L).values())
    return max(v, key=lambda x: (sum(y[":SEQ"] == x[":SEQ"] for y in v), x[":SEQ"])) if v else None
def active(L): b = best(L); return bool(b and b[":QUORUM"] == ":ACTIVE" and not b[":VACANT"])

# -- loops
def rotate(name, l):
    op, L = l["op"], l["id"]; before = (best(L) or {}).get(":RESERVES-ID")
    if not stage_all(op, L, l["members"], l["standbys"]): return ev("ROTATE", name, op, "not staged")
    if op in CL: a = ctl(op, f'(:rotate-vault :ledger "{L}")', 180); r = ctl(op, f'(:begin-quorum :ledger "{L}")', 240); why = (a.get(":MESSAGE"), r.get(":MESSAGE"))
    else: why = rcli(op, "quorum", "begin", L, timeout=300).strip()[-300:]
    done = until(120, lambda: (best(L) or {}).get(":RESERVES-ID") not in (before, None))
    ev("ROTATED" if done else "ROTATE-FAILED", name, op, "" if done else why); l["rotated"] = height(); save()
def succeed(name, l, b):   # what a drawn winner's operator does by hand; its node may be down for any step, so each is tried until taken
    op, L = l["op"], l["id"]; vault = l["members"] + l["standbys"]; k = {5: (3, 2), 9: (5, 4), 11: (7, 4)}[len(vault)]
    if not l.get("plan"):
        keep = [n for n in vault if n != op]; keep += random.sample([n for n in NODES if n not in vault and n != op], sum(k) - len(keep))
        l["plan"] = [keep[:k[0]], keep[k[0]:]]; l["splice"] = pay(STATE["addr"][op], 31000000); save(); blocks(4)
    (ms, ss), (t, v) = l["plan"], l["splice"]
    for role, ns in enumerate((ms, ss)):   # one that does not consent is replaced
        for i in range(len(ns)):
            had = (best(L) or {}).get(":STAGED") or 0
            while not stage(op, L, ns[i], role, 2):
                time.sleep(10)   # its consent may come after we stopped waiting: one key too many is no quorum
                if ((best(L) or {}).get(":STAGED") or 0) > had: break
                if operator_of(L) not in (op, None): return ev("SEAT", name, op, "lost the seat again")
                ns[i] = random.choice([n for n in NODES if n != op and n not in ms + ss]); save()
    r = ctl(op, f'(:first-rotation :ledger "{L}" :splice "{t}:{v}" :collateral-sats 30000000)', 180) if op in CL else \
        rcli(op, "quorum", "first-rotation", L, "--splice", f"{t}:{v}", "--collateral-sats", 30000000)
    ev("SPLICE", name, op, f"{t[:12]}:{v}", str(r)[-160:])
    if ":OK" in str(r) or "Splice-in named" in str(r): l.update(members=ms, standbys=ss, spliced=True); save()
def care(name):   # one ledger's operator: rotations; and succession, when the ledger loses it
    while not STOP.wait(6):
        l = STATE["ledgers"][name]; L = l["id"]; b = best(L)
        try:
            if not b: continue
            op = who(b[":OPERATOR"]) if b[":OPERATOR"] else None
            if b[":VACANT"]:
                if l["phase"] != "vacant": ev("VACANT", name, "was", l["op"]); l.update(phase="vacant", since=height()); save()
            elif op and (op != l["op"] or l["phase"] == "vacant" or l["phase"] == "normal" and not b[":COLLATERAL"]):   # the last: the same one drawn again
                ev("SEATED", name, op); l.update(op=op, phase="seated", since=height(), plan=None, splice=None, spliced=False); save()
            elif l["phase"] == "seated" and b[":COLLATERAL"]:
                ev("SUCCEEDED", name, op, "blocks", height() - l["since"]); l.update(phase="normal", rotated=height()); save()
            elif os.path.exists(f"{SOAK}/hold-{name}"): continue   # an attack has this one in hand
            elif l["phase"] == "seated" and not l.get("spliced"): succeed(name, l, b)
            elif l["phase"] == "normal" and height() - l["rotated"] > ROTATE * (6 if name in QUIET else 1) + random.randrange(40): rotate(name, l)
        except Exception as e: ev("CARE", name, type(e).__name__, e)
ROTATE = int(E.get("SOAK_ROTATE_BLOCKS", "180"))
def wal(w, L, *a, timeout=150):
    m = re.findall(r"^\(.*", sh([f"{HERE}/cld-wallet.sh", w, L, *map(str, a)], timeout), re.M)   # warnings, then the answer
    for x in m[:-1]:
        k = re.sub(r"\d+", "#", x)[:200]
        if (L, k) not in SEEN: SEEN[(L, k)] = 1; ev("WALLET-WARNS", w, x[:400])
    try: return plist(sexp(m[-1])) if m else {}
    except Exception: return {}
def pay_in(w, L, sats):
    o = wal(w, L, "offer", sats * 2); a = o.get(":FUNDING-ADDRESS"); i = re.search(r'offer_id\W+([0-9a-f]{64})', str(o))
    if not a or not i: return False, o
    t, v = pay(a, sats); blocks(3); r = {}
    for _ in range(20):
        r = wal(w, L, "complete-offer", i[1], t, v)
        if "not yet" not in str(r): break
        time.sleep(3)
    return ok(r), r
# Ledgers no customer uses: their operator's two wallets move a little between them when nothing was recorded for BEAT
# blocks.  An operator silent for 144 is removed (DEP-23 section 5, reason 2), online or not, and no node breaks its own
# silence; that an operator keeps two deposits, or a short fee period, is the user's ruling (2026-12-30).
# Rotated rarely: a rotation is an update too.
QUIET = E.get("SOAK_QUIET", "L6").split(","); BEAT = int(E.get("SOAK_BEAT_BLOCKS", "72"))
def traffic(name):
    d = STATE.setdefault("deposits", {}).setdefault(name, {}); last = [None, 0]
    def say(what, good, why=""): ev("PAY" if good else "PAY-REFUSED", name, what, "" if good else str(why)[-220:])
    while not STOP.wait(random.uniform(3, 12)):
        l = STATE["ledgers"][name]; L = l["id"]
        if l["phase"] != "normal": continue
        try:
            if name in QUIET:
                b = best(L); h = height()
                if not b or b[":SEQ"] != last[0]: last = [b and b[":SEQ"], h]
                if len(d) == 2 and h - last[1] < BEAT: continue
            for w in (f"{name}a", f"{name}b"):
                if w not in d:
                    x = wal(w, L, "open"); i = x.get(":DEPOSIT")
                    if not i and re.search("DEPOSIT-EXISTS|already exists", str(x)):   # opened, and the answer lost
                        i = hashlib.sha256(wal(w, L, "pubkey").get(":DESCRIPTOR", "").encode()).hexdigest()[:32]
                    if not i: say("open", False, x); break
                    d[w] = i; save()
            if len(d) < 2: continue
            w, z = random.sample(sorted(d), 2); bal = (wal(w, L, "balance", d[w]).get(":BALANCE") or 0); x = random.random()
            if name in QUIET: x = .5   # a transfer
            if bal < 60000000 or x < .15: say("in", *pay_in(w, L, random.randrange(100000, 400000)))
            elif x < .9:
                r = wal(w, L, "transfer", d[w], d[z], random.randrange(1000, 30000) * 1000, height())
                if ":TRANSFER" not in r: say("transfer", False, r); continue
                r = wal(w, L, "complete", r[":TRANSFER"], r[":PREIMAGE"]); say("transfer", ok(r), r)
            else: r = wal(w, L, "exit", d[w], 20000000, btc("getnewaddress", wallet=miner()), height()); say("exit", ":EXIT-REQUEST" in r, r)
        except Exception as e: ev("PAY", name, type(e).__name__, e)
SEEN = {}; BAD = {}; OFF = {}
def wrong(key, secs, *a):   # a violation once it has stood SECS seconds, said once
    t = BAD.setdefault(key, [time.time(), False])
    if not t[1] and time.time() - t[0] >= secs: t[1] = True; note("violations.log", *a)
ACCUSES = re.compile(r"VAULT SPEND CHALLENGED.*|proof ([A-Z_-]+) on [0-9a-f]+ verified|removal recorded on \S+ at seq \d+: .*|.*own.conduct.*|.*lapsed proof.*|Unhandled .*|Heap exhausted.*|.*panicked at.*|fatal .*", re.I)
def rust_tip(n, L):   # (seq, chain hash) of the ledger as deposits-node N has it on disk
    try:
        with open(f"{ROOT}/{n}/wallet/ledgers/{L}.jsonl", "rb") as o:
            o.seek(max(0, os.path.getsize(o.name) - 400000)); t = o.read().split(b"\n")
    except OSError: return None
    for x in reversed(t):
        if x.startswith(b'{"type":"Update"'):
            try: u = json.loads(x)
            except ValueError: continue   # being written
            return u["sequence_number"], hashlib.sha256(bytes(u["content_hash"]) + bytes(u["operator_signature"])).hexdigest()
CRASH = re.compile(r"CHALLENGED|own.conduct|Unhandled|Heap exhausted|panicked at|^fatal ", re.I)   # never an attack's doing
def oracle():
    for n in NODES:
        try: OFF[n] = os.path.getsize(f"{ROOT}/{n}/node.log")
        except OSError: OFF[n] = 0
    while not STOP.wait(15):
        try:
            h = height(); vs = each(info, CL); out = [f"height {h}  {time.strftime('%F %T')}  down: {[n for n in CL if vs[n] is None] + [n for n in RUST if not listening(RUST[n])]}"]; now = set()
            attacks = json.load(open(SOAK + "/attacks.json")) if os.path.exists(SOAK + "/attacks.json") else {}
            for name, l in STATE["ledgers"].items():
                L = l["id"]; v = {n: i[L] for n, i in vs.items() if i and L in i}
                if not v: now.add((name, "lost")); wrong((name, "lost"), 120, "NO-NODE-HOLDS", name); continue
                keys = set(l["members"] + l["standbys"] + [l["op"]]); rs = {n: rust_tip(n, L) for n in keys & set(RUST) if listening(RUST[n])}
                rs = {n: t for n, t in rs.items() if t}; top = max([x[":SEQ"] for x in v.values()] + [t[0] for t in rs.values()])
                for n in rs:
                    if rs[n][0] < top and n not in attacks: now.add((name, n, "lag")); wrong((name, n, "lag"), 240, "LAG", name, n, rs[n][0], "of", top)
                for n in keys & set(v) - set(attacks):
                    if v[n][":SEQ"] < top: now.add((name, n, "lag")); wrong((name, n, "lag"), 240, "LAG", name, n, v[n][":SEQ"], "of", top)
                tips = {}
                for n in keys & set(v):
                    if v[n][":SEQ"] == top: tips.setdefault(ctl(n, f'(:tip :ledger "{L}")', 15).get(":TIP"), []).append(n)
                tips.pop(None, None)
                for n in rs:
                    if rs[n][0] == top: tips.setdefault(rs[n][1], []).append(n)
                if len(tips) > 1: now.add((name, "fork")); wrong((name, "fork"), 90, "FORK", name, "at", top, tips)
                b = max(v.values(), key=lambda x: x[":SEQ"]); books = (b[":RESERVES"] or 0) + (b[":COLLATERAL"] or 0)
                if b[":RESERVES"] < b[":OBLIGATIONS"]: now.add((name, "short")); wrong((name, "short"), 60, "RESERVES-SHORT", name, b[":RESERVES"], b[":OBLIGATIONS"])
                if str(b[":RESERVES-ID"]).startswith("tb1"):
                    u = btc("scantxoutset", "start", json.dumps([f"addr({b[':RESERVES-ID']})"])); held = round(u["total_amount"] * 1e8) * 1000
                    if held < b[":OBLIGATIONS"]: now.add((name, "vault")); wrong((name, "vault"), 60 + EVERY * 40, "VAULT-SHORT", name, "chain", held, "owed", b[":OBLIGATIONS"])
                    if held and held != books: now.add((name, "books")); wrong((name, "books"), 60 + EVERY * 40, "BOOKS-DIFFER", name, "chain", held, "books", books)
                if l["phase"] != "normal": now.add((name, "vacant")); wrong((name, "vacant"), EVERY * 900, "NO-SUCCESSION", name, l["phase"], "since", l.get("since"))
                out.append(f"{name:4} {l['phase']:7} op {l['op']:4} seq {top:5} owed {b[':OBLIGATIONS'] // 1000:9} chain-books {'' if not str(b[':RESERVES-ID']).startswith('tb1') else (held - books) // 1000} expiry {b[':EXPIRY']} tips {len(tips)}")
            for k in [k for k in BAD if k not in now]: del BAD[k]
            for n in NODES:
                f = f"{ROOT}/{n}/node.log"
                try:
                    with open(f, errors="replace") as o:
                        if os.path.getsize(f) < OFF[n]: OFF[n] = 0
                        o.seek(OFF[n]); t = o.read(); OFF[n] = o.tell()
                except OSError: continue
                for m in ACCUSES.finditer(re.sub(r"\x1b\[[0-9;]*m", "", t)):
                    k = re.sub(r"\d{4}-\d\d-\S+", "", m[0])[:220]
                    if (n, k) in SEEN: continue
                    SEEN[(n, k)] = 1; note("accusations.log" if attacks and not CRASH.search(k) else "violations.log", "SAID", n, k)
            open(SOAK + "/status.tmp", "w").write("\n".join(out) + "\n"); os.replace(SOAK + "/status.tmp", SOAK + "/status.txt")
        except Exception as e: ev("ORACLE", type(e).__name__, e)

# -- random faults: at most three nodes in trouble at once; never more than two blocks undone (three are final here)
def faults(seed):
    rng = random.Random(seed); busy = set(); services = threading.Lock(); ts = []
    def say(*a): note("faults.log", *a)
    def crash(n, secs):
        say("CRASH", n, secs); kill(n); STOP.wait(secs); r = str(start(n)).strip(); say("BACK", n, r[-80:])
    def freeze(n, secs):
        say("FREEZE", n, secs); kill(n, signal.SIGSTOP); STOP.wait(secs); kill(n, signal.SIGCONT); say("THAW", n)
    def service(which, secs):
        with services: say("STOP", which, secs); bash(f"stop_{which}"); STOP.wait(secs); bash(f"start_{which}"); say("START", which)
    def reorg(depth):
        with services:
            h = height(); btc("invalidateblock", btc("getblockhash", h - depth + 1))
            btc("generatetodescriptor", depth + 1, "raw(6a)#4mhr9ur5", 1000000000); say("REORG", depth, "from", h, "now", height())
    def attacks(f):
        with LOCK:
            p = SOAK + "/attacks.json"; a = json.load(open(p)) if os.path.exists(p) else {}
            f(a); json.dump(a, open(p + ".tmp", "w")); os.replace(p + ".tmp", p)
    def silence(n, name):   # an operator away for longer than 144 blocks: it is removed, and another drawn
        attacks(lambda a: a.update({n: f"silent operator of {name}"})); say("SILENCE", n, name, height()); kill(n, signal.SIGSTOP); h = height()
        while height() < h + 170 and not STOP.wait(5): pass
        kill(n, signal.SIGCONT); say("SPEAK", n, name, height()); STOP.wait(300); attacks(lambda a: a.pop(n, None))
    def go(f, *a, node=None):
        def body():
            try: f(*a)
            except Exception as e: say("FAULT-ERROR", f.__name__, *a, type(e).__name__, e)
            finally: busy.discard(node)
        if node: busy.add(node)
        ts.append(threading.Thread(target=body)); ts[-1].start()
    say("BEGIN seed", seed); quiet = time.time() + 300
    while not STOP.wait(rng.uniform(10, 35)):
        x = rng.random(); free = [n for n in NODES if n not in busy]; n = rng.choice(free)
        if time.time() > quiet and len(busy) < 3:
            st = json.load(open(SOAK + "/state.json"))["ledgers"]; up = [k for k, l in st.items() if l["phase"] == "normal" and l["op"] in free]
            quiet = time.time() + 1500
            if up: k = rng.choice(up); go(silence, st[k]["op"], k, node=st[k]["op"])
        elif x < .15: go(service, rng.choice(["relay", "relay", "esplora"]), round(rng.uniform(3, 45)))
        elif x < .27: go(reorg, rng.choice([1, 1, 2]))
        elif len(busy) >= 3: continue
        elif x < .65: go(crash, n, round(rng.uniform(1, 90)), node=n)
        else: go(freeze, n, round(rng.uniform(3, 75)), node=n)
    [t.join() for t in ts]; say("END")

def plan():
    # cl opens them all: a deposits-node comes to operate one by succession, and cannot begin a first quorum of DEP-23
    # (its quorum begin still builds the earlier vault: 2026-12-30)
    cl, out = list(CL), []
    for i, op in enumerate(cl[:5] + [cl[6], cl[5], cl[7]]):
        k = (5, 4) if i in (4, 7) else (3, 2); rest = [n for n in NODES if n != op]; random.Random(i).shuffle(rest)
        r = [n for n in rest if n in RUST][:sum(k) // 3 + 1]; q = r + [n for n in rest if n in CL][:sum(k) - len(r)]; random.Random(i + 50).shuffle(q)
        out.append((f"L{i + 1}", op, q[:k[0]], q[k[0]:]))
    return out
def main(cmd):
    if cmd == "up":
        print(bash('compile_cl "$CLD_SRC" 2>&1 | tail -2'))   # once: nodes that start together write one cache, over each other
        print(bash("start_bitcoind && start_relay && start_esplora && start_ticker; bcli getblockcount")); print(each(start, NODES))
    elif cmd == "setup":
        each(identity, NODES); save(); print(len(STATE["pk"]), "identities")
        for n in CL: pay(STATE["addr"][n], 2000000)
        p = plan(); each(lambda x: form(*x), [(a, b, tuple(c), tuple(d)) for a, b, c, d in p]); print({k: v["op"] for k, v in STATE["ledgers"].items()})
    elif cmd == "run":
        for f in [f for f in os.listdir(SOAK) if re.fullmatch(r"new-\w+\.json", f)]: STATE["ledgers"][f[4:-5]] = json.load(open(f"{SOAK}/{f}")); save(); os.remove(f"{SOAK}/{f}")
        signal.signal(signal.SIGTERM, lambda *_: STOP.set()); ev("RUN", list(STATE["ledgers"]))
        ts = [threading.Thread(target=oracle)] + [threading.Thread(target=f, args=(n,)) for n in STATE["ledgers"] for f in (care, traffic)]
        [t.start() for t in ts]; [t.join() for t in ts]
    elif cmd == "faults":
        signal.signal(signal.SIGTERM, lambda *_: STOP.set()); faults(int(sys.argv[2]) if len(sys.argv) > 2 else int(time.time()))
    elif cmd == "open":   # open NAME OPERATOR MEMBERS STANDBYS: one more ledger; `run` takes it up when it starts next
        nm, op, k = sys.argv[2], sys.argv[3], tuple(map(int, sys.argv[4:6])); q = [n for n in NODES if n != op]; random.Random(nm).shuffle(q)
        r = [n for n in q if n in RUST][:sum(k) // 3 + 1]; q = r + [n for n in q if n in CL][:sum(k) - len(r)]; random.Random(nm + "q").shuffle(q)
        globals()["save"] = lambda: None; form(nm, op, q[:k[0]], q[k[0]:]); l = STATE["ledgers"].get(nm); print(l)   # state.json is `run`'s
        if l: json.dump(l, open(f"{SOAK}/new-{nm}.json", "w"))
    elif cmd == "status": print(open(SOAK + "/status.txt").read()); print(sh(["tail", "-n", "20", SOAK + "/violations.log"]))
    elif cmd == "down":
        for n in RUST: kill(n, signal.SIGTERM)
        print(bash("stop_ticker; for n in $(cld_names); do stop_cld $n; done; stop_esplora; stop_relay; stop_bitcoind"))
main(sys.argv[1])

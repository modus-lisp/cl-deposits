#!/usr/bin/env python3
"""devnet/bitcoin-cli.py — enough of bitcoin-cli for the devnet scripts, for a machine that
has bitcoind but no bitcoin-cli.  Flags: -regtest|-signet|-testnet, -datadir=, -rpcport=,
-rpcconnect=, -rpccookiefile=, -rpcwallet=, -named, -generate [N].  A string result prints
bare, anything else as JSON; an RPC error goes to stderr with exit status 1."""
import base64, http.client, json, os, sys

def main(argv):
    chain, flags, named, generate, rest = "main", {}, False, False, []
    for i, a in enumerate(argv):
        if rest: rest.append(a)
        elif a in ("-regtest", "-signet", "-testnet"): chain = a[1:]
        elif a == "-named": named = True
        elif a == "-generate": generate = True
        elif a.startswith("-") and "=" in a: k, v = a[1:].split("=", 1); flags[k] = v
        else: rest.append(a)
    port = int(flags.get("rpcport", {"main": 8332, "testnet": 18332, "signet": 38332, "regtest": 18443}[chain]))
    sub = {"main": "", "testnet": "testnet3"}.get(chain, chain)
    cookie = flags.get("rpccookiefile") or os.path.join(flags.get("datadir", os.path.expanduser("~/.bitcoin")), sub, ".cookie")
    try: auth = open(cookie).read().strip()
    except OSError as e: sys.stderr.write("error: %s\n" % e); return 1
    path = "/wallet/" + flags["rpcwallet"] if "rpcwallet" in flags else "/"

    def call(method, params):
        c = http.client.HTTPConnection(flags.get("rpcconnect", "127.0.0.1"), port, timeout=600)
        c.request("POST", path, json.dumps({"jsonrpc": "1.0", "id": "cli", "method": method, "params": params}),
                  {"Authorization": "Basic " + base64.b64encode(auth.encode()).decode(), "Content-Type": "application/json"})
        r = json.loads(c.getresponse().read())
        if r.get("error"): raise RuntimeError("error code: %s\nerror message:\n%s" % (r["error"].get("code"), r["error"].get("message")))
        return r["result"]

    def val(s):
        try: return json.loads(s)
        except ValueError: return s
    try:
        if generate:
            out = call("generatetoaddress", [int(rest[0]) if rest else 1, call("getnewaddress", [])])
        elif not rest:
            sys.stderr.write("error: too few parameters\n"); return 1
        elif named:
            out = call(rest[0], {k: val(v) for k, v in (a.split("=", 1) for a in rest[1:])})
        else:
            out = call(rest[0], [val(a) for a in rest[1:]])
    except (RuntimeError, OSError) as e:
        sys.stderr.write("%s\n" % e); return 1
    if out is None: pass
    elif isinstance(out, str): print(out)
    else: print(json.dumps(out, indent=2))
    return 0

sys.exit(main(sys.argv[1:]))

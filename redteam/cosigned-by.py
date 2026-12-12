#!/usr/bin/env python3
"""redteam/cosigned-by.py LEDGER-FILE TXID PUBKEY... — which PUBKEYs cosigned the update that names
TXID (a QuorumBegin naming its rotation's rung 0, display order) in a cl node's ledger file.

Prints "SEQ NCOSIGS PUBKEY..." per matching update (the PUBKEYs, of those given, among its
cosignatures); nothing when no update names TXID.  Reads the file only.

Why a file and not a node's log: deposits-rust logs a successful response at DEBUG (2841d39,
2026-10-24: "SEND response ... success=true"), so a reference member's cosignature leaves no line
in its INFO log; the cosignatures the operator gathered are the record of who signed.  An update
is a TLV stream (BigSize type, BigSize length): 4 seq (u64 BE), 8 message, 22 cosignatures
(u16 BE 129 || pubkey33 || sig64 || member_ledger_hash32, src/update.lisp)."""
import base64, json, sys


def bigsize(b, p):
    x = b[p]
    if x < 0xfd:
        return x, p + 1
    n = {0xfd: 2, 0xfe: 4, 0xff: 8}[x]
    return int.from_bytes(b[p + 1:p + 1 + n], 'big'), p + 1 + n


def tlv(b):
    p, out = 0, {}
    while p < len(b):
        t, p = bigsize(b, p)
        n, p = bigsize(b, p)
        out[t] = b[p:p + n]
        p += n
    return out


def cosigners(c):
    p, out = 0, []
    while p + 2 <= len(c):
        n = int.from_bytes(c[p:p + 2], 'big')
        out.append(c[p + 2:p + 35].hex())
        p += 2 + n
    return out


def main():
    path, txid, keys = sys.argv[1], bytes.fromhex(sys.argv[2])[::-1], [k.lower() for k in sys.argv[3:]]
    if len(txid) != 32:
        sys.exit('cosigned-by: TXID must be 64 hex digits')
    for b64 in json.load(open(path)):
        f = tlv(base64.b64decode(b64))
        if txid in f.get(8, b''):
            cs = cosigners(f.get(22, b''))
            print(int.from_bytes(f[4], 'big'), len(cs), *[k for k in keys if k in cs])


if __name__ == '__main__':
    main()

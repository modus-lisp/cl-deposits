# cl-deposits

A clean-room Common Lisp implementation of the
[Bitcoin Deposits](https://github.com/bitcoin-deposits/deposits) protocol:
operator-run ledgers published as signed, quorum-cosigned hash chains over
Nostr, backed by Taproot reserves whose transactions are validated with
[cl-consensus](https://github.com/modus-lisp/cl-consensus).  Sibling of
[cl-payments](https://github.com/modus-lisp/cl-payments), whose Lightning node
will serve as the ledgers' Lightning rail.

Every layer is verified against the reference implementation's own artefacts
before it is built on.  The first vector is a real ledger
(`inspect/vectors/ledger_57f60e1dbef339e2.json`): 372 published copies of 52
signed updates, whose hash chain, operator signatures and cosignatures all
verify here byte-for-byte.

## Quick start

cl-deposits loads its sibling repos (cl-consensus, cl-nostr, natrium, secp256k1-fast,
seal, cl-transport, json-simple, pagetree, bobbin) from the directory that holds it, as
in a `kiln sync` workspace, plus Quicklisp's bordeaux-threads and cl-base64.

    bin/test                         # the offline gate suite
    bin/cl-deposits --help           # the daemon
    bin/cl-deposits-wallet --help    # a one-shot wallet

`$LISP` picks the Lisp every command runs on (default `sbcl`).

## Tests

`bin/test` runs the offline gate suite (`asdf:test-system "cl-deposits"`, about five
minutes, most of it the nodes gate idling through cosign and rotation timeouts on
purpose) and exits 0 only if every check passed.  No network; the sockets gate needs
`python3`.  Each gate runs in a fresh `$LISP` and logs to
`$GATE_LOG_DIR/cl-deposits-gate-NAME.log` (default: the temporary directory).

The suite has a `compile` gate (a fresh compile must not warn of an undefined variable)
and six more: `vectors` (codecs, ledger rules, reserves, rotation and lottery scripts
against reference vectors), `nodes` (operator, members, wallets, disputes, escalation
and couriers on an in-process bus), `property` (seeded random operation sequences;
`PROPERTY_SEED` reproduces a run), `chaos` (the same flows over a relay that delays,
reorders and duplicates events; `CHAOS_SEED` reproduces a run), `restart` (nodes stopped
mid-flow and rebuilt from their data dirs) and `sockets` (bitcoind RPC against a fake,
control sockets).  Then the commands' `--help` and bad arguments, in the image.

Run by hand, not by `bin/test`: `inspect/mutate.sh` checks that the ledger and update
gates notice each of two dozen single-rule mutations; `devnet/` runs nodes against
bitcoind and a relay (`devnet/regtest.sh`, the soaks); `redteam/run-all.sh` attacks a
live devnet.

## Commands

    usage: cl-deposits

Run a node (operator, quorum member and wallet side) until killed.  It takes no
arguments; the environment configures it: `CLD_DIR` (data dir, required: `node.key` is
created there if absent), `CLD_RELAYS`, `CLD_CONTROL_PORT` (a localhost control socket
that reads one s-expression per line; see `src/daemon.lisp`), `CLD_NETWORK`,
`CLD_BITCOIN_CLI`, `CLD_MIN_CONFS` and `CLD_LN_CONTROL` (a cl-payments daemon, the
Lightning rail).  `bin/cl-deposits --help` lists them with their defaults.

    usage: cl-deposits-wallet KEYFILE LEDGER ACTION ARGS...

Run one wallet action against a ledger and print the result as one s-expression:
`pubkey`, `open`, `balance`, `transfer`, `complete`, `invoice`, `pay`, `exit`,
`exit-cancel`, `migrate`, `offer`, `complete-offer`, `escalate`.
`bin/cl-deposits-wallet --help` gives each one's arguments.

In a running image the same commands are `(cl-deposits.cli:main '())` and
`(cl-deposits.cli:wallet-main '("KEYFILE" "LEDGER" "pubkey"))`.  The old
`bin/cl-deposits.lisp` and `bin/cl-deposits-wallet.lisp` remain as shims for `devnet/`.

## Design

Threads share nothing (as on [modus](https://github.com/modus-lisp/modus), where
a thread may not store what it made into anything another thread can reach), on
every Lisp: one owner thread holds the nodes and runs their relay lanes, dispute
drives and watches as lanes and timers, pumping whenever it waits; control
clients, relay readers and bitcoind calls are threads that reach it by copied
messages over [bobbin](https://github.com/modus-lisp/bobbin) channels.  The
owner loop is bobbin's (`bobbin.owner`); `src/owner.lisp` re-exports it as
`cl-deposits.owner`, and the same pump drains cl-consensus's net layer.

See `ROADMAP.md` for what exists and what is next, and `UPSTREAM-NOTES.md` for
what we learned about the spec and the reference implementation on the way.

;;;; cl-deposits.asd

(defsystem "cl-deposits"
  :description "A clean-room Common Lisp implementation of the Bitcoin Deposits
                protocol (github.com/bitcoin-deposits/deposits): operator
                ledgers as signed, cosigned hash chains over Nostr, backed by
                Taproot reserves validated with cl-consensus."
  :version "0.0.1"
  :author "ynniv"
  :license "MIT"
  :depends-on ("sb-posix" "natrium" "secp256k1-fast" "bordeaux-threads" "cl-consensus" "cl-nostr" "json-simple" "cl-transport/sockets" "bobbin")
  :serial t
  :components
  ((:module "src"
    :serial t
    :components
    ((:file "owner")   ; one thread owns the nodes: lanes, timers, OWNER-CALL, work threads
     (:file "util")    ; bytes, hex, integers, sha256, tagged hashes
     (:file "tlv")     ; DEP-02: BigSize TLV streams, canonical ordering
     (:file "update")  ; DEP-02: SignedLedgerUpdate, hash chain, signatures
     (:file "operation") ; DEP-02: the 27 ledger operations, typed
     (:file "dep17")   ; DEP-17: canonical operation encoding, depositor signatures
     (:file "dep16")   ; DEP-16: the descriptor calculus — parse, encode, evaluate
     (:file "ledger")  ; DEP-05: the state machine — balances, quorum, locks
     (:file "conformance") ; DEP-16: expiry, nonce window, depositor authorization — ledger rules
     (:file "reserves") ; DEP-03: the Taproot reserves output and its tapscript tiers
     (:file "rotation") ; DEP-03: spending the reserves — rotation, recovery, anchors
     (:file "onevault") ; DEP-23: one multisig vault, removal, succession by draw
     (:file "chain")    ; the chain under the node: Bitcoin by the three files above
     (:file "wire")     ; DEP-04: ledger updates, requests, responses, ads as Nostr events
     (:file "bus")      ; where events go: in-process bus (gates), Nostr relays (devnet)
     (:file "outbox")   ; updates a relay has not confirmed, sent again until it does
     (:file "bolt11")   ; enough BOLT #11 to read a payment hash
     (:file "lightning") ; DEP-10: the Lightning rail — cl-payments backend, invoice attestations
     (:file "fraud")    ; DEP-06: fraud proofs — canonical hashing, verification, JSON
     (:file "node")     ; the node: operator, quorum member, and the wallet side
     (:file "parties")  ; a key is a party by x: one form per party, one update per copy, a ledger's own chain
     (:file "missed")   ; what was published while we were not listening
     (:file "relays-gone") ; a verdict on silence waits for a relay that is gone; what is sent once, until when
     (:file "onevault-node") ; DEP-23 between nodes: a vault key records a removal, the keys sign its move
     (:file "custody-read") ; DEP-04: whose a long ledger is, off the updates that decide it alone
     (:file "relay-gaps") ; what a relay lacks of our ledgers: found by sequence, and published again
     (:file "courier")  ; DEP-13: couriers — two-leg HTLC transfers across ledgers
     (:file "nostr-bus") ; the bus over cl-nostr relays
     (:file "daemon")   ; control socket, bitcoin-cli chain view
     (:file "cli"))))   ; the commands (bin/cl-deposits, bin/cl-deposits-wallet): MAIN returns an exit code
  :in-order-to ((test-op (test-op "cl-deposits/test"))))

;;; The offline gate suite.  Each gate is a fresh $LISP process (inspect/gates.lisp says
;;; why); the commands' argument handling is checked in this image.
(defsystem "cl-deposits/test"
  :description "cl-deposits's offline gates: vectors, nodes, property, chaos, restart, sockets."
  :depends-on ("cl-deposits")
  :serial t
  :components ((:module "inspect"
                :serial t
                :components ((:file "gates")       ; runs inspect/*-test.lisp, one image per gate
                             (:file "cli-test"))))  ; the commands' arguments, in the image
  ;; Each RUN signals an error on a failure: test-op ignores what PERFORM returns.
  :perform (test-op (o c) (uiop:symbol-call :cl-deposits.gates :run)
                          (uiop:symbol-call :cl-deposits.cli-test :run)))

;;;; cl-deposits.asd

(defsystem "cl-deposits"
  :description "A clean-room Common Lisp implementation of the Bitcoin Deposits
                protocol (github.com/bitcoin-deposits/deposits): operator
                ledgers as signed, cosigned hash chains over Nostr, backed by
                Taproot reserves validated with cl-consensus."
  :version "0.0.1"
  :author "ynniv"
  :license "MIT"
  :depends-on ("sb-posix" "natrium" "secp256k1-fast" "bordeaux-threads" "cl-consensus" "cl-nostr" "json-simple" "usocket")
  :serial t
  :components
  ((:module "src"
    :serial t
    :components
    ((:file "util")    ; bytes, hex, integers, sha256, tagged hashes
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
     (:file "lottery")  ; DEP-03/06: the custody lottery scripts, claims, armer shares
     (:file "wire")     ; DEP-04: ledger updates, requests, responses, ads as Nostr events
     (:file "bus")      ; where events go: in-process bus (gates), Nostr relays (devnet)
     (:file "outbox")   ; updates a relay has not confirmed, sent again until it does
     (:file "bolt11")   ; enough BOLT #11 to read a payment hash
     (:file "lightning") ; DEP-10: the Lightning rail — cl-payments backend, invoice attestations
     (:file "fraud")    ; DEP-06: fraud proofs — canonical hashing, verification, JSON
     (:file "node")     ; the node: operator, quorum member, and the wallet side
     (:file "missed")   ; what was published while we were not listening
     (:file "relays-gone") ; a verdict on silence waits for a relay that is gone; what is sent once, until when
     (:file "manifests")   ; our own arm manifests, kept and sent again
     (:file "onevault-node") ; DEP-23 between nodes: a vault key records a removal, the keys sign its move
     (:file "custody")  ; DEP-06 Phase 4: the ledger's operator and chain in a mixed list of updates
     (:file "custody-read") ; DEP-04: whose a long ledger is, off the updates that decide it alone
     (:file "acquire")  ; DEP-06 Phase 4: the acquisition rotation, and the winner's fork as its ledger's base
     (:file "relay-gaps") ; what a relay lacks of our ledgers: found by sequence, and published again
     (:file "courier")  ; DEP-13: couriers — two-leg HTLC transfers across ledgers
     (:file "nostr-bus") ; the bus over cl-nostr relays
     (:file "daemon")   ; control socket, bitcoin-cli chain view
     ))))

;;;; inspect/gen-offer-evidence.lisp — writes inspect/vectors/offer_evidence.json (DEP-06 §The payment,
;;;; §The cosigner): what an uncredited payment's evidence proves against one history and one chain view.
;;;; The same file is deposits-rust's deposits-core/tests/vectors/offer_evidence.json, byte for byte.
;;;; Run after harness.lisp.  Each expectation is written out by hand below, never asked of the verifier.
(in-package #:cl-deposits.test)

(defvar *zero* (make-array 32 :element-type '(unsigned-byte 8) :initial-element 0))
(defun oh (b) (u:bytes->hex b))
(defun okeyof (n) (w:even-y-privkey (tk n)))
(defun opub (n) (up:compressed-pubkey (okeyof n)))
(defvar *a* 101) (defvar *b* 102)                    ; the operator, and who acquires its ledger
(defvar *m1* 111) (defvar *m2* 112) (defvar *m3* 113) (defvar *stranger* 119)
(defvar *lid* (op:compute-ledger-id (opub *a*) "offer-evidence" 50))
(defun oblock (h) (u:sha256 (hx (format nil "~8,'0x" h))))
(defvar *desc* (format nil "pk(~a)" (oh (opub 120))))
(defvar *txid* (u:sha256 (hx "0ffe")))
(defvar *address* (cl-consensus.encoding:segwit-encode "tb" 1 (up:x-only (opub 121))))
(defvar *mainnet* (cl-consensus.encoding:segwit-encode "bc" 1 (up:x-only (opub 121))))       ; the same script
(defvar *regtest* (cl-consensus.encoding:segwit-encode "bcrt" 1 (up:x-only (opub 121))))
(defvar *spk* (lg:segwit-address-spk *address*))

(defun chain-of (specs)
  "Updates (author height op), chained from sequence 0, or from (:from N) when SPECS starts so."
  (let ((prev *zero*) (seq (if (eq (caar specs) :from) (cadr (pop specs)) 0)))
    (loop for (who height op) in specs
          collect (let ((u (up:make-signed-update :operator-id (opub who) :ledger-id *lid* :seq seq :prev-hash prev :message (op:encode-operation op)
                                                  :block-height height :block-hash (oblock height))))
                    (up:sign-operator u (okeyof who)) (setf prev (up:chain-hash u)) (incf seq) u))))
(defun o-open () (list *a* 50 (list :type :ledger-open :operator-id (opub *a*) :reserves-id "offer-evidence" :genesis-block 50
                                    :reserves-amount 10000000 :collateral-amount 15000000)))
(defun o-add (who m height &optional terms)
  (list who height (append (list :type :quorum-add-member :quorum-member (opub m) :quorum-member-signature (make-array 64 :element-type '(unsigned-byte 8) :initial-element 0)
                                 :member-ledger-id (oh (u:sha256 (opub m))) :min-fee-bps 0 :min-fee-fixed 0 :max-fee-period 2016 :membership-until 5000)
                           (and terms (list :service-response-blocks terms)))))
(defun o-quorum (who height &rest members)
  (list who height (list :type :quorum-begin :reserves-id "offer-evidence" :spending-txid (oblock (* 7 height)) :new-outpoint-txid (oblock (* 9 height)) :new-outpoint-vout 0
                         :amount 10000000 :quorum-expiry 5000 :ledger-hash *zero* :quorum-members (mapcar #'opub members) :collateral-amount 15000000)))
(defun o-any (who height) (list who height (list :type :quorum-join :operator-id (opub who) :ledger-id "x" :membership-expires 5000)))
(defun o-credit-op (txid vout)
  (list :type :onchain-credit :txid txid :vout vout :deposit-id (op:deposit-id *desc*) :amount 9000000 :funding-address *address*))
(defun o-credit (txid vout) (list *a* 150 (o-credit-op txid vout)))
(defun o-batch (txid vout) (list *a* 150 (list :type :batch :ops (list (o-credit-op txid vout)))))
(defun o-acquire (height) (list *b* height (list :type :dispute-acquire :new-custodian (opub *b*) :claim-txid (oblock 1) :new-reserves-address "")))

(defun histories ()
  (let ((start (list (o-open) (o-add *a* *m1* 55) (o-quorum *a* 60 *m1*))))
    (list (list "plain" (chain-of (append start (list (o-any *a* 100) (o-any *a* 200) (o-any *a* 300)))))                       ; proof at 200: seq 4
          (list "short terms" (chain-of (list (o-open) (o-add *a* *m1* 55 10) (o-quorum *a* 60 *m1*) (o-any *a* 119) (o-any *a* 120))))
          ;; a member that declared terms of no blocks at all: the proof update at 100 is seq 3
          (list "terms of none" (chain-of (list (o-open) (o-add *a* *m1* 55 0) (o-quorum *a* 60 *m1*) (o-any *a* 100) (o-any *a* 200))))
          (list "from 2 on" (chain-of (list* '(:from 2) (list (o-quorum *a* 60 *m1*) (o-any *a* 100) (o-any *a* 200)))))
          (list "seats a second member at 150" (chain-of (append start (list (o-quorum *a* 150 *m1* *m2*) (o-any *a* 300)))))
          (list "replaced its member at 90" (chain-of (append start (list (o-quorum *a* 90 *m2*) (o-any *a* 200)))))
          (list "ends in an update of another's" (chain-of (append start (list (o-any *b* 200)))))
          (list "credited" (chain-of (append start (list (o-credit *txid* 0) (o-any *a* 200)))))
          (list "credited, as displayed" (chain-of (append start (list (o-credit (reverse *txid*) 0) (o-any *a* 200)))))
          (list "credited in a batch" (chain-of (append start (list (o-batch *txid* 0) (o-any *a* 200)))))
          (list "credited another output" (chain-of (append start (list (o-credit *txid* 1) (o-any *a* 200) (o-credit *txid* 0)))))
          ;; seq 3 replaces m1; 4 the custody change; 5 the new custodian's own quorum
          (list "changed hands at 200" (chain-of (append start (list (o-quorum *a* 90 *m2*) (o-any *a* 190) (o-acquire 200) (o-any *b* 281) (o-quorum *b* 290 *m3*) (o-any *b* 480))))))))

(defun offer-case (&key (operator *a*) (accused operator) (signer *m1*) (says signer) (address *address*) (deadline 500) (sats 9000) (seq 4) (desc *desc*) (signed-desc desc)
                     (block (oblock 110)) (txid *txid*) (lid (oh *lid*)) (min 1000) (max 20000)
                     ;; BY signs the offer, the operator by default, NIL nobody; SIGNED, the terms it signs where they are
                     ;; not the ones shown.  COSIGNED: the signature the member covered instead, or :OLD, the statement
                     ;; a member signed before operators signed.  EDIT: what becomes of the evidence at last.
                     (by operator) signed cosigned (edit #'identity))
  (let* ((oid (u:sha256 (hx "0f"))) (mlh (u:sha256 (hx "3e"))) (dep (op:deposit-id signed-desc))
         (terms (lg:offer-digest lid oid dep address deadline min max))
         (sign (lambda (key digest) (secp:schnorr-sign (okeyof key) digest *zero*)))
         (op-sig (and by (funcall sign by (destructuring-bind (&key (lid lid) (oid oid) (dep dep) (address address) (deadline deadline) (min min) (max max)) signed
                                            (lg:offer-digest lid oid dep address deadline min max)))))
         (sig (funcall sign signer (if (and by (not (eq cosigned :old)))
                                       (lg:signed-offer-cosign-digest terms (opub operator) (or cosigned op-sig) mlh)
                                       (lg:offer-cosign-digest lid oid dep (opub operator) address deadline mlh)))))
    (list :type :uncredited-onchain-payment :accused (oh (opub accused)) :ledger-id lid
          :evidence (funcall edit
                             (append (list :offer-id (oh oid) :deposit-id (oh dep) :descriptor desc :funding-address address
                                           :accused-operator-pubkey (oh (opub operator)) :deadline-block deadline :cosigner-pubkey (oh (opub says)) :cosigner-ledger-hash (oh mlh)
                                           :cosign-signature (oh sig) :txid (oh txid) :vout 0 :amount-sats sats :confirmed-at-block-hash block
                                           :required-confirmations 6 :proof-sequence seq)
                                     (and by (list :min-sats min :max-sats max :operator-signature (oh op-sig))))))))
(defun without (key) (lambda (ev) (loop for (k v) on ev by #'cddr unless (eq k key) append (list k v))))

(defun invoice-case (&key (accused *a*) (signer *m1*) (seq 4) (preimage (u:sha256 (hx "9e"))) (hash (u:sha256 preimage)))
  (let* ((mlh (u:sha256 (hx "3e"))) (dep (op:deposit-id *desc*))
         (sig (secp:schnorr-sign (okeyof signer) (cl-deposits.lightning::invoice-cosign-message (oh *lid*) hash dep 9000000 mlh) *zero*)))
    (list :type :uncredited-lightning-payment :accused (oh (opub accused)) :ledger-id (oh *lid*)
          :evidence (list :invoice "lntb1x" :payment-hash (oh hash) :deposit-id dep :amount-msat 9000000 :cosigner-pubkey (oh (opub signer))
                          :cosigner-ledger-hash (oh mlh) :cosign-signature (oh sig) :preimage (oh preimage) :proof-sequence seq))))

(defun paid (&key (height 110) (spk *spk*) (sats 9000) vault)   ; VAULT: what its transaction pays at output 0
  (let ((o (w:json-object "answer" "paid" "height" height "script" (oh spk) "sats" sats))) (when vault (setf (gethash "vault" o) (oh vault))) o))
(defun no-block (tip) (w:json-object "answer" "no_block" "tip" tip))

(defun cases ()
  "(name history proof chain verdict): VERDICT the sats owed, :INVALID, :UNKNOWN, or T (proven, no sum)."
  (list
   (list "the operator never credited it" "plain" (offer-case) (paid) 9000)
   ;; the cosigner
   (list "cosigned by a stranger" "plain" (offer-case :signer *stranger*) (paid) :invalid)
   (list "a stranger's signature in a member's name" "plain" (offer-case :signer *stranger* :says *m1*) (paid) :invalid)
   (list "cosigned by the operator itself" "plain" (offer-case :signer *a*) (paid) :invalid)
   (list "cosigned by a member seated only after the payment" "seats a second member at 150" (offer-case :signer *m2*) (paid) :invalid)
   (list "by that member, the payment in the block its seat was signed at" "seats a second member at 150" (offer-case :signer *m2* :block (oblock 150)) (paid :height 150) 9000)
   (list "by a member since replaced" "replaced its member at 90" (offer-case) (paid) 9000)
   (list "by a member of a later quorum than the proof update" "changed hands at 200" (offer-case :signer *m2* :seq 2 :block (oblock 1)) (paid :height 1) :invalid)
   (list "the ledger's chain not held from its start" "from 2 on" (offer-case) (paid) :unknown)
   ;; custody
   (list "the former operator's offer, proven against it before the custody change" "changed hands at 200" (offer-case :signer *m2*) (paid) 9000)
   (list "the former operator's offer, against the new one" "changed hands at 200" (offer-case :accused *b* :seq 8) (paid) :invalid)
   (list "the former operator's offer, against it after the custody change" "changed hands at 200" (offer-case :seq 8) (paid) :invalid)
   (list "the new operator's offer, by a member it inherited" "changed hands at 200" (offer-case :operator *b* :signer *m2* :seq 6 :block (oblock 205)) (paid :height 205) 9000)
   (list "the new operator's offer, by a member of a quorum replaced before its time" "changed hands at 200" (offer-case :operator *b* :seq 8 :block (oblock 205)) (paid :height 205) :invalid)
   (list "the new operator's offer, by a member it seated" "changed hands at 200" (offer-case :operator *b* :signer *m3* :seq 8 :block (oblock 290)) (paid :height 290) 9000)
   (list "the new operator's offer, by that member before its seat" "changed hands at 200" (offer-case :operator *b* :signer *m3* :seq 8 :block (oblock 289)) (paid :height 289) :invalid)
   ;; the offer
   (list "the proof update is not the operator's" "ends in an update of another's" (offer-case :seq 3) (paid) :invalid)
   (list "another's offer" "plain" (offer-case :operator *b* :accused *a*) (paid) :invalid)
   (list "another ledger's offer" "plain" (offer-case :lid (oh (oblock 9))) (paid) :invalid)
   (list "the ledger's id in capitals" "plain" (offer-case :lid (string-upcase (oh *lid*))) (paid) :invalid)
   (list "a descriptor not the deposit's" "plain" (offer-case :desc (format nil "pk(~a)" (oh (opub 122))) :signed-desc *desc*) (paid) :invalid)
   (list "an address in capitals" "plain" (offer-case :address (string-upcase *address*)) (paid) :invalid)
   (list "an address that is not one" "plain" (offer-case :address "tb1qnobody") (paid) :invalid)
   (list "a legacy address" "plain" (offer-case :address "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn") (paid) :invalid)
   (list "no update at proof_sequence" "plain" (offer-case :seq 9) (paid) :invalid)
   ;; the descriptor: evidence only when a ledger may open its deposit (DEP-16 §Descriptor validity), by the
   ;; check a member makes before it cosigns the opening, and nothing narrower: the unusual ones count
   (list "a descriptor that is not one" "plain" (offer-case :desc "garbage") (paid) :invalid)
   (list "an empty descriptor" "plain" (offer-case :desc "") (paid) :invalid)
   (list "a key not on the curve" "plain" (offer-case :desc (format nil "pk(02~64,'0d)" 0)) (paid) :invalid)
   (list "a threshold its signers cannot reach" "plain" (offer-case :desc (format nil "thresh(2, ~a)" *desc*)) (paid) :invalid)
   (list "a count below none" "plain" (offer-case :desc (format nil "multi(-1, ~a)" (oh (opub 120)))) (paid) :invalid)
   (list "a count past 32 bits" "plain" (offer-case :desc (format nil "multi(4294967296, ~a)" (oh (opub 120)))) (paid) :invalid)
   (list "a descriptor no ledger may open, and the chain does not answer" "plain" (offer-case :desc "garbage") (w:json-object "answer" "unread") :invalid)
   (list "a descriptor nobody can spend under: valid, so it counts" "plain" (offer-case :desc "or()") (paid) 9000)
   (list "a count of none: valid" "plain" (offer-case :desc (format nil "multi(0, ~a)" (oh (opub 120)))) (paid) 9000)
   (list "the greatest count: valid" "plain" (offer-case :desc (format nil "multi(4294967295, ~a)" (oh (opub 120)))) (paid) 9000)
   (list "a key of one byte: valid" "plain" (offer-case :desc "pk(02)") (paid) 9000)
   (list "spaces and capitals: valid" "plain" (offer-case :desc (format nil " pk( ~a )" (string-upcase (oh (opub 120))))) (paid) 9000)
   (list "longer than an operator promises or most members cosign: valid" "plain" (offer-case :desc (format nil "pk(~a)~a" (oh (opub 120)) (make-string 8200 :initial-element #\Space))) (paid) 9000)
   ;; the operator's signature
   (list "the operator signed nothing" "plain" (offer-case :by nil) (paid) :invalid)
   (list "the operator signed nothing, and the chain does not answer" "plain" (offer-case :by nil) (w:json-object "answer" "unread") :invalid)
   (list "signed by the member that cosigned it" "plain" (offer-case :by *m1*) (paid) :invalid)
   (list "signed by a stranger" "plain" (offer-case :by *stranger*) (paid) :invalid)
   (list "signed by the next operator" "changed hands at 200" (offer-case :signer *m2* :by *b*) (paid) :invalid)
   (list "the operator signed another address" "plain" (offer-case :signed (list :address (cl-consensus.encoding:segwit-encode "tb" 1 (up:x-only (opub 122))))) (paid) :invalid)
   (list "it signed another offer" "plain" (offer-case :signed (list :oid (oblock 1))) (paid) :invalid)
   (list "it signed for another deposit" "plain" (offer-case :signed (list :dep (op:deposit-id "pk(x)"))) (paid) :invalid)
   (list "it signed an offer of another ledger of its own" "plain" (offer-case :signed (list :lid (oh (oblock 9)))) (paid) :invalid)
   (list "it signed an earlier deadline" "plain" (offer-case :signed (list :deadline 109)) (paid) :invalid)
   (list "it signed a higher minimum" "plain" (offer-case :signed (list :min 9001)) (paid) :invalid)
   (list "it signed a lower maximum" "plain" (offer-case :signed (list :max 8999)) (paid) :invalid)
   (list "the member cosigned another signature than the one shown" "plain" (offer-case :cosigned (make-array 64 :element-type '(unsigned-byte 8) :initial-element 7)) (paid) :invalid)
   (list "the member signed the old statement beside the operator's signature" "plain" (offer-case :cosigned :old) (paid) :invalid)
   (list "the operator's signature left out" "plain" (offer-case :edit (without :operator-signature)) (paid) :invalid)
   (list "the minimum left out" "plain" (offer-case :edit (without :min-sats)) (paid) :invalid)
   (list "the maximum left out" "plain" (offer-case :edit (without :max-sats)) (paid) :invalid)
   (list "an empty signature" "plain" (offer-case :by nil :edit (lambda (ev) (append ev (list :min-sats 1000 :max-sats 20000 :operator-signature "")))) (paid) :invalid)
   ;; the range
   (list "the payment is the offer's minimum" "plain" (offer-case :min 9000) (paid) 9000)
   (list "and a sat less" "plain" (offer-case :min 9001) (paid) :invalid)
   (list "the payment is above the maximum: owed whole, until a later ruleset caps it" "plain" (offer-case :max 8999) (paid) 9000)
   ;; the payment
   (list "the block holds no such output" "plain" (offer-case) (w:json-object "answer" "absent") :invalid)
   (list "the output pays another script" "plain" (offer-case) (paid :spk (lg:segwit-address-spk (cl-consensus.encoding:segwit-encode "tb" 1 (up:x-only (opub 122))))) :invalid)
   (list "the output pays less than stated" "plain" (offer-case) (paid :sats 8999) :invalid)
   (list "the evidence states less than was paid" "plain" (offer-case :sats 8999) (paid) :invalid)
   (list "confirmed at the offer's deadline" "plain" (offer-case :deadline 110) (paid) 9000)
   (list "confirmed after it" "plain" (offer-case :deadline 109) (paid) :invalid)
   (list "the proof update exactly the terms later" "plain" (offer-case :block (oblock 128)) (paid :height 128) 9000)
   (list "and a block less" "plain" (offer-case :block (oblock 129)) (paid :height 129) :invalid)
   (list "the ledger's own shorter terms" "short terms" (offer-case) (paid) 9000)
   (list "and a block less than those" "short terms" (offer-case :seq 3) (paid) :invalid)
   ;; terms shorter than a credit takes (DEP-10 §Depth: 6, 3 or 1 confirmations by the network of the
   ;; offer's address, and 6 blocks more): the operator has the time a credit takes
   (list "terms of none, testnet: the proof update 9 blocks later" "terms of none" (offer-case :seq 3 :block (oblock 91)) (paid :height 91) 9000)
   (list "terms of none, testnet: 8" "terms of none" (offer-case :seq 3 :block (oblock 92)) (paid :height 92) :invalid)
   (list "terms of none, mainnet: 12" "terms of none" (offer-case :seq 3 :address *mainnet* :block (oblock 88)) (paid :height 88) 9000)
   (list "terms of none, mainnet: 11" "terms of none" (offer-case :seq 3 :address *mainnet* :block (oblock 89)) (paid :height 89) :invalid)
   (list "terms of none, regtest: 7" "terms of none" (offer-case :seq 3 :address *regtest* :block (oblock 93)) (paid :height 93) 9000)
   (list "terms of none, regtest: 6" "terms of none" (offer-case :seq 3 :address *regtest* :block (oblock 94)) (paid :height 94) :invalid)
   (list "terms of 10, mainnet: 12" "short terms" (offer-case :address *mainnet* :block (oblock 108)) (paid :height 108) 9000)
   (list "terms of 10, mainnet: 11" "short terms" (offer-case :address *mainnet* :block (oblock 109)) (paid :height 109) :invalid)
   (list "terms of 72, mainnet: 72" "plain" (offer-case :address *mainnet* :block (oblock 128)) (paid :height 128) 9000)
   (list "terms of none: the block is unknown, below the last height it could have" "terms of none" (offer-case :seq 3) (no-block 90) :unknown)
   (list "terms of none: the block is unknown, at that height" "terms of none" (offer-case :seq 3) (no-block 91) :invalid)
   ;; an update cannot have left out a payment that confirmed after it was signed
   ;; (an unsigned subtraction that stops at 0 read "0 blocks later" there)
   (list "terms of none: confirmed in the block the proof update was signed at" "terms of none" (offer-case :seq 3 :block (oblock 100)) (paid :height 100) :invalid)
   (list "terms of none: confirmed after the proof update was signed" "terms of none" (offer-case :seq 3) (paid) :invalid)
   (list "the chain does not answer" "plain" (offer-case) (w:json-object "answer" "unread") :unknown)
   (list "the block is unknown, below the last height it could have" "plain" (offer-case) (no-block 127) :unknown)
   (list "the block is unknown, at that height" "plain" (offer-case) (no-block 128) :invalid)
   (list "a stranger's offer is refused though the chain does not answer" "plain" (offer-case :signer *stranger*) (w:json-object "answer" "unread") :invalid)
   ;; credited
   (list "credited" "credited" (offer-case) (paid) :invalid)
   (list "credited by the txid as displayed" "credited, as displayed" (offer-case) (paid) :invalid)
   (list "credited in a batch" "credited in a batch" (offer-case) (paid) :invalid)
   (list "another output credited, and this one only after the proof update" "credited another output" (offer-case) (paid) 9000)
   ;; lightning
   (list "an invoice a member cosigned" "plain" (invoice-case) nil t)
   (list "an invoice a stranger cosigned" "plain" (invoice-case :signer *stranger*) nil :invalid)
   (list "an invoice by a member since replaced" "replaced its member at 90" (invoice-case) nil t)
   (list "an invoice by a member only the former operator had" "changed hands at 200" (invoice-case :accused *b* :seq 8) nil :invalid)
   (list "an invoice, against the former operator after the custody change" "changed hands at 200" (invoice-case :seq 8) nil :invalid)
   (list "an invoice, the preimage not its own" "plain" (invoice-case :hash (u:sha256 (hx "01"))) nil :invalid)
   (list "an invoice, the ledger's chain not held from its start" "from 2 on" (invoice-case) nil :unknown)))

;;; The migration form, on the histories of migration_proof.txt: the source's signature is its whole
;;; offer, and the chain the rest.
(defun migration-cases ()
  (let* ((ls (uiop:read-file-lines (vector-path "migration_proof.txt")))
         (get (lambda (pre) (subseq (find-if (lambda (l) (eql 0 (search pre l))) ls) (length pre))))
         (history (loop for l in ls when (eql 0 (search "update " l)) collect (up:decode-update (hx (subseq l 7)))))
         (proof (fr:json->proof (w:jget (w:parse-json (funcall get "json ")) "proof")))
         (out (uiop:split-string (funcall get "output ") :separator " ")) (spk (hx (fourth out))) (sats (parse-integer (fifth out)))
         (qu (up:decode-update (hx (fr::e proof :source-qb-update)))) (vault (fr::migration-vault-spk qu (op:update-op qu))))
    (flet ((paid (&rest args) (apply #'paid :vault vault args))
           (c (name chain verdict) (list name "migration" proof chain verdict)))
      (values (list (c "a migration never credited" (paid :height 150 :spk spk :sats sats) t)
                    (c "a migration the block does not hold" (w:json-object "answer" "absent") :invalid)
                    (c "a migration paid to another script" (paid :height 150 :sats sats) :invalid)
                    (c "a migration a sat short" (paid :height 150 :spk spk :sats (1- sats)) :invalid)
                    (c "a migration a sat over" (paid :height 150 :spk spk :sats (1+ sats)) :invalid)
                    (c "a migration confirmed the terms before the proof update" (paid :height 158 :spk spk :sats sats) t)
                    (c "and a block less" (paid :height 159 :spk spk :sats sats) :invalid)
                    (c "a migration, the chain silent" (w:json-object "answer" "unread") :unknown)
                    (c "a migration, its block unknown below the last height" (no-block 157) :unknown)
                    (c "a migration, its block unknown at it" (no-block 158) :invalid))
              (list "migration" history)))))

(multiple-value-bind (migrations migration-history) (migration-cases)
  (let ((hs (append (histories) (list migration-history))) (cs (append (cases) migrations)))
    (with-open-file (s (asdf:system-relative-pathname "cl-deposits" "inspect/vectors/offer_evidence.json") :direction :output :if-exists :supersede)
      (format s "{\"histories\": {~%~{  ~a~^,~%~}~%},~%\"cases\": [~%~{  ~a~^,~%~}~%]}~%"
              (mapcar (lambda (h) (format nil "~a: ~a" (w:json (first h)) (w:json (map 'vector (lambda (u) (oh (up:encode-update u))) (second h))))) hs)
              (mapcar (lambda (c)
                        (destructuring-bind (name history proof chain verdict) c
                          (format nil "{\"name\": ~a, \"history\": ~a, \"chain\": ~a, \"verdict\": ~a, \"sats\": ~a, \"hash\": \"~a\", \"proof\": ~a}"
                                  (w:json name) (w:json history) (if chain (w:json chain) "null")
                                  (w:json (case verdict (:invalid "invalid") (:unknown "no verdict") (t "proven"))) (if (integerp verdict) verdict "null")
                                  (oh (fr:proof-hash proof)) (w:json (fr:proof->json proof)))))
                      cs)))))

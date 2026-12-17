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

(defun invoice-case (&key (accused *a*) (signer *m1*) (says signer) (seq 4) (preimage (u:sha256 (hx "9e"))) (hash (u:sha256 preimage)) (lid (oh *lid*)) (amount 9000000)
                       ;; as for an offer: who signs it, the terms signed, what the member covered, and the last word
                       (by accused) signed cosigned (edit #'identity))
  (let* ((mlh (u:sha256 (hx "3e"))) (dep (op:deposit-id *desc*)) (terms (ln:invoice-digest lid hash dep amount))
         (sign (lambda (key digest) (secp:schnorr-sign (okeyof key) digest *zero*)))
         (op-sig (and by (funcall sign by (destructuring-bind (&key (lid lid) (hash hash) (dep dep) (amount amount)) signed (ln:invoice-digest lid hash dep amount)))))
         (sig (funcall sign signer (if (and by (not (eq cosigned :old)))
                                       (ln:invoice-cosign-digest terms (opub accused) (or cosigned op-sig) mlh)
                                       ;; the statement a member signed before operators signed
                                       (ln::tagged-hash "deposits/invoice_cosign" (u:ascii->bytes lid) hash dep (u:int->le amount 8) mlh)))))
    (list :type :uncredited-lightning-payment :accused (oh (opub accused)) :ledger-id lid
          :evidence (funcall edit (append (list :invoice "lntb1x" :payment-hash (oh hash) :deposit-id dep :amount-msat amount :cosigner-pubkey (oh (opub says))
                                                :cosigner-ledger-hash (oh mlh) :cosign-signature (oh sig) :preimage (oh preimage) :proof-sequence seq)
                                          (and by (list :operator-signature (oh op-sig))))))))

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
   ;; terms of 0: nothing to wait, but an update still cannot have left out a payment that confirmed
   ;; after it was signed (an unsigned subtraction that stops at 0 read "0 blocks later" there)
   (list "terms of none: confirmed in the block the proof update was signed at" "terms of none" (offer-case :seq 3 :block (oblock 100)) (paid :height 100) 9000)
   (list "terms of none: confirmed after the proof update was signed" "terms of none" (offer-case :seq 3) (paid) :invalid)
   (list "the chain does not answer" "plain" (offer-case) (w:json-object "answer" "unread") :unknown)
   (list "the block is unknown, below the last height it could have" "plain" (offer-case) (no-block 127) :unknown)
   (list "the block is unknown, at that height" "plain" (offer-case) (no-block 128) :invalid)
   (list "a stranger's offer is refused though the chain does not answer" "plain" (offer-case :signer *stranger*) (w:json-object "answer" "unread") :invalid)
   ;; credited
   (list "credited" "credited" (offer-case) (paid) :invalid)
   (list "credited by the txid as displayed" "credited, as displayed" (offer-case) (paid) :invalid)
   (list "credited in a batch" "credited in a batch" (offer-case) (paid) :invalid)
   (list "another output credited, and this one only after the proof update" "credited another output" (offer-case) (paid) 9000)))

;;; Lightning (DEP-06 §Uncredited Lightning payments).  A proof's own hash dates its payment, so the
;;; histories hold the hash of every case judged on them: (name base verdict &key known at . invoice-case's
;;; arguments), KNOWN the height the hash is embedded at (NIL: nowhere), BY-B that its update is the next
;;; operator's, AT the proof update's.  The terms are 72 blocks.
(defun o-embed (who height hash)
  (list who height (list :type :delivery-embed :request-hash hash :target-ledger-id *lid* :target-operator (opub who))))
(defun o-nonce (who height hash)
  (list who height (list :type :transfer-lock :transfer-nonce hash :source-deposit-id (op:deposit-id *desc*) :destination-deposit-id (op:deposit-id *desc*) :amount 1000 :fee 0
                         :completion-script "" :timeout-height 900 :transfer-id (oblock 4) :nonce 1 :expiry 400 :witness '())))
(defun o-paid (who height &key (hash (u:sha256 (u:sha256 (hx "9e")))) (deposit (op:deposit-id *desc*)) (amount 9000000))
  (list who height (list :type :invoice-credit :payment-hash hash :deposit-id deposit :amount amount :invoice-id "bolt11:lntb1x" :sequence-number 1)))

(defun o-debit (who height)
  (list who height (list :type :invoice-fulfill :deposit-id (op:deposit-id "pk(x)") :amount 9000000 :payment-id (u:sha256 (u:sha256 (hx "9e"))) :sequence-number 1 :witness '()
                         :preimage (u:sha256 (hx "9e")))))

(defun invoice-bases ()
  (let ((start (list (o-open) (o-add *a* *m1* 55) (o-quorum *a* 60 *m1*))))
    (list (list "invoice" (append start (list (o-any *a* 100) (o-any *a* 200) (o-any *a* 300))))
          (list "invoice, short terms" (list (o-open) (o-add *a* *m1* 55 10) (o-quorum *a* 60 *m1*) (o-any *a* 200)))
          (list "invoice, terms of none" (list (o-open) (o-add *a* *m1* 55 0) (o-quorum *a* 60 *m1*) (o-any *a* 195) (o-any *a* 196)))
          (list "invoice, from 2 on" (list '(:from 2) (o-quorum *a* 60 *m1*) (o-any *a* 200)))
          (list "invoice, replaced its member at 90" (append start (list (o-quorum *a* 90 *m2*) (o-any *a* 200))))
          (list "invoice, changed hands at 250" (append start (list (o-quorum *a* 90 *m2*) (o-any *a* 200) (o-acquire 250) (o-any *b* 350) (o-any *b* 480))))
          (list "invoice, credited at 150" (append start (list (o-any *a* 100) (o-any *a* 140) (o-paid *a* 150) (o-any *a* 200) (o-any *a* 300))))
          (list "invoice, credited to another deposit" (append start (list (o-paid *a* 150 :deposit (op:deposit-id "pk(x)")) (o-any *a* 200))))
          (list "invoice, credited a msat short" (append start (list (o-paid *a* 150 :amount 8999999) (o-any *a* 200))))
          (list "invoice, credited a msat over" (append start (list (o-paid *a* 150 :amount 9000001) (o-any *a* 200))))
          ;; a payment between two deposits of the ledger: the payer's debit, with and without the payee's credit
          (list "invoice, debited and not credited" (append start (list (o-debit *a* 150) (o-any *a* 200))))
          (list "invoice, credited beside the debit" (append start (list (list *a* 150 (list :type :batch :ops (list (third (o-debit *a* 150)) (third (o-paid *a* 150))))) (o-any *a* 200))))
          (list "invoice, credited after" (append start (list (o-any *a* 200) (o-paid *a* 210)))))))

;;; Cases dated by a Bitcoin anchor instead (:known nil).  :ANCHOR is (chain . options) of ANCHORED, which makes
;;; the evidence's anchor fields and the chain's answer out of the proof's hash.
(defun anchored (hash &key (height 128) answer (with '()) (tree (cons hash with)) (spk #'identity) (path #'identity) (sats 0) (edit #'identity))
  "(values evidence chain): an anchor of the hashes TREE in the block at HEIGHT, or the chain's other ANSWER."
  (multiple-value-bind (root paths) (fr:anchor-tree tree)
    (values (funcall edit (list :anchor-txid (oh (oblock 70)) :anchor-vout 1 :anchor-block-hash (oblock 128)
                                :anchor-path (map 'vector #'oh (funcall path (first paths)))))
            (or answer (paid :height height :spk (funcall spk (fr:anchor-spk root)) :sats sats)))))
(defun anchor-cases ()
  (flet ((a (name base verdict anchor &rest more) (list* name base verdict :known nil :anchor anchor (append more (list :preimage (u:sha256 (hx "b0")))))))
    (let ((others (list (oblock 71) (oblock 72) (oblock 73) (oblock 74))))
      (list
       (a "an anchored invoice, never credited" "invoice" t '())
       (a "an anchored invoice, the anchor a block less than the terms before" "invoice" :invalid '(:height 129))
       (a "and proven by a later update" "invoice" t '(:height 129) :at 300)
       (a "an anchor above the proof update" "invoice" :invalid '(:height 250))
       (a "an anchor under terms of none: twelve blocks all the same" "invoice, terms of none" t '(:height 184) :at 196)
       (a "and a block less than twelve" "invoice, terms of none" :invalid '(:height 185) :at 196)
       (a "an anchor, the chain silent" "invoice" :unknown (list :answer (w:json-object "answer" "unread")))
       (a "an anchor the block does not hold" "invoice" :invalid (list :answer (w:json-object "answer" "absent")))
       (a "an anchor whose block is unknown below the last height" "invoice" :unknown (list :answer (no-block 127)))
       (a "an anchor whose block a reorganisation took, the tip past the last height" "invoice" :invalid (list :answer (no-block 128)))
       (a "an anchor of one proof of five" "invoice" t (list :with others))
       (a "an anchor of one proof of five, and its path a sibling short" "invoice" :invalid (list :with others :path #'butlast))
       (a "an anchor of one proof of five, and its path the other way up" "invoice" :invalid (list :with others :path #'reverse))
       (a "an anchor of other proofs" "invoice" :invalid (list :tree others :path (constantly '())))
       (a "a path of 33" "invoice" :invalid (list :path (constantly (make-list 33 :initial-element (oblock 71)))))
       (a "a sibling a byte short" "invoice" :invalid (list :with others :path (lambda (p) (cons (subseq (first p) 1) (rest p)))))
       (a "an anchor without its tag, as a vault spend commits" "invoice" :invalid (list :spk (lambda (s) (u:cat (u:octets #x6a #x20) (subseq s 6)))))
       (a "an anchor with a byte after it" "invoice" :invalid (list :spk (lambda (s) (u:cat s (u:octets 0)))))
       (a "an anchor somebody paid more than nothing for" "invoice" t '(:sats 1000))
       (a "an anchor in no block" "invoice" :invalid (list :edit (lambda (ev) (loop for (k v) on ev by #'cddr unless (eq k :anchor-block-hash) append (list k v)))))
       (a "an anchor with no path: the hash alone" "invoice" t (list :edit (lambda (ev) (loop for (k v) on ev by #'cddr unless (eq k :anchor-path) append (list k v)))))
       (a "an anchored invoice credited, the chain silent" "invoice, credited at 150" :invalid (list :answer (w:json-object "answer" "unread")) :preimage (u:sha256 (hx "9e")))
       (a "an anchored invoice its operator never signed, the chain silent" "invoice" :invalid (list :answer (w:json-object "answer" "unread")) :by nil)
       (list "a wrong anchor beside an embedding that would do" "invoice" :invalid :anchor (list :tree others :path (constantly '())) :preimage (u:sha256 (hx "b1")))))))

(defun invoice-cases ()
  (list
   (list "an invoice never credited" "invoice" t)
   (list "an invoice, its proof's hash the nonce of a transfer" "invoice" t :with #'o-nonce :preimage (u:sha256 (hx "9f")))
   (list "an invoice a stranger cosigned" "invoice" :invalid :signer *stranger*)
   (list "an invoice by a member since replaced" "invoice, replaced its member at 90" t)
   (list "an invoice by a member only the former operator had" "invoice, changed hands at 250" :invalid :accused *b* :known 350 :at 480)
   (list "an invoice by the member it inherited" "invoice, changed hands at 250" t :accused *b* :signer *m2* :known 350 :at 480)
   (list "an invoice, against the former operator after the custody change" "invoice, changed hands at 250" :invalid :at 480)
   (list "an invoice, the preimage not its own" "invoice" :invalid :hash (u:sha256 (hx "01")))
   (list "an invoice, the ledger's chain not held from its start" "invoice, from 2 on" :unknown)
   ;; its signatures
   (list "an invoice its operator never signed" "invoice" :invalid :by nil)
   (list "an invoice signed by the member that cosigned it" "invoice" :invalid :by *m1*)
   (list "an invoice signed by a stranger" "invoice" :invalid :by *stranger*)
   (list "the former operator's invoice, against the new one" "invoice, changed hands at 250" :invalid :accused *b* :signer *m2* :by *a* :known 350 :at 480)
   (list "a stranger's cosignature in a member's name" "invoice" :invalid :signer *stranger* :says *m1*)
   (list "an invoice its operator signed for another payment" "invoice" :invalid :signed (list :hash (oblock 1)))
   (list "an invoice its operator signed for another deposit" "invoice" :invalid :signed (list :dep (op:deposit-id "pk(x)")))
   (list "an invoice its operator signed for less" "invoice" :invalid :signed (list :amount 8999999))
   (list "an invoice its operator signed for another ledger of its own" "invoice" :invalid :signed (list :lid (oh (oblock 9))))
   (list "an invoice of another ledger" "invoice" :invalid :lid (oh (oblock 9)))
   (list "the member cosigned another signature than the invoice's" "invoice" :invalid :cosigned (make-array 64 :element-type '(unsigned-byte 8) :initial-element 7))
   (list "the member signed the old statement beside the operator's signature on an invoice" "invoice" :invalid :cosigned :old)
   (list "an invoice, the operator's signature left out" "invoice" :invalid :edit (without :operator-signature))
   (list "an invoice, an empty signature" "invoice" :invalid :by nil :edit (lambda (ev) (append ev (list :operator-signature ""))))
   ;; when its payment was known
   (list "an invoice, nothing dates its payment" "invoice" :invalid :known nil :preimage (u:sha256 (hx "a0")))
   (list "an invoice, its payment known a block less than the terms before" "invoice" :invalid :known 129 :preimage (u:sha256 (hx "a1")))
   (list "and proven by a later update" "invoice" t :known 129 :at 300 :preimage (u:sha256 (hx "a1")))
   (list "an invoice, its payment known only after the proof update" "invoice" :invalid :known 290 :preimage (u:sha256 (hx "a2")))
   (list "an invoice, dated by the proof update itself" "invoice" :invalid :known 200 :at :known :preimage (u:sha256 (hx "a3")))
   (list "an invoice, under the ledger's own shorter terms" "invoice, short terms" t :known 190)
   (list "an invoice, and a block less than those" "invoice, short terms" :invalid :known 191 :preimage (u:sha256 (hx "a4")))
   (list "an invoice, under terms of none: six blocks all the same" "invoice, terms of none" t :known 190 :at 196)
   (list "an invoice, and a block less than six" "invoice, terms of none" :invalid :known 190 :at 195)
   (list "an invoice, dated only by the next operator's update" "invoice, changed hands at 250" :invalid :signer *m2* :known 350 :by-b t :preimage (u:sha256 (hx "a5")))
   ;; credited
   (list "an invoice credited" "invoice, credited at 150" :invalid)
   (list "an invoice credited to another deposit than the signed one" "invoice, credited to another deposit" t)
   (list "an invoice credited a millisatoshi short" "invoice, credited a msat short" t)
   (list "an invoice credited a millisatoshi over" "invoice, credited a msat over" :invalid)
   (list "an invoice another deposit paid, and its payee never credited" "invoice, debited and not credited" t)
   (list "an invoice another deposit paid, credited in the same batch" "invoice, credited beside the debit" :invalid)
   (list "an invoice credited, and an update from before the credit cited" "invoice, credited at 150" :invalid :known 160 :at 140)
   (list "an invoice credited only after the proof update" "invoice, credited after" t)))

(defun invoice-world ()
  "(values cases histories), as CASES and HISTORIES give them."
  (let ((embeds '()) (bases (invoice-bases)) (specs (append (invoice-cases) (anchor-cases))))
    (flet ((proof-of (args &optional (seq 0))
             (apply #'invoice-case :seq seq (loop for (k v) on args by #'cddr unless (member k '(:known :at :by-b :with :anchor)) append (list k v)))))
      (loop for (nil base nil . args) in specs
            for known = (getf args :known 128)
            when known
              do (pushnew (list base known (fr:proof-hash (proof-of args)) (if (or (getf args :by-b) (eql (getf args :accused) *b*)) *b* *a*) (getf args :with #'o-embed)) embeds :test #'equalp))
      (let ((chains (loop for (base updates) in bases
                          collect (let* ((from (and (eq (caar updates) :from) (list (pop updates))))
                                         (ours (loop for (b height hash who with) in (reverse embeds) when (string= b base) collect (append (funcall with who height hash) (list hash)))))
                                    (list base from (stable-sort (append (copy-list updates) ours) #'< :key #'second))))))
        (values
         (loop for (name base verdict . args) in specs
               collect (destructuring-bind (from us) (cdr (assoc base chains :test #'string=))
                         (let* ((at (getf args :at 200)) (hash (fr:proof-hash (proof-of args)))
                                (seq (+ (if from (cadar from) 0)
                                        (position-if (lambda (u) (if (eq at :known) (equalp (fourth u) hash) (and (= (second u) at) (null (fourth u))))) us))))
                           (let ((proof (proof-of args seq)))
                             (if (eq (getf args :anchor :none) :none)
                                 (list name base proof nil verdict)
                                 (multiple-value-bind (fields chain) (apply #'anchored hash (getf args :anchor))
                                   (setf (getf proof :evidence) (append (getf proof :evidence) fields))
                                   (assert (equalp (fr:proof-hash proof) hash))      ; the anchor is outside it
                                   (list name base proof chain verdict)))))))
         (loop for (base from us) in chains collect (list base (chain-of (append from (mapcar (lambda (u) (subseq u 0 3)) us))))))))))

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
  (multiple-value-bind (invoices invoice-histories) (invoice-world)
  (let ((hs (append (histories) invoice-histories (list migration-history))) (cs (append (cases) invoices migrations)))
    (with-open-file (s (asdf:system-relative-pathname "cl-deposits" "inspect/vectors/offer_evidence.json") :direction :output :if-exists :supersede)
      (format s "{\"histories\": {~%~{  ~a~^,~%~}~%},~%\"anchors\": [~%~{  ~a~^,~%~}~%],~%\"cases\": [~%~{  ~a~^,~%~}~%]}~%"
              (mapcar (lambda (h) (format nil "~a: ~a" (w:json (first h)) (w:json (map 'vector (lambda (u) (oh (up:encode-update u))) (second h))))) hs)
              (loop for n from 1 to 6
                    for hashes = (loop for i below n collect (oblock (+ 80 i)))
                    collect (multiple-value-bind (root paths) (fr:anchor-tree hashes)
                              (w:json (w:json-object "hashes" (map 'vector #'oh hashes) "script" (oh (fr:anchor-spk root))
                                                     "paths" (map 'vector (lambda (p) (map 'vector #'oh p)) paths)))))
              (mapcar (lambda (c)
                        (destructuring-bind (name history proof chain verdict) c
                          (format nil "{\"name\": ~a, \"history\": ~a, \"chain\": ~a, \"verdict\": ~a, \"sats\": ~a, \"hash\": \"~a\", \"proof\": ~a}"
                                  (w:json name) (w:json history) (if chain (w:json chain) "null")
                                  (w:json (case verdict (:invalid "invalid") (:unknown "no verdict") (t "proven"))) (if (integerp verdict) verdict "null")
                                  (oh (fr:proof-hash proof)) (w:json (fr:proof->json proof)))))
                      cs))))))

;;;; src/chain.lisp — the chain a ledger's vault lives on, as the node sees it.
;;;;
;;;; Who signs, who is removed, who is drawn and who is paid are the node's; what a vault is, what
;;;; a move's bytes are, what a key signs on them and how a spend is read are the chain's, and are
;;;; asked here.  BITCOIN answers with reserves.lisp, rotation.lisp and onevault.lisp as they stand.
;;;;
;;;; A vault is an RS:RESERVES: its quorum, its x-only keys in order, its threshold, the script the
;;;; chain pays (RESERVES-SPK) and its reserves_id (RESERVES-ADDRESS).  A transaction is the chain's
;;;; own object and is only handed back to it.  Amounts are sats; ledger amounts are msats.

(defpackage #:cl-deposits.chain
  (:use #:cl #:cl-deposits.util)
  (:local-nicknames (#:rs #:cl-deposits.reserves) (#:rot #:cl-deposits.rotation) (#:ov #:cl-deposits.onevault)
                    (#:lg #:cl-deposits.ledger) (#:up #:cl-deposits.update)
                    (#:btx #:cl-consensus.tx) (#:bw #:cl-consensus.wire) (#:schnorr #:secp256k1-fast.schnorr))
  (:export #:chain #:bitcoin #:network #:ruleset-chain #:register-chain
           #:final-depth #:succession-blocks #:key-notice-blocks #:max-rungs
           #:make-vault #:vault-named-p #:destination #:chain-key #:pay-to-key
           #:rotation-rungs #:removal-plan #:removal-rungs #:spent-outputs
           #:tx-id #:tx-bytes #:tx-unsigned-bytes #:parse-tx #:vault-value #:vault-vout #:unrelayable
           #:sign-rung #:verify-rung #:assemble #:verify-move
           #:own-output-p #:with-input-witness #:verify-own-input
           #:rung-bytes
           #:spend-anchor #:spend-signers))
(in-package #:cl-deposits.chain)

(defclass chain () ())

(defclass bitcoin (chain)
  ((network :initarg :network :initform :mainnet :reader network)))   ; :mainnet :testnet :signet :regtest

;;; ---------------------------------------------------------------------------
;;; Parameters

(defgeneric final-depth (chain)
  (:documentation "DEP-23 §1: confirmations after which a move or a deciding block is final."))
(defgeneric succession-blocks (chain) (:documentation "DEP-23 §1: one round of succession."))
(defgeneric key-notice-blocks (chain) (:documentation "DEP-23 §1: notice before a new key can hold a vault."))
(defgeneric max-rungs (chain) (:documentation "The most rungs a move's fee ladder has."))

(defmethod final-depth ((c bitcoin)) (ov:final-depth (network c)))
(defmethod succession-blocks ((c bitcoin)) ov:+succession-blocks+)
(defmethod key-notice-blocks ((c bitcoin)) lg:+key-notice-blocks+)
(defmethod max-rungs ((c bitcoin)) rot:+rungs+)

;;; ---------------------------------------------------------------------------
;;; The vault, and paying a key

(defgeneric make-vault (chain &key operator members standbys ledger-hash quorum-expiry ruleset ledger)
  (:documentation "DEP-23 §3: the vault of a quorum, from a record's keys.  LEDGER is the ledger that seats them."))
(defgeneric vault-named-p (chain vault reserves-id)
  (:documentation "RESERVES-ID (a record's field) names VAULT."))
(defgeneric destination (chain address)
  (:documentation "What a move pays for ADDRESS (a string): the bytes of an output's script or address."))
(defgeneric chain-key (chain ledger key33)
  (:documentation "The key that signs on chain for the seated key KEY33 of LEDGER; a vault orders its keys by it."))
(defgeneric pay-to-key (chain ledger key33)
  (:documentation "DEP-23 §6, \"to a key\": the destination that pays KEY33."))

(defmethod make-vault ((c bitcoin) &rest args &key ledger &allow-other-keys)
  (declare (ignore ledger))
  (apply #'rs:build-reserves :network (network c)
         (loop for (k v) on args by #'cddr unless (eq k :ledger) append (list k v))))

(defmethod destination ((c bitcoin) address)
  (multiple-value-bind (witver program) (cl-consensus.encoding:segwit-decode address (rs:hrp-for (network c)))
    (cat (octets (if (zerop witver) 0 (+ #x50 witver)) (length program)) program)))

(defmethod vault-named-p ((c bitcoin) vault reserves-id)
  (equalp (destination c reserves-id) (rs:reserves-spk vault)))

(defmethod chain-key ((c bitcoin) ledger key33) (declare (ignore ledger)) (up:x-only key33))
(defmethod pay-to-key ((c bitcoin) ledger key33) (declare (ignore ledger)) (ov:pay-to-key-spk key33))

;;; ---------------------------------------------------------------------------
;;; Moves, unsigned

(defgeneric rotation-rungs (chain &key vault-txid vault-vout vault-sats voters feerate new-vault-spk extras
                                    splice splice-vault-p anchor collateral-msats max-rungs)
  (:documentation "DEP-03 §Fee ladder: the unsigned rungs of a rotation, rung 0 first.  The vault TXID:VOUT of VAULT-SATS
   and VOTERS keys moves to NEW-VAULT-SPK less EXTRAS ((destination . amount) ...), with SPLICE
   (txid vout amount) added, under ANCHOR.  NIL if rung 0 leaves the new vault below dust."))
(defgeneric removal-plan (chain ledger case uncredited recipients splice-msats &key return-to splice short)
  (:documentation "DEP-23 §6: the amounts (an OV plan) of a QuorumRemoval of LEDGER's vault, which holds its books less
   SHORT (the extra fee of the rung that made it, DEP-03 §Fee ladder; 0 for rung 0).  SPLICE is the
   record's splice_in_outpoint (txid || vout)."))
(defgeneric removal-rungs (chain plan &key vault-txid vault-vout next stakes anchor splice)
  (:documentation "The unsigned rungs of a removal's move from its PLAN: the vault TXID:VOUT moves to the vault NEXT,
   paying the destinations STAKES in the plan's order, under ANCHOR, with SPLICE (txid vout amount) added."))
(defgeneric spent-outputs (chain vault txid amount &optional splice)
  (:documentation "What a move's signatures commit to of what it spends: VAULT's output of AMOUNT made by TXID, then
   SPLICE (txid vout amount destination)."))

(defmethod rotation-rungs ((c bitcoin) &rest args &key &allow-other-keys)
  (apply #'rot:build-ladder :locktime 0 args))

(defmethod removal-plan ((c bitcoin) ledger case uncredited recipients splice-msats &key return-to splice (short 0))
  (declare (ignore splice))
  (ov:ledger-removal-plan ledger case uncredited recipients splice-msats :return-spk return-to :short (or short 0)))

(defmethod removal-rungs ((c bitcoin) plan &key vault-txid vault-vout next stakes anchor splice)
  (loop for r in (ov:plan-rungs plan)
        collect (ov:build-removal :vault-txid vault-txid :vault-vout vault-vout :splice splice :next-vault-spk (rs:reserves-spk next)
                                  :stake-spks (and (ov:rung-stakes r) stakes) :rung r :anchor anchor)))

(defmethod spent-outputs ((c bitcoin) vault txid amount &optional splice)
  (declare (ignore txid))
  (if splice
      (vector (cons amount (rs:reserves-spk vault)) (cons (third splice) (fourth splice)))
      (vector (cons amount (rs:reserves-spk vault)))))

;;; ---------------------------------------------------------------------------
;;; A transaction's names and bytes

(defgeneric tx-id (chain tx) (:documentation "The 32 bytes a record names TX by."))
(defgeneric tx-bytes (chain tx) (:documentation "TX as it is broadcast."))
(defgeneric tx-unsigned-bytes (chain tx) (:documentation "TX without its signatures, as signers compare it."))
(defgeneric parse-tx (chain bytes))
(defgeneric vault-value (chain tx vault) (:documentation "What TX pays VAULT, the vault it makes."))
(defgeneric vault-vout (chain tx vault) (:documentation "new_outpoint_vout: where VAULT's output is in TX."))
(defgeneric unrelayable (chain tx)
  (:documentation "NIL, or why the network would not relay TX whatever its signatures (DEP-20 §3)."))

(defmethod tx-id ((c bitcoin) tx) (btx:tx-txid tx))
(defmethod tx-bytes ((c bitcoin) tx) (btx:serialize-tx tx))
(defmethod tx-unsigned-bytes ((c bitcoin) tx) (btx:serialize-tx tx :witness nil))
(defmethod parse-tx ((c bitcoin) bytes) (btx:parse-tx (bw:make-reader bytes)))
(defmethod vault-value ((c bitcoin) tx vault) (declare (ignore vault)) (btx:txout-value (first (btx:tx-outputs tx))))
(defmethod vault-vout ((c bitcoin) tx vault) (declare (ignore tx vault)) 0)

(defmethod unrelayable ((c bitcoin) tx)
  (loop for out in (btx:tx-outputs tx) for i from 0
        unless (or (lg:standard-output-p (btx:txout-script out) (btx:txout-value out))
                   ;; DEP-03: the anchor, a zero-value OP_RETURN, last (standard: one 32-byte push)
                   (and (= i (1- (length (btx:tx-outputs tx)))) (rot:anchor-of tx)))
          return (format nil "rotation output ~a (~a sats, ~a) would not relay" i (btx:txout-value out)
                         (or (lg:spk-type (btx:txout-script out)) "non-standard script"))))

;;; ---------------------------------------------------------------------------
;;; Signatures

(defgeneric sign-rung (chain tx input spent vault secret)
  (:documentation "SECRET's signature for VAULT on input INPUT of TX, which spends SPENT (SPENT-OUTPUTS)."))
(defgeneric verify-rung (chain tx input spent vault key signature)
  (:documentation "SIGNATURE is the chain key KEY's for VAULT on input INPUT of TX."))
(defgeneric assemble (chain tx input vault signatures)
  (:documentation "TX with VAULT's SIGNATURES (alist chain key -> signature) on input INPUT."))
(defgeneric verify-move (chain tx spent)
  (:documentation "TX, signed, spends SPENT under the chain's own rules."))

(defmethod sign-rung ((c bitcoin) tx input spent vault secret)
  (schnorr:schnorr-sign secret (rot:leaf-sighash tx input spent (rs:reserves-leaf vault)) (random-aux)))

(defmethod verify-rung ((c bitcoin) tx input spent vault key signature)
  (schnorr:schnorr-verify key (rot:leaf-sighash tx input spent (rs:reserves-leaf vault)) signature))

(defmethod assemble ((c bitcoin) tx input vault signatures)
  (rot:attach-witness tx input vault
                      (mapcar (lambda (k) (cdr (assoc k signatures :test #'equalp))) (rs:reserves-keys vault))))

(defmethod verify-move ((c bitcoin) tx spent)
  (loop for i below (length (btx:tx-inputs tx)) always (rot:verify-spend tx i spent)))

;;; DEP-23 §6: a splice-in is an output of its recorder's own key, and the recorder's witness for
;;; it rides with the request to cosign the record.

(defgeneric own-output-p (chain ledger key33 script)
  (:documentation "SCRIPT (what an output pays) pays the key KEY33 of LEDGER itself, and nothing else can spend it."))
(defgeneric with-input-witness (chain tx input witness)
  (:documentation "TX with WITNESS, a list of stack items, on input INPUT."))
(defgeneric verify-own-input (chain tx input spent)
  (:documentation "Input INPUT of TX, as it is signed, spends its output of SPENT, an output of one key's own,
   under the chain's own rules, and its signature commits to all of TX."))

(defmethod own-output-p ((c bitcoin) ledger key33 script)
  (declare (ignore ledger))
  (let ((x (up:x-only key33)))
    (or (equalp script (ov:pay-to-key-spk key33))          ; BIP-86, as §6 pays a key
        ;; P2WPKH of the key, in either form of it
        (some (lambda (parity) (equalp script (cat (octets 0 20) (bw:hash160 (cat (octets parity) x))))) '(2 3)))))

(defmethod with-input-witness ((c bitcoin) tx input witness)
  (let ((ws (loop for i below (length (btx:tx-inputs tx))      ; a transaction parsed unsigned has none
                  collect (if (= i input) (copy-list witness) (nth i (btx:tx-witnesses tx))))))
    (btx:parse-tx (bw:make-reader
                   (btx:serialize-tx
                    (btx:make-tx :version (btx:tx-version tx) :inputs (btx:tx-inputs tx) :outputs (btx:tx-outputs tx)
                                 :locktime (btx:tx-locktime tx) :witnesses ws :segwit-p t))))))

(defmethod verify-own-input ((c bitcoin) tx input spent)
  ;; the witness of a key's own output and no other: one signature on a key path (no annex, no
  ;; script), a signature and the key on P2WPKH; SIGHASH_DEFAULT or SIGHASH_ALL
  (let* ((w (nth input (btx:tx-witnesses tx))) (sig (first w)) (n (length sig)))
    (and (case (lg:spk-type (cdr (aref spent input)))
           (:p2tr (and (= (length w) 1) (or (= n 64) (and (= n 65) (= (aref sig 64) 1)))))
           (:p2wpkh (and (= (length w) 2) (plusp n) (= (aref sig (1- n)) 1))))
         (rot:verify-spend tx input spent)
         t)))

(defgeneric rung-bytes (chain signed)
  (:documentation "The signed rungs SIGNED as they are broadcast and published, rung order."))
(defmethod rung-bytes ((c chain) signed) (mapcar (lambda (tx) (tx-bytes c tx)) signed))

;;; ---------------------------------------------------------------------------
;;; Reading a spend

(defgeneric spend-anchor (chain tx)
  (:documentation "DEP-03 §On-Chain State Anchor: the 32 bytes TX anchors itself to, or NIL."))

(defgeneric spend-signers (chain tx spent)
  (:documentation "The keys whose signatures, valid over TX spending SPENT, are in it (fraud.lisp reads the witness)."))

(defmethod spend-anchor ((c bitcoin) tx) (rot:anchor-of tx))

;;; ---------------------------------------------------------------------------
;;; The ledger's fold has no node: it asks the chain of the ledger's ruleset for a removal's amounts.

(defvar *ruleset-chains* '() "((family . chain) ...): the chain the fold of a ledger of that family reads.")

(defun register-chain (family chain)
  (setf *ruleset-chains* (acons family chain (remove family *ruleset-chains* :key #'car :test #'equal))))

(defun ruleset-chain (ruleset)
  (let ((family (or (lg::reserves-family ruleset) ov:+family+)))
    (or (cdr (assoc family *ruleset-chains* :test #'equal))
        (error "no chain is loaded for ruleset ~a" ruleset))))

(register-chain ov:+family+ (make-instance 'bitcoin))

(setf lg:*removal-amounts*
      (lambda (ledger case uncredited recipients splice-msats &optional splice (short 0))
        (let ((p (handler-case (removal-plan (ruleset-chain (lg:ledger-active-ruleset ledger)) ledger case uncredited recipients splice-msats
                                             :splice splice :short short)
                   (error (e) (error 'lg:ledger-error :kind :removal-amounts :detail (princ-to-string e))))))
          (values (ov:plan-credits p) (ov:plan-reserves-msats p) (ov:plan-collateral-msats p) (ov:plan-rung-fees p)))))

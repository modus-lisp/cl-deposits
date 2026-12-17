;;;; inspect/lottery-seats-test.lisp — who takes part in a dispute's lottery (DEP-03 §"Only a member's
;;;; arm counts", 2026-12-16).  Strangers with no seat and no coin copied a member's grounds and pledged
;;;; that member's own coin.  Run after harness.lisp.
(in-package #:cl-deposits.test)
(load (merge-pathnames "acquire-world.lisp" (or *load-truename* *default-pathname-defaults*)))

(defparameter *strangers* (loop for i from 1 to 3 collect (w:even-y-privkey (tk (+ 909090909090909090 i)))))
(defun strangers-preimage (priv n)
  (let ((x (up:x-only (up:compressed-pubkey priv)))) (subseq (concatenate '(vector (unsigned-byte 8)) x x x) 0 n)))
(defun members-preimage (n id)
  (let ((f (nd:find-fork n id (nd:node-pubkey n)))) (lot:derive-preimage (nd::lottery-seed n f 1))))

(defun strangers-arm (w ms)
  "Each stranger copies the first member's entry and arm, its pledge too, with a commitment of its own.  Of the
   lengths they may choose, those that give the first of them the draw: their chance is their share of the keys."
  (let* ((id (w-id w)) (m (first ms)) (us (remove-if-not (lambda (u) (equalp (up:update-operator-id u) (nd:node-pubkey m))) (nd::ledger-updates-from-relays m id)))
         (keys (sort (mapcar #'up:x-only (append (mapcar #'nd:node-pubkey ms) (mapcar #'up:compressed-pubkey *strangers*))) #'nd::bytes<))
         (at (position (up:x-only (up:compressed-pubkey (first *strangers*))) keys :test #'equalp))
         (theirs (loop for x in ms sum (- (length (members-preimage x id)) 16)))
         (len (loop for n from 1 to 60 when (= at (mod (+ theirs n 2) (length keys))) return n)) (out '()))
    (loop for k in *strangers* for i from 0 for p = (strangers-preimage k (+ 16 (if (zerop i) len 1))) for prev = nil
          do (push p out)
             (dolist (u (sort (copy-list us) #'< :key #'up:update-seq))
               (let* ((o (op:update-op u)) (o (if (eq (op:operation-type o) :dispute-armed) (lg::op-with o :commitment-hash (lot:commitment-of p)) o))
                      (c (up:make-signed-update :operator-id (up:compressed-pubkey k) :ledger-id (hx id) :seq (up:update-seq u) :prev-hash (or prev (up:update-prev-hash u))
                                                :block-height (up:update-block-height u) :block-hash (up:update-block-hash u) :message (op:encode-operation o))))
                 (up:sign-operator c k) (setf prev (up:chain-hash c))
                 (bus:bus-publish (w-bus w) (w:update-event (w:nostr-keypair k) c)))))
    out))

(defun every-arm (m id)
  "A manifest of every arm the relay holds: what deposits-rust's builder proposed."
  (sort (loop for u in (nd::ledger-updates-from-relays m id) when (eq (op:update-type u) :dispute-armed)
              collect (list (up:update-operator-id u) (up:update-seq u) (up:operator-digest u)))
        #'nd::bytes< :key #'first))

(defun strangers-claim (w conf lottery preimages)
  "What the stranger that was drawn takes of CONF's lottery output with every preimage and its own signature
   and no coin, its witness judged by consensus rules; 0 if none was drawn."
  (let* ((ps (lot:lottery-participants lottery)) (in-order (mapcar (lambda (p) (find (lot:participant-commitment p) preimages :key #'lot:commitment-of :test #'equalp)) ps))
         (drawn (nth (lot:calculate-winner in-order) ps)) (thief (find (lot:participant-pubkey drawn) *strangers* :key (lambda (k) (up:x-only (up:compressed-pubkey k))) :test #'equalp))
         (out (first (btx:tx-outputs conf))) (spent (cons (btx:txout-value out) (btx:txout-script out))) (prevouts (vector spent)))
    (if (null thief)
        0
        (let* ((tx (btx:parse-tx (cl-consensus.wire:make-reader (btx:serialize-tx (lot:claim-tx (btx:tx-txid conf) 0 (car spent) nil (lot:key-path-spk (lot:participant-pubkey drawn)) :fee 500 :subset nil)))))
               (sig (secp256k1-fast.schnorr:schnorr-sign thief (rot:tier-sighash tx 0 prevouts (first (lot:lottery-leaves lottery)))))
               (signed (btx:make-tx :version 2 :locktime 0 :segwit-p t :inputs (btx:tx-inputs tx) :outputs (btx:tx-outputs tx) :witnesses (list (lot:claim-witness lottery sig in-order)))))
          (check "consensus accepts the claim" (cl-consensus.script:verify-input signed 0 (cdr spent) (car spent) :prevouts prevouts))
          (w-broadcast w (btx:serialize-tx signed)) (mine w 1)
          (btx:txout-value (first (btx:tx-outputs signed)))))))

(with-gate ("strangers' arms win no vault: voters refuse a proposal that names them")
  (let* ((w nil) (id nil) (theirs nil) (conf nil) (lottery nil) (mine nil) (why nil) (refusals nil))
    (ignore-errors
     (acquired-world "strangers" :before-confiscation
                     (lambda (world ms)
                       (setf w world id (w-id world))
                       (let ((m (first ms)))
                         (setf mine (mapcar (lambda (x) (members-preimage x id)) ms) theirs (strangers-arm w ms))
                         (check-equal "six arms are published" (length (every-arm m id)) 6)
                         (check-equal "our own cut takes the members'" (length (nth-value 1 (nd::dispute-to-confiscate m id))) 3)
                         ;; the proposer deposits-rust was: the dispute every arm names
                         (sb-int:encapsulate 'nd::dispute-to-confiscate 'every-arm
                                             (lambda (f node id-hex) (declare (ignore f)) (let ((all (every-arm node id-hex))) (values (nd::manifest-view node id-hex all) all))))
                         (unwind-protect
                              (handler-case (multiple-value-setq (conf lottery) (nd::confiscate m id :respectful t))
                                (error (e) (setf why (princ-to-string e))))
                           (sb-int:unencapsulate 'nd::dispute-to-confiscate 'every-arm))
                         (setf refusals (loop for x in (rest ms) append (remove-if-not (lambda (l) (or (search "sign" l) (search "proposal" l))) (nd::node-log x))))
                         (mine w 1)
                         (error "enough")))))
    (format t "~&    note  the proposal: ~a~%" (or why "signed and broadcast"))
    (format t "~{~&    note  a voter: ~a~%~}" refusals)
    (let ((drawn (and conf (gethash (btx:tx-txid conf) (w-txs w)) (> (length (lot:lottery-participants lottery)) 3))))
      (check "no confiscation draws among strangers" (not drawn))
      (check-equal "and they take nothing of the vault" (if drawn (strangers-claim w conf lottery (append mine theirs)) 0) 0))))

(defun unjudgeable-entry (w m priv &key (past 0))
  "PRIV's DisputeEnter beside M's, on a proof about a ledger nobody holds: no verdict on it, now or later;
   PAST M's sequence by so much."
  (let* ((id (w-id w)) (enter (find-if (lambda (u) (and (equalp (up:update-operator-id u) (nd:node-pubkey m)) (eq (op:update-type u) :dispute-enter))) (nd::ledger-updates-from-relays m id)))
         (proof (list :type :uncredited-onchain-payment :accused (nd:node-pubkey-hex (first (w-nodes w))) :ledger-id (u:bytes->hex (u:sha256 (hx "0bad")))
                      :evidence (list :source-notice-update "" :source-qb-update "00" :proof-update "" :confirmed-at-block-hash (w-block 1))))
         (u (up:make-signed-update :operator-id (up:compressed-pubkey priv) :ledger-id (hx id) :seq (+ past (up:update-seq enter)) :prev-hash (up:update-prev-hash enter)
                                   :block-height (up:update-block-height enter) :block-hash (up:update-block-hash enter)
                                   :message (op:encode-operation (list :type :dispute-enter :last-valid-sequence (op:field (op:update-op enter) :last-valid-sequence) :reason "uncredited_onchain_payment"
                                                                       :fraud-proof-hash (fr:proof-hash proof) :fraud-proof (w:json (w:json-object "proof" (fr:proof->json proof))))))))
    (up:sign-operator u priv)
    (bus:bus-publish (w-bus w) (w:update-event (w:nostr-keypair priv) u))))

(defun spent-vault-of (w)
  (let ((qb (op:update-op (nd::record-latest (w-la w) :quorum-begin))))
    (gethash (gethash (okey (op:field qb :new-outpoint-txid) (op:field qb :new-outpoint-vout)) (w-spent w)) (w-txs w))))
(defun judged-afresh (w judge e)
  (clrhash nd::*rebuilt-confiscations*) (clrhash nd::*rebuilt-misses*)
  (and e (nd::rebuilt-confiscation-p judge (w-id w) (first e) :spend-height (second e))))

(with-gate ("a stranger's entry on a proof nobody can judge stops no confiscation and unmakes none")
  (dolist (stranger '(nil t))
    (let* ((w nil) (name (if stranger "with it" "without")))
      (ignore-errors (acquired-world (format nil "unjudgeable-~a" stranger) :before-confiscation (lambda (world ms) (setf w world) (when stranger (unjudgeable-entry w (first ms) (first *strangers*))))))
      (let* ((judge (add-outsider w 50)) (e (spent-vault-of w)))
        (check (format nil "~a, the members confiscate" name) e)
        (check (format nil "~a, a judge that never followed the ledger excuses it" name) (judged-afresh w judge e))
        (unless stranger
          (let ((m (second (w-nodes w))))
            (unjudgeable-entry w m (nd::node-priv m) :past 10)
            (check "nor does a participant's, signed afterwards and dated before" (judged-afresh w judge e))))))))
(report)

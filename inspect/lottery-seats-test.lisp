;;;; inspect/lottery-seats-test.lisp — who takes part in a dispute's lottery (DEP-03 §"Only a member's
;;;; arm counts", 2026-12-16).  Strangers with no seat copied a member's grounds and pledged that member's
;;;; own coin, or coins of their own.  Run after harness.lisp.
(in-package #:cl-deposits.test)
(load (merge-pathnames "acquire-world.lisp" (or *load-truename* *default-pathname-defaults*)))

(defparameter *strangers* (loop for i from 1 to 3 collect (w:even-y-privkey (tk (+ 909090909090909090 i)))))
(defun strangers-preimage (priv n)
  (let ((x (up:x-only (up:compressed-pubkey priv)))) (subseq (concatenate '(vector (unsigned-byte 8)) x x x) 0 n)))
(defun members-preimage (n id)
  (let ((f (nd:find-fork n id (nd:node-pubkey n)))) (lot:derive-preimage (nd::lottery-seed n f 1))))

(defun strangers-arm (w ms own)
  "Each stranger copies the first member's entry and arm, its pledge too unless it has a coin of its OWN.  Of the
   lengths they may choose, those that give the first of them the draw: their chance is their share of the keys."
  (let* ((id (w-id w)) (m (first ms)) (us (remove-if-not (lambda (u) (equalp (up:update-operator-id u) (nd:node-pubkey m))) (nd::ledger-updates-from-relays m id)))
         (keys (sort (mapcar #'up:x-only (append (mapcar #'nd:node-pubkey ms) (mapcar #'up:compressed-pubkey *strangers*))) #'nd::bytes<))
         (at (position (up:x-only (up:compressed-pubkey (first *strangers*))) keys :test #'equalp))
         (theirs (loop for x in ms sum (- (length (members-preimage x id)) 16)))
         (len (loop for n from 1 to 60 when (= at (mod (+ theirs n 2) (length keys))) return n)) (out '()) (coins (make-hash-table)) (now 0))
    (dolist (k *strangers*) (setf (gethash k coins) (w-fund w (u:cat (up:compressed-pubkey k) (hx "05")) 60000 (lot:key-path-spk (up:x-only (up:compressed-pubkey k))))))
    (mine w 3) (setf now (- *height* 1))
    (loop for k in *strangers* for i from 0 for p = (strangers-preimage k (+ 16 (if (zerop i) len 1))) for prev = nil
          do (push p out)
             (dolist (u (sort (copy-list us) #'< :key #'up:update-seq))
               (let* ((o (op:update-op u)) (o (if (eq (op:operation-type o) :dispute-armed)
                             (let ((o (lg::op-with o :commitment-hash (lot:commitment-of p))))
                               (if own (lg::op-with (lg::op-with o :replacement-collateral-txid (gethash k coins)) :replacement-collateral-vout 0) o))
                             o))
                      (c (up:make-signed-update :operator-id (up:compressed-pubkey k) :ledger-id (hx id) :seq (up:update-seq u) :prev-hash (or prev (up:update-prev-hash u))
                                                :block-height (if (eq (op:operation-type o) :dispute-armed) now (up:update-block-height u)) :block-hash (if (eq (op:operation-type o) :dispute-armed) (w-block now) (up:update-block-hash u)) :message (op:encode-operation o))))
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

(defun strangers-world (name &key own old-voters)
  "The members' dispute with the strangers' arms beside it, and the proposal of every arm: (values w conf
   lottery preimages why).  OLD-VOTERS take any arm, as every node did."
  (let ((w nil) (conf nil) (lottery nil) (known nil) (why nil))
    (handler-case
        (acquired-world name :before-confiscation
                        (lambda (world ms &aux (m (first ms)) (id (w-id world)))
                          (setf w world known (append (mapcar (lambda (x) (members-preimage x id)) ms) (strangers-arm w ms own)))
                          (mine w 12)
                          (check-equal "six arms are published" (length (every-arm m id)) 6)
                          (check-equal "our own cut takes the members'" (length (nth-value 1 (nd::dispute-to-confiscate m id))) 3)
                          ;; the proposer deposits-rust was: the dispute every arm names
                          (sb-int:encapsulate 'nd::dispute-to-confiscate 'every-arm
                                              (lambda (f node id-hex) (declare (ignore f)) (let ((all (every-arm node id-hex))) (values (nd::manifest-view node id-hex all) all))))
                          (when old-voters (sb-int:encapsulate 'nd::seated-armers 'old (lambda (f n id arms) (declare (ignore f n id)) (values arms '()))))
                          (unwind-protect
                               (handler-case (multiple-value-setq (conf lottery) (nd::confiscate m id :respectful t))
                                 (error (e) (setf why (princ-to-string e))))
                            (sb-int:unencapsulate 'nd::dispute-to-confiscate 'every-arm)
                            (sb-int:unencapsulate 'nd::seated-armers 'old))
                          (mine w 1)
                          (error "enough")))
      (error (e) (check-equal "the world stops where it should" (princ-to-string e) "enough")))
    (values w conf lottery known why)))

(dolist (own '(nil t))
  (with-gate ((if own "strangers with coins of their own win no vault" "strangers who pledge a member's coin win no vault"))
    (multiple-value-bind (w conf lottery known why) (strangers-world (format nil "strangers-~a" own) :own own)
      (check (format nil "the voters refuse (~a)" why) (search "confiscation signatures" why))
      (let ((drawn (and conf (gethash (btx:tx-txid conf) (w-txs w)) (> (length (lot:lottery-participants lottery)) 3))))
        (check-equal "sats a stranger took of the vault" (if drawn (strangers-claim w conf lottery known) 0) 0)))))

(with-gate ("a lottery that old voters signed with strangers in it: excused before confirmed-vault-v10, and not from it on")
  (multiple-value-bind (w conf lottery known) (strangers-world "strangers-old" :own t :old-voters t)
    (let ((e (and conf (gethash (btx:tx-txid conf) (w-txs w)))))
      (check "old voters sign it" (and e (= (length (lot:lottery-participants lottery)) 6)))
      (when e
        (flet ((judged (n) (clrhash nd::*rebuilt-confiscations*) (clrhash nd::*rebuilt-misses*)
                 (multiple-value-list (nd::rebuilt-confiscation-p (add-outsider w n) (w-id w) (first e) :spend-height (second e)))))
          (check-equal "a judge excuses it" (judged 61) '(t nil))
          (sb-int:encapsulate 'nd::members-lottery-p 'v10 (lambda (f &rest r) (declare (ignore f r)) t))
          (unwind-protect (check-equal "from v10 on, it does not" (judged 62) '(nil nil))
            (sb-int:unencapsulate 'nd::members-lottery-p 'v10)))
        (check "for a stranger takes the vault of it" (plusp (strangers-claim w conf lottery known)))))))
(report)

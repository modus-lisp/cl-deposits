;;;; inspect/gen-lottery-accused.lisp — writes inspect/vectors/lottery_accused.txt, the DEP-03
;;;; §Lottery "accused keys never win" vector shared with deposits-rust.  Run after harness.lisp:
;;;;   sbcl --load inspect/harness.lisp --load inspect/gen-lottery-accused.lisp
;;;; SOAK_FORKS names a directory holding the signet soak's ledger_6056fb385fd9bbad_fork_*.json
;;;; files (the Nov 4 invalid-credit run, where colluder cld26 armed and won).

(in-package #:cl-deposits.test)

(defvar *la-soak-armers* nil)
(defvar *la-soak-accused* nil)
(defun la-key-hex (k) (u:bytes->hex k))

(defun la-update (operator-k cosigner-ks &key (seq 7) (ledger (make-array 32 :element-type '(unsigned-byte 8) :initial-element #x42)) (height 100) (message "0000"))
  "An update by OPERATOR-K cosigned by COSIGNER-KS.  The operator's signature is a placeholder
   (accused keys are read from a proof that has already verified); the cosignatures are real, for
   only one that verifies names a signer."
  (let ((u (up:make-signed-update
   :operator-id (up:compressed-pubkey (tk operator-k)) :ledger-id ledger :seq seq
   :prev-hash (make-array 32 :element-type '(unsigned-byte 8) :initial-element seq)
   :message (u:hex->bytes message) :block-height height
   :block-hash (make-array 32 :element-type '(unsigned-byte 8) :initial-element #x77)
   :operator-sig (make-array 64 :element-type '(unsigned-byte 8) :initial-element 1))))
    (setf (up:update-cosignatures u)
          (mapcar (lambda (k) (up:sign-cosignature u (tk k) (up:compressed-pubkey (tk k))
                                                   (make-array 32 :element-type '(unsigned-byte 8) :initial-element 3)))
                  cosigner-ks))
    u))

(defun la-altered (u k f)
  "U with K's cosignature changed by F, as anyone holding U can: the operator's signature covers the
   cosignatures' bytes alone."
  (funcall f (find (up:compressed-pubkey (tk k)) (up:update-cosignatures u) :key #'up:cosig-pubkey :test #'equalp))
  u)

(defun la-proof-line (proof)
  (w:json (fr:broadcast->json proof)))

(defparameter +la-prevouts+ (list (cons 50000 (u:hex->bytes "5120aa"))))

(defun la-uvs-tx (ks signed &optional filled)
  "A spend whose tapscript witness has a leaf over the keys KS (x-only, CHECKSIG/CHECKSIGADD) and
   the signature of each key in SIGNED, 64 bytes of nothing for each in FILLED (as anyone holding
   the spend can write there: its txid commits to no witness), an empty item for the rest."
  (let* ((keys (mapcar (lambda (k) (up:x-only (up:compressed-pubkey (tk k)))) ks))
         (leaf (apply #'u:cat (loop for k in keys for i from 0
                                    collect (u:cat (u:octets 32) k (u:octets (if (zerop i) #xac #xba))))))
         (stack (list leaf (make-array 33 :element-type '(unsigned-byte 8) :initial-element #xc0)))
         (tx (btx:make-tx :version 2 :locktime 0 :segwit-p t
                 :inputs (list (btx:make-txin :prev-hash (make-array 32 :element-type '(unsigned-byte 8) :initial-element #x11)
                                              :prev-index 0 :script (u:octets)
                                              :sequence #xfffffffd))
                 :outputs (list (btx:make-txout :value 1000 :script (u:hex->bytes "51200819b81e404befa68fbb532b15f54908f86bdaf83eae73704eed16ccd2ccc1f3")))
                 :witnesses (list stack)))
         (msg (rot:tier-sighash tx 0 (coerce +la-prevouts+ 'vector) leaf)))
    (dolist (k ks)                       ; the first key's signature ends up next to the leaf
      (push (cond ((member k signed) (secp:schnorr-sign (tk k) msg (make-array 32 :element-type '(unsigned-byte 8) :initial-element 0)))
                  ((member k filled) (make-array 64 :element-type '(unsigned-byte 8) :initial-element 5))
                  (t (make-array 0 :element-type '(unsigned-byte 8))))
            stack))
    (setf (btx:tx-witnesses tx) (list stack))
    tx))

(let* ((ledger (make-array 32 :element-type '(unsigned-byte 8) :initial-element #x42))
       (target (make-array 32 :element-type '(unsigned-byte 8) :initial-element #x43))
       (cases '()))
  (flet ((accused (name proof)
           (push (list :accused name (la-proof-line proof)
                       (sort (mapcar #'la-key-hex (fr:proof-accused-keys proof)) #'string<))
                 cases)))
    ;; Synthetic, one per proof class.
    (accused "non-conforming-update"
             (fr:make-non-conforming-update-proof (up:compressed-pubkey (tk 1)) ledger (la-update 1 '(2 3 4))))
    ;; A copy of the fault whose cosignature by 4 was relabelled as 5's, an honest armer's: not a signer.
    (accused "non-conforming-update-renamed-cosigner"
             (fr:make-non-conforming-update-proof
              (up:compressed-pubkey (tk 1)) ledger
              (la-altered (la-update 1 '(2 3 4)) 4 (lambda (c) (setf (up:cosig-pubkey c) (up:compressed-pubkey (tk 5)))))))
    (accused "equivocation-altered-cosignature"
             (fr:make-equivocation-proof
              (up:compressed-pubkey (tk 1)) ledger (la-update 1 '(2 3 4))
              (la-altered (la-update 1 '(3 4 5)) 3 (lambda (c) (setf (up:cosig-member-ledger-hash c) (make-array 32 :element-type '(unsigned-byte 8) :initial-element 4))))))
    (accused "non-conforming-cosignature"
             (fr:make-non-conforming-cosignature-proof (up:compressed-pubkey (tk 3)) target (la-update 1 '(2 3)) 5))
    (accused "equivocation-common-signers"
             (fr:make-equivocation-proof (up:compressed-pubkey (tk 1)) ledger (la-update 1 '(2 3 4)) (la-update 1 '(3 4 5))))
    ;; Decision 57: an equivocation that is one statement (the same cosign_data: the two above differ
    ;; only in their cosignatures; this one is a draft re-dated, every member cosigning both)
    ;; convicts its operator alone; two that say different things convict every key on both.
    (accused "equivocation-re-dated-every-member"
             (fr:make-equivocation-proof (up:compressed-pubkey (tk 1)) ledger (la-update 1 '(2 3 4)) (la-update 1 '(2 3 4) :height 101)))
    (accused "equivocation-two-messages-common-signers"
             (fr:make-equivocation-proof (up:compressed-pubkey (tk 1)) ledger (la-update 1 '(2 3 4)) (la-update 1 '(3 4 5) :message "0001")))
    (dolist (c '(("vault-spend-witness-signers") ("vault-spend-slot-filled-by-another" 7)))
      (accused (first c)
               (fr:make-unauthorized-vault-spend-proof (up:compressed-pubkey (tk 6)) target ledger 3
                                                       (la-uvs-tx '(6 7 8) '(6 8) (rest c)) +la-prevouts+ (make-array 32 :element-type '(unsigned-byte 8) :initial-element 9))))
    (accused "quorum-expired-accused-only"
             (fr:make-quorum-expired-proof (up:compressed-pubkey (tk 1)) ledger (make-array 32 :element-type '(unsigned-byte 8) :initial-element 8) 1000))
    ;; The soak's real proofs: the 6056fb38 forks (cld26 cosigned the fault and armed).
    (let ((dir (uiop:getenv "SOAK_FORKS")))
      (when dir
        (dolist (f (directory (merge-pathnames "ledger_6056fb385fd9bbad_fork_*.json" (uiop:ensure-directory-pathname dir))))
          (dolist (b (read-json-string-array f))
            (let* ((u (up:decode-update (u:base64-decode b)))
                   (o (ignore-errors (op:decode-operation (up:update-message u)))))
              (when (and o (eq (op:operation-type o) :dispute-enter) (op:field o :fraud-proof))
                (let ((proof (fr:json->broadcast (w:parse-json (op:field o :fraud-proof)))))
                  (setf *la-soak-accused* (append (mapcar #'la-key-hex (fr:proof-accused-keys proof)) *la-soak-accused*))
                  (accused (format nil "soak-6056fb38-~a" (subseq (u:bytes->hex (up:update-operator-id u)) 0 8)) proof)))
              (when (and o (eq (op:operation-type o) :dispute-armed))
                (push (la-key-hex (up:x-only (up:update-operator-id u))) *la-soak-armers*))))))))
  ;; The cut: armers minus accused, keeping order.
  (flet ((cut (name accused armers)
           (push (list :cut name accused armers (remove-if (lambda (a) (member a accused :test #'string=)) armers)) cases)))
    (let ((k (lambda (n) (la-key-hex (up:x-only (up:compressed-pubkey (tk n)))))))
      (cut "one-accused-armer" (list (funcall k 2)) (list (funcall k 2) (funcall k 5) (funcall k 6)))
      (cut "none-accused" '() (list (funcall k 5) (funcall k 6)))
      (cut "all-accused-reopens" (list (funcall k 2) (funcall k 3)) (list (funcall k 2) (funcall k 3)))
      (when *la-soak-armers*
        (cut "soak-6056fb38-cld26"
             (sort (remove-duplicates *la-soak-accused* :test #'string=) #'string<)
             (sort (remove-duplicates *la-soak-armers* :test #'string=) #'string<)))))
  (with-open-file (out (vector-path "lottery_accused.txt") :direction :output :if-exists :supersede)
    (format out "# DEP-03 §Lottery: a key the dispute's own grounds convict never wins.  Shared with~%")
    (format out "# deposits-rust (deposits-protocol/tests/lottery_accused_vector.rs).  Generated by~%")
    (format out "# inspect/gen-lottery-accused.lisp; the soak-* cases are the Nov 4 signet soak's own proofs.~%#~%")
    (format out "# accused <name>   the x-only keys a proof convicts (FraudProof::accused_keys / fr:proof-accused-keys)~%")
    (format out "#   proof <the DEP-06 JSON form of a broadcast, one line>~%#   expect <x-only hex keys, sorted> | expect none~%#   end~%#~%")
    (format out "# cut <name>        armers without the accused, order kept~%")
    (format out "#   accused <keys> | accused none~%#   armers <keys>~%#   expect <keys> | expect none   (none: nobody eligible, the window reopens)~%#   end~%")
    (dolist (c (reverse cases))
      (ecase (first c)
        (:accused (destructuring-bind (name line keys) (rest c)
                    (format out "accused ~a~%proof ~a~%expect ~:[none~;~:*~{~a~^ ~}~]~%end~%" name line keys)))
        (:cut (destructuring-bind (name accused armers kept) (rest c)
                (format out "cut ~a~%accused ~:[none~;~:*~{~a~^ ~}~]~%armers ~{~a~^ ~}~%expect ~:[none~;~:*~{~a~^ ~}~]~%end~%"
                        name accused armers kept))))))
  (format t "~&wrote ~a cases~%" (length cases)))

;;;; inspect/property-test.lisp — properties of the ledger fold and the update
;;;; codec under seeded random sequences.  The seed is printed; rerun with
;;;; PROPERTY_SEED=<n> to reproduce a failure.

(in-package #:cl-deposits.test)

(defvar *seed* (let ((s (uiop:getenv "PROPERTY_SEED"))) (if s (parse-integer s) (random (expt 2 31) (make-random-state t)))))
(defvar *rs* (sb-ext:seed-random-state *seed*))
(defun rnd (n) (random n *rs*))
(defun rbytes (n) (let ((a (make-array n :element-type '(unsigned-byte 8)))) (dotimes (i n a) (setf (aref a i) (rnd 256)))))
(defun pick (list) (nth (rnd (length list)) list))

(format t "      property seed ~a~%" *seed*)
(defvar *diagnose* t)

;;; A model that tracks what the fold must conserve.
(defstruct model (credited 0) (spent 0) (fees 0) (booked 0) (open '()) (closed '()))
;;; FEES = fees debited from balances; BOOKED = fees the ledger records (the
;;; TransferComplete fee is booked but never debited — reference semantics).

(defun run-random-sequence (steps)
  "Apply STEPS random operations; return (values ledger model history) where
   HISTORY is the list of (op . outcome) with outcome :ok or the error kind."
  (let* ((ledger (lg:make-ledger)) (m (make-model)) (history '())
         (deposits (loop for i below 3 collect (op:deposit-id (format nil "pk(~a)" (u:bytes->hex (up:compressed-pubkey (tk (+ 1000 i))))))))
         (pending-invoices '()) (pending-withdrawals '()) (pending-transfers '()) (n 0))
    (lg:apply-operation ledger (list :type :ledger-open :operator-id (up:compressed-pubkey (tk 7)) :reserves-id "g" :genesis-block 0
                                     :reserves-amount (* 1000 1000000) :collateral-amount 0))
    (dolist (d deposits)
      (lg:apply-operation ledger (list :type :deposit-open :deposit-id d :descriptor (u:bytes->hex d) :receive-requires-sig nil
                                       :transfer-fees (op:make-transfer-fees :fixed-msats (rnd 50) :rate-bps 0)))
      (push d (model-open m)))
    (flet ((try (o &key on-ok)
             (let* ((ob0 (lg:total-obligations ledger)) (f0 (lg:ledger-fees-accumulated ledger))
                    (mc0 (model-credited m)) (ms0 (model-spent m)) (mf0 (model-fees m)) (mb0 (model-booked m))
                    (outcome (handler-case (progn (lg:apply-operation ledger o) (when on-ok (funcall on-ok)) :ok)
                               (lg:ledger-error (e) (lg::ledger-error-kind e)))))
               (when (and (eq outcome :ok) *diagnose*)
                 (let ((fold-d (- (lg:total-obligations ledger) ob0)) (fold-f (- (lg:ledger-fees-accumulated ledger) f0))
                       (model-d (- (- (model-credited m) mc0) (- (model-spent m) ms0) (- (model-fees m) mf0))) (model-f (+ (- (model-fees m) mf0) (- (model-booked m) mb0))))
                   (unless (and (= fold-d model-d) (= fold-f model-f))
                     (format t "      MISMATCH ~a: fold obligations ~a fees ~a | model obligations ~a fees ~a~%" (op:operation-type o) fold-d fold-f model-d model-f)
                     (setf *diagnose* nil))))
               (push (cons o outcome) history)
               outcome))
           (dep () (pick deposits))
           (fixed (d) (op:transfer-fees-fixed-msats (lg:deposit-transfer-fees (lg:find-deposit ledger d)))))
      (dotimes (step steps)
        (incf n)
        (case (rnd 11)
          (0 (let ((d (dep)) (amt (1+ (rnd 100000))))
               (try (list :type :onchain-credit :txid (rbytes 32) :vout 0 :deposit-id d :amount amt :funding-address "x")
                    :on-ok (lambda () (incf (model-credited m) amt)))))
          (1 (let ((d (dep)) (amt (1+ (rnd 100000))) (h (rbytes 32)))
               (try (list :type :invoice-credit :payment-hash h :deposit-id d :amount amt :invoice-id "i" :sequence-number n)
                    :on-ok (lambda () (incf (model-credited m) amt)))))
          (2 (let ((d (dep)) (amt (1+ (rnd 60000))) (fee (rnd 100)) (pid (rbytes 32)))
               (try (list :type :invoice-lock :deposit-id d :amount amt :payment-id pid :sequence-number n :nonce n :expiry 1000 :witness '() :fee fee)
                    :on-ok (lambda () (push (list pid d amt fee) pending-invoices)))))
          (3 (when pending-invoices
               (destructuring-bind (pid d amt fee) (pick pending-invoices)
                 (try (list :type :invoice-fulfill :deposit-id d :amount amt :payment-id pid :sequence-number n :witness '() :preimage (rbytes 32))
                      :on-ok (lambda () (incf (model-spent m) amt) (incf (model-fees m) fee) (setf pending-invoices (remove pid pending-invoices :key #'first)))))))
          (4 (when pending-invoices
               (destructuring-bind (pid d amt fee) (pick pending-invoices)
                 (declare (ignore amt fee))
                 (let ((charged (min (fixed d) (lg:deposit-balance (lg:find-deposit ledger d)))))
                   (try (list :type :invoice-fail :deposit-id d :payment-id pid :sequence-number n)
                        :on-ok (lambda () (incf (model-fees m) charged) (setf pending-invoices (remove pid pending-invoices :key #'first))))))))
          (5 (let ((d (dep)) (amt (1+ (rnd 60000))) (fee (rnd 500)) (wid (rbytes 32)))
               (try (list :type :onchain-lock :deposit-id d :amount amt :fee-sats fee :destination-address "tb1q" :withdrawal-id wid :nonce n :expiry 1000 :witness '())
                    :on-ok (lambda () (push (list wid d amt fee) pending-withdrawals)))))
          (6 (when pending-withdrawals
               (destructuring-bind (wid d amt fee) (pick pending-withdrawals)
                 (if (zerop (rnd 2))
                     (try (list :type :onchain-fulfill :deposit-id d :withdrawal-id wid :amount amt :txid (rbytes 32) :destination-address "tb1q")
                          :on-ok (lambda () (incf (model-spent m) (+ amt fee)) (setf pending-withdrawals (remove wid pending-withdrawals :key #'first))))
                     (let ((charged (min (fixed d) (lg:deposit-balance (lg:find-deposit ledger d)))))
                       (try (list :type :onchain-fail :deposit-id d :withdrawal-id wid)
                            :on-ok (lambda () (incf (model-fees m) charged) (setf pending-withdrawals (remove wid pending-withdrawals :key #'first)))))))))
          (7 (let* ((src (dep)) (dst (dep)) (amt (1+ (rnd 60000))) (fee (rnd 100)) (tid (rbytes 32)))
               (try (list :type :transfer-lock :transfer-nonce (rbytes 32) :source-deposit-id src :destination-deposit-id dst :amount amt :fee fee
                          :completion-script "sha256(00)" :timeout-height 100 :transfer-id tid :nonce n :expiry 1000 :witness '())
                    :on-ok (lambda () (push (list tid src dst amt fee) pending-transfers)))))
          (8 (when pending-transfers
               (destructuring-bind (tid src dst amt fee) (pick pending-transfers)
                 (declare (ignore src dst amt))
                 (if (zerop (rnd 2))
                     (try (list :type :transfer-complete :transfer-id tid :script-witness (list (rbytes 32)))
                          ;; Reference semantics: the fee is booked as revenue but never leaves the
                          ;; sender's balance (see UPSTREAM-NOTES); obligations are unchanged.
                          :on-ok (lambda () (incf (model-booked m) fee) (setf pending-transfers (remove tid pending-transfers :key #'first))))
                     (let ((charged (min (fixed (second (find tid pending-transfers :key #'first))) (lg:deposit-balance (lg:find-deposit ledger (second (find tid pending-transfers :key #'first)))))))
                       (try (list :type :transfer-fail :transfer-id tid :block-hash (rbytes 32) :reason 0)
                            :on-ok (lambda () (incf (model-fees m) charged) (setf pending-transfers (remove tid pending-transfers :key #'first)))))))))
          (9 (let* ((d (dep)) (bal (lg:deposit-balance (lg:find-deposit ledger d)))
                    ;; A conforming operator never collects from locked funds (the fold would
                    ;; let it, and obligations would then drift — see the quirk check below).
                    (amt (min (rnd 2000) (lg:deposit-available-balance (lg:find-deposit ledger d)))))
               ;; Reference semantics: the full amount is booked even when the balance
               ;; only covered part of it (see UPSTREAM-NOTES).
               (try (list :type :fee-collect :deposit-id d :amount amt :block-height 10)
                    :on-ok (lambda () (incf (model-fees m) (min amt bal)) (incf (model-booked m) (- amt (min amt bal)))))))
          (10 (let ((d (dep)))
                (try (list :type :fee-change :deposit-id d :new-fees (op:make-fees :annualized-msats 1 :annualized-bps 1 :frequency-blocks 1) :effective-block 5)))))))
    (values ledger m (reverse history))))

(defun invariants-hold-p (ledger m)
  "Every deposit sane, and obligations == credited - spent - fees (for closed-form fees)."
  (and (loop for d being the hash-values of (lg:ledger-deposits ledger)
             always (and (>= (lg:deposit-balance d) 0) (<= (lg:deposit-locked-balance d) (lg:deposit-balance d))))
       (= (lg:total-obligations ledger) (- (model-credited m) (model-spent m) (model-fees m)))
       (= (lg:ledger-fees-accumulated ledger) (+ (model-fees m) (model-booked m)))
       (<= (lg:total-obligations ledger) (lg:ledger-reserves-amount ledger))))

(with-gate ("property: the ledger fold conserves value under random operation sequences")
  (let ((failures 0) (applied 0) (refused 0) (kinds (make-hash-table)))
    (dotimes (run 40)
      (multiple-value-bind (ledger m history) (run-random-sequence 60)
        (loop for (nil . outcome) in history do (if (eq outcome :ok) (incf applied) (progn (incf refused) (incf (gethash outcome kinds 0)))))
        (unless (invariants-hold-p ledger m)
          (incf failures)
          (format t "      run ~a broke invariants: obligations ~a credited ~a spent ~a fees ~a/~a~%" run (lg:total-obligations ledger)
                  (model-credited m) (model-spent m) (model-fees m) (lg:ledger-fees-accumulated ledger)))))
    (format t "      ~a operations applied, ~a refused (~{~a=~a~^ ~})~%" applied refused
            (loop for k being the hash-keys of kinds using (hash-value v) append (list k v)))
    (check-equal "40 runs x 60 steps: invariants hold after every run" failures 0)
    (check "the generator exercises refusals too" (> refused 50))
    (check "every rejection is a typed ledger error" (loop for k being the hash-keys of kinds always (keywordp k)))))

(with-gate ("the ledger's accounts: what no lock, fee or close may do")
  ;; FeeCollect took locked funds and a later completion minted them (UPSTREAM-NOTES 6); the same
  ;; shortfall came from a failed lock's fixed fee, and closing a deposit forgot its locks and nonces.
  (let* ((l (lg:make-ledger)) (d (op:deposit-id "q")) (e (op:deposit-id "r")) (pre (rbytes 32)) (tid (rbytes 32)) (pay (rbytes 32)) (lg::*block-height* 10))
    (flet ((ap (&rest o) (lg:apply-operation l o))
           (pair (id) (let ((x (lg:find-deposit l id))) (list (lg:deposit-balance x) (lg:deposit-locked-balance x)))))
      (ap :type :ledger-open :operator-id (up:compressed-pubkey (tk 7)) :reserves-id "g" :genesis-block 0 :reserves-amount 2000 :collateral-amount 0)
      (dolist (x (list (cons d "q") (cons e "r")))
        (ap :type :deposit-open :deposit-id (car x) :descriptor (cdr x) :receive-requires-sig nil :transfer-fees (op:make-transfer-fees :fixed-msats 500 :rate-bps 0)))
      (ap :type :onchain-credit :txid (rbytes 32) :vout 0 :deposit-id d :amount 1000 :funding-address "x")
      (check-signals "an InvoiceCredit past the reserves is refused" lg:ledger-error
        (ap :type :invoice-credit :payment-hash (rbytes 32) :deposit-id d :amount 1001 :invoice-id "i" :sequence-number 1))
      (ap :type :transfer-lock :transfer-nonce (rbytes 32) :source-deposit-id d :destination-deposit-id e :amount 800 :fee 0
          :completion-script (format nil "sha256(~a)" (u:bytes->hex (u:sha256 pre))) :timeout-height 100 :transfer-id tid :nonce 1 :expiry 90 :witness '())
      (check-signals "a second lock under an open transfer's id is refused" lg:ledger-error
        (ap :type :transfer-lock :transfer-nonce (rbytes 32) :source-deposit-id d :destination-deposit-id e :amount 1 :fee 0
            :completion-script "sha256(00)" :timeout-height 100 :transfer-id tid :nonce 2 :expiry 90 :witness '()))
      (check-signals "FeeCollect takes nothing that is locked" lg:ledger-error (ap :type :fee-collect :deposit-id d :amount 201 :block-height 10))
      (check-signals "FeeCollect at a height past its update's is refused" lg:ledger-error (ap :type :fee-collect :deposit-id d :amount 1 :block-height 11))
      (check-signals "a FeeChange the deposit never negotiated is refused" lg:ledger-error
        (ap :type :fee-change :deposit-id d :new-fees (op:make-fees :annualized-bps 1) :effective-block 5000))
      (ap :type :invoice-lock :deposit-id d :amount 100 :payment-id pay :sequence-number 1 :nonce 3 :expiry 90 :witness '() :fee 0)
      (ap :type :invoice-fail :deposit-id d :payment-id pay :sequence-number 1)
      (check-equal "a failed lock's fixed fee stops at what is available" (pair d) '(800 800))
      (check-signals "the deposit a transfer will pay cannot close" lg:ledger-error (ap :type :deposit-close :deposit-id e))
      (ap :type :transfer-complete :transfer-id tid :script-witness (list pre))
      (check-equal "the transfer still pays in full" (list (pair d) (pair e)) '((0 0) (800 0)))
      (ap :type :deposit-close :deposit-id d)
      (ap :type :deposit-open :deposit-id d :descriptor "q" :receive-requires-sig nil)
      (check "a deposit closed and opened again remembers its live nonces"
             (and (lg:nonce-live-p (lg:deposit-nonces (lg:find-deposit l d)) 1 10) (not (lg:nonce-live-p (lg:deposit-nonces (lg:find-deposit l d)) 1 91)))))))

(with-gate ("DEP-07: the operator collects a transfer's fee, up to what the sender declared (yield-evidence-v9)")
  (flet ((after (ruleset fee &key fail)      ; a transfer of 600 declaring 50, from a deposit of 1000 whose fixed fee is 80
           (let ((l (lg:make-ledger)) (d (op:deposit-id "q")) (e (op:deposit-id "r")) (pre (rbytes 32)) (tid (rbytes 32)) (lg::*block-height* 10)
                 (lg::*check-balance-commitments* nil))
             (flet ((ap (&rest o) (lg:apply-operation l o)))
               (ap :type :ledger-open :operator-id (up:compressed-pubkey (tk 7)) :reserves-id "g" :genesis-block 0 :reserves-amount 2000 :collateral-amount 0)
               (setf (lg::ledger-active-ruleset l) ruleset)
               (dolist (x (list (cons d "q") (cons e "r")))
                 (ap :type :deposit-open :deposit-id (car x) :descriptor (cdr x) :receive-requires-sig nil :transfer-fees (op:make-transfer-fees :fixed-msats 80 :rate-bps 0)))
               (ap :type :onchain-credit :txid (rbytes 32) :vout 0 :deposit-id d :amount 1000 :funding-address "x")
               (ap :type :transfer-lock :transfer-nonce (rbytes 32) :source-deposit-id d :destination-deposit-id e :amount 600 :fee 50
                   :completion-script (format nil "sha256(~a)" (u:bytes->hex (u:sha256 pre))) :timeout-height 5 :transfer-id tid :nonce 1 :expiry 90 :witness '())
               (if fail
                   (ap :type :transfer-fail :transfer-id tid :block-hash (rbytes 32) :reason 1)
                   (apply #'ap :type :transfer-complete :transfer-id tid :script-witness (list pre) (when fee (list :fee fee))))
               (list (lg:deposit-balance (lg:find-deposit l d)) (lg:deposit-locked-balance (lg:find-deposit l d))
                     (lg:deposit-balance (lg:find-deposit l e)) (lg:ledger-fees-accumulated l))))))
    (check-equal "none named: the whole declared fee leaves the sender" (after "yield-evidence-v9" nil) '(350 0 600 50))
    (check-equal "less: the rest is released" (after "yield-evidence-v9" 20) '(380 0 600 20))
    (check-equal "none" (after "yield-evidence-v9" 0) '(400 0 600 0))
    (check-signals "more than declared is refused" lg:ledger-error (after "yield-evidence-v9" 51))
    (check-equal "a failed transfer pays its fixed fee, up to the declared" (after "yield-evidence-v9" nil :fail t) '(950 0 0 50))
    (check-equal "an earlier ruleset books it and leaves it with the sender, as recorded ledgers have it" (after "strict-lottery-v8" nil) '(400 0 600 50))
    (check-signals "and knows no collected fee" lg:ledger-error (after "strict-lottery-v8" 20))))

(with-gate ("property: replay is deterministic and errors leave state untouched")
  (let ((bad 0))
    (dotimes (run 20)
      (multiple-value-bind (ledger m history) (run-random-sequence 40)
        (declare (ignore m))
        ;; Replaying only the accepted operations must reproduce the same state.
        (let ((again (lg:make-ledger)))
          (lg:apply-operation again (list :type :ledger-open :operator-id (up:compressed-pubkey (tk 7)) :reserves-id "g" :genesis-block 0 :reserves-amount (* 1000 1000000) :collateral-amount 0))
          (dolist (d (loop for i below 3 collect (op:deposit-id (format nil "pk(~a)" (u:bytes->hex (up:compressed-pubkey (tk (+ 1000 i))))))))
            (unless (gethash d (lg:ledger-deposits again))
              (let ((orig (gethash d (lg:ledger-deposits ledger))))
                (lg:apply-operation again (list :type :deposit-open :deposit-id d :descriptor (u:bytes->hex d) :receive-requires-sig nil
                                                :transfer-fees (if orig (lg:deposit-transfer-fees orig) (op:make-transfer-fees)))))))
          (loop for (o . outcome) in history
                do (if (eq outcome :ok)
                       (lg:apply-operation again o)
                       ;; a refused op must be refused again, and change nothing
                       (let ((before (lg:total-obligations again)) (fees (lg:ledger-fees-accumulated again)))
                         (handler-case (progn (lg:apply-operation again o) (incf bad)) (lg:ledger-error () nil))
                         (unless (and (= before (lg:total-obligations again)) (= fees (lg:ledger-fees-accumulated again))) (incf bad)))))
          (unless (and (= (lg:total-obligations again) (lg:total-obligations ledger))
                       (= (lg:ledger-fees-accumulated again) (lg:ledger-fees-accumulated ledger))
                       (loop for d being the hash-values of (lg:ledger-deposits ledger)
                             always (let ((e (gethash (lg:deposit-id d) (lg:ledger-deposits again))))
                                      (and e (= (lg:deposit-balance d) (lg:deposit-balance e)) (= (lg:deposit-locked-balance d) (lg:deposit-locked-balance e))))))
            (incf bad)))))
    (check-equal "20 runs: replay matches, refusals are stable and side-effect free" bad 0)))

(with-gate ("property: signed-update codec and hash chain under random inputs")
  (let ((bad 0))
    (dotimes (i 200)
      (let* ((cosigs (loop repeat (rnd 4) collect (up:make-cosignature :pubkey (up:compressed-pubkey (tk (+ 5000 (rnd 1000)))) :signature (rbytes 64) :member-ledger-hash (rbytes 32))))
             (u (up:make-signed-update :operator-id (up:compressed-pubkey (tk 77)) :ledger-id (rbytes 32) :seq (rnd 100000) :prev-hash (rbytes 32)
                                       :message (rbytes (1+ (rnd 300))) :block-height (rnd 2) :block-hash (if (zerop (rnd 2)) (rbytes 32) (make-array 32 :element-type '(unsigned-byte 8)))
                                       :operator-sig (rbytes 64) :cosignatures (remove-duplicates cosigs :key #'up:cosig-pubkey :test #'equalp)))
             (bytes (up:encode-update u))
             (back (up:decode-update bytes)))
        (unless (equalp (up:encode-update back) bytes) (incf bad))
        (unless (equalp (up:chain-hash back) (up:chain-hash u)) (incf bad))
        ;; any single bit flip in the encoding changes the chain hash or fails to decode
        (let ((flipped (copy-seq bytes)) (k (rnd (length bytes))))
          (setf (aref flipped k) (logxor 1 (aref flipped k)))
          (handler-case (let* ((f (up:decode-update flipped))
                               ;; v2: every field but the keys (operator_id and cosigner pubkeys,
                               ;; which the signatures cover) is in the chain hash
                               (hashed (lambda (x) (list (up:update-seq x) (up:update-ledger-id x) (up:update-block-height x) (up:update-block-hash x)
                                                         (up:update-prev-hash x) (up:update-message x) (up:update-operator-sig x)
                                                         (mapcar (lambda (c) (u:cat (up:cosig-member-ledger-hash c) (up:cosig-signature c))) (up:sorted-cosignatures x)))))
                               (hashed-part-same (equalp (funcall hashed f) (funcall hashed u))))
                          (if hashed-part-same
                              (unless (equalp (up:chain-hash f) (up:chain-hash u)) (incf bad))
                              (when (equalp (up:chain-hash f) (up:chain-hash u)) (incf bad))))
            (error () nil)))))
    (check-equal "200 random updates: encode/decode identity, chain hash stable, bit flips detected" bad 0)))

(report)

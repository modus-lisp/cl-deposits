;;;; inspect/recorded-spends.lisp: every spend of a disputed ledger's vault on a recorded chain, judged as a
;;;; node judges one: from a relay that holds what the recorded relay held, with the recorded blocks.  Not a
;;;; gate: it runs only with RELAY (a directory with a file of events per ledger, and needs.txt: each disputed
;;;; ledger and those its proofs rest on) and TXS ("block height hash" and "height txid hex" lines), as
;;;; gates-next/drivers/recorded-verdicts.sh prepares them; ONLY=prefix,prefix of ledger ids; PART=i/n, every
;;;; n-th ledger from the i-th.  Prints what deposits-rust's recorded_spends.rs does: a spend that was
;;;; excused and is not any more is an honest signer convicted.  Run after harness.lisp.
;;;; RECORDED_AT=first (the default) judges as a judge that reads it all now, at the recorded tip: a lapsed
;;;; challenge among a confiscation's grounds leaves its signers their window from this judge's first sight, so
;;;; that confiscation is no verdict yet.  RECORDED_AT=settled judges again, the same judge, once those windows
;;;; have passed: at the recorded tip + SETTLE blocks (default 1008), everything else as it was.  Either way a
;;;; spend whose judge noted such a window prints "WINDOWED <ledger> <txid> at <h>: first <verdict> [settled
;;;; <verdict>] until <block>".  As deposits-rust's recorded_spends.rs.
(in-package #:cl-deposits.test)

(defvar *txs* (make-hash-table :test #'equalp) "txid (internal order) -> (tx . height)")
(defvar *spent* (make-hash-table :test #'equalp) "(txid vout) -> (tx . height)")
(defvar *block-at* (make-hash-table) "height -> hash, internal order")
(defvar *at-block* (make-hash-table :test #'equalp))
(defvar *settled* 0 "Blocks past the recorded tip the judges' clock reads: SETTLE, in settled mode's second pass.")

(defun recorded-chain (path)
  "Read PATH; the tip's height."
  (with-open-file (in path)
    (loop with tip = 0 for line = (read-line in nil) while line
          do (let ((w (uiop:split-string line :separator " ")))
               (if (string= (first w) "block")
                   (let ((h (parse-integer (second w))) (hash (u:hex->bytes (third w))))
                     (setf (gethash h *block-at*) hash (gethash hash *at-block*) h tip (max tip h)))
                   (let* ((tx (btx:parse-tx (cl-consensus.wire:make-reader (u:hex->bytes (third w))))) (it (cons tx (parse-integer (first w)))))
                     (setf (gethash (btx:tx-txid tx) *txs*) it)
                     (map nil (lambda (i) (setf (gethash (list (btx:txin-prev-hash i) (btx:txin-prev-index i)) *spent*) it)) (btx:tx-inputs tx)))))
          finally (return tip))))

(defun recorded-node (tip events)
  (let ((bus (bus:make-mock-bus)))
    (dolist (e events) (bus:bus-publish bus e))
    (flet ((out (txid vout) (let ((it (gethash txid *txs*))) (and it (values (nth vout (coerce (btx:tx-outputs (car it)) 'list)) (cdr it))))))
      (nd:make-node :priv (tk 424242) :bus bus :network (or (uiop:getenv "CHAIN") "regtest") :height-fn (lambda () (+ tip *settled*))
                    :height-of-block (lambda (hash) (gethash hash *at-block*)) :block-hash-fn (lambda (h) (gethash h *block-at*))
                    :tx-fn (lambda (txid) (let ((it (gethash txid *txs*))) (and it (values (car it) (1+ (- tip (cdr it)))))))
                    :tx-height-fn (lambda (txid) (cdr (gethash txid *txs*)))
                    :tx-confs-fn (lambda (txid) (let ((it (gethash txid *txs*))) (and it (1+ (- tip (cdr it))))))
                    :chain-fn (lambda (txid vout &optional mempool) (declare (ignore mempool))
                                (multiple-value-bind (o h) (out txid vout)
                                  (and o (not (gethash (list txid vout) *spent*))
                                       (list :value-sats (btx:txout-value o) :confirmations (1+ (- tip h)) :spk (btx:txout-script o)))))
                    :pledge-fn (lambda (txid vout scan-from)
                                 (multiple-value-bind (o h) (out txid vout)
                                   (let ((s (cdr (gethash (list txid vout) *spent*))))
                                     (cond ((or (null o) (and s (< s scan-from))) (list :created 0 :value-sats most-positive-fixnum :spend :before))
                                           (t (list :created h :value-sats (btx:txout-value o) :spend (if s (list :at s) :unspent)))))))
                    :output-in-block (lambda (txid vout hash)
                                       (let ((at (if hash (gethash hash *at-block*) (cdr (gethash txid *txs*)))))
                                         (multiple-value-bind (o h) (out txid vout)
                                           (cond ((and hash (null at)) (values :no-block tip))
                                                 ((or (null o) (/= h at)) :absent)
                                                 (t (values :paid h (btx:txout-script o) (btx:txout-value o)))))))))))

(defun recorded-events (path)
  (loop for line in (uiop:read-file-lines path) when (plusp (length line)) collect (cl-nostr.event:json->event (w:parse-json line))))

(defun shuffled (events)
  "EVENTS in another order with SHUFFLE=<seed> (a judge gives the same verdicts in any order: DEP-02; review
   2026-12-22), else as they are.  The xorshift Fisher-Yates of deposits-rust's recorded_spends.rs."
  (let ((seed (uiop:getenv "SHUFFLE")))
    (if (null seed)
        events
        (let ((v (coerce events 'vector)) (x (logior (ldb (byte 64 0) (* (parse-integer seed) #x9E3779B97F4A7C15)) 1)))
          (loop for i from (1- (length v)) downto 1
                do (setf x (logxor x (ldb (byte 64 0) (ash x 13))) x (logxor x (ash x -7)) x (logxor x (ldb (byte 64 0) (ash x 17))))
                   (rotatef (aref v i) (aref v (mod x (1+ i)))))
          (coerce v 'list)))))

(defun full-id (short events)
  (loop for e in events
        do (when (= (cl-nostr.event:event-kind e) 9100)
             (let ((u (ignore-errors (w:event->update e))))
               (when u (let ((id (u:bytes->hex (up:update-ledger-id u)))) (when (uiop:string-prefix-p short id) (return id))))))))

(let* ((relay (uiop:ensure-directory-pathname (uiop:getenv "RELAY"))) (tip (recorded-chain (uiop:getenv "TXS")))
       (only (let ((o (uiop:getenv "ONLY"))) (and o (plusp (length o)) (uiop:split-string o :separator ","))))
       (part (let ((p (uiop:getenv "PART"))) (if p (mapcar #'parse-integer (uiop:split-string p :separator "/")) '(0 1))))
       (n 0) (judged 0) (excused 0) (judged-ledgers '())
       (settled (equal (uiop:getenv "RECORDED_AT") "settled"))
       (settle (let ((s (uiop:getenv "SETTLE"))) (if (and s (plusp (length s))) (parse-integer s) 1008))))
  (setf nd::*require-chain-view* t)
  (loop for line in (uiop:read-file-lines (merge-pathnames "needs.txt" relay)) for i from 0
        do (let ((ids (uiop:split-string line :separator " ")))
             (when (and (if only (some (lambda (o) (uiop:string-prefix-p o (first ids))) only) t) (= (mod i (second part)) (first part)))
               (let* ((events (shuffled (loop for id in ids append (recorded-events (merge-pathnames (format nil "~a.jsonl" id) relay)))))
                      (id (full-id (first ids) events)) (node (recorded-node tip events))
                      (vaults (and id (loop for u in (nd::ledger-updates-from-relays node id)
                                            when (eq (ignore-errors (op:update-type u)) :quorum-begin) append (nd::quorum-begin-vaults u))))
                      (spends (sort (remove-duplicates (loop for v in vaults for s = (gethash v *spent*) when s collect s) :test #'eq)
                                    (lambda (a b) (or (< (cdr a) (cdr b)) (and (= (cdr a) (cdr b)) (string< (u:bytes->hex (reverse (btx:tx-txid (car a)))) (u:bytes->hex (reverse (btx:tx-txid (car b)))))))))))
                 (incf n)
                 (flet ((verdict (tx h)
                          (handler-case (multiple-value-bind (ok unknown) (nd::rebuilt-confiscation-p node id tx :spend-height h)
                                          (cond (ok "excused") (unknown "no verdict") (t "no confiscation")))
                            (error (e) (format t "~&ERROR ~a ~a~%" (subseq id 0 16) (substitute #\Space #\Newline (princ-to-string e))) "no confiscation"))))
                   (let ((first (loop for (tx . h) in spends
                                      collect (let ((said (verdict tx h)))
                                                ;; no verdict while the outcomes of unjudged grounds are being tried: ask again after
                                                (loop repeat 3 while (string= said "no verdict")
                                                      do (loop while nd::*outcome-jobs* do (own:pause-for 0.1))
                                                         (clrhash nd::*rebuilt-misses*)
                                                         (setf said (verdict tx h)))
                                                said)))
                         ;; the windows this judge's first sight opened (decision 45's "from when the judge published it")
                         (until (loop for v being the hash-values of (nd::answer-by node) maximize v)))
                     (push (list id spends first (and (plusp until) until)
                                 ;; only a judge settled mode judges again is kept
                                 (and settled (plusp until) #'verdict))
                           judged-ledgers)))))))
  ;; settled: the same judges again, their clock past every window they noted
  (when (and settled (some #'fourth judged-ledgers))
    (let ((open (loop for l in judged-ledgers for u = (fourth l) when (and u (>= u (+ tip settle))) maximize u)))
      (when (plusp open) (format t "~&UNSETTLED a window runs to ~a, past the recorded tip ~a + SETTLE ~a~%" open tip settle)))
    (setf *settled* settle
          ;; and the wall clock a ground not judged yet waits on before it is read for again
          nd::*view-read-clock* (let ((later (* 30 24 3600))) (lambda () (+ (get-universal-time) later))))
    (clrhash nd::*rebuilt-misses*))
  (dolist (l (reverse judged-ledgers))
    (destructuring-bind (id spends first until verdict) l
      (loop for (tx . h) in spends for f in first
            do (let ((said (if (and settled until)
                               (let ((said (funcall verdict tx h)))
                                 (loop repeat 3 while (string= said "no verdict")
                                       do (loop while nd::*outcome-jobs* do (own:pause-for 0.1))
                                          (clrhash nd::*rebuilt-misses*)
                                          (setf said (funcall verdict tx h)))
                                 said)
                               f))
                     (txid (u:bytes->hex (reverse (btx:tx-txid tx)))))
                 (incf judged) (when (string= said "excused") (incf excused))
                 (format t "~&SPEND ~a ~a at ~a: ~a~%" (subseq id 0 16) txid h said)
                 (when until
                   (format t "~&WINDOWED ~a ~a at ~a: first ~a~:[~*~; settled ~a~] until ~a~%" (subseq id 0 16) txid h f settled said until))
                 (finish-output)))))
  (format t "~&~a disputed ledgers, ~a spends of their vaults, ~a confiscations excused~%" n judged excused))

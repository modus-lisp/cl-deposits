;;;; inspect/recorded-spends.lisp: every spend of a disputed ledger's vault on a recorded chain, judged as a
;;;; node judges one: from a relay that holds what the recorded relay held, with the recorded blocks.  Not a
;;;; gate: it runs only with RELAY (a directory with a file of events per ledger, and needs.txt: each disputed
;;;; ledger and those its proofs rest on) and TXS ("block height hash" and "height txid hex" lines), as
;;;; gates-next/drivers/recorded-verdicts.sh prepares them; ONLY=prefix,prefix of ledger ids; PART=i/n, every
;;;; n-th ledger from the i-th.  The judge holds no replica, and gets the newest 500 events a filter matches,
;;;; as real relays give them: with all at once, two implementations that accused honest signers of six of ten
;;;; confiscations passed (2026-12-17, docs/ADVERSARIAL.md "A judge that stopped reading").  Prints what deposits-rust's recorded_spends.rs does: a spend that was
;;;; excused and is not any more is an honest signer convicted.  Run after harness.lisp.
(in-package #:cl-deposits.test)

(defvar *txs* (make-hash-table :test #'equalp) "txid (internal order) -> (tx . height)")
(defvar *spent* (make-hash-table :test #'equalp) "(txid vout) -> (tx . height)")
(defvar *block-at* (make-hash-table) "height -> hash, internal order")
(defvar *at-block* (make-hash-table :test #'equalp))

(defclass page-bus (bus:mock-bus) () (:documentation "Gives a filter its newest 500 events at most, whatever it asks for."))
(defmethod bus:bus-fetch ((b page-bus) filter)
  (let ((all (stable-sort (copy-list (call-next-method)) #'< :key #'cl-nostr.event:event-created-at)))
    (last all (min 500 (or (cl-nostr.filter::filter-limit filter) 500)))))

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
      (nd:make-node :priv (tk 424242) :bus bus :network (or (uiop:getenv "CHAIN") "regtest") :height-fn (lambda () tip)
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

(defvar *began* (get-internal-real-time))

;;; SAMPLE=secs: the statistical profiler (sb-sprof, by signal: it changes nothing the run does) from the start,
;;; its flat report written to SAMPLE_TO every SAMPLE seconds, to see where a long verdict goes.
(let ((every (let ((v (uiop:getenv "SAMPLE"))) (and v (parse-integer v :junk-allowed t)))))
  (when every
    (require :sb-sprof)
    (funcall (intern "START-PROFILING" "SB-SPROF") :mode :cpu :sample-interval 0.05 :max-samples 2000000 :threads :all)
    (sb-thread:make-thread
     (lambda ()
       (flet ((sprof (name &rest args) (apply (intern name "SB-SPROF") args)))
         (loop (sleep every)
               (sprof "STOP-PROFILING")
               (with-open-file (o (uiop:getenv "SAMPLE_TO") :direction :output :if-exists :append :if-does-not-exist :create)
                 (format o "~&== the ~a s to ~,1f s~%" every (/ (- (get-internal-real-time) *began*) internal-time-units-per-second))
                 (ignore-errors (sprof "REPORT" :type :flat :max 30 :stream o) (sprof "REPORT" :type :graph :max 12 :stream o)))
               (sprof "RESET")
               (sprof "START-PROFILING" :mode :cpu :sample-interval 0.05 :max-samples 2000000 :threads :all))))
     :name "sampler")))
(defun said (fmt &rest args)
  "MEMBER: how long since the start, and the heap after a collection."
  (sb-ext:gc :full t)
  (format t "~&MEMBER ~,1f s, heap ~,1f GB: ~?~%" (/ (- (get-internal-real-time) *began*) internal-time-units-per-second)
          (/ (sb-kernel:dynamic-usage) 1d9) fmt args)
  (finish-output))

(defun as-member (node id dir)
  "MEMBER=1: NODE follows ID, keeps it in DIR, and holds it as a restarted member does: from its file."
  (ensure-directories-exist dir)
  (setf (nd::node-data-dir node) dir)
  ;; MEMBER=again: a restarted member, holding the file (and its mark) an earlier run left in DIR
  (when (string= (uiop:getenv "MEMBER") "again")
    (let* ((path (merge-pathnames (format nil "ledger_~a.json" (subseq id 0 16)) dir))
           (rec (nd::load-record node path)))
      (setf (gethash id (nd::node-ledgers node)) rec)
      (said "started again from its file, ~a of them in memory; mark ~a" (length (nd::record-hot rec))
            (let ((m (probe-file (nd::mark-path node rec)))) (and m (uiop:read-file-string m))))
      (return-from as-member rec)))
  (said "following ~a" (subseq id 0 16))
  (let ((rec (nd:follow-ledger node id)))
    (said "followed")
    (nd::save-record node rec)
    (said "it holds ~a updates" (1+ (lg:ledger-sequence (nd:record-ledger rec))))
    (remhash id (nd::node-ledgers node))
    (let ((again (nd::load-record node (merge-pathnames (nd::record-file-name rec) dir))))
      (setf (gethash id (nd::node-ledgers node)) again)
      (said "and from its file again, ~a of them in memory" (length (nd::record-hot again))))))

(let* ((relay (uiop:ensure-directory-pathname (uiop:getenv "RELAY"))) (tip (recorded-chain (uiop:getenv "TXS")))
       (only (let ((o (uiop:getenv "ONLY"))) (and o (plusp (length o)) (uiop:split-string o :separator ","))))
       (part (let ((p (uiop:getenv "PART"))) (if p (mapcar #'parse-integer (uiop:split-string p :separator "/")) '(0 1))))
       (n 0) (judged 0) (excused 0))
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
                 (when (uiop:getenv "MEMBER")
                   (as-member node id (uiop:ensure-directory-pathname (format nil "~a/member-~a/" (uiop:getenv "TMPDIR") (subseq id 0 16)))))
                 (change-class (nd::node-bus node) 'page-bus)
                 (loop for (tx . h) in spends
                       do (flet ((verdict ()
                                   (handler-case (multiple-value-bind (ok unknown) (nd::rebuilt-confiscation-p node id tx :spend-height h)
                                                   (cond (ok "excused") (unknown "no verdict") (t "no confiscation")))
                                     (error (e) (format t "~&ERROR ~a ~a~%" (subseq id 0 16) (substitute #\Space #\Newline (princ-to-string e))) "no confiscation"))))
                            (let ((said (verdict)))
                              ;; no verdict while the outcomes of unjudged grounds are being tried, or a long ledger is not
                              ;; read to its fork point: ask again after
                              (loop repeat 40 while (string= said "no verdict")
                                    do (loop while nd::*outcome-jobs* do (sleep 0.1))
                                       (clrhash nd::*rebuilt-misses*)
                                       (setf said (verdict)))
                              (incf judged) (when (string= said "excused") (incf excused))
                              (format t "~&SPEND ~a ~a at ~a: ~a~%" (subseq id 0 16) (u:bytes->hex (reverse (btx:tx-txid tx))) h said)
                              (when (uiop:getenv "MEMBER") (said "judged")))
                            (finish-output)))
                 (when (uiop:getenv "MEMBER")
                   (said "what a builder makes of the dispute, and a voter checks: ~a"
                         (handler-case (length (nth-value 1 (nd::dispute-to-confiscate node id))) (error (e) (princ-to-string e)))))))))
  (format t "~&~a disputed ledgers, ~a spends of their vaults, ~a confiscations excused~%" n judged excused))

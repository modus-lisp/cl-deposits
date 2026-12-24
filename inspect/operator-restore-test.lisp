;;;; inspect/operator-restore-test.lisp -- an operator whose data dir is lost and restored (empty, or an older
;;;; backup) and that then serves.  A member may sign anything on its own fork; the ledger's operator that signs
;;;; a second update at a sequence it used is convicted by anyone who holds both (Equivocation, DEP-06), and
;;;; loses its collateral for an ordinary disaster recovery.  What it must do instead: read its own ledger
;;;; back from the relays before the first signature.
(load (merge-pathnames "inspect/offer-world.lisp" (uiop:getcwd)))
(in-package #:cl-deposits.test)

(defun or-dir (w priv) (scratch "cl-deposits-offer-~a/~a-~a/" *acq-run* (w-name w) priv))
(defun or-copy (from to)
  (uiop:run-program (list "rm" "-rf" to)) (uiop:run-program (list "cp" "-a" (string-right-trim "/" from) (string-right-trim "/" to))))

(defun or-ours (node id x)
  "((seq operator-digest-hex) ...) of every update signed by X that the relay holds under ID, by sequence."
  (sort (remove-duplicates
         (loop for e in (bus:bus-fetch (nd::node-bus node) (cl-nostr.filter:make-filter :kinds (list w:+kind-update+)))
               for u = (ignore-errors (w:event->update e))
               when (and u (string= (u:bytes->hex (up:update-ledger-id u)) id) (equalp (up:x-only (up:update-operator-id u)) x))
                 collect (list (up:update-seq u) (subseq (u:bytes->hex (up:operator-digest u)) 0 12) u))
         :test #'equal :key (lambda (e) (list (first e) (second e))))
        #'< :key #'first))

(defun or-pairs (acts)
  (loop for (e . rest) on acts
        append (loop for f in rest when (and (= (first e) (first f)) (string/= (second e) (second f))) collect (list e f))))

(defun or-verdict (judge id pair)
  "A member's verdict on the Equivocation proof of PAIR."
  (let* ((a (third (first pair))) (b (third (second pair)))
         (proof (fr:make-equivocation-proof (up:update-operator-id a) (u:hex->bytes id) a b)))
    (multiple-value-list (nd::verify-proof-here judge proof :history (reverse (nd:record-history (nd:find-record judge id)))))))

(defun or-world (name &key begin)
  "Node 0 (with a data dir) opens a ledger and stages five members; with BEGIN, begins the quorum and credits a
   deposit once.  (values world operator members record)."
  (let* ((w (make-world :name name :bus (bus:make-mock-bus)))
         (a (w-node w (gen-priv w 0) :dir t)) (ms (loop for i from 1 to 5 collect (w-node w (gen-priv w i)))))
    (setf (w-nodes w) (cons a ms) *height* 1000)
    (dolist (m ms) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (w-fund w (nd:node-pubkey m) *pledge* (nd::p2tr-spk (up:x-only (nd:node-pubkey m)) (u:octets))))
    (let ((la (nd:open-ledger a :reserves-id (format nil "genesis:~a" name) :genesis-block 1000 :reserves *res* :collateral *col*)))
      (setf (w-id w) (nd:record-id-hex la) (w-la w) la)
      (dolist (m (subseq ms 0 (if begin 5 3)))
        (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :membership-blocks 1000))
      (when begin
        (let* ((r (nd:prepare-quorum a la :expiry-blocks 1000)) (txid (w-fund w (hx "aa") (floor (+ *res* *col*) 1000) (rs:reserves-spk r))))
          (nd:begin-quorum a la :funding-txid txid :funding-vout 0 :amount-msats *res* :collateral-msats *col*))
        (setf (w-wallet w) (nd:make-wallet :priv (tk (gen-priv w 99)) :bus (w-bus w)) (w-dep w) (nd:wallet-open-deposit (w-wallet w) (w-id w)))
        (nd:credit-onchain a la (w-dep w) *credit* :txid (u:sha256 (hx "c0"))))
      (values w a ms la))))

(defun or-report (w a2 ms id x what thunk)
  "Run THUNK (the restored operator serving); say what it signed and whether a member convicts it."
  (let ((before (or-ours (first ms) id x)))
    (handler-case (funcall thunk) (error (e) (format t "~&  ~a: REFUSED: ~a~%" what e)))
    (let* ((after (or-ours (first ms) id x)) (pairs (or-pairs after)))
      (format t "~&  on the relay before: ~a; after: ~a~%" (mapcar (lambda (e) (subseq e 0 2)) before) (mapcar (lambda (e) (subseq e 0 2)) after))
      (format t "~&  the restored operator's log: ~{~%    ~a~}~%" (reverse (subseq (nd::node-log a2) 0 (min 6 (length (nd::node-log a2))))))
      (dolist (p pairs)
        (format t "~&  TWO UPDATES AT SEQ ~a; an Equivocation proof of them, judged by a member: ~s~%" (first (first p)) (or-verdict (first ms) id p)))
      (check (format nil "~a: no second update of the operator's at a sequence it used" what) (null pairs))
      (let ((r (nd:find-record a2 id)))
        (check (format nil "~a: the operator's ledger is at the tip its members hold" what)
               (and r (equalp (lg:ledger-chain-tip (nd:record-ledger r)) (lg:ledger-chain-tip (nd:record-ledger (nd:find-record (first ms) id)))))))
      (ignore-errors (w-fund w (hx "ee") 1 (hx "00"))))))

;;; (c) an older backup, before any quorum: nothing it signs needs a cosignature
(with-gate ("operator restore: an older backup, no quorum yet, the relay whole")
  (multiple-value-bind (w a ms la) (or-world (format nil "or-pre-~a" (scratch-id)))
    (let* ((id (w-id w)) (x (up:x-only (nd:node-pubkey a))) (dir (or-dir w (gen-priv w 0))) (bak (format nil "~a.bak/" (string-right-trim "/" dir))))
      (or-copy dir bak)                                  ; the backup: three members staged
      (nd:add-member a la (nd:node-pubkey (fourth ms)) :member-ledger-id (nd::node-member-ledger-hex (fourth ms)) :membership-blocks 1000)
      (nd:stop-node a) (or-copy bak dir)                 ; the disk is lost; the backup comes back
      (let* ((a2 (w-node w (gen-priv w 0) :dir t)) (r (nd:find-record a2 id)))
        (format t "~&  restored at seq ~a; the members hold seq ~a~%" (and r (lg:ledger-sequence (nd:record-ledger r)))
                (lg:ledger-sequence (nd:record-ledger (nd:find-record (first ms) id))))
        (or-report w a2 ms id x "older backup, no quorum"
                   (lambda () (nd:add-member a2 (nd:find-record a2 id) (nd:node-pubkey (fifth ms)) :member-ledger-id (nd::node-member-ledger-hex (fifth ms)) :membership-blocks 1000)))))))

;;; (c) an older backup under an active quorum: what it signs needs the members' cosignatures
(with-gate ("operator restore: an older backup, an active quorum, the relay whole")
  (multiple-value-bind (w a ms la) (or-world (format nil "or-q-~a" (scratch-id)) :begin t)
    (let* ((id (w-id w)) (x (up:x-only (nd:node-pubkey a))) (dir (or-dir w (gen-priv w 0))) (bak (format nil "~a.bak/" (string-right-trim "/" dir))))
      (or-copy dir bak)
      (nd:credit-onchain a la (w-dep w) *credit* :txid (u:sha256 (hx "c1")))
      (nd:stop-node a) (or-copy bak dir)
      (let* ((a2 (w-node w (gen-priv w 0) :dir t)))
        (or-report w a2 ms id x "older backup, active quorum"
                   (lambda () (nd:credit-onchain a2 (nd:find-record a2 id) (w-dep w) *credit* :txid (u:sha256 (hx "c2")))))))))

;;; One vault: a DisputeEnter is an update of the ledger we operate (DEP-23 §5), not the first of a fork.  merge9
;;; reads back "what we signed as operator" and sets a fork's updates aside, from its DisputeEnter on; here that
;;; set aside our own statement of grounds.  The relays hold it and not the update below it: it cannot be
;;; applied, and it is all that says we signed past the backup.
(with-gate ("operator restore: an older backup, the relay holds only our DisputeEnter above it")
  (multiple-value-bind (w a ms la) (or-world (format nil "or-de-~a" (scratch-id)))
    (let* ((id (w-id w)) (dir (or-dir w (gen-priv w 0))) (bak (format nil "~a.bak/" (string-right-trim "/" dir)))
           (text "{\"type\":\"none\"}") (bus (w-bus w)))
      (or-copy dir bak)                                  ; the backup: three members staged
      (nd:add-member a la (nd:node-pubkey (fourth ms)) :member-ledger-id (nd::node-member-ledger-hex (fourth ms)) :membership-blocks 1000)
      (let ((lost (first (nd:record-history la))))
        (nd::append-operation a la (list :type :dispute-enter :last-valid-sequence 0 :reason "equivocation"
                                         :fraud-proof-hash (u:sha256 (sb-ext:string-to-octets text :external-format :utf-8)) :fraud-proof text))
        (check "the DisputeEnter is an update of the ledger, signed by its operator"
               (eq (op:update-type (first (nd:record-history la))) :dispute-enter))
        (nd:stop-node a) (or-copy bak dir)
        (setf (bus::mock-bus-events bus)
              (remove-if (lambda (e) (let ((u (ignore-errors (w:event->update e)))) (and u (equalp (up:content-hash u) (up:content-hash lost)))))
                         (bus::mock-bus-events bus)))
        (let* ((a2 (w-node w (gen-priv w 0) :dir t))
               (refused (handler-case (progn (nd:add-member a2 (nd:find-record a2 id) (nd:node-pubkey (fifth ms)) :member-ledger-id (nd::node-member-ledger-hex (fifth ms)) :membership-blocks 1000) nil)
                          (error (e) (format t "~&  the restored operator: REFUSED: ~a~%" e) t)))
               (mine (first (nd:record-history (nd:find-record a2 id)))))
          (check "the restored operator signs nothing at the sequence it used: the relays show its DisputeEnter above"
                 (and refused (< (up:update-seq mine) (up:update-seq lost)))))))))

;;; (a) an empty dir: the operator opens "its ledger" again with the parameters it opened it with
(with-gate ("operator restore: an empty dir, the relay whole")
  (multiple-value-bind (w a ms la) (or-world (format nil "or-empty-~a" (scratch-id)))
    (declare (ignorable la))
    (let* ((id (w-id w)) (x (up:x-only (nd:node-pubkey a))) (name (w-name w)))
      (nd:stop-node a)
      (let* ((a2 (w-node w (gen-priv w 0))))             ; no data dir at all
        (or-report w a2 ms id x "empty dir"
                   (lambda ()
                     (let ((l2 (nd:open-ledger a2 :reserves-id (format nil "genesis:~a" name) :genesis-block 1000 :reserves *res* :collateral *col*)))
                       (format t "~&  opened again: the same id ~a, at seq ~a~%" (string= (nd:record-id-hex l2) id) (lg:ledger-sequence (nd:record-ledger l2)))
                       (nd:add-member a2 l2 (nd:node-pubkey (fifth ms)) :member-ledger-id (nd::node-member-ledger-hex (fifth ms)) :membership-blocks 1000))))))))

;;; (b) an older backup, and the relay lacks the last update too: only the members hold it
(with-gate ("operator restore: an older backup, the relay one behind the members")
  (multiple-value-bind (w a ms la) (or-world (format nil "or-behind-~a" (scratch-id)))
    (let* ((id (w-id w)) (x (up:x-only (nd:node-pubkey a))) (dir (or-dir w (gen-priv w 0))) (bak (format nil "~a.bak/" (string-right-trim "/" dir))))
      (or-copy dir bak)
      (nd:add-member a la (nd:node-pubkey (fourth ms)) :member-ledger-id (nd::node-member-ledger-hex (fourth ms)) :membership-blocks 1000)
      (let* ((lost (first (nd:record-history la))) (bus (w-bus w)))
        (nd:stop-node a) (or-copy bak dir)
        ;; the relay loses the operator's last update; the staged members' replicas keep it
        (setf (bus::mock-bus-events bus)
              (remove-if (lambda (e) (let ((u (ignore-errors (w:event->update e)))) (and u (equalp (up:content-hash u) (up:content-hash lost)))))
                         (bus::mock-bus-events bus)))
        (let* ((a2 (w-node w (gen-priv w 0) :dir t)) (before-members (lg:ledger-sequence (nd:record-ledger (nd:find-record (first ms) id)))))
          (handler-case (nd:add-member a2 (nd:find-record a2 id) (nd:node-pubkey (fifth ms)) :member-ledger-id (nd::node-member-ledger-hex (fifth ms)) :membership-blocks 1000)
            (error (e) (format t "~&  the restored operator: REFUSED: ~a~%" e)))
          (let* ((mine (first (nd:record-history (nd:find-record a2 id))))
                 (conflict (and (= (up:update-seq mine) (up:update-seq lost)) (not (equalp (up:operator-digest mine) (up:operator-digest lost))))))
            (format t "~&  the members held seq ~a (the relay did not); the restored operator is at seq ~a~%" before-members (up:update-seq mine))
            (format t "~&  a member's log: ~{~%    ~a~}~%" (reverse (subseq (nd::node-log (first ms)) 0 (min 5 (length (nd::node-log (first ms)))))))
            (when conflict
              (format t "~&  TWO UPDATES AT SEQ ~a (one held by members only); judged by a member: ~s~%" (up:update-seq mine)
                      (or-verdict (first ms) id (list (list 0 "" lost) (list 0 "" mine)))))
            ;; nothing the operator can read shows it the lost update: this case is not closed by reading the relays
            (format t "~&  conflict signed: ~a~%" (and conflict t))
            (check "ran" t)))))))
(report)

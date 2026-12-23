;;;; inspect/signed-marks-test.lisp -- the highest sequence our key signed as a ledger's operator, kept in a file
;;;; beside the key (not with the ledgers): what refuses a second signature at a used sequence when the data dir
;;;; is an older backup and neither a relay nor a quorum can tell (inspect/operator-restore-test.lisp, its last
;;;; gate: a valid Equivocation without it).  As deposits-signer's anti_equivocation.json.
(load (merge-pathnames "inspect/acquire-world.lisp" (uiop:getcwd)))
(in-package #:cl-deposits.test)

(defun sm-call (name &rest args)
  (let ((f (find-symbol name '#:cl-deposits.node))) (if (and f (fboundp f)) (apply f args) (error "this tree has no ~a" name))))
(defun sm-dir (w priv) (format nil "/tmp/cl-deposits-acquire-~a/~a-~a/" *acq-run* (w-name w) priv))
(defun sm-copy (from to)
  (uiop:run-program (list "rm" "-rf" to)) (uiop:run-program (list "cp" "-a" (string-right-trim "/" from) (string-right-trim "/" to))))
(defun sm-marks (w) (format nil "/tmp/cl-deposits-acquire-~a/~a.signed" *acq-run* (w-name w)))   ; outside every data dir
(defun sm-log (n text) (find-if (lambda (l) (search text l)) (nd::node-log n)))

(defun sm-world (name)
  "Node 0, with a data dir and a marks file elsewhere, opens a ledger and stages three members (no quorum yet).
   (values world operator members record)."
  (let* ((w (make-world :name name :bus (bus:make-mock-bus)))
         (a (w-node w (gen-priv w 0) :dir t)) (ms (loop for i from 1 to 5 collect (w-node w (gen-priv w i)))))
    (setf (w-nodes w) (cons a ms) *height* 1000)
    (sm-call "USE-SIGNED-MARKS" a (sm-marks w))
    (dolist (m ms) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (w-fund w (nd:node-pubkey m) *pledge* (lot:key-path-spk (up:x-only (nd:node-pubkey m)))))
    (let ((la (nd:open-ledger a :reserves-id (format nil "genesis:~a" name) :genesis-block 1000 :reserves *res* :collateral *col*)))
      (setf (w-id w) (nd:record-id-hex la) (w-la w) la)
      (dolist (m (subseq ms 0 3))
        (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :membership-blocks 1000))
      (values w a ms la))))

(defun sm-lose-last (w a la)
  "The operator signs one more update; the relay then loses it.  Returns that update."
  (declare (ignorable a))
  (let ((lost (first (nd:record-history la))) (bus (w-bus w)))
    (setf (bus::mock-bus-events bus)
          (remove-if (lambda (e) (let ((u (ignore-errors (w:event->update e)))) (and u (equalp (up:content-hash u) (up:content-hash lost)))))
                     (bus::mock-bus-events bus)))
    lost))

;;; The case nothing else closes: no quorum begun, an older backup, the relay lost the last update.
(with-gate ("signed marks: an older backup, no quorum, the relay behind: refused by the mark")
  (multiple-value-bind (w a ms la) (sm-world (format nil "sm-behind-~a" (scratch-id)))
    (let* ((id (w-id w)) (dir (sm-dir w (gen-priv w 0))) (bak (format nil "~a.bak/" (string-right-trim "/" dir))))
      (sm-copy dir bak)
      (nd:add-member a la (nd:node-pubkey (fourth ms)) :member-ledger-id (nd::node-member-ledger-hex (fourth ms)) :membership-blocks 1000)
      (let ((lost (sm-lose-last w a la)))
        (check "the mark is at the sequence of the last signature" (eql (car (sm-call "SIGNED-MARK" a id)) (up:update-seq lost)))
        (nd:stop-node a) (sm-copy bak dir)
        (let* ((a2 (w-node w (gen-priv w 0) :dir t)))
          (sm-call "USE-SIGNED-MARKS" a2 (sm-marks w))
          (check "the start says the data dir is behind the mark" (sm-log a2 "behind what this key has signed"))
          (let ((refusal (handler-case (progn (nd:add-member a2 (nd:find-record a2 id) (nd:node-pubkey (fifth ms)) :member-ledger-id (nd::node-member-ledger-hex (fifth ms)) :membership-blocks 1000) nil)
                           (error (e) (princ-to-string e)))))
            (format t "~&  the restored operator: ~a~%" refusal)
            (check "it refuses to sign, and says the mark is why" (and refusal (search "already signed" refusal)))
            (let ((tip (first (nd:record-history (nd:find-record a2 id)))))
              (check "it signed nothing at the used sequence" (< (up:update-seq tip) (up:update-seq lost))))
            (check "the relay holds no update of its at that sequence"
                   (notany (lambda (e) (let ((u (ignore-errors (w:event->update e))))
                                         (and u (string= (u:bytes->hex (up:update-ledger-id u)) id) (= (up:update-seq u) (up:update-seq lost))
                                              (equalp (up:x-only (up:update-operator-id u)) (up:x-only (nd:node-pubkey a))))))
                           (bus::mock-bus-events (w-bus w))))))))))

;;; The file itself: a retry of the same statement, a torn file, a missing file, a mark with no data dir.
(with-gate ("signed marks: the file")
  (multiple-value-bind (w a ms la) (sm-world (format nil "sm-file-~a" (scratch-id)))
    (let* ((id (w-id w)) (path (sm-marks w)) (tip (first (nd:record-history la))) (mark (sm-call "SIGNED-MARK" a id)))
      (check "written before the update left: the file names our tip" (and mark (= (car mark) (up:update-seq tip)) (equalp (cdr mark) (up:operator-digest tip))))
      (check "the same statement at the mark may be signed again (a retry after a crash)"
             (null (nth-value 1 (ignore-errors (sm-call "CHECK-SIGNED-MARK" a la tip)))))
      (let ((other (up::copy-signed-update tip)))
        (setf (up:update-block-height other) (1+ (up:update-block-height tip)))
        (check "another statement at the mark is refused" (nth-value 1 (ignore-errors (sm-call "CHECK-SIGNED-MARK" a la other))))
        (setf (up:update-seq other) (1- (up:update-seq tip)))
        (check "and one below it" (nth-value 1 (ignore-errors (sm-call "CHECK-SIGNED-MARK" a la other)))))
      ;; a second process reading the file sees the same marks
      (let ((b (w-node w (gen-priv w 0))))
        (sm-call "USE-SIGNED-MARKS" b path)
        (check "a new process reads the marks back" (equalp (sm-call "SIGNED-MARK" b id) mark))
        (check "with no data dir it says it is restoring" (sm-log b "holds no ledger"))
        (nd:stop-node b))
      ;; a torn file: half of it
      (let* ((text (uiop:read-file-string path)) (half (subseq text 0 (floor (length text) 2))))
        (with-open-file (o path :direction :output :if-exists :supersede) (write-string half o))
        (let ((c (w-node w (gen-priv w 0) :dir t)))
          (nd:stop-node a)
          (sm-call "USE-SIGNED-MARKS" c path)
          (check "a torn file is said loudly at the start" (sm-log c "cannot be read"))
          (let ((refusal (handler-case (progn (nd:add-member c (nd:find-record c id) (nd:node-pubkey (fourth ms)) :member-ledger-id (nd::node-member-ledger-hex (fourth ms)) :membership-blocks 1000) nil)
                           (error (e) (princ-to-string e)))))
            (format t "~&  with a torn file: ~a~%" refusal)
            (check "and the node signs nothing while it cannot read it" (and refusal (search "cannot be read" refusal)))
            (check "the torn file is left as it was" (string= (uiop:read-file-string path) half)))
          ;; an empty file is torn too, never "no marks"
          (with-open-file (o path :direction :output :if-exists :supersede) (declare (ignorable o)))
          (sm-call "USE-SIGNED-MARKS" c path)
          (check "an empty file is unreadable, not a first start"
                 (nth-value 1 (ignore-errors (nd:add-member c (nd:find-record c id) (nd:node-pubkey (fourth ms)) :member-ledger-id (nd::node-member-ledger-hex (fourth ms)) :membership-blocks 1000))))
          ;; the file gone, the data dir there: loud, and begun again from the data dir
          (delete-file path)
          (sm-call "USE-SIGNED-MARKS" c path)
          (check "a missing file beside ledgers we operate is said loudly" (sm-log c "NO SIGNED-MARKS FILE"))
          (check "and begun from what the data dir holds" (let ((m (sm-call "SIGNED-MARK" c id))) (and m (= (car m) (up:update-seq tip)))))
          (check "then the node signs again"
                 (not (nth-value 1 (ignore-errors (nd:add-member c (nd:find-record c id) (nd:node-pubkey (fourth ms)) :member-ledger-id (nd::node-member-ledger-hex (fourth ms)) :membership-blocks 1000)))))
          (check "and the mark follows" (= (car (sm-call "SIGNED-MARK" c id)) (1+ (up:update-seq tip)))))))))

;;; A mark and no data dir: the operator opens its ledger again; it reads back, then signs only above the mark.
(with-gate ("signed marks: a mark and an empty dir, the relay behind")
  (multiple-value-bind (w a ms la) (sm-world (format nil "sm-empty-~a" (scratch-id)))
    (let* ((id (w-id w)) (name (w-name w)))
      (nd:add-member a la (nd:node-pubkey (fourth ms)) :member-ledger-id (nd::node-member-ledger-hex (fourth ms)) :membership-blocks 1000)
      (let ((lost (sm-lose-last w a la)))
        (nd:stop-node a)
        (let ((a2 (w-node w (gen-priv w 0))))
          (sm-call "USE-SIGNED-MARKS" a2 (sm-marks w))
          (let* ((l2 (nd:open-ledger a2 :reserves-id (format nil "genesis:~a" name) :genesis-block 1000 :reserves *res* :collateral *col*))
                 (refusal (handler-case (progn (nd:add-member a2 l2 (nd:node-pubkey (fifth ms)) :member-ledger-id (nd::node-member-ledger-hex (fifth ms)) :membership-blocks 1000) nil)
                            (error (e) (princ-to-string e)))))
            (check "the ledger is taken back from the relays, one short" (and (string= (nd:record-id-hex l2) id) (= (lg:ledger-sequence (nd:record-ledger l2)) (1- (up:update-seq lost)))))
            (format t "~&  the restored operator: ~a~%" refusal)
            (check "the sequence the relay lost is not signed again" (and refusal (search "already signed" refusal)))))))))

;;; A custodian: the winner of a dispute signs as the ledger's operator through the same place.
(with-gate ("signed marks: a custodian of a ledger it won")
  (let* ((w (acquired-world (format nil "sm-won-~a" (scratch-id)) :members 5)) (win (winner w)) (id (w-id w)) (path (sm-marks w)))
    (sm-call "USE-SIGNED-MARKS" win path)
    (let ((at-acquire (sm-call "SIGNED-MARK" win id)))
      (format t "~&  the winner's mark once it holds its DisputeAcquire: ~a~%" (and at-acquire (car at-acquire)))
      (check "begun from the acquire it had signed" (and at-acquire (= (car at-acquire) (up:update-seq (nd::fork-op (winner-fork w win) :dispute-acquire)))))
      (drive-all w 14)
      (let* ((b (base win w)) (tip (first (nd:record-history b))) (mark (sm-call "SIGNED-MARK" win id)))
        (unless (ignore-errors (settled-p w win))
          (format t "~&  the winner's log: ~{~%    ~a~}~%" (reverse (subseq (nd::node-log win) 0 (min 12 (length (nd::node-log win)))))))
        (check "the winner operates the ledger under a new quorum" (and (nd:record-owned-p b) (ignore-errors (settled-p w win))))
        (check "its mark followed every update it signed as custodian" (and mark (= (car mark) (up:update-seq tip)) (equalp (cdr mark) (up:operator-digest tip))))
        (let ((other (up::copy-signed-update tip)))
          (setf (up:update-block-height other) (1+ (up:update-block-height tip)))
          (check "another statement at its tip is refused" (nth-value 1 (ignore-errors (sm-call "CHECK-SIGNED-MARK" win b other)))))
        (let ((m (find win (rest (w-nodes w)) :test-not #'eq)))
          (sm-call "USE-SIGNED-MARKS" m (format nil "~a.member" path))
          (check "a member's own dispute fork is under no mark (a second entry is lawful)"
                 (null (sm-call "SIGNED-MARK" m id))))))))
(report)

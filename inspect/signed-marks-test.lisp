;;;; inspect/signed-marks-test.lisp -- the highest sequence our key signed as a ledger's operator, kept in a file
;;;; beside the key (not with the ledgers): what refuses a second signature at a used sequence when the data dir
;;;; is an older backup and neither a relay nor a quorum can tell (inspect/operator-restore-test.lisp, its last
;;;; gate: a valid Equivocation without it).  As deposits-signer's anti_equivocation.json.
(load (merge-pathnames "inspect/offer-world.lisp" (uiop:getcwd)))
(in-package #:cl-deposits.test)

(defun sm-call (name &rest args)
  (let ((f (find-symbol name '#:cl-deposits.node))) (if (and f (fboundp f)) (apply f args) (error "this tree has no ~a" name))))
(defun sm-dir (w priv) (scratch "cl-deposits-offer-~a/~a-~a/" *acq-run* (w-name w) priv))
(defun sm-copy (from to)
  (uiop:run-program (list "rm" "-rf" to)) (uiop:run-program (list "cp" "-a" (string-right-trim "/" from) (string-right-trim "/" to))))
(defun sm-marks (w) (scratch "cl-deposits-offer-~a/~a.signed" *acq-run* (w-name w)))   ; outside every data dir
(defun sm-log (n text) (find-if (lambda (l) (search text l)) (nd::node-log n)))

(defun sm-world (name)
  "Node 0, with a data dir and a marks file elsewhere, opens a ledger and stages three members (no quorum yet).
   (values world operator members record)."
  (let* ((w (make-world :name name :bus (bus:make-mock-bus)))
         (a (w-node w (gen-priv w 0) :dir t)) (ms (loop for i from 1 to 5 collect (w-node w (gen-priv w i)))))
    (setf (w-nodes w) (cons a ms) *height* 1000)
    (sm-call "USE-SIGNED-MARKS" a (sm-marks w))
    (dolist (m ms) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (w-fund w (nd:node-pubkey m) *pledge* (nd::p2tr-spk (up:x-only (nd:node-pubkey m)) (u:octets))))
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

;;; The case nothing else closes: no quorum begun, an older backup, the relay lost the last update.  The mark
;;; says the sequence is used, and holds the update signed there: the node puts that very update back and
;;; signs nothing beside it.  (Without the update in the file: refused, the gate "signed and never kept".)
(with-gate ("signed marks: an older backup, no quorum, the relay behind: the mark's own update, and no other")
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
            (format t "~&  the restored operator: ~a~%" (or refusal "signed"))
            (check "it signs, after the update the mark holds" (null refusal))
            (let* ((hist (nd:record-history (nd:find-record a2 id))) (at (find (up:update-seq lost) hist :key #'up:update-seq)))
              (check "at the used sequence it holds the update it had signed there, its very bytes"
                     (and at (equalp (up:encode-update at) (up:encode-update lost))))
              (check "and signed the next sequence" (= (up:update-seq (first hist)) (1+ (up:update-seq lost)))))
            (check "the relay holds no other update of its at the used sequence"
                   (notany (lambda (e) (let ((u (ignore-errors (w:event->update e))))
                                         (and u (string= (u:bytes->hex (up:update-ledger-id u)) id) (= (up:update-seq u) (up:update-seq lost))
                                              (not (equalp (up:content-hash u) (up:content-hash lost)))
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

;;; The mark cannot be written: the update it would cover must not be kept, must not be published, and the
;;; process signs nothing more as an operator.
;; RENAME-FILE gives a name without a type the source's: /x/marks stayed /x/marks.new, and the next start began
;; its marks from the data dir (review 2026-12-24)
(with-gate ("signed marks: a file whose name has no dot")
  (let* ((name (format nil "sm-plain-~a" (scratch-id))) (path (scratch "cl-deposits-offer-~a/~a-marks" *acq-run* name)) (w (make-world :name name :bus (bus:make-mock-bus))))
    (setf *height* 1000)
    (let ((a (w-node w (gen-priv w 0) :dir t)))
      (setf (w-nodes w) (list a))
      (nd:open-ledger a :reserves-id (format nil "genesis:~a" name) :genesis-block 1000 :reserves *res* :collateral *col*)
      (sm-call "USE-SIGNED-MARKS" a path)
      (check "it is written under the name given" (probe-file path))
      (check "and under no other" (not (probe-file (format nil "~a.new" path)))))
    (let* ((no-dir "/proc/no-such-place/marks") (said (nth-value 1 (ignore-errors (sm-call "USE-SIGNED-MARKS" (first (w-nodes w)) no-dir)))))
      (check "a place that cannot be written is said, with what to do" (and said (search "CLD_SIGNED_MARKS" (princ-to-string said)))))))

(with-gate ("signed marks: the file cannot be written")
  (let* ((w (make-world :name (format nil "sm-ro-~a" (scratch-id)) :bus (bus:make-mock-bus)))
         (a (w-node w (gen-priv w 0) :dir t)) (ms (loop for i from 1 to 3 collect (w-node w (gen-priv w i))))
         (mdir (scratch "cl-deposits-offer-~a/~a-marks/" *acq-run* (w-name w))) (path (format nil "~anode.key.signed" mdir)))
    (setf (w-nodes w) (cons a ms) *height* 1000)
    (ensure-directories-exist mdir)
    (sm-call "USE-SIGNED-MARKS" a path)
    (dolist (m ms) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m))))
    (let* ((la (nd:open-ledger a :reserves-id "genesis:ro" :genesis-block 1000 :reserves *res* :collateral *col*)) (id (nd:record-id-hex la)))
      (nd:add-member a la (nd:node-pubkey (first ms)) :member-ledger-id (nd::node-member-ledger-hex (first ms)) :membership-blocks 1000)
      (let* ((tip (first (nd:record-history la))) (seq (up:update-seq tip)) (file-before (uiop:read-file-string path))
)
        (uiop:run-program (list "chmod" "555" mdir))                      ; the marks' storage stops taking writes
        (unwind-protect
             (let ((refusal (handler-case (progn (nd:add-member a la (nd:node-pubkey (second ms)) :member-ledger-id (nd::node-member-ledger-hex (second ms)) :membership-blocks 1000) nil)
                              (error (e) (princ-to-string e)))))
               (format t "~&  with the marks' directory read-only: ~a~%" refusal)
               (check "the operation fails and says the mark could not be written" (and refusal (search "could not be written" refusal)))
               (check "the update is not in our history" (= (up:update-seq (first (nd:record-history la))) seq))
               (check "nor published: the relay holds no update of the ledger past the last marked one"
                      (notany (lambda (e) (let ((u (ignore-errors (w:event->update e))))
                                            (and u (string= (u:bytes->hex (up:update-ledger-id u)) id) (> (up:update-seq u) seq))))
                              (bus::mock-bus-events (w-bus w))))
               (check "the file is as it was" (string= (uiop:read-file-string path) file-before))
               (uiop:run-program (list "chmod" "755" mdir))
               (let ((again (handler-case (progn (nd:add-member a la (nd:node-pubkey (second ms)) :member-ledger-id (nd::node-member-ledger-hex (second ms)) :membership-blocks 1000) nil)
                              (error (e) (princ-to-string e)))))
                 (format t "~&  the same process, the directory writable again: ~a~%" again)
                 (check "this process signs nothing more as an operator" (and again (search "cannot be read" again))))
               ;; a new process, from its disk: the update is not there, and it signs at that sequence once
               (nd:stop-node a)
               (let* ((a2 (w-node w (gen-priv w 0) :dir t)) (r (nd:find-record a2 id)))
                 (sm-call "USE-SIGNED-MARKS" a2 path)
                 (check "a new process holds the ledger at the last marked update" (= (lg:ledger-sequence (nd:record-ledger r)) seq))
                 (nd:add-member a2 r (nd:node-pubkey (second ms)) :member-ledger-id (nd::node-member-ledger-hex (second ms)) :membership-blocks 1000)
                 (check "and signs the next sequence, marked" (= (car (sm-call "SIGNED-MARK" a2 id)) (1+ seq)))))
          (uiop:run-program (list "chmod" "755" mdir)))))))

;;; The relays hold nothing of our ledger (a wiped relay, a new relay list).  Only the mark can say that the data
;;; dir is whole: at the mark, sign and send the ledger again; no mark, or the data dir behind it, refuse.
(defun sm-wipe (w id)
  (let ((bus (w-bus w)))
    (setf (bus::mock-bus-events bus)
          (remove-if (lambda (e) (let ((u (ignore-errors (w:event->update e)))) (and u (string= (u:bytes->hex (up:update-ledger-id u)) id))))
                     (bus::mock-bus-events bus)))))
(defun sm-relay-seqs (w id)
  (sort (remove-duplicates (loop for e in (bus::mock-bus-events (w-bus w)) for u = (ignore-errors (w:event->update e))
                                 when (and u (string= (u:bytes->hex (up:update-ledger-id u)) id)) collect (up:update-seq u)))
        #'<))
(defun sm-try-add (n id m)
  (handler-case (progn (nd:add-member n (nd:find-record n id) (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :membership-blocks 1000) nil)
    (error (e) (princ-to-string e))))

(with-gate ("signed marks: the relays hold nothing of our ledger")
  ;; the data dir whole, and the mark says so
  (multiple-value-bind (w a ms la) (sm-world (format nil "sm-wiped-~a" (scratch-id)))
    (let* ((id (w-id w)) (tip (up:update-seq (first (nd:record-history la)))))
      (nd:stop-node a) (sm-wipe w id)
      (let ((a2 (w-node w (gen-priv w 0) :dir t)))
        (sm-call "USE-SIGNED-MARKS" a2 (sm-marks w))
        (let ((refusal (sm-try-add a2 id (fourth ms))))
          (format t "~&  the data dir at the mark, the relays empty: ~a~%" (or refusal "signed"))
          (check "at its mark the operator signs" (null refusal))
          (check "at the next sequence" (= (lg:ledger-sequence (nd:record-ledger (nd:find-record a2 id))) (1+ tip)))
          (check "and says why it could" (sm-log a2 "the signed mark is our tip"))
          ;; a ledger longer than what memory keeps: its start is on disk only, and judges need it whole
          (let* ((r (nd:find-record a2 id)) (top (lg:ledger-sequence (nd:record-ledger r))))
            (let ((nd::*history-retain* 2) (nd::*compact-threshold* 0))
              (nd::compact-record r (merge-pathnames (nd::record-file-name r) (sm-dir w (gen-priv w 0))) :force t))
            (format t "~&  memory holds ~a of ~a updates~%" (length (nd::record-hot r)) (1+ top))
            (check "memory holds only the newest two updates" (= (length (nd::record-hot r)) 2))
            (ignore-errors (nd::fill-relay-gaps a2))
            (format t "~&  the relay holds again: ~a~%" (sm-relay-seqs w id))
            (check "the relay is given the ledger again" (member 0 (sm-relay-seqs w id)))
            (check "whole, from its start, the part held only on disk too"
                   (equal (sm-relay-seqs w id) (loop for s from 0 to top collect s))))))))
  ;; the data dir whole, but no marks file in use: nothing says it is whole
  (multiple-value-bind (w a ms la) (sm-world (format nil "sm-wiped-nomark-~a" (scratch-id)))
    (declare (ignorable la))
    (let* ((id (w-id w)))
      (nd:stop-node a) (sm-wipe w id)
      (let* ((a2 (w-node w (gen-priv w 0) :dir t)) (refusal (sm-try-add a2 id (fourth ms))))
        (format t "~&  no marks file, the relays empty: ~a~%" refusal)
        (check "without a mark it does not sign" (and refusal (search "no signed mark" refusal))))))
  ;; an older backup behind the mark
  (multiple-value-bind (w a ms la) (sm-world (format nil "sm-wiped-old-~a" (scratch-id)))
    (let* ((id (w-id w)) (dir (sm-dir w (gen-priv w 0))) (bak (format nil "~a.bak/" (string-right-trim "/" dir))))
      (sm-copy dir bak)
      (nd:add-member a la (nd:node-pubkey (fourth ms)) :member-ledger-id (nd::node-member-ledger-hex (fourth ms)) :membership-blocks 1000)
      (nd:add-member a la (nd:node-pubkey (fifth ms)) :member-ledger-id (nd::node-member-ledger-hex (fifth ms)) :membership-blocks 1000)
      (nd:stop-node a) (sm-copy bak dir) (sm-wipe w id)
      (let ((a2 (w-node w (gen-priv w 0) :dir t)))
        (sm-call "USE-SIGNED-MARKS" a2 (sm-marks w))
        (let ((refusal (sm-try-add a2 id (fifth ms))))
          (format t "~&  the data dir two behind the mark, the relays empty: ~a~%" refusal)
          (check "behind its mark it does not sign, and says that" (and refusal (search "behind its signed mark" refusal)))))))
  ;; one behind the mark: the mark holds the update signed there, and with it the data dir is at the mark
  (multiple-value-bind (w a ms la) (sm-world (format nil "sm-wiped-one-~a" (scratch-id)))
    (let* ((id (w-id w)) (dir (sm-dir w (gen-priv w 0))) (bak (format nil "~a.bak/" (string-right-trim "/" dir))))
      (sm-copy dir bak)
      (nd:add-member a la (nd:node-pubkey (fourth ms)) :member-ledger-id (nd::node-member-ledger-hex (fourth ms)) :membership-blocks 1000)
      (let ((n (up:update-seq (first (nd:record-history la)))))
        (nd:stop-node a) (sm-copy bak dir) (sm-wipe w id)
        (let ((a2 (w-node w (gen-priv w 0) :dir t)))
          (sm-call "USE-SIGNED-MARKS" a2 (sm-marks w))
          (let ((refusal (sm-try-add a2 id (fifth ms))))
            (format t "~&  the data dir one behind the mark, the relays empty: ~a; the relay holds again: ~a~%" (or refusal "signed") (sm-relay-seqs w id))
            (check "one behind its mark, the update signed there kept with it: completed, then it signs" (null refusal))
            (check "and the relay is given the ledger whole" (equal (sm-relay-seqs w id) (loop for i from 0 to (1+ n) collect i)))))))))

;;; An older backup, the marks file lost with it, the relays empty: the node begins its marks from the data
;;; dir, and such a mark is at the tip by construction.  It says nothing about what the key signed.
(with-gate ("signed marks: a mark begun from the data dir vouches for nothing")
  (multiple-value-bind (w a ms la) (sm-world (format nil "sm-begun-~a" (scratch-id)))
    (let* ((id (w-id w)) (dir (sm-dir w (gen-priv w 0))) (bak (format nil "~a.bak/" (string-right-trim "/" dir))))
      (sm-copy dir bak)
      (nd:add-member a la (nd:node-pubkey (fourth ms)) :member-ledger-id (nd::node-member-ledger-hex (fourth ms)) :membership-blocks 1000)
      (let ((used (lg:ledger-sequence (nd:record-ledger la))))
        (nd:stop-node a) (sm-copy bak dir) (sm-wipe w id) (delete-file (sm-marks w))
        (let ((a2 (w-node w (gen-priv w 0) :dir t)))
          (sm-call "USE-SIGNED-MARKS" a2 (sm-marks w))
          (check "the missing file is said loudly" (sm-log a2 "NO SIGNED-MARKS FILE"))
          (let ((refusal (sm-try-add a2 id (fifth ms))))
            (format t "~&  an older backup, no marks file, the relays empty: ~a~%" (or refusal "signed"))
            (check "the node does not sign on a mark it began itself" (and refusal (search "begun from the data dir" refusal)))
            (check "the used sequence is not signed again" (< (lg:ledger-sequence (nd:record-ledger (nd:find-record a2 id))) used)))
          (nd:stop-node a2))
        ;; the file now exists; a new process must still know its mark was only begun
        (let ((a3 (w-node w (gen-priv w 0) :dir t)))
          (sm-call "USE-SIGNED-MARKS" a3 (sm-marks w))
          (let ((refusal (sm-try-add a3 id (fifth ms))))
            (format t "~&  the same, a process later: ~a~%" (or refusal "signed"))
            (check "nor a process later, the file now there" (and refusal (search "begun from the data dir" refusal)))))))))

;;; Signed, the mark written, and never kept: a crash between NOTE-SIGNED-MARK and the write-ahead, and a start
;;; a block later.  The mark is at N with the digest signed there, the data dir at N-1, no relay holds N, and a
;;; draft made now is of another block: another digest, refused for good.  The update as signed is kept with
;;; its mark (one file, one write), and the node completes that very update before it signs anything else.
(defun sm-crashed-world (name)
  "A world whose operator signed one update more than its data dir and its relay hold, a block ago.
   (values world members id the lost update, the restored operator not yet started: a thunk)."
  (multiple-value-bind (w a ms la) (sm-world name)
    (let* ((id (w-id w)) (dir (sm-dir w (gen-priv w 0))) (bak (format nil "~a.bak/" (string-right-trim "/" dir))))
      (sm-copy dir bak)
      (nd:add-member a la (nd:node-pubkey (fourth ms)) :member-ledger-id (nd::node-member-ledger-hex (fourth ms)) :membership-blocks 1000)
      (let ((lost (sm-lose-last w a la)))
        (nd:stop-node a) (sm-copy bak dir)
        (incf *height*)
        (values w ms id lost)))))
(defun sm-relay-holds (w id update)
  (some (lambda (e) (let ((u (ignore-errors (w:event->update e))))
                      (and u (string= (u:bytes->hex (up:update-ledger-id u)) id) (equalp (up:content-hash u) (up:content-hash update)))))
        (bus::mock-bus-events (w-bus w))))

(with-gate ("signed marks: signed and never kept, a start a block later: the very update is completed")
  (multiple-value-bind (w ms id lost) (sm-crashed-world (format nil "sm-crash-~a" (scratch-id)))
    (let ((a2 (w-node w (gen-priv w 0) :dir t)) (n (up:update-seq lost)))
      (sm-call "USE-SIGNED-MARKS" a2 (sm-marks w))
      (check "the data dir is one behind the mark" (and (= (lg:ledger-sequence (nd:record-ledger (nd:find-record a2 id))) (1- n))
                                                       (eql (car (sm-call "SIGNED-MARK" a2 id)) n)))
      (let* ((refusal (sm-try-add a2 id (fifth ms)))
             (hist (reverse (nd:record-history (nd:find-record a2 id))))
             (at-n (find n hist :key #'up:update-seq)))
        (format t "~&  signed and never kept, a block later, the next operation: ~a~%" (or refusal "signed"))
        (check "the next operation is served" (null refusal))
        (check "the update signed before the crash is in the history, its very bytes"
               (and at-n (equalp (up:encode-update at-n) (up:encode-update lost))))
        (check "and on the relay" (sm-relay-holds w id lost))
        (check "the next operation is at the sequence after it" (= (lg:ledger-sequence (nd:record-ledger (nd:find-record a2 id))) (1+ n)))
        (check "nothing else was signed at the mark's sequence"
               (= 1 (count-if (lambda (e) (let ((u (ignore-errors (w:event->update e))))
                                            (and u (string= (u:bytes->hex (up:update-ledger-id u)) id) (= (up:update-seq u) n))))
                              (remove-duplicates (bus::mock-bus-events (w-bus w))
                                                 :test #'equalp :key (lambda (e) (let ((u (ignore-errors (w:event->update e)))) (and u (up:content-hash u)))))))))))
  ;; the marks file without the update (a file written before drafts were kept), and with another update there
  (dolist (how '(:gone :another))
    (multiple-value-bind (w ms id lost) (sm-crashed-world (format nil "sm-crash-~(~a~)-~a" how (scratch-id)))
      (let* ((path (sm-marks w)) (n (up:update-seq lost))
             (table (sm-call "PARSE-SIGNED-MARKS" (uiop:read-file-string path))))
        (with-open-file (out path :direction :output :if-exists :supersede)
          (write-string (ecase how
                          (:gone (sm-call "SIGNED-MARKS-TEXT" table))
                          (:another (let ((drafts (make-hash-table :test #'equal)) (other (up:decode-update (up:encode-update lost))))
                                      (setf (up:update-block-height other) (1+ (up:update-block-height other))
                                            (gethash id drafts) (up:encode-update other))
                                      (sm-call "SIGNED-MARKS-TEXT" table nil drafts))))
                        out))
        (let ((a2 (w-node w (gen-priv w 0) :dir t)))
          (sm-call "USE-SIGNED-MARKS" a2 path)
          (let ((refusal (sm-try-add a2 id (fifth ms))))
            (format t "~&  signed and never kept, the update ~(~a~) from the marks file: ~a~%" how (or refusal "signed"))
            (check (format nil "the update ~(~a~): nothing is signed, and the refusal says what to restore" how)
                   (and refusal (search "restore" refusal) (search "seq" refusal)))
            (check "the ledger is where it was" (= (lg:ledger-sequence (nd:record-ledger (nd:find-record a2 id))) (1- n)))
            (check "and the relay holds nothing at the mark's sequence"
                   (notany (lambda (e) (let ((u (ignore-errors (w:event->update e))))
                                         (and u (string= (u:bytes->hex (up:update-ledger-id u)) id) (= (up:update-seq u) n))))
                           (bus::mock-bus-events (w-bus w))))))))))

;;; What marks kept inside the data dir cannot do.  The daemon's default is node.key.signed beside node.key, and
;;; node.key is in the data dir: a backup of the whole dir brings the marks back as old as the ledgers.  The mark
;;; is then the backup's tip, made by a signature; with no quorum and the relay without the last update nothing
;;; else says the sequence is used, and it is signed again: a valid Equivocation.  The start says where the
;;; marks are.
(with-gate ("signed marks: marks as old as the backup vouch for the used sequence")
  (multiple-value-bind (w a ms la) (sm-world (format nil "sm-old-marks-~a" (scratch-id)))
    (let* ((id (w-id w)) (dir (sm-dir w (gen-priv w 0))) (bak (format nil "~a.bak/" (string-right-trim "/" dir)))
           (inside (format nil "~anode.key.signed" dir)))
      ;; the marks inside the data dir from here on, as the daemon keeps them by default
      (let ((lines (sm-call "USE-SIGNED-MARKS" a inside)))
        (format t "~&  the start, the marks inside the data dir: ~{~a~^ | ~}~%" lines)
        (check "the start says the marks are inside the data dir, and what a backup of it must never do"
               (find-if (lambda (l) (and (search "inside the data dir" l) (search "CLD_SIGNED_MARKS" l))) lines)))
      (check "marks kept elsewhere say no such thing"
             (notany (lambda (l) (search "inside the data dir" l)) (sm-call "USE-SIGNED-MARKS" a (sm-marks w))))
      (sm-call "USE-SIGNED-MARKS" a inside)
      ;; one signature first: the mark in the backup is made by a signature, not begun from the data dir
      (nd:add-member a la (nd:node-pubkey (fourth ms)) :member-ledger-id (nd::node-member-ledger-hex (fourth ms)) :membership-blocks 1000)
      (sm-copy dir bak)                                       ; the whole dir, its marks with it
      (check "the backup holds the marks file, its mark an ordinary one"
             (and (probe-file (format nil "~anode.key.signed" bak))
                  (not (search "begun" (uiop:read-file-string (format nil "~anode.key.signed" bak))))))
      (nd:add-member a la (nd:node-pubkey (fifth ms)) :member-ledger-id (nd::node-member-ledger-hex (fifth ms)) :membership-blocks 1000)
      (let ((lost (sm-lose-last w a la)))
        (check "the mark was at the sequence of the last signature" (eql (car (sm-call "SIGNED-MARK" a id)) (up:update-seq lost)))
        (nd:stop-node a) (sm-copy bak dir)
        (let ((a2 (w-node w (gen-priv w 0) :dir t)))
          (sm-call "USE-SIGNED-MARKS" a2 inside)
          (check "the restored marks are the backup's: one behind what the key signed"
                 (eql (car (sm-call "SIGNED-MARK" a2 id)) (1- (up:update-seq lost))))
          (let* ((refusal (handler-case (progn (nd:add-member a2 (nd:find-record a2 id) (nd:node-pubkey (fifth ms)) :member-ledger-id (nd::node-member-ledger-hex (fifth ms)) :membership-blocks 900) nil)
                            (error (e) (princ-to-string e))))
                 (tip (first (nd:record-history (nd:find-record a2 id)))))
            (format t "~&  an older backup of the whole dir, its marks with it, the relay behind, no quorum: ~a~%" (or refusal "signed"))
            (check "NOT PROTECTED: it signs" (null refusal))
            (check "NOT PROTECTED: at the used sequence, another update" (and (= (up:update-seq tip) (up:update-seq lost))
                                                                              (not (equalp (up:content-hash tip) (up:content-hash lost)))))
            (let* ((judge (first ms))
                   (proof (fr:make-equivocation-proof (up:update-operator-id lost) (u:hex->bytes id) lost tip))
                   (verdict (multiple-value-list
                             (nd::verify-proof-here judge proof :history (reverse (nd:record-history (nd:find-record judge id)))))))
              (format t "~&  a member's verdict on the two as an Equivocation proof: ~s~%" verdict)
              (check "NOT PROTECTED: the pair is a valid Equivocation" (first verdict)))))))))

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
            (check "the ledger is taken back from the relays" (string= (nd:record-id-hex l2) id))
            (format t "~&  the restored operator: ~a~%" (or refusal "signed"))
            (let ((at (find (up:update-seq lost) (nd:record-history l2) :key #'up:update-seq)))
              (check "the update the relay lost is completed from the mark, its very bytes"
                     (and at (equalp (up:encode-update at) (up:encode-update lost)))))
            (check "and the next is signed after it" (and (null refusal) (= (lg:ledger-sequence (nd:record-ledger l2)) (1+ (up:update-seq lost)))))))))))

;;; An operator of several ledgers signs on each in a thread of its own, and the marks are one file: two writes of it
;;; at once took each other's new file away, and the node signed nothing more (one-vault devnet of 20 nodes, 2026-12-30).
(with-gate ("signed marks: an operator that signs on many ledgers at once keeps every mark, and goes on signing")
  (let* ((w (make-world :name (format nil "sm-many-~a" (scratch-id)) :bus (bus:make-mock-bus)))
         (a (w-node w (gen-priv w 0) :dir t)))
    (setf *height* 1000)
    (sm-call "USE-SIGNED-MARKS" a (sm-marks w))
    (let* ((recs (loop for i below 8 collect (nd:open-ledger a :reserves-id (format nil "genesis:many-~a" i) :genesis-block 1000)))
           (refused '()) (lock (bt:make-lock))
           (threads (loop for r in recs collect
                      (let ((r r))
                        (bt:make-thread
                         (lambda () (handler-case (loop repeat 40 do (nd::note-signed-mark a r (first (nd:record-history r))))
                                      (error (e) (bt:with-lock-held (lock) (push (princ-to-string e) refused))))))))))
      (mapc #'bt:join-thread threads)
      (check (format nil "no write failed~@[: ~a~]" (first refused)) (null refused))
      (check "the node still signs" (hash-table-p (nd::node-marks a)))
      (let ((table (ignore-errors (nd::parse-signed-marks (uiop:read-file-string (sm-marks w))))))
        (check-equal "the file is whole and holds a mark for each" (and table (hash-table-count table)) 8)))
    (nd:stop-node a)))
(report)

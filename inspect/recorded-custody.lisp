;;;; inspect/recorded-custody.lisp — what a custody reading (CUSTODY-OF-LEDGER) makes of every ledger in $RELAY, a
;;;; directory of Nostr events, a ledger a file: a line "CUSTODY ledger operator seats expiry ruleset tip" each,
;;;; as deposits-rust's deposits-core/tests/custody_read.rs prints.  By hand, to compare the two.  PART=i/n.
;;;; Run after harness.lisp.
(in-package #:cl-deposits.test)

(defun recorded-updates (file)
  (let ((seen (make-hash-table :test #'equalp)) (key "\"content\":\""))
    (with-open-file (s file)
      (loop for l = (read-line s nil) while l
            for a = (search key l) for b = (and a (position #\" l :start (+ a (length key))))
            for u = (and b (ignore-errors (up:decode-update (u:base64-decode (subseq l (+ a (length key)) b)))))
            for k = (and u (u:sha256 (up:encode-update u)))
            when (and u (> (length (up:update-message u)) 2) (not (gethash k seen)) (ignore-errors (up:authentic-p u)))
              do (setf (gethash k seen) t) and collect u))))

(defun relay-custody (relay id)
  "CUSTODY-OF-LEDGER as a wallet gets it of RELAY: the custody updates, each writer's newest, what those want."
  (let ((got (remove-if-not (lambda (u) (member (nd::%update-kind u) nd::+custody-read-ops+)) relay)) (asked '()) (have (make-hash-table :test #'eq))
        (of (make-hash-table :test #'equalp)))
    (dolist (u relay) (push u (gethash (up:update-operator-id u) of)))
    (dolist (u got) (setf (gethash u have) t))
    (flet ((add (us) (dolist (u us) (unless (gethash u have) (setf (gethash u have) t) (push u got)))))
      (dolist (a (remove-duplicates (mapcar #'up:update-operator-id got) :test #'equalp))
        (let ((l (stable-sort (reverse (gethash a of)) #'> :key #'up:update-seq))) (add (subseq l 0 (min nd::+custody-newest+ (length l))))))
      (loop (multiple-value-bind (read why wants) (nd::custody-of-ledger got id :asked asked)
              (unless wants (return (values read why)))
              (add (remove-if-not (lambda (u) (member (up:update-seq u) wants)) relay))
              (setf asked (append wants asked)))))))

(destructuring-bind (part of) (mapcar #'parse-integer (uiop:split-string (or (uiop:getenv "PART") "0/1") :separator "/"))
  (loop for f in (sort (directory (format nil "~a/~a*.jsonl" (uiop:getenv "RELAY") (or (uiop:getenv "ONLY") ""))) #'string< :key #'namestring) for i from 0
        when (= part (mod i of))
          do (let* ((name (pathname-name f)) (us (recorded-updates f))
                    (id (find name (remove-duplicates (mapcar (lambda (u) (u:bytes->hex (up:update-ledger-id u))) us) :test #'string=)
                              :test (lambda (n id) (string= n id :end2 16)))))
               (when id
                 (multiple-value-bind (read why) (relay-custody (remove id us :test-not #'string= :key (lambda (u) (u:bytes->hex (up:update-ledger-id u)))) id)
                   (if read
                       (let ((l (nd::cr-ledger read)))
                         (format t "~&CUSTODY ~a ~a ~{~a~^,~} ~a ~a ~a~%" name (u:bytes->hex (lg:ledger-operator-key l))
                                 (sort (mapcar (lambda (m) (subseq (u:bytes->hex (lg:member-pubkey m)) 0 10)) (lg:ledger-quorum-members l)) #'string<)
                                 (or (lg:ledger-quorum-expiry l) "-") (or (lg:ledger-active-ruleset l) "-") (lg:ledger-sequence l)))
                       (format t "~&CUSTODY ~a UNREAD ~a~%" name (if (search "missing" why) "missing" (if (search "both" why) "two" "other")))))
                 (finish-output)))))

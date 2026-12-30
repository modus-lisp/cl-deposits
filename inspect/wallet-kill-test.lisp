;;;; inspect/wallet-kill-test.lisp — a wallet's process is killed (SIGKILL, a process of its own each time) after it
;;;; signed a payment, before or after the request went out, and while it writes its list.  Run again, it sends the
;;;; request it had signed; no second one is ever signed.  (Rust: wallet_verify_tests.rs, a_wallet_killed_...)

(in-package #:cl-deposits.test)

(defun in-a-process (fn)
  "Run FN in a child that ends with 0, or 1 on an error; its pid."
  (let ((pid (sb-posix:fork)))
    (if (plusp pid)
        pid
        (progn (handler-case (progn (funcall fn) (sb-ext:exit :code 0 :abort t))
                 (error (e) (format *error-output* "~&child: ~a~%" e) (finish-output *error-output*) (sb-ext:exit :code 1 :abort t)))))))

(defun ended (pid) "How PID ended: its exit code, or minus the signal."
  (let ((status (nth-value 1 (sb-posix:waitpid pid 0))))
    (if (sb-posix:wifsignaled status) (- (sb-posix:wtermsig status)) (sb-posix:wexitstatus status))))

(defun bytes-in (file) (handler-case (sb-posix:stat-size (sb-posix:stat file)) (sb-posix:syscall-error () 0)))

(defun tell (file line)
  (let ((fd (sb-posix:open file (logior sb-posix:o-creat sb-posix:o-wronly sb-posix:o-append) #o600)))
    (with-open-stream (out (sb-sys:make-fd-stream fd :output t :auto-close t)) (write-line line out))))

(defun told (file) (if (plusp (bytes-in file)) (uiop:read-file-lines file) '()))

;;; What a relay is sent, as a file tells it: the child's own node is gone with the child.
(defclass telling-bus (bus:mock-bus) ((to :initform nil :accessor telling-to)))
(defmethod bus:bus-publish :before ((b telling-bus) event)
  (when (and (telling-to b) (equal (cl-deposits.wire:event-action event) "transfer_lock"))
    (tell (telling-to b) (cl-deposits.wire:jget (cl-deposits.wire:parse-json (cl-nostr.event:event-content event)) "operation"))))

(with-gate ("a wallet that is killed signs no second request")
  (let* ((bus (make-instance 'telling-bus)) (hf (lambda () 1000))
         (a (nd:make-node :priv (tk 11111111111111111811) :bus bus :height-fn hf))
         (la (nd:open-ledger a :reserves-id "genesis:killed" :reserves 15600000 :collateral 23400000)) (id (nd:record-id-hex la))
         (key (tk 55555555555555555855)) (w (nd:make-wallet :priv key :bus bus)) (w2 (nd:make-wallet :priv (tk 66666666666666666866) :bus bus))
         (d1 (nd:wallet-open-deposit w id)) (d2 (nd:wallet-open-deposit w2 id))
         (dir (format nil "~awallet-kill-~36r/" (uiop:temporary-directory) (random (expt 36 10) (make-random-state t))))
         (before 0) (after 0))
    ;; a process is forked off one thread, and bobbin and the relay library may have others
    (dolist (th (remove sb-thread:*current-thread* (bt:all-threads))) (bt:destroy-thread th) (ignore-errors (bt:join-thread th)))
    (nd:credit-onchain a la d1 100000 :txid (u:sha256 (hx "0c4e")))
    (ensure-directories-exist dir)
    (unwind-protect
         (progn
           (dotimes (round 12)
             (let* ((file (format nil "~akey~d.sent" dir round)) (asked (format nil "~aasked~d" dir round)) (hash (u:sha256 (u:int->be round 4)))
                    (run (lambda (&key answered)
                           (in-a-process
                            (lambda ()
                              (setf (telling-to bus) asked)
                              (unless answered (setf (nd:node-ignore-actions a) '("transfer_lock")))
                              (nd:wallet-lock-to (nd:make-wallet :priv key :bus bus :sent-file file) id d1 d2 1000 hash :height 1000)))))
                    (pid (funcall run)))
               (loop with until = (+ (get-universal-time) 60)
                     until (let ((row (last (told file)))) (and row (search ":OPERATION" (string-upcase (first row))) (char= #\) (char (first row) (1- (length (first row)))))))
                     do (when (> (get-universal-time) until) (error "nothing was signed")))
               (own:pause-for (* (expt (floor round 2) 3) 1/1000))
               (sb-posix:kill pid sb-posix:sigkill)
               (check-equal "killed" (ended pid) (- sb-posix:sigkill))
               (if (told asked) (incf after) (incf before))
               (check-equal "run again, it sends" (ended (funcall run :answered t)) 0)
               (check-equal (format nil "round ~d: one request, however often" round) (length (remove-duplicates (told asked) :test #'string=)) 1)
               (check-equal "signed once" (count-if (lambda (l) (search "OPERATION" l)) (told file)) 1)))
           (format t "  killed before sending ~d, after ~d~%" before after)
           (check "killed on both sides of sending" (and (plusp before) (plusp after)) (list before after))
           ;; The list: what was kept is told to the parent, as a request would be sent.
           (let* ((file (format nil "~alist" dir)) (said (format nil "~asaid" dir)) (wal (nd:make-wallet :priv key :bus bus :sent-file file))
                  (row (lambda (n) (list :ledger id :operation (format nil "~d-~a" n (make-string 600 :initial-element #\a)))))
                  (kept (lambda () (nd::call-with-sent wal (lambda () (mapcar (lambda (r) (parse-integer (getf r :operation) :junk-allowed t)) (nd::wallet-sent wal)))))))
             (check "killed while it writes, it has all it went on to send"
                    (loop for round below 25
                          for from = (* round 1000000)
                          for pid = (in-a-process (lambda () (loop for n from from do (nd::keep-sent wal (funcall row n)) (tell said (princ-to-string n)))))
                          do (loop until (> (bytes-in said) 0)) (own:pause-for (* round 731/1000000))
                             (sb-posix:kill pid sb-posix:sigkill) (ended pid)
                          always (let ((has (funcall kept)))
                                   (prog1 (every (lambda (l) (or (string= l "") (member (parse-integer l) has))) (told said))
                                     (delete-file said)))))
             ;; A crash of the machine can cut the last row short, at whatever byte.
             (delete-file file)
             (dotimes (n 3) (nd::keep-sent wal (funcall row n)))
             (let* ((whole (uiop:read-file-string file)) (last (position #\Newline whole :from-end t :end (- (length whole) 2))))
               (check "a last row cut short costs no other"
                      (loop for cut from last below (length whole)
                            always (progn
                                     (with-open-file (out file :direction :output :if-exists :supersede) (write-string (subseq whole 0 cut) out))
                                     (and (subsetp '(0 1) (funcall kept))
                                          (progn (nd::call-with-sent wal (lambda () (nd::keep-sent wal (funcall row 7))))
                                                 (subsetp '(0 1 7) (funcall kept)))))))))))
      (uiop:delete-directory-tree (pathname dir) :validate (lambda (p) (search "wallet-kill-" (namestring p))))))

(with-gate ("a new key file is its owner's alone, and one that is there is left alone")
  (let ((file (format nil "/tmp/cld-key-~a" (scratch-id))) (mask (sb-posix:umask 0)))
    (unwind-protect
         (progn (w:write-new-key-file file)
                (check-equal "nobody else may read it" (logand #o777 (sb-posix:stat-mode (sb-posix:stat file))) #o600)
                (let ((was (uiop:read-file-string file)))
                  (check "it holds a key" (= (length (string-trim '(#\Newline) was)) 64))
                  (check "and is not written over" (handler-case (progn (w:write-new-key-file file) nil) (error () t)))
                  (check-equal "so it is the same" (uiop:read-file-string file) was)))
      (sb-posix:umask mask)
      (ignore-errors (delete-file file)))))

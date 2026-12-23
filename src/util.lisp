;;;; src/util.lisp — byte-level helpers shared by every layer.

(defpackage #:cl-deposits.util
  (:use #:cl)
  (:export #:octets #:cat #:hex->bytes #:bytes->hex #:sha256 #:tagged-hash
           #:be->int #:le->int #:int->be #:int->le #:bytes< #:zero-bytes-p
           #:ascii->bytes #:bytes->ascii #:base64-decode #:base64-encode #:txid-bytes #:txid-hex
           #:run-program-guarded #:launch-program-guarded #:program-unanswered #:*program-deadline* #:*scan-deadline* #:deadline-of))
(in-package #:cl-deposits.util)

(deftype octets () '(simple-array (unsigned-byte 8) (*)))

(defun octets (&rest bytes)
  (make-array (length bytes) :element-type '(unsigned-byte 8) :initial-contents bytes))

(defun cat (&rest vecs)
  (let ((out (make-array (reduce #'+ vecs :key #'length) :element-type '(unsigned-byte 8)))
        (pos 0))
    (dolist (v vecs out)
      (replace out v :start1 pos)
      (incf pos (length v)))))

(defun hex->bytes (hex)
  (let ((out (make-array (floor (length hex) 2) :element-type '(unsigned-byte 8))))
    (dotimes (i (length out) out)
      (setf (aref out i) (parse-integer hex :start (* 2 i) :end (+ 2 (* 2 i)) :radix 16)))))

(defun bytes->hex (bytes)
  (with-output-to-string (s)
    (loop for b across bytes do (format s "~(~2,'0x~)" b))))

(defun sha256 (bytes)
  (natrium:sha256 (coerce bytes 'octets)))

(defun ascii->bytes (string)
  (map 'octets #'char-code string))

(defun bytes->ascii (bytes)
  (map 'string #'code-char bytes))

(defun tagged-hash (tag &rest msgs)
  "BIP-340 tagged hash: SHA256(SHA256(tag) || SHA256(tag) || msgs...)."
  (let ((th (sha256 (ascii->bytes tag))))
    (sha256 (apply #'cat th th msgs))))

(defun be->int (bytes &key (start 0) end)
  (let ((n 0))
    (loop for i from start below (or end (length bytes))
          do (setf n (logior (ash n 8) (aref bytes i))))
    n))

(defun le->int (bytes)
  (let ((n 0))
    (loop for i from (1- (length bytes)) downto 0
          do (setf n (logior (ash n 8) (aref bytes i))))
    n))

(defun int->be (n size)
  (let ((out (make-array size :element-type '(unsigned-byte 8))))
    (loop for i from (1- size) downto 0
          do (setf (aref out i) (ldb (byte 8 0) n) n (ash n -8)))
    (unless (zerop n) (error "~a does not fit in ~a bytes" n size))
    out))

(defun int->le (n size)
  (reverse (int->be n size)))

(defun bytes< (a b)
  "Lexicographic byte-vector order, the order Rust's Vec<u8> / [u8; N] sort in."
  (loop for i from 0 below (min (length a) (length b))
        do (cond ((< (aref a i) (aref b i)) (return t))
                 ((> (aref a i) (aref b i)) (return nil)))
        finally (return (< (length a) (length b)))))

(defun zero-bytes-p (bytes) (every #'zerop bytes))

(defparameter +b64+ "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")

(defparameter +b64-values+
  (let ((v (make-array 128 :element-type '(signed-byte 8) :initial-element -1)))
    (loop for i from 0 for ch across +b64+ do (setf (aref v (char-code ch)) i))
    (loop for ch in '(#\= #\Newline #\Space #\Return #\Tab) do (setf (aref v (char-code ch)) -2))
    v)
  "char code -> 6-bit value; -2 for padding and whitespace (skipped); -1 for anything else.")

(defun base64-decode (string)
  "Table lookup into a preallocated vector.  The old POSITION-in-the-alphabet per character
   and VECTOR-PUSH-EXTEND per byte were two thirds of a soaked node's 3-minute restart."
  (let* ((string (if (simple-string-p string) string (coerce string 'simple-string)))
         (n (length string))
         (out (make-array (* 3 (ceiling n 4)) :element-type '(unsigned-byte 8)))
         (table +b64-values+) (bits 0) (nbits 0) (j 0))
    (declare (simple-string string) (fixnum n j nbits) (type (unsigned-byte 32) bits)
             (type (simple-array (signed-byte 8) (128)) table) (type octets out)
             (optimize speed (safety 1)))
    (dotimes (i n)
      (let* ((ch (schar string i)) (code (char-code ch))
             (v (if (< code 128) (aref table code) -1)))
        (cond ((>= v 0)
               (setf bits (logior (logand (ash bits 6) #xffffff) v)) (incf nbits 6)
               (when (>= nbits 8)
                 (decf nbits 8)
                 (setf (aref out j) (ldb (byte 8 nbits) bits)) (incf j)))
              ((= v -2))
              (t (error "bad base64 char ~s" ch)))))
    (if (= j (length out)) out (subseq out 0 j))))

(defun base64-encode (bytes)
  (let* ((bytes (if (typep bytes 'octets) bytes (coerce bytes 'octets)))
         (n (length bytes))
         (out (make-string (* 4 (ceiling n 3)) :element-type 'base-char))
         (alphabet (coerce +b64+ 'simple-base-string)))
    (declare (type octets bytes) (fixnum n) (simple-base-string out alphabet) (optimize speed (safety 1)))
    (loop for i fixnum from 0 below n by 3
          for o fixnum from 0 by 4
          do (let* ((k (min 3 (- n i)))
                    (v (logior (ash (aref bytes i) 16)
                               (if (> k 1) (ash (aref bytes (+ i 1)) 8) 0)
                               (if (> k 2) (aref bytes (+ i 2)) 0))))
               (declare (fixnum k v))
               (setf (schar out o) (schar alphabet (ldb (byte 6 18) v))
                     (schar out (+ o 1)) (schar alphabet (ldb (byte 6 12) v))
                     (schar out (+ o 2)) (if (> k 1) (schar alphabet (ldb (byte 6 6) v)) #\=)
                     (schar out (+ o 3)) (if (> k 2) (schar alphabet (ldb (byte 6 0) v)) #\=))))
    out))

;;; Transaction ids on the wire are in INTERNAL byte order (what rust-bitcoin's
;;; Txid::as_ref() yields); the hex people read is the reverse.  The fixture's
;;; QuorumBegin proves it: its new_outpoint_txid, reversed, is a confirmed
;;; mainnet transaction.
(defun txid-bytes (display-hex) (reverse (hex->bytes display-hex)))
(defun txid-hex (bytes) (bytes->hex (reverse bytes)))

;;; ---- programs we run, with a deadline -------------------------------------------------------
;;;
;;; SB-EXT:RUN-PROGRAM can stay in its start for good: the thread sleeps in read(2) on the pipe by which the
;;; child reports that it could not exec, the child has exec'ed and runs, and nothing visible holds the
;;; pipe's other end (seen four times of four in a gate, SBCL 2.6.8 and 2.2.9, kernel 6.14; not explained;
;;; docs/ADVERSARIAL.md).  RUN-PROGRAM is serialised, so every later call from any thread then waits behind
;;; it.  A node falls to bitcoin-cli when its RPC endpoint fails, from many threads: one such call would end
;;; all its reading of the chain, silently.  And a bitcoin-cli that never exits did the same to its caller.
;;; So every program is run through here: a deadline covers its start and its run, and when it passes the
;;; child is killed and PROGRAM-UNANSWERED signalled.  Never an empty answer: the caller has not been told
;;; "nothing", it has not been told.

(define-condition program-unanswered (error)
  ((command :initarg :command :reader program-unanswered-command)
   (seconds :initarg :seconds :reader program-unanswered-seconds))
  (:report (lambda (c s) (format s "~a did not answer within ~a s (stopped; nothing is known of what it would have said)"
                                 (first (program-unanswered-command c)) (program-unanswered-seconds c)))))

(defparameter *program-deadline* 120
  "Seconds a program run through RUN-PROGRAM-GUARDED may take, start to finish.  bitcoin-cli's own
   -rpcclienttimeout is 900; a getblock at verbosity 2 answers in seconds.")
(defparameter *scan-deadline* 900
  "The same for scantxoutset, which on mainnet takes minutes: bitcoin-cli's own -rpcclienttimeout.")
(defun deadline-of (args)
  "The deadline of a bitcoin-cli call with ARGS (after the program and its options)."
  (if (find "scantxoutset" args :test #'equal) *scan-deadline* *program-deadline*))
(defparameter *program-start-deadline* 30 "Seconds LAUNCH-PROGRAM-GUARDED's start may take.")

(defvar *program-count* (list 0))
(defun program-mark ()
  "A name no other run has: it goes into the child's environment, and so marks it and whatever it starts."
  (format nil "CLD_RUN=~a-~a-~36r" (sb-posix:getpid) (sb-ext:atomic-incf (car *program-count*)) (random (expt 36 8) (sb-ext:seed-random-state t))))

(defun stop-marked (mark)
  "Kill every process whose environment carries MARK (ours: only our own are readable).  => how many."
  (let ((n 0) (mark (map '(vector (unsigned-byte 8)) #'char-code mark)))
    (dolist (dir (directory "/proc/*/") n)
      (let ((pid (ignore-errors (parse-integer (car (last (pathname-directory dir)))))))
        (when (and pid (/= pid (sb-posix:getpid)))
          (ignore-errors
           (with-open-file (in (format nil "/proc/~a/environ" pid) :element-type '(unsigned-byte 8))
             (let* ((buf (make-array 65536 :element-type '(unsigned-byte 8))) (end (read-sequence buf in)))
               (when (search mark buf :end2 end)
                 (sb-posix:kill pid 9) (incf n))))))))))

(defun remove-key (key plist) (loop for (k v) on plist by #'cddr unless (eq k key) append (list k v)))

;;; Where it stays (reviewer, 2026-12-23): SBCL reads the exec-status pipe inside
;;; (with-system-mutex (*spawn-lock*)), interrupts off.  A deadline delivered by interrupting that thread
;;; (sb-ext:with-timeout, as here until then) is deferred until the mutex is released, which is never, and
;;; every later sb-ext:run-program waits for the same lock, interrupts off too.  Nothing in the process can
;;; time that out.  So the programs a node runs do not go through sb-ext:run-program at all: posix_spawnp(3)
;;; has no such pipe and takes no Lisp lock (glibc starts the child with clone(CLONE_VM|CLONE_VFORK) and the
;;; kernel wakes the parent at the exec), the child writes to files, and we wait with waitpid(WNOHANG) to the
;;; deadline, from our own thread, by the clock.  No interrupt is needed for the deadline to fire.

(sb-alien:define-alien-routine ("posix_spawnp" %posix-spawnp) sb-alien:int
  (pid (* sb-alien:int)) (file sb-alien:c-string) (actions sb-sys:system-area-pointer) (attr sb-sys:system-area-pointer)
  (argv sb-sys:system-area-pointer) (envp sb-sys:system-area-pointer))
(sb-alien:define-alien-routine ("posix_spawn_file_actions_init" %fa-init) sb-alien:int (fa sb-sys:system-area-pointer))
(sb-alien:define-alien-routine ("posix_spawn_file_actions_destroy" %fa-destroy) sb-alien:int (fa sb-sys:system-area-pointer))
(sb-alien:define-alien-routine ("posix_spawn_file_actions_addopen" %fa-addopen) sb-alien:int
  (fa sb-sys:system-area-pointer) (fd sb-alien:int) (path sb-alien:c-string) (oflag sb-alien:int) (mode sb-alien:unsigned-int))
(sb-alien:define-alien-routine ("posix_spawn_file_actions_adddup2" %fa-adddup2) sb-alien:int
  (fa sb-sys:system-area-pointer) (fd sb-alien:int) (newfd sb-alien:int))

(defun spawn (command out-path err-path)
  "Start COMMAND (a list of strings, looked up in PATH): stdin /dev/null, stdout to OUT-PATH, stderr to
   ERR-PATH or, when that is :OUTPUT, where stdout goes; nothing else of ours stays open in it.  => its pid."
  (let* ((n (length command))
         (argv (sb-alien:make-alien (* sb-alien:char) (1+ n)))
         (fa (sb-alien:make-alien (sb-alien:unsigned 8) 512))
         (fa-sap (sb-alien:alien-sap fa)))
    (unwind-protect
         (progn
           (loop for i from 0 for a in command do (setf (sb-alien:deref argv i) (sb-alien:make-alien-string a)))
           (setf (sb-alien:deref argv n) (sb-alien:sap-alien (sb-sys:int-sap 0) (* sb-alien:char)))
           (%fa-init fa-sap)
           (flet ((ok (what code) (unless (zerop code) (error "~a: ~a" what (sb-int:strerror code)))))
             (ok "stdin" (%fa-addopen fa-sap 0 "/dev/null" sb-posix:o-rdonly 0))
             (ok "stdout" (%fa-addopen fa-sap 1 out-path (logior sb-posix:o-wronly sb-posix:o-creat sb-posix:o-trunc) #o600))
             (ok "stderr" (if (eq err-path :output)
                              (%fa-adddup2 fa-sap 1 2)
                              (%fa-addopen fa-sap 2 err-path (logior sb-posix:o-wronly sb-posix:o-creat sb-posix:o-trunc) #o600)))
             ;; our sockets and files are not the child's (glibc 2.34 and later)
             (let ((closefrom (sb-sys:find-foreign-symbol-address "posix_spawn_file_actions_addclosefrom_np")))
               (when closefrom
                 (sb-alien:alien-funcall (sb-alien:sap-alien (sb-sys:int-sap closefrom)
                                                             (function sb-alien:int sb-sys:system-area-pointer sb-alien:int))
                                         fa-sap 3)))
             (sb-alien:with-alien ((pid sb-alien:int 0))
               (ok (first command)
                   (%posix-spawnp (sb-alien:addr pid) (first command) fa-sap (sb-sys:int-sap 0) (sb-alien:alien-sap argv)
                                  (sb-alien:extern-alien "environ" sb-sys:system-area-pointer)))
               pid)))
      (ignore-errors (%fa-destroy fa-sap))
      (sb-alien:free-alien fa)
      (dotimes (i n) (let ((a (sb-alien:deref argv i))) (unless (sb-alien:null-alien a) (sb-alien:free-alien a))))
      (sb-alien:free-alien argv))))

(defun reap (pid)
  "Wait for PID, which has been killed or has ended.  => its exit code (128 + the signal that ended it)."
  (multiple-value-bind (got status) (sb-posix:waitpid pid 0)
    (declare (ignore got))
    (if (zerop (ldb (byte 7 0) status)) (ldb (byte 8 8) status) (+ 128 (ldb (byte 7 0) status)))))

(defun run-program-guarded (command &key (deadline *program-deadline*) output error-output ignore-error-status)
  "Run COMMAND (a list of strings), to be over within DEADLINE seconds: else it and what it started are killed
   and PROGRAM-UNANSWERED signalled.  OUTPUT: :STRING or NIL (dropped).  ERROR-OUTPUT: :STRING, :OUTPUT (with
   the output) or NIL.  => output, error output, exit code, as UIOP:RUN-PROGRAM; a non-zero exit signals
   UIOP:SUBPROCESS-ERROR unless IGNORE-ERROR-STATUS."
  (let* ((mark (program-mark))
         (base (format nil "~acld-run-~a-~36r" (namestring (uiop:temporary-directory)) (sb-posix:getpid) (random (expt 36 10) (sb-ext:seed-random-state t))))
         (out (if (eq output :string) (concatenate 'string base ".out") "/dev/null"))
         (err (case error-output (:string (concatenate 'string base ".err")) (:output :output) (t "/dev/null")))
         (start (get-internal-real-time)) (nap 0.002) (code nil))
    (unwind-protect
         (let ((pid (spawn (list* "env" mark command) out err)))
           (loop
             (multiple-value-bind (got status) (sb-posix:waitpid pid sb-posix:wnohang)
               (unless (zerop got)
                 (setf code (if (zerop (ldb (byte 7 0) status)) (ldb (byte 8 8) status) (+ 128 (ldb (byte 7 0) status))))
                 (return)))
             (when (> (/ (- (get-internal-real-time) start) internal-time-units-per-second) deadline)
               (ignore-errors (sb-posix:kill pid 9))
               (ignore-errors (stop-marked mark))
               (reap pid)
               (error 'program-unanswered :command command :seconds deadline))
             (sleep nap) (setf nap (min 0.05 (* nap 1.5))))
           (let ((o (and (eq output :string) (uiop:read-file-string out)))
                 (e (and (eq error-output :string) (uiop:read-file-string err))))
             (when (and (not (zerop code)) (not ignore-error-status))
               (error 'uiop:subprocess-error :command command :code code :process nil))
             (values o e code)))
      (when (eq output :string) (ignore-errors (delete-file out)))
      (when (eq error-output :string) (ignore-errors (delete-file err))))))

(defun launch-program-guarded (command &rest keys &key (deadline *program-start-deadline*) &allow-other-keys)
  "UIOP:LAUNCH-PROGRAM of COMMAND with KEYS (the gates' relays: they need its process object, so this one does
   go through sb-ext:run-program); the start, not the run, is to be over within DEADLINE seconds.  The start
   runs in a thread of its own and we wait by the clock: if it is not over, that thread is sent an interrupt
   (which released the hang each time it was seen: the read is restarted), and if it still is not over five
   seconds on, PROGRAM-UNANSWERED is signalled and the thread left where it is."
  (let* ((mark (program-mark)) (done (sb-thread:make-semaphore)) (result nil)
         (dir *default-pathname-defaults*)
         (thread (sb-thread:make-thread
                  (lambda ()
                    (let ((*default-pathname-defaults* dir))
                      (setf result (handler-case (cons :value (apply #'uiop:launch-program (list* "env" mark command) (remove-key :deadline keys)))
                                     (error (c) (cons :error c)))))
                    (sb-thread:signal-semaphore done))
                  :name "launch-program-guarded")))
    (unless (sb-thread:wait-on-semaphore done :timeout deadline)
      (ignore-errors (sb-thread:interrupt-thread thread (lambda ())))
      (unless (sb-thread:wait-on-semaphore done :timeout 5)
        (ignore-errors (stop-marked mark))
        (error 'program-unanswered :command command :seconds deadline)))
    (if (eq (car result) :error) (error (cdr result)) (cdr result))))



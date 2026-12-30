;;;; src/util.lisp — byte-level helpers shared by every layer.

(defpackage #:cl-deposits.util
  (:use #:cl)
  (:export #:octets #:cat #:hex->bytes #:digits->int #:bytes->hex #:canonical-hex-p #:sha256 #:tagged-hash
           #:be->int #:le->int #:int->be #:int->le #:bytes< #:zero-bytes-p
           #:ascii->bytes #:bytes->ascii #:base64-decode #:base64-encode #:txid-bytes #:txid-hex
           #:run-program-guarded #:launch-program-guarded #:program-unanswered #:*program-deadline* #:*scan-deadline* #:deadline-of #:random-aux))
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

(defun digits->int (text &key (start 0) (end (length text)) (most 20))
  "The integer of TEXT's decimal digits, START to END: from 1 to MOST of them (a u64 has 20) and nothing else.
   Anyone writes the text, and reading digits is quadratic in how many there are: 100,000 in an invoice's
   amount held a worker for 5 s."
  (unless (and (<= 1 (- end start) most) (loop for i from start below end always (char<= #\0 (char text i) #\9)))
    (error "not a whole number of at most ~a digits" most))
  (parse-integer text :start start :end end))

(defun hex->bytes (hex)
  "The bytes HEX spells.  Signals for an odd digit or anything else that is not hex, as the reference does:
   read leniently, a signature with a digit too many verified here and not there."
  (unless (and (evenp (length hex)) (every (lambda (c) (and (char< c (code-char 128)) (digit-char-p c 16))) hex)) (error "not hex: ~s" hex))
  (let ((out (make-array (floor (length hex) 2) :element-type '(unsigned-byte 8))))
    (dotimes (i (length out) out)
      (setf (aref out i) (parse-integer hex :start (* 2 i) :end (+ 2 (* 2 i)) :radix 16)))))

(defun canonical-hex-p (text bytes)
  "Whether TEXT is the one spelling of BYTES bytes as hex: a string of twice as many digits, each 0-9 or a-f.
   What BYTES->HEX writes, and the only hex an id, a key or a hash from outside is kept, keyed or looked up by:
   HEX->BYTES reads either case (and a sign or a space within a pair, and drops an odd last digit), so a text
   that is checked by its bytes and then kept as it came is a second name for one thing (review 2026-12-23,
   docs/ADVERSARIAL.md \"Hex in another case\").  deposits-rust compares such text with its own lower-case
   encoding, or looks it up in maps keyed by that: the same refusal."
  (and (stringp text) (= (length text) (* 2 bytes))
       (every (lambda (c) (or (char<= #\0 c #\9) (char<= #\a c #\f))) text)))

(defun bytes->hex (bytes)
  (with-output-to-string (s)
    (loop for b across bytes do (format s "~(~2,'0x~)" b))))

(defun sha256 (bytes)
  (natrium:sha256 (coerce bytes 'octets)))

(defun ascii->bytes (string)
  "STRING's bytes: UTF-8, which is what is hashed and signed of any text (DEP-02 §Reading an operation)."
  (if (every (lambda (c) (< (char-code c) 128)) string)
      (map 'octets #'char-code string)
      (coerce (sb-ext:string-to-octets string :external-format :utf-8) 'octets)))

(defun bytes->ascii (bytes)
  "The text of BYTES, which must be UTF-8: deposits-rust reads no other, so an operation with a text
   that is not does not decode."
  (cond ((every (lambda (b) (< b 128)) bytes) (map 'string #'code-char bytes))
        ((utf-8-p bytes) (sb-ext:octets-to-string (coerce bytes 'octets) :external-format :utf-8))
        (t (error "a text that is not UTF-8"))))

(defun utf-8-p (bytes)
  "Whether BYTES are well-formed UTF-8 (RFC 3629): no overlong form, no surrogate, nothing past U+10FFFF."
  (let ((i 0) (n (length bytes)))
    (flet ((tail (lo hi) (and (< i n) (<= lo (aref bytes i) hi) (incf i))))
      (loop while (< i n)
            always (let ((b (aref bytes i)))
                     (incf i)
                     (cond ((< b #x80) t)
                           ((<= #xc2 b #xdf) (tail #x80 #xbf))
                           ((<= #xe0 b #xef) (and (tail (if (= b #xe0) #xa0 #x80) (if (= b #xed) #x9f #xbf)) (tail #x80 #xbf)))
                           ((<= #xf0 b #xf4) (and (tail (if (= b #xf0) #x90 #x80) (if (= b #xf4) #x8f #xbf)) (tail #x80 #xbf) (tail #x80 #xbf)))))))))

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
    v)
  "char code -> 6-bit value; -1 for anything else.")

(defun base64-decode (string)
  "STRING's bytes, if it is the one base64 text of them (RFC 4648 §4, padded, as deposits-rust reads it):
   no whitespace, no padding too few or too many, no bits left over.  A laxer reader took an event the
   other did not.  Table lookup into a preallocated vector.  The old POSITION-in-the-alphabet per character
   and VECTOR-PUSH-EXTEND per byte were two thirds of a soaked node's 3-minute restart."
  (let* ((string (if (simple-string-p string) string (coerce string 'simple-string)))
         (n (length string))
         (end (cond ((or (< n 4) (char/= (schar string (1- n)) #\=)) n)
                    ((char= (schar string (- n 2)) #\=) (- n 2))
                    (t (1- n))))
         (out (make-array (* 3 (ceiling n 4)) :element-type '(unsigned-byte 8)))
         (table +b64-values+) (bits 0) (nbits 0) (j 0))
    (declare (simple-string string) (fixnum n end j nbits) (type (unsigned-byte 32) bits)
             (type (simple-array (signed-byte 8) (128)) table) (type octets out)
             (optimize speed (safety 1)))
    (unless (zerop (mod n 4)) (error "base64 of ~a characters, not a multiple of 4" n))
    (dotimes (i end)
      (let* ((ch (schar string i)) (code (char-code ch))
             (v (if (< code 128) (aref table code) -1)))
        (cond ((>= v 0)
               (setf bits (logior (logand (ash bits 6) #xffffff) v)) (incf nbits 6)
               (when (>= nbits 8)
                 (decf nbits 8)
                 (setf (aref out j) (ldb (byte 8 nbits) bits)) (incf j)))
              (t (error "bad base64 char ~s" ch)))))
    (unless (zerop (logand bits (1- (ash 1 nbits)))) (error "base64 with bits left over"))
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
;;; kernel wakes the parent at the exec), the child writes to pipes of ours, and we read them without
;;; blocking and ask waitpid(WNOHANG), to the deadline, from our own thread, by the clock.  No interrupt is
;;; needed for the deadline to fire, and nothing is written to disk: what was read to the end of a pipe from
;;; a program that then exited 0 is its whole answer (a file on a full disk was an empty answer).
;;; Not proven: that posix_spawn cannot itself stay in its start (a program on a mount that hangs: the parent
;;; waits in the kernel for the exec, and no deadline of ours covers that).

(sb-alien:define-alien-routine ("posix_spawnp" %posix-spawnp) sb-alien:int
  (pid (* sb-alien:int)) (file sb-alien:c-string) (actions sb-sys:system-area-pointer) (attr sb-sys:system-area-pointer)
  (argv sb-sys:system-area-pointer) (envp sb-sys:system-area-pointer))
(sb-alien:define-alien-routine ("posix_spawn_file_actions_init" %fa-init) sb-alien:int (fa sb-sys:system-area-pointer))
(sb-alien:define-alien-routine ("posix_spawn_file_actions_destroy" %fa-destroy) sb-alien:int (fa sb-sys:system-area-pointer))
(sb-alien:define-alien-routine ("posix_spawn_file_actions_addopen" %fa-addopen) sb-alien:int
  (fa sb-sys:system-area-pointer) (fd sb-alien:int) (path sb-alien:c-string) (oflag sb-alien:int) (mode sb-alien:unsigned-int))
(sb-alien:define-alien-routine ("posix_spawn_file_actions_adddup2" %fa-adddup2) sb-alien:int
  (fa sb-sys:system-area-pointer) (fd sb-alien:int) (newfd sb-alien:int))
(sb-alien:define-alien-routine ("posix_spawn_file_actions_addclose" %fa-addclose) sb-alien:int
  (fa sb-sys:system-area-pointer) (fd sb-alien:int))

(defun check-command (command)
  "Signal unless COMMAND is a list of strings a program can be given: before anything foreign is allocated
   (a non-string among them made the cleanup free memory never allocated, and the process aborted)."
  (unless (and (consp command) (every #'stringp command))
    (error "a command is a list of strings, not ~s" command))
  (dolist (a command command)
    (when (find-if (lambda (c) (or (zerop (char-code c)) (<= #xD800 (char-code c) #xDFFF))) a)
      (error "an argument holds a character no program can be given: ~s" a))))

(defun spawn (command out err)
  "Start COMMAND (CHECK-COMMAND's; looked up in PATH): stdin /dev/null; stdout to the descriptor OUT, stderr
   to ERR, or to /dev/null where that is NIL; nothing else of ours stays open in it.  => its pid."
  (check-command command)
  (let* ((n (length command)) (strings '()) (argv nil) (fa nil) (fa-ready nil))
    (unwind-protect
         (progn
           (setf argv (sb-alien:make-alien (* (sb-alien:unsigned 8)) (1+ n)))
           (dotimes (i (1+ n)) (setf (sb-alien:deref argv i) (sb-alien:sap-alien (sb-sys:int-sap 0) (* (sb-alien:unsigned 8)))))
           (loop for i from 0 for a in command
                 do (let* ((octets (sb-ext:string-to-octets a :external-format :utf-8)) (len (length octets))
                           (m (sb-alien:make-alien (sb-alien:unsigned 8) (1+ len))))
                      (push m strings)   ; (what is in STRINGS was allocated: only that is freed)
                      (dotimes (k len) (setf (sb-alien:deref m k) (aref octets k)))
                      (setf (sb-alien:deref m len) 0)
                      (setf (sb-alien:deref argv i) m)))
           (setf fa (sb-alien:make-alien (sb-alien:unsigned 8) 512))
           (let ((fa-sap (sb-alien:alien-sap fa)))
             (flet ((ok (what code) (unless (zerop code) (error "~a: ~a" what (sb-int:strerror code)))))
               (ok "file actions" (%fa-init fa-sap))
               (setf fa-ready t)
               (ok "stdin" (%fa-addopen fa-sap 0 "/dev/null" sb-posix:o-rdonly 0))
               (ok "stdout" (if out (%fa-adddup2 fa-sap out 1) (%fa-addopen fa-sap 1 "/dev/null" sb-posix:o-wronly 0)))
               (ok "stderr" (if err (%fa-adddup2 fa-sap err 2) (%fa-addopen fa-sap 2 "/dev/null" sb-posix:o-wronly 0)))
               ;; Our sockets, files and pipes are not the child's.  glibc 2.34 and later close from 3 up; before
               ;; it, each descriptor open now is closed by number (one opened by another thread meanwhile is
               ;; missed: an older glibc is that much weaker, and that is said here, not passed over).
               (let ((closefrom (sb-sys:find-foreign-symbol-address "posix_spawn_file_actions_addclosefrom_np")))
                 (if closefrom
                     (ok "closefrom" (sb-alien:alien-funcall
                                      (sb-alien:sap-alien (sb-sys:int-sap closefrom)
                                                          (function sb-alien:int sb-sys:system-area-pointer sb-alien:int))
                                      fa-sap 3))
                     (dolist (f (directory "/proc/self/fd/*" :resolve-symlinks nil))
                       (let ((fd (ignore-errors (parse-integer (pathname-name f)))))
                         (when (and fd (> fd 2)) (ok "close" (%fa-addclose fa-sap fd)))))))
               (sb-alien:with-alien ((pid sb-alien:int 0))
                 (ok (first command)
                     (%posix-spawnp (sb-alien:addr pid) (first command) fa-sap (sb-sys:int-sap 0) (sb-alien:alien-sap argv)
                                    (sb-alien:extern-alien "environ" sb-sys:system-area-pointer)))
                 pid))))
      (when fa-ready (ignore-errors (%fa-destroy (sb-alien:alien-sap fa))))
      (when fa (sb-alien:free-alien fa))
      (dolist (m strings) (sb-alien:free-alien m))
      (when argv (sb-alien:free-alien argv)))))

(defun exit-code (status)
  "waitpid's STATUS as a shell gives it: the exit code, or 128 + the signal that ended the program."
  (if (zerop (ldb (byte 7 0) status)) (ldb (byte 8 8) status) (+ 128 (ldb (byte 7 0) status))))

(defvar *left-to-reap* (list nil) "Pids killed at their deadline that had not ended five seconds later.")
(defvar *left-lock* (sb-thread:make-mutex :name "left to reap"))
(defun reap-left ()
  (sb-thread:with-mutex (*left-lock*)
    (setf (car *left-to-reap*)
          (remove-if (lambda (pid) (not (zerop (or (ignore-errors (sb-posix:waitpid pid sb-posix:wnohang)) pid)))) (car *left-to-reap*)))))
(defun reap (pid)
  "PID has been killed: wait for it up to five seconds, never for good (a program stuck where no signal
   reaches it would hold this thread); one not gone by then is left to a later call."
  (loop repeat 100
        do (unless (zerop (or (ignore-errors (sb-posix:waitpid pid sb-posix:wnohang)) pid)) (return-from reap t))
           (sleep 0.05))
  (sb-thread:with-mutex (*left-lock*) (push pid (car *left-to-reap*)))
  nil)

(defparameter *program-output-limit* (* 256 1024 1024) "Bytes of output a program may give us: more is no answer.")

(defun drain (fd buffer into)
  "Read what FD (not blocking) has now into INTO.  => true at its end."
  (loop
    (multiple-value-bind (n errno) (sb-sys:with-pinned-objects (buffer) (sb-unix:unix-read fd (sb-sys:vector-sap buffer) (length buffer)))
      (cond ((null n) (return (not (member errno (list sb-unix:eagain sb-unix:eintr sb-unix:ewouldblock)))))
            ((zerop n) (return t))
            (t (let ((start (fill-pointer into)))
                 (when (> (+ start n) (array-dimension into 0)) (adjust-array into (max (+ start n) (* 2 (array-dimension into 0)))))
                 (setf (fill-pointer into) (+ start n))
                 (replace into buffer :start1 start :end2 n)))))))

(defun run-program-guarded (command &key (deadline *program-deadline*) output error-output ignore-error-status)
  "Run COMMAND (a list of strings), to be over within DEADLINE seconds: else it and what it started are killed
   and PROGRAM-UNANSWERED signalled.  OUTPUT: :STRING or NIL (dropped).  ERROR-OUTPUT: :STRING, :OUTPUT (with
   the output) or NIL.  => output, error output, exit code (128 + n: ended by signal n), as UIOP:RUN-PROGRAM;
   a non-zero exit signals UIOP:SUBPROCESS-ERROR unless IGNORE-ERROR-STATUS."
  (check-command command)
  (reap-left)
  (let ((mark (program-mark)) (fds '()) (start (get-internal-real-time)) (nap 0.002) (code nil) (ended nil) (child nil)
        (buffer (make-array 65536 :element-type '(unsigned-byte 8))))
    (flet ((pipe () (multiple-value-bind (r w) (sb-unix:unix-pipe)
                      (unless r (error "pipe: ~a" (sb-int:strerror w)))
                      (push r fds) (push w fds)
                      (values r w)))
           (shut (fd) (when (member fd fds) (setf fds (remove fd fds)) (sb-unix:unix-close fd)))
           (octets () (make-array 4096 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0))
           (text (v) (sb-ext:octets-to-string (coerce v '(simple-array (unsigned-byte 8) (*))) :external-format :utf-8))
           (seconds () (/ (- (get-internal-real-time) start) internal-time-units-per-second)))
      (unwind-protect
           (multiple-value-bind (out-r out-w) (if (eq output :string) (pipe) (values nil nil))
             (multiple-value-bind (err-r err-w) (if (eq error-output :string) (pipe) (values nil (and (eq error-output :output) out-w)))
               (let ((pid (spawn (list* "env" mark command) out-w err-w))
                     (out (octets)) (err (octets)))
                 (setf child pid)
                 (shut out-w) (shut err-w)
                 (dolist (fd (list out-r err-r)) (when fd (sb-posix:fcntl fd sb-posix:f-setfl sb-posix:o-nonblock)))
                 (loop
                   (when (and out-r (drain out-r buffer out)) (shut out-r) (setf out-r nil))
                   (when (and err-r (drain err-r buffer err)) (shut err-r) (setf err-r nil))
                   (unless code
                     (multiple-value-bind (got status) (sb-posix:waitpid pid sb-posix:wnohang)
                       (unless (zerop got) (setf code (exit-code status) ended (seconds)))))
                   ;; over: it has exited and its output is read to the end (or, two seconds after it exited,
                   ;; something it started still holds the pipe: what it wrote itself has long been read)
                   (when (and code (or (and (null out-r) (null err-r)) (> (- (seconds) ended) 2))) (return))
                   (when (or (> (seconds) deadline) (> (+ (length out) (length err)) *program-output-limit*))
                     (unless code (ignore-errors (sb-posix:kill pid 9)))
                     (ignore-errors (stop-marked mark))
                     (unless code (reap pid) (setf child nil))
                     (error 'program-unanswered :command command :seconds deadline))
                   (sleep nap) (setf nap (min 0.05 (* nap 1.5))))
                 (when (and (not (zerop code)) (not ignore-error-status))
                   (error 'uiop:subprocess-error :command command :code code :process nil))
                 (values (and (eq output :string) (text out)) (and (eq error-output :string) (text err)) code))))
        (dolist (fd fds) (sb-unix:unix-close fd))
        ;; left some other way (its thread was ended): the program goes too, and is no zombie (review 2026-12-24)
        (when (and child (not code)) (ignore-errors (sb-posix:kill child 9)) (reap child))))))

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


(defun random-aux ()
  "32 bytes from the OS.  CL's RANDOM is deterministic in a fresh image — three
   daemons once started with the same key because of it."
  (with-open-file (in "/dev/urandom" :element-type '(unsigned-byte 8))
    (let ((a (make-array 32 :element-type '(unsigned-byte 8)))) (read-sequence a in) a)))

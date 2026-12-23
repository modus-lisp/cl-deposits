;;;; src/util.lisp — byte-level helpers shared by every layer.

(defpackage #:cl-deposits.util
  (:use #:cl)
  (:export #:octets #:cat #:hex->bytes #:bytes->hex #:sha256 #:tagged-hash
           #:be->int #:le->int #:int->be #:int->le #:bytes< #:zero-bytes-p
           #:ascii->bytes #:bytes->ascii #:base64-decode #:base64-encode #:txid-bytes #:txid-hex
           #:run-program-guarded #:launch-program-guarded #:program-unanswered #:*program-deadline*))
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
   -rpcclienttimeout is 900; a getblock at verbosity 2 or a scantxoutset on signet answers in seconds.")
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

(defun call-guarded (command seconds run)
  (let ((mark (program-mark)))
    ;; The child is stopped where the deadline is signalled, before anything unwinds: UIOP:RUN-PROGRAM waits
    ;; for its child on the way out, and waited for good for one still running.
    (handler-case (handler-bind ((sb-ext:timeout (lambda (c) (declare (ignore c)) (ignore-errors (stop-marked mark)))))
                    (sb-ext:with-timeout seconds (funcall run (list* "env" mark command))))
      (sb-ext:timeout ()
        (ignore-errors (stop-marked mark))
        (error 'program-unanswered :command command :seconds seconds)))))

(defun remove-key (key plist) (loop for (k v) on plist by #'cddr unless (eq k key) append (list k v)))

(defun run-program-guarded (command &rest keys &key (deadline *program-deadline*) &allow-other-keys)
  "UIOP:RUN-PROGRAM of COMMAND (a list of strings) with KEYS, to be over within DEADLINE seconds: else the
   child is killed and PROGRAM-UNANSWERED signalled."
  (call-guarded command deadline (lambda (c) (apply #'uiop:run-program c (remove-key :deadline keys)))))

(defun launch-program-guarded (command &rest keys &key (deadline *program-start-deadline*) &allow-other-keys)
  "UIOP:LAUNCH-PROGRAM of COMMAND with KEYS; the start, not the run, is to be over within DEADLINE seconds."
  (call-guarded command deadline (lambda (c) (apply #'uiop:launch-program c (remove-key :deadline keys)))))


;;;; src/util.lisp — byte-level helpers shared by every layer.

(defpackage #:cl-deposits.util
  (:use #:cl)
  (:export #:octets #:cat #:hex->bytes #:digits->int #:bytes->hex #:sha256 #:tagged-hash
           #:be->int #:le->int #:int->be #:int->le #:bytes< #:zero-bytes-p
           #:ascii->bytes #:bytes->ascii #:base64-decode #:base64-encode #:txid-bytes #:txid-hex))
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

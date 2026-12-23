;;;; devnet/update-key.lisp — which ledger update a kind 9100 event carries, for the devnet relay.
;;;;
;;;; The relay runs beacon, whose natrium is newer than the one cl-deposits pins, so it cannot load cl-deposits.
;;;; This is the little of DEP-02 it needs, on natrium:sha256 alone: the update's ledger id, sequence, operator key
;;;; and chain hash, from the event's content (base64 of the update's TLV).  inspect/relay-copies-test.lisp checks
;;;; it against cl-deposits' own (up:chain-hash) on every update it makes.

(defpackage #:devnet-update-key
  (:use #:cl)
  (:export #:update-key-of #:base64-octets))
(in-package #:devnet-update-key)

(deftype octets () '(simple-array (unsigned-byte 8) (*)))

(defun base64-octets (text)
  "The bytes of the base64 TEXT (standard alphabet, = padding), or NIL."
  (let ((out (make-array (floor (* 3 (length text)) 4) :element-type '(unsigned-byte 8) :fill-pointer 0))
        (acc 0) (bits 0))
    (loop for c across text
          for v = (cond ((char<= #\A c #\Z) (- (char-code c) 65)) ((char<= #\a c #\z) (- (char-code c) 71))
                        ((char<= #\0 c #\9) (+ (char-code c) 4)) ((char= c #\+) 62) ((char= c #\/) 63)
                        ((char= c #\=) :pad) (t :bad))
          do (case v
               (:pad (loop-finish))
               (:bad (return-from base64-octets nil))
               (t (setf acc (logior (ash (logand acc #xffff) 6) v)) (incf bits 6)
                  (when (>= bits 8) (decf bits 8) (vector-push (ldb (byte 8 bits) acc) out)))))
    (coerce out 'octets)))

(defun be (bytes start end) (loop with n = 0 for i from start below end do (setf n (+ (ash n 8) (aref bytes i))) finally (return n)))
(defun le (n size) (let ((v (make-array size :element-type '(unsigned-byte 8)))) (dotimes (i size v) (setf (aref v i) (ldb (byte 8 (* 8 i)) n)))))
(defun cat (&rest vs)
  (let ((out (make-array (reduce #'+ vs :key #'length) :element-type '(unsigned-byte 8))) (at 0))
    (dolist (v vs out) (replace out v :start1 at) (incf at (length v)))))
(defun sha (bytes) (natrium:sha256 (coerce bytes 'octets)))
(defun tagged (tag &rest msgs) (let ((th (sha (map 'octets #'char-code tag)))) (sha (apply #'cat th th msgs))))

(defun bigsize (bytes pos)
  (let ((b (aref bytes pos)))
    (cond ((< b #xfd) (values b (1+ pos)))
          ((= b #xfd) (values (be bytes (1+ pos) (+ pos 3)) (+ pos 3)))
          ((= b #xfe) (values (be bytes (1+ pos) (+ pos 5)) (+ pos 5)))
          (t (values (be bytes (1+ pos) (+ pos 9)) (+ pos 9))))))

(defun fields (bytes)
  (let ((pos 0) (out '()))
    (loop while (< pos (length bytes))
          do (multiple-value-bind (type p) (bigsize bytes pos)
               (multiple-value-bind (len p2) (bigsize bytes p)
                 (push (cons type (subseq bytes p2 (+ p2 len))) out)
                 (setf pos (+ p2 len)))))
    out))

(defun bytes< (a b)
  (loop for x across a for y across b unless (= x y) do (return (< x y)) finally (return (< (length a) (length b)))))

(defun update-key-of (bytes)
  "(values ledger-id seq operator-id chain-hash) of the update encoded in BYTES, or NIL: not one.  The chain hash
   as DEP-02 makes it (cl-deposits.update:chain-hash): SHA-256 of the content hash and the operator's signature."
  (ignore-errors
   (let* ((f (fields bytes)) (get (lambda (k) (cdr (assoc k f))))
          (op (funcall get 0)) (id (funcall get 2)) (seq (funcall get 4)) (prev (funcall get 6)) (msg (funcall get 8))
          (height (funcall get 10)) (hash (funcall get 12)) (sig (funcall get 20)) (cosigs (funcall get 22)))
     (when (and (= (length op) 33) (= (length id) 32) (= (length seq) 8) (= (length prev) 32) msg (= (length sig) 64))
       (let* ((n (be seq 0 8)) (h (if height (be height 0 (length height)) 0))
              (block (if (and hash (= (length hash) 32)) hash (make-array 32 :element-type '(unsigned-byte 8))))
              (cs (sort (loop for at = 0 then (+ at 131) while (and cosigs (< at (length cosigs)))
                              collect (list (subseq cosigs (+ at 2) (+ at 35)) (subseq cosigs (+ at 35) (+ at 99))
                                            (subseq cosigs (+ at 99) (+ at 131))))
                        #'bytes< :key #'first))
              (data (cat (le n 8) id (le h 4) block prev (le (length msg) 4) msg))
              (content (apply #'tagged "deposits/update/v2" data (le (length cs) 2)
                              (loop for (nil s m) in cs collect (cat m s)))))
         (values id n op (sha (cat content sig))))))))

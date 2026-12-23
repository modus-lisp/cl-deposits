;;;; src/update.lisp — DEP-02 SignedLedgerUpdate.
;;;;
;;;; The unit of a ledger: one operation, sequenced and chained to its
;;;; predecessor by hash, cosigned by quorum members, then signed by the
;;;; operator.  This file knows nothing about what the operation MEANS — only
;;;; its bytes, its place in the chain, and who vouched for it.
;;;;
;;;; Signing and the hash chain, v2 (DEP-02 §Signing, §Hash Chain):
;;;;
;;;;   cosign_data  = seq_le8 || ledger_id || block_height_le4 || block_hash
;;;;                  || prev_hash || len(message)_le4 || message
;;;;   cosign       = tagged("deposits/cosign/v2", cosign_data || member_ledger_hash)
;;;;   operator     = tagged("deposits/operator-update/v2", cosign_data || n_le2 || sigs)
;;;;   content_hash = tagged("deposits/update/v2", cosign_data || n_le2
;;;;                         || for each cosignature, sorted by pubkey:
;;;;                              member_ledger_hash || cosign_signature)
;;;;   chain_hash   = SHA256(content_hash || operator_signature)
;;;;
;;;; Every field but the signatures is signed.  Before v2, ledger_id and the
;;;; block fields were not: an update could be relabelled onto another ledger
;;;; its operator's key runs, or re-dated past quorum_expiry.  The next update's
;;;; prev_hash is this one's chain_hash.  Note the consequence: the cosignature
;;;; SET is part of the chain.  An operator who republishes an update with more
;;;; cosignatures has not changed its successor's prev_hash — the successor
;;;; chains to whichever set the operator hashed at publish time — so a verifier
;;;; must resolve prev_hash against the copy it actually chains to, not "the
;;;; latest copy of sequence n".

(defpackage #:cl-deposits.update
  (:use #:cl #:cl-deposits.util)
  (:local-nicknames (#:tlv #:cl-deposits.tlv) (#:secp #:secp256k1-fast.schnorr)
                    (#:ec #:secp256k1-fast))
  (:export #:signed-update #:make-signed-update #:signed-update-p
           #:update-operator-id #:update-ledger-id #:update-seq #:update-prev-hash
           #:update-message #:update-block-height #:update-block-hash
           #:update-operator-sig #:update-cosignatures #:update-%type #:update-%op
           #:cosignature #:make-cosignature #:cosig-pubkey #:cosig-signature
           #:cosig-member-ledger-hash
           #:decode-update #:encode-update #:sorted-cosignatures
           #:content-hash #:chain-hash #:*chain-hashes* #:header-violation
           #:cosign-digest #:operator-digest
           #:verify-operator-signature #:verify-cosignature #:cosignature-checker #:cosigned-by-p #:+max-cosignatures+ #:compressed-point-p #:verify-cosignatures #:authentic-p
           #:x-only #:compressed-pubkey #:scalar-point #:public-scalar-point #:sign-cosignature #:sign-operator
           #:+cosign-tag+ #:+operator-tag+ #:encode-cosignatures-for-test))
(in-package #:cl-deposits.update)

;;; Outer TLV tags (DEP-02 §Signed Update Format).
(defconstant +t-operator-id+ 0)
(defconstant +t-ledger-id+ 2)
(defconstant +t-seq+ 4)
(defconstant +t-prev-hash+ 6)
(defconstant +t-message+ 8)
(defconstant +t-block-height+ 10)
(defconstant +t-block-hash+ 12)
(defparameter +t-retired+ '(14 16 18))    ; the pre-majority single-cosignature format
(defconstant +t-operator-signature+ 20)
(defconstant +t-cosignatures+ 22)

(defparameter +cosign-tag+ "deposits/cosign/v2")
(defparameter +operator-tag+ "deposits/operator-update/v2")
(defparameter +update-tag+ "deposits/update/v2")

(defstruct (cosignature (:conc-name cosig-))
  (pubkey nil :type (or null octets))             ; 33-byte compressed
  (signature nil :type (or null octets))          ; 64-byte BIP-340
  (member-ledger-hash nil :type (or null octets))) ; 32: the member's own ledger tip

(defstruct (signed-update (:conc-name update-))
  operator-id ledger-id (seq 0) prev-hash message
  (block-height 0) block-hash
  operator-sig
  (cosignatures '())
  ;; Caches, filled on first use (CL-DEPOSITS.OPERATION:UPDATE-TYPE / UPDATE-OP).  The message
  ;; never changes once built, so neither do these.  Not part of the wire form.
  (%type nil) (%op nil))

(defun x-only (pubkey33) (subseq pubkey33 1 33))

(defun compressed-pubkey (privkey)
  "33-byte SEC compressed public key of PRIVKEY (a fixed 32-byte buffer)."
  (ec:secp-init)
  (secp256k1-fast:seckey-compressed-pubkey privkey))

(defun scalar-point (scalar32)
  "Compressed point s*G for a 32-byte scalar that is still SECRET (a PTLC secret or
blinding before it is revealed), computed on the constant-time path via a pooled copy."
  (let ((k (gossamer:pooled-copy scalar32)))
    (unwind-protect (secp256k1-fast:seckey-compressed-pubkey k) (gossamer:free k))))

(defun public-scalar-point (s)
  "Compressed point s*G for an integer scalar that is PUBLIC (already revealed, e.g.
when checking a disclosed PTLC secret against its point)."
  (let ((pt (ec:secp-mul-point s (ec:secp-generator))))
    (cat (octets (if (evenp (ec:secp-y pt)) 2 3)) (int->be (ec:secp-x pt) 32))))

(defun sorted-cosignatures (update)
  (sort (copy-list (update-cosignatures update)) #'bytes< :key #'cosig-pubkey))

;;; ---------------------------------------------------------------------------
;;; Wire

(defun %expect (bytes len what)
  (unless (and bytes (= (length bytes) len))
    (error 'tlv:tlv-error :detail (format nil "~a must be ~a bytes" what len)))
  bytes)

(defvar *points* (make-hash-table :test #'equalp :synchronized t) "Keys found to be points, remembered.")

(defun compressed-point-p (bytes33)
  "BYTES33 is a compressed public key: 02 or 03 and the x of a point of the curve."
  (or (gethash bytes33 *points*)
      (when (and (<= 2 (aref bytes33 0) 3) (ignore-errors (secp:lift-x (be->int bytes33 :start 1))))
        (when (> (hash-table-count *points*) 100000) (clrhash *points*))
        (setf (gethash bytes33 *points*) t))))

(defun %key (bytes33)
  (unless (compressed-point-p bytes33) (error 'tlv:tlv-error :detail "not a public key"))
  bytes33)

(defun decode-cosignatures (bytes)
  "Tag 22: a sequence of (u16 BE entry_len=129 || pubkey33 || sig64 || member_ledger_hash32)."
  (let ((pos 0) (out '()))
    (loop while (< pos (length bytes))
          do (let ((len (be->int bytes :start pos :end (+ pos 2))))
               (unless (= len 129)
                 (error 'tlv:tlv-error :detail (format nil "cosignature entry length ~a" len)))
               (when (> (+ pos 2 len) (length bytes))
                 (error 'tlv:tlv-error :detail "truncated cosignature list"))
               (let ((e (+ pos 2)))
                 (push (make-cosignature :pubkey (%key (subseq bytes e (+ e 33)))
                                         :signature (subseq bytes (+ e 33) (+ e 97))
                                         :member-ledger-hash (subseq bytes (+ e 97) (+ e 129)))
                       out))
               (incf pos (+ 2 len))))
    (nreverse out)))

(defun encode-cosignatures-for-test (u) (encode-cosignatures (sorted-cosignatures u)))

(defun encode-cosignatures (cosigs)
  (apply #'cat (loop for c in cosigs
                     collect (cat (int->be 129 2) (cosig-pubkey c) (cosig-signature c)
                                  (cosig-member-ledger-hash c)))))

(defun decode-update (bytes)
  "One encoding per update: a zero block_height or block_hash is omitted, never
   written (both are signed as zero when absent), and the retired single-cosig
   tags are refused.  So is the sequence 2^64 - 1, which nothing can follow (DEP-02,
   vector sequence_bounds.json)."
  (let* ((a (tlv:decode bytes))
         (f (lambda (type) (tlv:field a type)))
         (cosigs (funcall f +t-cosignatures+))
         (height (funcall f +t-block-height+))
         (hash (funcall f +t-block-hash+)))
    (dolist (tag +t-retired+)
      (when (funcall f tag) (error 'tlv:tlv-error :detail (format nil "retired single-cosignature tag ~a" tag))))
    ;; Nobody signs an unknown record: an odd one is skipped, an even one refused (DEP-02).
    (loop for (tag) in a when (and (evenp tag) (> tag +t-cosignatures+))
          do (error 'tlv:tlv-error :detail (format nil "unknown even tag ~a" tag)))
    (when (and height (zerop (be->int (%expect height 4 "block_height"))))
      (error 'tlv:tlv-error :detail "explicit zero block_height"))
    (when (and hash (zero-bytes-p (%expect hash 32 "block_hash")))
      (error 'tlv:tlv-error :detail "explicit zero block_hash"))
    (make-signed-update
     :operator-id (%key (%expect (funcall f +t-operator-id+) 33 "operator_id"))
     :ledger-id (%expect (funcall f +t-ledger-id+) 32 "ledger_id")
     :seq (let ((seq (be->int (%expect (funcall f +t-seq+) 8 "sequence_number"))))
            (when (= seq #xffffffffffffffff) (error 'tlv:tlv-error :detail "sequence_number 2^64 - 1 is no sequence"))
            seq)
     :prev-hash (%expect (funcall f +t-prev-hash+) 32 "previous_hash")
     :message (or (funcall f +t-message+) (error 'tlv:tlv-error :detail "no message"))
     :block-height (if height (be->int height) 0)
     :block-hash (or hash (make-array 32 :element-type '(unsigned-byte 8)))
     :operator-sig (%expect (funcall f +t-operator-signature+) 64 "operator_signature")
     :cosignatures (and cosigs (decode-cosignatures cosigs)))))

(defun encode-update (u)
  "The canonical bytes, as the reference encoder writes them: block fields
   omitted when zero, cosignatures under tag 22 sorted by pubkey."
  (tlv:encode
   (append
    (list (cons +t-operator-id+ (update-operator-id u))
          (cons +t-ledger-id+ (update-ledger-id u))
          (cons +t-seq+ (int->be (update-seq u) 8))
          (cons +t-prev-hash+ (update-prev-hash u))
          (cons +t-message+ (update-message u)))
    (unless (zerop (update-block-height u))
      (list (cons +t-block-height+ (int->be (update-block-height u) 4))))
    (unless (or (null (update-block-hash u)) (zero-bytes-p (update-block-hash u)))
      (list (cons +t-block-hash+ (update-block-hash u))))
    (when (update-operator-sig u)
      (list (cons +t-operator-signature+ (update-operator-sig u))))
    (when (update-cosignatures u)
      (list (cons +t-cosignatures+ (encode-cosignatures (sorted-cosignatures u))))))))

;;; ---------------------------------------------------------------------------
;;; Signing data and the hash chain (v2; see the header)

(defun cosign-data (u)
  (let ((hash (update-block-hash u)))
    (cat (int->le (update-seq u) 8) (update-ledger-id u)
         (int->le (update-block-height u) 4)
         (if (and hash (= (length hash) 32)) hash (make-array 32 :element-type '(unsigned-byte 8)))
         (update-prev-hash u)
         (int->le (length (update-message u)) 4) (update-message u))))

(defun content-hash (u)
  (let ((cs (sorted-cosignatures u)))
    (apply #'tagged-hash +update-tag+ (cosign-data u) (int->le (length cs) 2)
           (loop for c in cs collect (cat (cosig-member-ledger-hash c) (cosig-signature c))))))

(defvar *chain-hashes* (make-hash-table :test #'eq :weakness :key :synchronized t)
  "Each update's chain hash, kept with a fingerprint of the bytes it was computed from.  The hashes are four
   SHA-256s and more of an update's bytes, and a reading of a long ledger asked for them again and again: of
   signet's ledger D, 794,553 updates, a verdict spent most of 5,600 s on them.  Kept in memory only, never
   written anywhere, and given back only for the same bytes: an update changed in place (a test's flipped bit, a
   signature added) is hashed again.")

(defun chain-hash (u)
  "What the NEXT update's prev_hash must equal."
  (let ((print (update-fingerprint u)) (kept (gethash u *chain-hashes*)))
    (if (and kept (= (car kept) print))
        (cdr kept)
        (let ((h (sha256 (cat (content-hash u) (update-operator-sig u)))))
          (setf (gethash u *chain-hashes*) (cons print h))
          h))))

(defun update-fingerprint (u)
  "FNV-1a (62 bits) of every field the chain hash is made of, each byte and each length: to notice that an update
   changed, not against anyone (it is never kept anywhere but beside the update in memory).  No encoding is made:
   that cost about as much as the hash it saves."
  (let ((h 14695981039346656037))
    (declare (type (unsigned-byte 64) h) (optimize speed))
    (labels ((mix (b) (declare (type (unsigned-byte 8) b))
               (setf h (logand #xffffffffffffffff (* (logxor h b) 1099511628211))))
             (int (n) (dotimes (i 8) (mix (ldb (byte 8 (* 8 i)) n))))
             (bytes (v) (if (typep v '(simple-array (unsigned-byte 8) (*)))
                            (progn (int (length v)) (loop for b across v do (mix b)))
                            (progn (int (if v 1 0)) (when v (loop for b across v do (mix (logand 255 b))))))))
      (bytes (update-operator-id u)) (bytes (update-ledger-id u)) (int (update-seq u)) (bytes (update-prev-hash u))
      (bytes (update-message u)) (int (update-block-height u)) (bytes (update-block-hash u)) (bytes (update-operator-sig u))
      (int (length (update-cosignatures u)))
      (dolist (c (update-cosignatures u))
        (bytes (cosig-pubkey c)) (bytes (cosig-signature c)) (bytes (cosig-member-ledger-hash c))))
    h))

(defun cosign-digest (u member-ledger-hash)
  (tagged-hash +cosign-tag+ (cosign-data u) member-ledger-hash))

(defun operator-digest (u)
  (let ((sigs (mapcar #'cosig-signature (sorted-cosignatures u))))
    (apply #'tagged-hash +operator-tag+ (cosign-data u) (int->le (length sigs) 2) sigs)))

(defun verify-operator-signature (u)
  (and (secp:schnorr-verify (x-only (update-operator-id u)) (operator-digest u) (update-operator-sig u)) t))

;;; A SHA-256 state to be copied, over public bytes only: it is on the heap, and never wiped.  natrium
;;; exports this from aedf110 on (MAKE-SHA256-STATE, SHA256-COPY-STATE): use those once the pin has it.
(defun %public-sha256 ()
  (natrium::sha256-init (natrium::%make-sha256-ctx (make-array 8 :element-type 'fixnum) (make-array 64 :element-type 'fixnum)
                                                   (make-array 64 :element-type '(unsigned-byte 8)))))

(defun %copy-sha256 (from to)
  (replace (natrium::sha256-ctx-h to) (natrium::sha256-ctx-h from))
  (replace (natrium::sha256-ctx-buf to) (natrium::sha256-ctx-buf from))
  (setf (natrium::sha256-ctx-buflen to) (natrium::sha256-ctx-buflen from)
        (natrium::sha256-ctx-total to) (natrium::sha256-ctx-total from)))

(defun cosignature-checker (u)
  "A function of a cosignature: whether it verifies over U.  U's header and message are hashed once,
   whatever the number asked about: they were hashed for each, and one event anyone can sign, a
   message of 1.5 MB beside 11,000 cosignatures, held a worker for minutes."
  (let ((prefix (%public-sha256)) (state (%public-sha256)) (th (sha256 (ascii->bytes +cosign-tag+))))
    (natrium:sha256-update prefix th) (natrium:sha256-update prefix th)
    (natrium:sha256-update prefix (coerce (cosign-data u) 'octets))
    (lambda (cosig)
      (%copy-sha256 prefix state)
      (natrium:sha256-update state (cosig-member-ledger-hash cosig))
      (and (secp:schnorr-verify (x-only (cosig-pubkey cosig))
                                (natrium:sha256-final-into state (make-array 32 :element-type '(unsigned-byte 8)))
                                (cosig-signature cosig))
           t))))

(defun verify-cosignature (u cosig) (funcall (cosignature-checker u) cosig))

(defun cosigned-by-p (u test)
  "Whether a cosignature of U that passes TEST verifies."
  (let ((these (remove-if-not test (update-cosignatures u))))
    (and these (some (cosignature-checker u) these))))

(defconstant +max-cosignatures+ 7
  "The most cosignatures an update can carry and count: a cosigner outside the quorum refuses it
   (DEP-05 §\"Only the quorum's\"), and a quorum has at most this many members (LG:+VALID-QUORUM-SIZES+).")

(defun verify-cosignatures (u &key (quorum nil quorum-p) (threshold 0))
  "Every cosignature must verify, come from a distinct pubkey, and (when QUORUM is given, be it
   empty) belong to it.  Returns (values ok-p reason).  Keys are compared before any signature."
  (let ((seen (make-hash-table :test 'equalp)) (cosigs (update-cosignatures u)))
    (dolist (c cosigs)
      (when (gethash (cosig-pubkey c) seen)
        (return-from verify-cosignatures (values nil "duplicate cosigner")))
      (setf (gethash (cosig-pubkey c) seen) t)
      (when (and quorum-p (not (member (cosig-pubkey c) quorum :test #'equalp)))
        (return-from verify-cosignatures (values nil "cosigner not in quorum"))))
    (cond ((not (or (null cosigs) (every (cosignature-checker u) cosigs))) (values nil "bad cosignature"))
          ((< (length cosigs) threshold) (values nil (format nil "~a of ~a cosignatures" (length cosigs) threshold)))
          (t (values t nil)))))

(defun authentic-p (u)
  "U is its operator's, whole: its signature verifies, and so does every cosignature U carries.
   Anyone can publish under a ledger's tag, so nothing is read from an update before this.  The
   cosignatures are part of it because the operator signs their signatures but not their
   member_ledger_hash: a copy altered there has another chain hash, and would stand beside the
   genuine update.  (content_hash is derived, never read off the wire.)"
  ;; The count first: no quorum need be known for it, and nothing is hashed or verified for an
  ;; update of their own that anyone can sign with tens of thousands.
  (and (<= (length (update-cosignatures u)) +max-cosignatures+)
       (verify-operator-signature u) (values (verify-cosignatures u))))

;;; ---------------------------------------------------------------------------
;;; Signing

(defun sign-cosignature (u privkey pubkey33 member-ledger-hash &key aux)
  (make-cosignature :pubkey pubkey33
                    :signature (secp:schnorr-sign privkey (cosign-digest u member-ledger-hash)
                                                  (or aux (make-array 32 :element-type '(unsigned-byte 8))))
                    :member-ledger-hash member-ledger-hash))

(defun sign-operator (u privkey &key aux)
  "Sets and returns the operator signature over the update's cosignatures as they stand."
  (setf (update-operator-sig u)
        (secp:schnorr-sign privkey (operator-digest u)
                           (or aux (make-array 32 :element-type '(unsigned-byte 8))))))

(defun header-violation (predecessor update enforce-p)
  "DEP-02 §Block height and hash: NIL when UPDATE's header conforms after PREDECESSOR (NIL at
   sequence 0), else the broken rule.  Heights never decrease along a chain (equal is fine), and
   every update names a block.  The hash is never judged against any chain: a reorganised-out
   block is not a fault.  A rule of anchor-ladder-v5 (DEP-18): ENFORCE-P is whether the ledger's
   active ruleset before UPDATE carries it; NIL is always conforming."
  (let ((h (update-block-hash update)))
    (cond ((not enforce-p) nil)
          ((or (null h) (/= (length h) 32) (zero-bytes-p h))
           (format nil "MissingBlockHash: seq ~a names no block" (update-seq update)))
          ((and predecessor (< (update-block-height update) (update-block-height predecessor)))
           (format nil "HeightDecreases: seq ~a at height ~a follows height ~a"
                   (update-seq update) (update-block-height update) (update-block-height predecessor))))))

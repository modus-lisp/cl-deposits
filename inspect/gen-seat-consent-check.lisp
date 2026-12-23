;;;; inspect/gen-seat-consent-check.lisp -- writes inspect/vectors/seat_consent_check.json: what a winner takes as a
;;;; consent and what a member asked to cosign a winner's first QuorumBegin refuses (node behaviour, DEP-06 §Phase 4
;;;; "Whom it seats"; lands with decision 62).  Shared with deposits-rust (deposits-core/tests/seat_consent_check.rs)
;;;; and the spec.  sbcl --load bin/load.lisp --load inspect/harness.lisp --load inspect/gen-seat-consent-check.lisp
(in-package #:cl-deposits.test)

(defun gcc-sec (n) (let ((b (make-array 32 :element-type '(unsigned-byte 8) :initial-element 0))) (setf (aref b 31) n) (gossamer:pooled-copy b)))
(defun gcc-pub (n) (up:compressed-pubkey (gcc-sec n)))
(defun gcc-aux () (make-array 32 :element-type '(unsigned-byte 8) :initial-element 7))
(defun gcc-flip (k) (let ((c (copy-seq k))) (setf (aref c 0) (logxor (aref c 0) 1)) c))
(defun gcc-obj (&rest kvs)
  "W:JSON-OBJECT, but the booleans are written false rather than left out."
  (let ((ht (apply #'w:json-object kvs)))
    (loop for (k v) on kvs by #'cddr
          when (member k '("consented" "consented_with_member_response" "refused") :test #'string=) do (setf (gethash k ht) (and v t)))
    ht))
(defun gcc-zero () (make-array 64 :element-type '(unsigned-byte 8) :initial-element 0))

(defparameter *gcc-ledger* (u:bytes->hex (u:sha256 (u:ascii->bytes "seat-consent-check ledger"))))
(defparameter *gcc-other-ledger* (u:bytes->hex (u:sha256 (u:ascii->bytes "another ledger"))))

(defun gcc-stage (signer member operator ledger &key (blob-member member) (blob-operator operator) (blob-ledger ledger)
                                                     zero-consent zero-blob-sig no-blob)
  "A QuorumAddMember's consent fields for MEMBER (33 bytes) by the secret SIGNER."
  (let* ((consent (if zero-consent (gcc-zero)
                      (secp256k1-fast.schnorr:schnorr-sign (gcc-sec signer) (u:sha256 (u:cat (u:ascii->bytes "COLLATERAL_CONSENT") operator (u:ascii->bytes ledger))) (gcc-aux))))
         (blob (and (not no-blob)
                    (tlv:encode (list (cons 1 (u:int->be 1 2)) (cons 2 blob-member) (cons 3 blob-operator) (cons 4 (u:ascii->bytes blob-ledger))
                                      (cons 5 (u:ascii->bytes "cltv-offset-v2")) (cons 6 (u:ascii->bytes *gcc-other-ledger*))
                                      (cons 7 (u:cat (u:octets 14) (u:ascii->bytes "cltv-offset-v2"))) (cons 13 (u:int->be 9000 4))))))
         (bsig (and blob (if zero-blob-sig (gcc-zero) (secp256k1-fast.schnorr:schnorr-sign (gcc-sec signer) (u:tagged-hash "deposits/quorum-member-response/v1" blob) (gcc-aux))))))
    (w:json-object "member" (u:bytes->hex member) "consent" (u:bytes->hex consent)
                   "member_response" (and blob (u:bytes->hex blob)) "member_signature" (and bsig (u:bytes->hex bsig)))))

(defun gcc-consented (stage operator ledger require)
  (nd::seat-consented-p operator ledger (u:hex->bytes (w:jget stage "member")) (u:hex->bytes (w:jget stage "consent"))
                        (let ((b (w:jget stage "member_response"))) (and b (u:hex->bytes b)))
                        (let ((b (w:jget stage "member_signature"))) (and b (u:hex->bytes b)))
                        :require-blob require))

(let* ((op (gcc-pub 1)) (f1 (gcc-pub 2)) (f2 (gcc-pub 3)) (f3 (gcc-pub 4)) (s (gcc-pub 5)) (s6 (gcc-pub 6)) (other-op (gcc-pub 9))
       (L *gcc-ledger*)
       (consents
         (list (list "the member's own consent and member-response, for this operator and ledger" (gcc-stage 5 s op L))
               (list "a zero consent (what an arm fork's stage carries)" (gcc-stage 5 s op L :zero-consent t))
               (list "a consent by another key" (gcc-stage 6 s op L))
               (list "a consent for another operator" (gcc-stage 5 s other-op L :blob-operator op))
               (list "a consent for another ledger" (gcc-stage 5 s op *gcc-other-ledger* :blob-ledger L))
               (list "no member-response" (gcc-stage 5 s op L :no-blob t))
               (list "a member-response whose signature is zero" (gcc-stage 5 s op L :zero-blob-sig t))
               (list "a member-response naming another member" (gcc-stage 5 s op L :blob-member s6))
               (list "a member-response naming another operator" (gcc-stage 5 s op L :blob-operator other-op))
               (list "a member-response naming another ledger" (gcc-stage 5 s op L :blob-ledger *gcc-other-ledger*))
               (list "the 03 twin of a key, consenting with that key's secret (x-only signatures cannot tell them apart: decision 60)"
                     (gcc-stage 5 (gcc-flip s) op L))))
       (consent-cases
         (loop for (name st) in consents
               collect (gcc-obj "name" name "operator" (u:bytes->hex op) "ledger_id" L "stage" st
                                      "consented" (gcc-consented st op L nil) "consented_with_member_response" (gcc-consented st op L t))))
       (former (list f1 f2 f3))
       (good (gcc-stage 5 s op L)) (bad (gcc-stage 5 s op L :zero-consent t))
       (refusals
         (list (list "the quorum at the fork point, reseated" former '())
               (list "two of it and a stranger whose consent verifies" (list f1 f2 s) (list good))
               (list "two of it and a stranger with a zero consent" (list f1 f2 s) (list bad))
               (list "two of it and a stranger never staged" (list f1 f2 s) '())
               (list "the 03 twin of a former member, never staged: x-only, it is that member" (list f1 f2 (gcc-flip f3)) '())
               (list "a stranger whose stage lacks a member-response" (list f1 f2 s) (list (gcc-stage 5 s op L :no-blob t)))
               (list "the custodian's own 03 twin, with its own consent, where the custodian sat in the quorum at the fork point"
                     (list f1 f2 (gcc-flip op)) (list (gcc-stage 1 (gcc-flip op) op L)))))
       (former (list f1 f2 f3 op))
       (refusal-cases
         (loop for (name seated stages) in refusals
               collect (let ((why (nd::acquisition-seat-refusal op former seated
                                                                (lambda (m) (let ((st (find (u:bytes->hex m) stages :key (lambda (x) (w:jget x "member")) :test #'string=)))
                                                                              (and st (gcc-consented st op L t)))))))
                         (gcc-obj "name" name "operator" (u:bytes->hex op) "ledger_id" L
                                        "quorum_at_fork" (coerce (mapcar #'u:bytes->hex former) 'vector)
                                        "seated" (coerce (mapcar #'u:bytes->hex seated) 'vector)
                                        "stages" (coerce stages 'vector)
                                        "refused" (and why t)
                                        "refused_seat" (and why (u:bytes->hex (find-if-not (lambda (m) (and (not (equalp (up:x-only m) (up:x-only op))) (or (member (up:x-only m) (mapcar #'up:x-only former) :test #'equalp)
                                                                                                             (let ((st (find (u:bytes->hex m) stages :key (lambda (x) (w:jget x "member")) :test #'string=)))
                                                                                                               (and st (gcc-consented st op L t))))))
                                                                                       seated))))))))
  (with-open-file (o (merge-pathnames "inspect/vectors/seat_consent_check.json" (uiop:getcwd)) :direction :output :if-exists :supersede)
    (write-string (w:json (w:json-object
      "_doc" "DEP-06 §Phase 4, Whom it seats (node behaviour, SHOULD; any rule of validity awaits decision 62). Shared cl-deposits / deposits-rust / spec vector, written by cl inspect/gen-seat-consent-check.lisp. `consents`: whether a QuorumAddMember's stage carries its member's own consent: `consent` is BIP-340 under the member's x-only key of SHA256(\"COLLATERAL_CONSENT\" || operator 33 bytes || ledger id as ASCII hex); `consented` reads the member-response only when there is one, `consented_with_member_response` requires it; it names the member (2), operator (3) and ledger (4) and verifies under the member's key over the tagged hash deposits/quorum-member-response/v1. A winner seats only the quorum at the fork point and `consented` stages. `refusals`: a member asked to cosign a winner's first QuorumBegin over `seated` refuses a seat whose x-only key is the operator's (the custodian never seats itself), and unless each is of `quorum_at_fork` (by x-only key) or its stage is `consented_with_member_response`; `refused_seat` is the first that is neither."
      "consents" (coerce consent-cases 'vector) "refusals" (coerce refusal-cases 'vector)))
     o))
  (format t "~&wrote ~a consent cases, ~a refusal cases~%" (length consent-cases) (length refusal-cases)))

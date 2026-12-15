;;;; inspect/gen-equivocation-detect.lisp — writes inspect/vectors/equivocation_detect.json, shared
;;;; with deposits-rust (deposits-node inbound.rs, equivocation_detect_vector) and the spec
;;;; (vectors/equivocation_detect.json).  Run after harness.lisp:
;;;;   sbcl --load inspect/harness.lisp --load inspect/gen-equivocation-detect.lisp
;;;; Each case is an update a member holds at a sequence (`ours`) and one that arrives for the same
;;;; sequence (`incoming`), both as DEP-02 TLV; `equivocation` is whether the pair is the operator
;;;; double-signing that slot, which is what a member may enter a dispute on: same ledger, sequence
;;;; and operator, different content, and BOTH operator signatures verify (DEP-06 §Proof types, 5).
;;;; Binding to the ledger's chain is a separate test with its own cases.  Regtest 1213-200635
;;;; (invalid-branch): a stranger published a branch under the operator's key with a random
;;;; signature; deposits-rust took its first update for an equivocation, disputed the honest ledger,
;;;; armed, and refused to cosign it from then on ("deposed: we disputed this ledger").

(in-package #:cl-deposits.test)

(defun ed-update (key seq message &key (prev #xcc) (ledger #xaa))
  (let ((fill (lambda (b) (make-array 32 :element-type '(unsigned-byte 8) :initial-element b)))
        (aux (make-array 32 :element-type '(unsigned-byte 8) :initial-element 0)))
    (let ((u (up:make-signed-update :operator-id (up:compressed-pubkey (tk key)) :ledger-id (funcall fill ledger)
                                    :seq seq :block-height 90925 :block-hash (funcall fill #xbb)
                                    :prev-hash (funcall fill prev) :message (hx message))))
      (up:sign-operator u (tk key) :aux aux)
      u)))

(defun ed-cases ()
  (let* ((op #x11) (other #x22)
         (ours (ed-update op 12 "00012a"))
         (sibling (ed-update op 12 "00012b"))
         (flipped (let ((c (up:decode-update (up:encode-update sibling))))
                    (setf (aref (up:update-operator-sig c) 0) (logxor 1 (aref (up:update-operator-sig c) 0)))
                    c))
         (random-sig (let ((c (up:decode-update (up:encode-update sibling))))
                       (setf (up:update-operator-sig c) (concatenate '(vector (unsigned-byte 8)) (u:sha256 (hx "06c5cf8a")) (u:sha256 (hx "dead0001"))))
                       c))
         (by-other (ed-update other 12 "00012b"))
         (named-op-signed-other (let ((c (ed-update other 12 "00012b")))
                                  (setf (up:update-operator-id c) (up:update-operator-id ours))
                                  c))
         (next-seq (ed-update op 13 "00012b"))
         (other-ledger (ed-update op 12 "00012b" :ledger #xab)))
    (list (list "a validly signed sibling: the operator double-signed" ours sibling t)
          (list "the sibling with one signature bit flipped" ours flipped nil)
          (list "the sibling with a random signature (regtest 1213-200635)" ours random-sig nil)
          (list "the same update re-sent" ours (up:decode-update (up:encode-update ours)) nil)
          (list "a sibling by another key" ours by-other nil)
          (list "a sibling naming the operator, signed by another key" ours named-op-signed-other nil)
          (list "the next sequence" ours next-seq nil)
          (list "the operator's update labelled with another ledger" ours other-ledger nil))))

(defun ed-write ()
  (with-open-file (out (vector-path "equivocation_detect.json") :direction :output :if-exists :supersede)
    (format out "{~%  \"description\": \"DEP-06 Equivocation (proof type 8): whether two updates at one (ledger, sequence) are the operator double-signing it. True only when the ledger, sequence and operator agree, the content differs, and BOTH operator signatures verify; an update whose signature fails is no one's. Chain binding is tested separately. cl-deposits inspect/gen-equivocation-detect.lisp.\",~%  \"cases\": [")
    (loop for (name a b expect) in (ed-cases) for first = t then nil
          do (format out "~:[,~;~]~%    {\"name\": \"~a\", \"ours\": \"~a\", \"incoming\": \"~a\", \"equivocation\": ~:[false~;true~]}"
                     first name (u:bytes->hex (up:encode-update a)) (u:bytes->hex (up:encode-update b)) expect))
    (format out "~%  ]~%}~%")))

(ed-write)
(format t "wrote ~a~%" (vector-path "equivocation_detect.json"))

;;;; inspect/stranger-events-test.lisp — what anyone can publish under a ledger's tag stops nobody
;;;; reading that ledger.  With inspect/acquire-world.lisp.
(in-package #:cl-deposits.test)

(defparameter *stranger* (tk 818181818181))

(defun stranger-says (w id content &key (seq 1) type)
  "A stranger's update event of CONTENT under ID's tag, dated after everything else."
  (bus:bus-publish (w-bus w)
                   (cl-nostr.event:sign-event
                    (cl-nostr.event:make-event :kind w:+kind-update+ :content content :created-at 4102444800
                                               :tags (append (list (list "d" (subseq id 0 16)) (list "n" (princ-to-string seq)))
                                                             (and type (list (list "t" (princ-to-string (op:discriminant type)))))))
                    (w:nostr-keypair *stranger*))))

(defun stranger-update (ledger-id message &key (seq 900))
  (let ((u (up:make-signed-update :operator-id (up:compressed-pubkey *stranger*) :ledger-id ledger-id :seq seq
                                  :prev-hash (u:sha256 (hx "7e")) :block-height 1000 :block-hash (w-block 1000) :message message)))
    (up:sign-operator u *stranger*)
    (w::base64-encode (up:encode-update u))))

(defun nested-batches (depth)
  "DEPTH batches one inside the other, about a LedgerClose."
  (let ((op (op:encode-operation '(:type :ledger-close))))
    (dotimes (i depth op)
      (setf op (tlv:encode (list (cons 0 (u:int->be 90 1))
                                 (cons 298 (concatenate '(vector (unsigned-byte 8)) #(0 1) (u:int->be (length op) 4) op))))))))

(defun refused-p (bytes)
  "BYTES are refused by an ERROR: what a handler of a stranger's event catches."
  (handler-case (progn (op:decode-operation bytes) nil)
    (error () t)
    (serious-condition (c) (format t "    ~a~%" (type-of c)) nil)))

(with-gate ("a stranger's events under a ledger's tag stop nobody reading it")
  (multiple-value-bind (w a ms) (offer-world "strangers")
    (let* ((id (w-id w)) (m (first ms)) (all (length (nd::ledger-updates-from-relays m id)))
           (j (w-node w (gen-priv w 77)))
           (qb (nd::record-latest (nd:find-record m id) :quorum-begin))
           (others (op:encode-operation (let ((o (copy-list (op:update-op qb))))
                                          (setf (getf o :quorum-members) (list (up:compressed-pubkey (tk 81)))) o))))
      (check "a member is named by its quorum" (nd::quorum-names-us-p m id))
      (flet ((unharmed (what)
               (check-equal what (length (nd::ledger-updates-from-relays m id)) all)
               (check (format nil "~a: our quorum still names us" what) (nd::quorum-names-us-p m id))))
        (loop for (what content) in (list (list "one that is empty" "")
                                          (list "one that is not base64" "!!!")
                                          (list "one that does not decode" "00")
                                          (list "one of huge declared length" (w::base64-encode (hx "00ff7fffffffffffffff00")))
                                          (list "one of huge declared length, cut to size" (w::base64-encode (hx "00fe7fffffff0203"))))
              do (stranger-says w id content) (stranger-says w id content :type :quorum-begin) (unharmed what))
        (stranger-says w id (stranger-update (u:sha256 (hx "0f")) others) :type :quorum-begin)
        (unharmed "one tagged with this ledger and made for another")
        (let ((deep (stranger-update (u:hex->bytes id) (nested-batches 3000))))
          (check "thousands of nested batches fit one event" (< (length deep) 65000))
          (stranger-says w id deep) (stranger-says w id deep :type :quorum-begin))
        (incf all)                      ; signed, and its message is nobody's business here
        (unharmed "one of thousands of nested batches")
        (stranger-says w id (stranger-update (u:hex->bytes id) others) :seq 900 :type :quorum-begin)
        (incf all)
        (unharmed "a QuorumBegin of its own that names others"))
      ;; what the events are for: following, and going on following
      (nd:credit-onchain a (w-la w) (w-dep w) 1000 :txid (u:sha256 (hx "c7")))
      (check-equal "a newcomer follows it to its tip" (lg:ledger-sequence (nd:record-ledger (nd:follow-ledger j id)))
                   (lg:ledger-sequence (nd:record-ledger (nd:find-record a id)))))))

(with-gate ("a membership the relays could not tell is asked again")
  (multiple-value-bind (w a ms) (offer-world "unread")
    (declare (ignore a))
    (let ((m (first ms)) (id "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff") (was #'nd::quorum-names-us-p))
      (unwind-protect
           (progn (setf (fdefinition 'nd::quorum-names-us-p) (lambda (&rest r) (declare (ignore r)) (error "the relay is down")))
                  (nd::refollow-if-member m id))
        (setf (fdefinition 'nd::quorum-names-us-p) was))
      (check "not remembered as not ours" (zerop (hash-table-count (nd::node-not-ours m)))))))

(with-gate ("a batch inside a batch is refused at any depth, as an error")
  (check "one batch decodes" (op:decode-operation (nested-batches 1)))
  (dolist (depth '(2 3 3000 12000))
    (check (format nil "~a deep" depth) (refused-p (nested-batches depth)))))

(with-gate ("a copy padded with a stranger's cosignatures displaces nothing")
  ;; The operator signs how many cosignatures there are and each one, so the copy is nobody's.
  (multiple-value-bind (w a ms) (offer-world "padded")
    (let* ((id (w-id w)) (m (first ms)) (j (w-node w (gen-priv w 78))) (rec (nd:find-record a id)))
      (flet ((padded (u)
               (let ((p (up:decode-update (up:encode-update u))))
                 (setf (up:update-cosignatures p)
                       (append (loop for i below 8 for k = (tk (+ 606060 i)) for h = (u:sha256 (u:int->be i 1))
                                     collect (up:make-cosignature :pubkey (up:compressed-pubkey k) :member-ledger-hash h
                                                                  :signature (secp256k1-fast.schnorr:schnorr-sign k (up:cosign-digest u h))))
                               (up:update-cosignatures p)))
                 p)))
        (let ((p (padded (nd::record-latest rec :quorum-begin))))
          (check "its cosignatures verify" (up:verify-cosignatures p))
          (check "its operator signed no such update" (not (up:verify-operator-signature p))))
        ;; before each genuine one, live (M) and in the relays' history (J, who comes after)
        (let ((real (nd::node-bus a)) (n 0))
          (nd:credit-onchain a (w-la w) (w-dep w) 1000 :txid (u:sha256 (hx "d1")))
          (dolist (u (nd::ledger-updates-from-relays a id))
            (incf n)
            (bus:bus-publish real (w:update-event (w:nostr-keypair *stranger*) (padded u) :created-at 1)))
          (check "a copy of every update is on the relay" (plusp n))
          (check-equal "and none is read" (length (nd::ledger-updates-from-relays j id)) n))
        (let ((tip (lg:ledger-sequence (nd:record-ledger rec))))
          (check-equal "the member follows" (lg:ledger-sequence (nd:record-ledger (nd:find-record m id))) tip)
          (check-equal "a newcomer follows" (lg:ledger-sequence (nd:record-ledger (nd:follow-ledger j id))) tip)
          (check "nobody is accused" (null (nd::forks-of m id))))))))
(report)

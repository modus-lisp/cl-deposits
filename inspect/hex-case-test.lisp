;;; Hex in another case (review 2026-12-23): an id, a key or a hash that arrives from outside as hex text is one
;;; thing however it is spelled.  A door that checked the text by its bytes and then kept or keyed by the text
;;; made two of it: a second replica of one ledger (consent_request's operator_ledger_id), places among the
;;; waiting proofs per spelling, challenge answers filed where no judge looks.  The rule at every such door
;;; (ND::CANONICAL-HEX-P): lower-case hex of the field's length, or the request is refused / the event dropped.
;;; Nothing under proof_hash is touched here (decision 67).
(in-package #:cl-deposits.test)

(defun hc-said (thunk)
  "What a node answered while THUNK ran: (ok result-or-error) of the last RESPOND, or NIL."
  (let ((said nil))
    (sb-int:encapsulate 'nd::respond 'hc (lambda (f n e ok &rest r) (declare (ignore f n e)) (setf said (list ok (if ok (getf r :result) (getf r :error))))))
    (unwind-protect (funcall thunk) (sb-int:unencapsulate 'nd::respond 'hc))
    said))

(defun hc-world (name)
  "Operator A's ledger with members B C D seated and one deposit: (values a b rec id deposit bus)."
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (a (nd:make-node :priv (tk 11111111111111111881) :bus bus :height-fn hf))
         (ms (loop for i from 2 to 4 collect (nd:make-node :priv (tk (+ 11111111111111111881 (* i 1111))) :bus bus :height-fn hf)))
         (rec (nd:open-ledger a :reserves-id (format nil "genesis:hex-~a" name) :reserves 15600000 :collateral 15600000))
         (id (nd:record-id-hex rec)))
    (dolist (m ms) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (nd:add-member a rec (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (nd:begin-quorum a rec :funding-txid (u:sha256 (hx "c1")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 15600000)
    (let* ((w (nd:make-wallet :priv (tk 66666666666666666886) :bus bus)) (d (nd:wallet-open-deposit w id)))
      (values a (first ms) rec id d bus))))

(defun hc-consent (a b rec spelled)
  "A asks B to sit in REC, naming it SPELLED: what B answers."
  (let ((p (w:json-object "operator_ledger_id" spelled "operator_pubkey" (nd:node-pubkey-hex a)
                          "ledger_history" (map 'vector (lambda (u) (nd::base64-encode (up:encode-update u))) (nd::oldest-updates rec 60)))))
    (hc-said (lambda () (nd::handle-request b (w:request-event (nd::node-keypair a) (nd:record-id-hex (nd::own-ledger b)) "consent_request" p))))))

(defun hc-cosign (a b rec spelled draft)
  "A asks B to cosign DRAFT of REC, naming the ledger SPELLED in the l tag: what B answers."
  (declare (ignore rec))
  (let ((p (w:json-object "sequence_number" (up:update-seq draft) "cosign_data_hex" (u:bytes->hex (up::cosign-data draft))
                          "content_hash_hex" (u:bytes->hex (up:content-hash draft)) "message_type" 32769)))
    (hc-said (lambda () (nd::handle-request b (w:request-event (nd::node-keypair a) spelled "cosign_update" p))))))

(defun hc-draft (a rec deposit salt amount)
  "A's unsigned draft of an OnchainCredit at the sequence after REC's tip (REC: its own record, or a replica)."
  (let* ((l (nd:record-ledger rec)) (h (nd::known-height a)))
    (nd::new-update a rec (lg:fill-balance-commitments l (list :type :onchain-credit :txid (u:sha256 salt) :vout 0 :deposit-id deposit
                                                                 :amount amount :funding-address "")
                                                       h (1+ (lg:ledger-sequence l))))))

(defun hc-replicas (n id)
  "The spellings under which N holds a replica of the ledger ID."
  (sort (loop for k being the hash-keys of (nd::node-ledgers n) when (string-equal k id) collect k) #'string<))

(defun hc-mixed (id) (concatenate 'string (string-upcase (subseq id 0 32)) (subseq id 32)))

(with-gate ("a ledger named in upper case is not a second ledger: consent_request and cosign_update")
  (multiple-value-bind (a b rec id d) (hc-world "consent")
    (check "the id has a letter to spell otherwise" (string/= id (string-upcase id)))
    (check-equal "the member holds one replica" (hc-replicas b id) (list id))
    (let ((seq (lg:ledger-sequence (nd:record-ledger rec))))
      (dolist (spelled (list (string-upcase id) (hc-mixed id)))
        (let ((said (hc-consent a b rec spelled)))
          (check (format nil "consent_request naming it ~a: refused" (if (string= spelled (string-upcase id)) "in upper case" "in mixed case"))
                 (and said (not (first said))) (format nil "~s" (and said (list (first said) (if (first said) :granted (second said))))))))
      (check-equal "and the member still holds one replica" (hc-replicas b id) (list id))
      ;; the operator's next update is cosigned and settles; a second replica, left at the sequence before, would
      ;; cosign another update at the sequence the ledger has passed
      (nd:credit-onchain a rec d 100000 :txid (u:sha256 (hx "c3")))
      (check-equal "the ledger moved on" (lg:ledger-sequence (nd:record-ledger rec)) (1+ seq))
      (check-equal "and the member's replica with it" (lg:ledger-sequence (nd:record-ledger (nd:find-record b id))) (1+ seq))
      (let* ((stale (nd:find-record b (string-upcase id)))
             (rival (and stale (hc-draft a stale d (hx "c4") 77000)))
             (said (and rival (hc-cosign a b rec (string-upcase id) rival))))
        (check "no replica under the other spelling is there to cosign on" (null stale))
        (check "so no second update at the settled sequence is cosigned" (not (and said (first said)))
               (format nil "cosigned seq ~a again: ~s" (and rival (up:update-seq rival)) said)))
      ;; and a request whose l tag is spelled otherwise is nobody's
      (let* ((next (hc-draft a rec d (hx "c5") 5000))
             (plain (hc-cosign a b rec id next)) (upper (hc-cosign a b rec (string-upcase id) next)))
        (check "control: the member cosigns the next draft, asked by the ledger's id" (and plain (first plain)) (format nil "~s" plain))
        (check "asked under the id in upper case, it answers nothing" (null upper) (format nil "~s" upper))))))

(with-gate ("a ledger named in upper case has no table of its own: waiting proofs, challenge answers, arm manifests")
  (multiple-value-bind (a b rec id d) (hc-world "tables")
    (declare (ignore d))
    (let* ((upper (string-upcase id)) (stranger (w:nostr-keypair (tk 918273645546372819)))
           (proof (lambda (spelled salt)
                    (list :type :equivocation :accused (nd:node-pubkey-hex a) :ledger-id spelled
                          :evidence (list :sequence 3 :update-a-hex (u:bytes->hex (u:sha256 (hx salt))) :update-b-hex (u:bytes->hex (u:sha256 (hx "ff"))))))))
      ;; with room for one fault waiting on a ledger, another fault under the ledger's id in upper case found a
      ;; table of its own, and so on for every spelling
      (let ((nd::*parked-proofs-per-ledger* 1))
        (remhash id (nd::node-parked-proofs b))
        (check-equal "a proof waits" (nd::park-proof b (funcall proof id "a1") '()) :parked)
        (check-equal "another fault finds the ledger's places taken" (nd::park-proof b (funcall proof id "a2") '()) :full)
        (check-equal "and so does one that names the ledger in upper case" (nd::park-proof b (funcall proof upper "a3") '()) :full)
        (check-equal "and in mixed case" (nd::park-proof b (funcall proof (hc-mixed id) "a4") '()) :full)
        (check-equal "proofs wait under the ledger's one name"
                     (loop for k being the hash-keys of (nd::node-parked-proofs b) when (string-equal k id) collect k) (list id))
        (loop for k in (loop for k being the hash-keys of (nd::node-parked-proofs b) collect k)
              when (string-equal k id) do (remhash k (nd::node-parked-proofs b))))
      ;; a challenge answer: the ledger's own updates, valid, filed under whatever the event called the ledger
      (let* ((b64 (mapcar (lambda (u) (nd::base64-encode (up:encode-update u))) (nd::oldest-updates rec 3)))
             (tx (u:bytes->hex (u:sha256 (hx "d1"))))
             (arms (list (list (nd:node-pubkey b) 1)))
             (answer (lambda (spelled txid) (nd::handle-challenge-answer b (w:challenge-answer-event stranger spelled txid tx b64 :arms arms))))
             (filed (lambda (table) (sort (loop for k being the hash-keys of table when (string-equal k id) collect k) #'string<))))
        (funcall answer upper tx)
        (funcall answer (hc-mixed id) tx)
        (check-equal "an answer naming the ledger in upper or mixed case is filed nowhere" (funcall filed (nd::node-spend-answers b)) '())
        (check-equal "nor its arm manifest" (funcall filed (nd::node-arm-manifests b)) '())
        (funcall answer id (string-upcase tx))
        (check-equal "an answer naming the spend in upper case: its updates are kept under the ledger" (funcall filed (nd::node-spend-answers b)) (list id))
        (check-equal "and its manifest, which no judge of that spend would find, is not" (funcall filed (nd::node-arm-manifests b)) '())
        (funcall answer id tx)
        (check-equal "the answer as a node writes it is kept: updates" (length (gethash id (nd::node-spend-answers b))) 3)
        (check-equal "and manifest" (length (gethash id (nd::node-arm-manifests b))) 1)))))


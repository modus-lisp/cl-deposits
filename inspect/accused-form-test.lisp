;;; One fault, whatever form its proof names keys in (DEP-02 "Keys are compared by x"; review 2026-12-23).
;;;
;;; A proof's `accused` identifies a party by x.  A proof that names the accused in the other parity form, or
;;; carries its updates as parity copies, verifies as the proof as made does, and proves the same fault: it has
;;; another proof hash and the same SAME-FAULT-KEY (src/fraud.lisp), by which whatever counts, stores or
;;; deduplicates proofs goes.  The node side: a member acts once on a fault however its proofs are written
;;; (inspect/repeat-proof-test.lisp), and contagion finds the accused's ledgers under either form (below).
;;;
;;; Vector inspect/vectors/accused_form.json, shared with deposits-rust.  CL_DEPOSITS_WRITE_ACCUSED_FORM_VECTORS=1
;;; rewrites it: an equivocation on a ledger of test keys, and the two cases of custodian_dereliction.json.
(in-package #:cl-deposits.test)

(defun af-other-hex (hex) (format nil "~a~a" (if (string= (subseq hex 0 2) "02") "03" "02") (subseq hex 2)))
(defun af-other-form (proof) (let ((q (copy-tree proof))) (setf (getf q :accused) (af-other-hex (getf proof :accused))) q))
(defun af-copy-hex (hex)
  "The hex of an update as the hex of its operator-flipped copy (it must verify)."
  (let ((c (up:decode-update (hx hex))))
    (setf (aref (up:update-operator-id c) 0) (logxor 1 (aref (up:update-operator-id c) 0)))
    (let ((c (up:decode-update (up:encode-update c)))) (assert (up:authentic-p c)) (u:bytes->hex (up:encode-update c)))))
(defun af-copies (proof keys)
  (let ((q (copy-tree proof)))
    (dolist (k keys q) (setf (getf (getf q :evidence) k) (af-copy-hex (getf (getf q :evidence) k))))))

(defun af-key (label want-odd)
  (loop for i from 0
        for p = (gossamer:pooled-copy (u:sha256 (u:ascii->bytes (format nil "accused-form ~a ~a" label i))))
        when (eq (= 3 (aref (up:compressed-pubkey p) 0)) (and want-odd t)) return p))

(defun af-equivocation (odd)
  "(values history proof): a ledger its operator (an odd key when ODD) opened, and two updates it signed at sequence 1."
  (let* ((o (af-key (if odd "odd operator" "operator") odd)) (ok (up:compressed-pubkey o))
         (res (if odd "genesis:af-odd" "genesis:af")) (id (op:compute-ledger-id ok res 1)))
    (flet ((mk (seq prev op)
             (let ((u (up:make-signed-update :operator-id ok :ledger-id id :seq seq :prev-hash prev :block-height (+ 100 seq) :block-hash (u:sha256 (hx "b10c"))
                                             :message (op:encode-operation op))))
               (up:sign-operator u o) (up:decode-update (up:encode-update u)))))
      (let* ((open (mk 0 (make-array 32 :element-type '(unsigned-byte 8) :initial-element 0)
                       (list :type :ledger-open :operator-id ok :reserves-id res :genesis-block 1 :reserves-amount 1000000 :collateral-amount 1000000)))
             (a (mk 1 (up:chain-hash open) (list :type :deposit-open :descriptor "pk(a)" :deposit-id (op:deposit-id "pk(a)"))))
             (b (mk 1 (up:chain-hash open) (list :type :deposit-open :descriptor "pk(b)" :deposit-id (op:deposit-id "pk(b)")))))
        (values (list open a) (fr:make-equivocation-proof ok id a b))))))

(defun af-forms (proof carried)
  "((form-name proof) ...): as made, the accused in its other form, the carried updates (CARRIED, evidence keys) as copies, both."
  (list (list "as made" proof) (list "the accused in its other form" (af-other-form proof))
        (list "the carried updates as parity copies" (af-copies proof carried))
        (list "both" (af-copies (af-other-form proof) carried))))

(defun af-verdict (kind proof history member-ledger defrauded)
  (if (ignore-errors
       (ecase kind
         (:equivocation (fr:verify-proof proof :history history))
         (:dereliction (fr:verify-dispute-dereliction proof member-ledger (constantly nil) :defrauded-updates defrauded))))
      "ok" "reject"))

(defun af-cases ()
  "((name kind history member-ledger defrauded forms) ...)"
  (let ((out '()) (hexes (lambda (us) (mapcar (lambda (u) (u:bytes->hex (up:encode-update u))) us))))
    (dolist (odd '(nil t))
      (multiple-value-bind (history proof) (af-equivocation odd)
        (push (list (format nil "an equivocation by an operator whose key is ~:[even~;odd~]" odd) :equivocation (funcall hexes history) '() '()
                    (af-forms proof '(:update-a-hex :update-b-hex)))
              out)))
    (let ((v (json-simple:parse (uiop:read-file-string (vector-path "custodian_dereliction.json")))))
      (loop for c across (gethash "cases" v)
            do (push (list (format nil "custodian dereliction: ~a" (gethash "name" c)) :dereliction '()
                           (coerce (gethash "member_ledger" c) 'list) (coerce (gethash "defrauded_updates" c) 'list)
                           (af-forms (fr:json->proof (gethash "proof" c)) '(:disclosure-update :quorum-begin-update :visibility-update)))
                     out)))
    (nreverse out)))

(when (uiop:getenv "CL_DEPOSITS_WRITE_ACCUSED_FORM_VECTORS")
  (with-open-file (o (vector-path "accused_form.json") :direction :output :if-exists :supersede)
    (write-string
     (w:json
      (w:json-object
       "description" "One fault, whatever form its proof names keys in (DEP-02 \"Keys are compared by x\"; shared cl-deposits / deposits-rust; generated by cl-deposits, inspect/accused-form-test.lisp). Each case: the updates a verifier is handed (history; or member_ledger and defrauded_updates), and the same proof in four forms: as made, with accused in its other parity form, with the updates it carries as operator-flipped parity copies, and both. verify is the same for all four; proof_hash differs for each; same_fault is the same for all four and differs between cases. same_fault = proof_hash of the proof with accused written as 02||x and every update its evidence carries (also inside a proof it carries) re-encoded, as lower-case hex, with its operator key as 02||x and every cosigner key as 02||x if that leaves the cosignatures' sorted order as it is (all of them, or else none). Evidence that is no update's hex is left as it is, a proof carried as text (uncredited_proof) included."
       "cases" (coerce (loop for (name kind history member defrauded forms) in (af-cases)
                             collect (w:json-object
                                      "name" name "kind" (string-downcase (symbol-name kind))
                                      "history" (coerce history 'vector) "member_ledger" (coerce member 'vector) "defrauded_updates" (coerce defrauded 'vector)
                                      "forms" (coerce (loop for (form proof) in forms
                                                            collect (w:json-object
                                                                     "form" form "proof" (fr:proof->json proof)
                                                                     "proof_hash" (u:bytes->hex (fr:proof-hash proof))
                                                                     "same_fault" (u:bytes->hex (fr:same-fault-key proof))
                                                                     "verify" (af-verdict kind proof (mapcar (lambda (h) (up:decode-update (hx h))) history)
                                                                                          (mapcar (lambda (h) (up:decode-update (hx h))) member)
                                                                                          (mapcar (lambda (h) (up:decode-update (hx h))) defrauded))))
                                                      'vector)))
                       'vector)))
     o)
    (terpri o)))

(with-gate ("accused_form.json: one fault under every form its proof names keys in")
  (let* ((v (json-simple:parse (uiop:read-file-string (vector-path "accused_form.json")))) (cases (coerce (gethash "cases" v) 'list))
         (faults '()))
    (check-equal "four cases" (length cases) 4)
    (dolist (c cases)
      (let* ((name (gethash "name" c)) (kind (intern (string-upcase (gethash "kind" c)) :keyword))
             (us (lambda (k) (map 'list (lambda (h) (up:decode-update (hx h))) (gethash k c))))
             (forms (coerce (gethash "forms" c) 'list))
             (proofs (mapcar (lambda (f) (fr:json->proof (gethash "proof" f))) forms)))
        (check-equal (format nil "~a: four forms" name) (length forms) 4)
        (loop for f in forms for p in proofs
              do (check-equal (format nil "~a, ~a: its proof hash" name (gethash "form" f)) (u:bytes->hex (fr:proof-hash p)) (gethash "proof_hash" f))
                 (check-equal (format nil "~a, ~a: its fault" name (gethash "form" f)) (u:bytes->hex (fr:same-fault-key p)) (gethash "same_fault" f))
                 (check-equal (format nil "~a, ~a: verifies as stated" name (gethash "form" f))
                              (af-verdict kind p (funcall us "history") (funcall us "member_ledger") (funcall us "defrauded_updates")) (gethash "verify" f)))
        (check-equal (format nil "~a: four proof hashes" name) (length (remove-duplicates (mapcar (lambda (f) (gethash "proof_hash" f)) forms) :test #'string=)) 4)
        (check-equal (format nil "~a: one fault" name) (length (remove-duplicates (mapcar (lambda (f) (gethash "same_fault" f)) forms) :test #'string=)) 1)
        (check-equal (format nil "~a: one verdict" name) (length (remove-duplicates (mapcar (lambda (f) (gethash "verify" f)) forms) :test #'string=)) 1)
        (push (gethash "same_fault" (first forms)) faults)))
    ;; the two dereliction cases are one proof, judged against two sets of the defrauded ledger's updates
    (check-equal "three faults" (length (remove-duplicates faults :test #'string=)) 3)
    (check "both verdicts occur" (and (find "ok" cases :key (lambda (c) (gethash "verify" (elt (gethash "forms" c) 0))) :test #'string=)
                                      (find "reject" cases :key (lambda (c) (gethash "verify" (elt (gethash "forms" c) 0))) :test #'string=)))
    ;; the even-keyed update is what the relay funnel's restore makes of an update nobody names
    (let ((u (up:decode-update (hx (elt (gethash "history" (first cases)) 1)))))
      (check "EVEN-KEYED-UPDATE is RESTORED-UPDATE with no form named"
             (equalp (up:encode-update (fr:even-keyed-update u)) (up:encode-update (nd::restored-update u (make-hash-table :test #'equalp))))))))

;;; Contagion under the other form (DEP-19 §5-6).  L1: A operates; B, C, D cosign.  L2: B operates; C, D, E cosign.
;;; B and C cosign A's forged lock blind; D proves B's cosignature against L2.  E, deaf while that happens, is then
;;; handed that proof with B named in its OTHER form, and only that: it must dispute L2 as on the proof as made
;;; (HANDLE-COSIGNER-FRAUD looked for the ledgers "whose operator is the accused" by 33 bytes, and found none);
;;; and both forms, in turn and again, draw one DisputeEnter.
(with-gate ("contagion: a cosigner named in the other form of its key is disputed on the ledger it operates, once")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (a (nd:make-node :priv (tk 11111111111111111191) :bus bus :height-fn hf))
         (b (nd:make-node :priv (tk 22222222222222222292) :bus bus :height-fn hf))
         (c (nd:make-node :priv (tk 33333333333333333393) :bus bus :height-fn hf))
         (d (nd:make-node :priv (tk 44444444444444444494) :bus bus :height-fn hf))
         (e (nd:make-node :priv (tk 55555555555555555595) :bus bus :height-fn hf))
         (l1 (nd:open-ledger a :reserves-id "genesis:af1" :reserves 15600000 :collateral 15600000))
         (l2 (nd:open-ledger b :reserves-id "genesis:af2" :reserves 15600000 :collateral 15600000))
         (id1 (nd:record-id-hex l1)) (id2 (nd:record-id-hex l2)))
    (dolist (m (list c d e)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m))))
    (dolist (m (list b c d)) (nd:add-member a l1 (nd:node-pubkey m) :member-ledger-id (if (eq m b) id2 (nd::node-member-ledger-hex m))))
    (nd:begin-quorum a l1 :funding-txid (u:sha256 (hx "af01")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 15600000)
    (dolist (m (list c d e)) (nd:add-member b l2 (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (nd:begin-quorum b l2 :funding-txid (u:sha256 (hx "af02")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 15600000)
    (let* ((w (nd:make-wallet :priv (tk 66666666666666666696) :bus bus)) (w2 (nd:make-wallet :priv (tk 77777777777777777797) :bus bus))
           (d1 (nd:wallet-open-deposit w id1)) (d2 (nd:wallet-open-deposit w2 id1)))
      (nd:credit-onchain a l1 d1 100000 :txid (u:sha256 (hx "af03")))
      (setf (getf (nd::node-adversary a) :sign-invalid) t (getf (nd::node-adversary e) :ignore-fraud) t)
      (dolist (m (list b c)) (setf (getf (nd::node-adversary m) :cosign-blind) t))
      (nd:append-operation a l1 (list :type :transfer-lock :transfer-nonce (u:sha256 (hx "af04")) :source-deposit-id d1 :destination-deposit-id d2
                                      :amount 90000 :fee 0 :completion-script "sha256(00)" :timeout-height (+ *height* 100)
                                      :transfer-id (u:sha256 (hx "af05")) :nonce 818181 :expiry (+ *height* 144) :witness '()))
      (dolist (m (list b c)) (setf (getf (nd::node-adversary m) :cosign-blind) nil))
      (setf (getf (nd::node-adversary a) :sign-invalid) nil (getf (nd::node-adversary e) :ignore-fraud) nil)
      (flet ((enters () (length (remove-duplicates
                                 (loop for ev in (bus:bus-fetch bus (cl-nostr.filter:make-filter :kinds (list w:+kind-update+)))
                                       for u = (ignore-errors (w:event->update ev))
                                       when (and u (nd::same-party-p (up:update-operator-id u) (nd:node-pubkey e)) (string= (u:bytes->hex (up:update-ledger-id u)) id2)
                                                 (eq (ignore-errors (op:update-type u)) :dispute-enter))
                                         collect (up:chain-hash u))
                                 :test #'equalp)))
             (send (proof) (nd::handle-fraud e (w:fraud-event (w:nostr-keypair (w:even-y-privkey (tk 987654321987654329))) (getf proof :ledger-id) (getf proof :accused)
                                                               (fr:broadcast->json proof)))))
        (let* ((proof (find-if (lambda (p) (and (eq (getf p :type) :non-conforming-cosignature) (string= (getf p :ledger-id) id2)
                                                (nd::same-party-p (hx (getf p :accused)) (nd:node-pubkey b))))
                               (mapcar (lambda (ev) (ignore-errors (fr:json->broadcast (w:parse-json (cl-nostr.event:event-content ev)))))
                                       (bus:bus-fetch bus (cl-nostr.filter:make-filter :kinds (list w:+kind-fraud-proof+))))))
               (other (and proof (af-other-form proof))))
          (check "D disputes L2 on its own proof" (nd:find-fork d id2 (nd:node-pubkey d)))
          (check "D's proof against B's cosignature is on the relay" proof)
          (check "E, deaf meanwhile, disputes nothing" (and (null (nd:find-fork e id2 (nd:node-pubkey e))) (zerop (enters))))
          (when proof
            (check "the proof in the other form has another hash and is the same fault"
                   (and (not (equalp (fr:proof-hash proof) (fr:proof-hash other))) (equalp (fr:same-fault-key proof) (fr:same-fault-key other))))
            (send other)
            (check "handed the other form alone, E disputes L2" (nd:find-fork e id2 (nd:node-pubkey e)))
            (check-equal "with one DisputeEnter" (enters) 1)
            (dotimes (i 2) (send proof) (send other))
            (check-equal "both forms, in turn and again: still one" (enters) 1)))))))

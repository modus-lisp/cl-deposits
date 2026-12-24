;;; The one form of a party's key (DEP-02 "Keys are compared by x"; review 2026-12-23).
;;;
;;; A ledger's records can name one x-coordinate in both parity forms.  KEY-FORMS gives each party the form it is
;;; first given in chain order (sequence, then encoding; the opener's from the LedgerOpen that derives the id),
;;; counting only what a known party signed; the reader's own seats (SEED) come before all; in a set that holds its LedgerOpen a key nobody names is
;;; even.  ONE-PER-UPDATE rewrites every header key to that form.  Both programs must name the same form, or one
;;; reads two parties where the other reads one.
;;;
;;; Vector inspect/vectors/key_forms.json, shared with deposits-rust (deposits-core/tests/key_forms_vector.rs).
;;; CL_DEPOSITS_WRITE_KEY_FORMS_VECTORS=1 rewrites it (test keys; the updates are signed but are no valid ledger:
;;; only their signers, sequences and the keys their operations name matter here).
(in-package #:cl-deposits.test)

(defun kf-priv (label want-odd)
  "A private key from LABEL whose public key is odd (WANT-ODD) or even, as it is: no negation."
  (loop for i from 0
        for p = (gossamer:pooled-copy (u:sha256 (u:ascii->bytes (format nil "key-forms ~a ~a" label i))))
        when (eq (= 3 (aref (up:compressed-pubkey p) 0)) (and want-odd t)) return p))
(defun kf-flip (k) (let ((c (copy-seq k))) (setf (aref c 0) (logxor 1 (aref c 0))) c))
(defun kf-form (k parity) (let ((c (copy-seq k))) (setf (aref c 0) parity) c))

(defun kf-update (id priv seq op &key header)
  "An update of ledger ID at SEQ carrying OP, signed by PRIV; its header key HEADER (default: PRIV's own)."
  (let ((u (up:make-signed-update :operator-id (or header (up:compressed-pubkey priv)) :ledger-id id :seq seq
                                  :prev-hash (u:sha256 (u:cat id (u:int->le seq 4))) :block-height (+ 100 seq) :block-hash (u:sha256 (hx "b10c"))
                                  :message (op:encode-operation op))))
    (up:sign-operator u priv)
    (let ((c (up:decode-update (up:encode-update u)))) (assert (up:authentic-p c)) c)))

(defun kf-cases ()
  "((name id-bytes seed updates) ...)"
  (let* ((o (kf-priv "operator" nil)) (ok (up:compressed-pubkey o))
         (o3 (kf-priv "odd operator" t)) (o3k (up:compressed-pubkey o3))
         (m (kf-priv "member" nil)) (mk (up:compressed-pubkey m))
         (n (kf-priv "second member" t)) (nk (up:compressed-pubkey n))
         (s (kf-priv "stranger" nil))
         (sig (make-array 64 :element-type '(unsigned-byte 8) :initial-element 7))
         (out '()))
    (labels ((id-of (k res) (op:compute-ledger-id k res 1))
             (lopen (priv k res &key header) (kf-update (id-of k res) priv 0 (list :type :ledger-open :operator-id k :reserves-id res :genesis-block 1
                                                                                  :reserves-amount 1000 :collateral-amount 1000)
                                                        :header header))
             (add (id priv seq key) (kf-update id priv seq (list :type :quorum-add-member :quorum-member key :quorum-member-signature sig :member-ledger-id "ab")))
             (del (id priv seq key) (kf-update id priv seq (list :type :quorum-remove-member :quorum-member key :operator-signature sig)))
             (acq (id priv seq key &key header) (kf-update id priv seq (list :type :dispute-acquire :new-custodian key :claim-txid (u:sha256 (hx "c1"))
                                                                             :new-reserves-address "bcrt1qx")
                                                           :header header))
             (enter (id priv seq &key header) (kf-update id priv seq (list :type :dispute-enter :last-valid-sequence 1 :reason "quorum_expired") :header header))
             (twin (u) (let ((c (up:decode-update (up:encode-update u)))) (setf (up:update-operator-id c) (kf-flip (up:update-operator-id c)))
                         (let ((c (up:decode-update (up:encode-update c)))) (assert (up:authentic-p c)) c)))
             (c (name id seed updates) (push (list name id seed updates) out)))
      (let ((id (id-of ok "genesis:kf-a")))
        (c "named odd then even: the earlier form, odd" id '()
           (list (lopen o ok "genesis:kf-a") (add id o 1 (kf-form mk 3)) (del id o 2 (kf-form mk 2))
                 (enter id m 3) (twin (enter id m 3)) (enter id m 4 :header (kf-flip mk)) (twin (add id o 1 (kf-form mk 3))))))
      (let ((id (id-of ok "genesis:kf-b")))
        (c "named even then odd: the earlier form, even" id '()
           (list (lopen o ok "genesis:kf-b") (add id o 1 (kf-form mk 2)) (del id o 2 (kf-form mk 3))
                 (twin (enter id m 3)) (enter id m 3) (enter id m 4 :header (kf-flip mk)) (twin (lopen o ok "genesis:kf-b")))))
      (let ((id (id-of ok "genesis:kf-c")))
        (c "both forms named at one sequence: the lesser encoding's" id '()
           (list (lopen o ok "genesis:kf-c") (add id o 1 (kf-form mk 3)) (add id o 1 (kf-form mk 2)) (enter id m 2))))
      (let ((id (id-of ok "genesis:kf-d")))
        (c "a stranger's naming, earlier, counts for nothing" id '()
           (list (lopen o ok "genesis:kf-d") (add id s 1 (kf-form mk 3)) (add id o 2 (kf-form mk 2)) (enter id m 3 :header (kf-form mk 3)))))
      (let ((id (id-of ok "genesis:kf-e")))
        (c "a member's naming counts: the custodian it names, before the operator's other form" id '()
           (list (lopen o ok "genesis:kf-e") (add id o 1 mk) (acq id m 3 (kf-form nk 2)) (add id o 5 (kf-form nk 3))
                 (enter id n 6) (enter id n 7 :header (kf-flip nk)))))
      (let ((id (id-of o3k "genesis:kf-f")))
        (c "an odd opener, only the copy of its LedgerOpen: the form its operation names" id '()
           (list (lopen o3 o3k "genesis:kf-f" :header (kf-flip o3k)) (add id o3 1 mk) (enter id m 2 :header (kf-flip mk)))))
      (let ((id (id-of ok "genesis:kf-g")))
        (c "the reader's own seats come first" id (list (kf-form mk 2))
           (list (lopen o ok "genesis:kf-g") (add id o 1 (kf-form mk 3)) (enter id m 3) (enter id m 4 :header (kf-flip mk))))
        (c "a window without the LedgerOpen, the reader's seats alone" id (list ok (kf-form mk 3) nk)
           (list (enter id m 3) (enter id m 4 :header (kf-flip mk)) (enter id n 5 :header (kf-flip nk)) (enter id s 6)))
        (c "a window without the LedgerOpen and no seats: every key as it is written" id '()
           (list (add id o 1 (kf-form mk 3)) (enter id m 3 :header (kf-form mk 3)) (enter id n 5))))
      (let ((id (id-of ok "genesis:kf-h")))
        (c "a key nobody names is even" id '()
           (list (lopen o ok "genesis:kf-h") (enter id n 2) (twin (enter id n 2)) (enter id n 3 :header (kf-flip nk)) (enter id s 4) (twin (enter id s 4))))))
    (nreverse out)))

(defun kf-forms (updates seed)
  "((x-hex key-hex) ...) by x."
  (sort (loop for x being the hash-keys of (nd::key-forms updates seed) using (hash-value k) collect (list (u:bytes->hex x) (u:bytes->hex k)))
        #'string< :key #'first))
(defun kf-restored (updates seed) (mapcar (lambda (u) (u:bytes->hex (up:encode-update u))) (nd::one-per-update updates :seed seed)))

(when (uiop:getenv "CL_DEPOSITS_WRITE_KEY_FORMS_VECTORS")
  (with-open-file (o (vector-path "key_forms.json") :direction :output :if-exists :supersede)
    (write-string
     (w:json
      (w:json-object
       "description" "The one form of each party's key and the updates restored to it (DEP-02 \"Keys are compared by x\"; shared cl-deposits / deposits-rust; generated by cl-deposits, inspect/key-forms-test.lisp). updates: hex TLV, in the order handed over; seed: the keys the reader's own record seats; forms: [x-only, the 33-byte form] by x; restored: the updates after one-per-update, in the order handed over. Reversed, the same forms and the same set of restored updates."
       "cases" (coerce (loop for (name id seed updates) in (kf-cases)
                             collect (w:json-object "name" name "ledger_id" (u:bytes->hex id)
                                                    "seed" (coerce (mapcar #'u:bytes->hex seed) 'vector)
                                                    "updates" (coerce (mapcar (lambda (u) (u:bytes->hex (up:encode-update u))) updates) 'vector)
                                                    "forms" (coerce (mapcar (lambda (f) (coerce f 'vector)) (kf-forms updates seed)) 'vector)
                                                    "restored" (coerce (kf-restored updates seed) 'vector)))
                       'vector)))
     o)
    (terpri o)))

(with-gate ("key_forms.json: the one form of each party's key, and the updates restored to it")
  (let* ((v (json-simple:parse (uiop:read-file-string (vector-path "key_forms.json")))) (cases (coerce (gethash "cases" v) 'list)))
    (check-equal "ten cases" (length cases) 10)
    ;; One case rests on a DisputeAcquire naming a custodian: this tree has no such operation (DEP-23), and a
    ;; QuorumBegin's or a QuorumRemoval's keys are what a party names now (%SEATING-KEYS).  It stays in the file,
    ;; which deposits-rust shares, and is not judged here.
    (dolist (c (remove-if (lambda (c) (search "the custodian it names" (gethash "name" c))) cases))
      (let* ((name (gethash "name" c))
             (seed (map 'list #'hx (gethash "seed" c)))
             (updates (map 'list (lambda (h) (up:decode-update (hx h))) (gethash "updates" c)))
             (forms (map 'list (lambda (f) (coerce f 'list)) (gethash "forms" c)))
             (restored (coerce (gethash "restored" c) 'list)))
        (check (format nil "~a: every update is authentic" name) (every #'up:authentic-p updates))
        (check-equal (format nil "~a: the forms" name) (kf-forms updates seed) forms)
        (check-equal (format nil "~a: the updates restored" name) (kf-restored updates seed) restored)
        (check-equal (format nil "~a: the same forms from the updates reversed" name) (kf-forms (reverse updates) seed) forms)
        (check-equal (format nil "~a: and the same restored updates" name)
                     (sort (kf-restored (reverse updates) seed) #'string<) (sort (copy-list restored) #'string<))))
    ;; what the cases are for, stated once against the vector itself
    (flet ((form-of (name x33) (second (find (u:bytes->hex (up:x-only x33)) (map 'list (lambda (f) (coerce f 'list))
                                                                                  (gethash "forms" (find name cases :key (lambda (c) (gethash "name" c)) :test #'string=)))
                                             :key #'first :test #'string=))))
      (let ((mk (up:compressed-pubkey (kf-priv "member" nil))))
        (check-equal "named odd then even: odd" (form-of "named odd then even: the earlier form, odd" mk) (u:bytes->hex (kf-form mk 3)))
        (check-equal "named even then odd: even" (form-of "named even then odd: the earlier form, even" mk) (u:bytes->hex (kf-form mk 2)))
        (check-equal "a stranger's naming does not count" (form-of "a stranger's naming, earlier, counts for nothing" mk) (u:bytes->hex (kf-form mk 2)))
        (check-equal "the seat comes first" (form-of "the reader's own seats come first" mk) (u:bytes->hex (kf-form mk 2)))))))

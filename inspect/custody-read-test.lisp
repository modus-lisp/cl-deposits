;;;; inspect/custody-read-test.lisp — whose a ledger is, read off the updates that decide it (src/custody-read.lisp,
;;;; DEP-04 §"Reading a long ledger"), on a one-vault ledger that changed hands (DEP-23): opened, its operator
;;;; removed, a key of the vault seated, the vault rotated to a quorum without it; and a wallet whose relays hide,
;;;; are flooded, hand out pages, or do not finish; and custody_read.json, shared with deposits-rust, which
;;;; inspect/gen-custody-read.lisp writes of such a ledger.  That the reading agrees with the whole chain's wherever a
;;;; ledger changes hands is checked in the gates that stage those changes (custody-agrees.lisp).  Run after
;;;; harness.lisp.

(load (merge-pathnames "custody-read-world.lisp" (or *load-truename* *default-pathname-defaults*)))
(in-package #:cl-deposits.test)

(defvar *cr-cases* (coerce (w:jget (w:parse-json (uiop:read-file-string (vector-path "custody_read.json"))) "cases") 'list))
(defun cr-list (x) (coerce x 'list))

(with-gate ("custody_read.json: what is read of some of a one-vault ledger's updates")
  (check-equal "every case" (length *cr-cases*) 11)
  (dolist (c *cr-cases*)
    (let* ((want (w:jget c "expect")) (us (remove-if-not #'up:authentic-p (map 'list (lambda (h) (up:decode-update (hx h))) (w:jget c "updates"))))
           (name (w:jget c "name")) (id (w:jget c "ledger_id")) (transfer (hx (w:jget c "transfer"))))
      (dolist (order (list us (reverse us)))
        (multiple-value-bind (read why wants) (nd::custody-of-ledger order id :asked (cr-list (w:jget c "asked")))
          (check (format nil "~a~:[, reversed~;~]~@[ (~a)~]" name (eq order us) why)
                 (cond ((w:jget want "unread") (and (null read) (null wants)))
                       ((w:jget want "wants") (equal wants (cr-list (w:jget want "wants"))))
                       (t (let ((l (and read (nd::cr-ledger read))))
                            (flet ((keys (ms) (sort (mapcar (lambda (m) (u:bytes->hex (lg:member-pubkey m))) ms) #'string<)))
                              (and l (equal (and (lg:ledger-operator-key l) (u:bytes->hex (lg:ledger-operator-key l))) (w:jget want "operator"))
                                   (equal (keys (lg:ledger-quorum-members l)) (cr-list (w:jget want "members")))
                                   (equal (keys (lg:ledger-quorum-standbys l)) (cr-list (w:jget want "standbys")))
                                   (eql (lg:ledger-quorum-expiry l) (w:jget want "expiry"))
                                   (eql (lg:ledger-sequence l) (w:jget want "sequence"))
                                   (eq (and (lg:ledger-vacant l) t) (and (w:jget want "vacant") t))
                                   (eq (and (lg:ledger-seated l) t) (and (w:jget want "seated") t))
                                   (string-equal (substitute #\Space #\- (symbol-name (nth-value 0 (nd::custody-lock read order transfer)))) (w:jget want "lock")))))))))))))

(with-gate ("the ledger of these gates: opened, its operator removed, a key seated, the vault rotated away from it")
  (let ((l (first *cr-whole*)))
    (check "the whole chain reads" l)
    (check-equal "its custody updates, in order" (remove-if-not (lambda (k) (member k '(1 12 120 121))) (mapcar #'cr-kind (second *cr-whole*))) '(1 12 120 121 12))
    (check-equal "the seated key operates it" (u:bytes->hex (lg:ledger-operator-key l)) (nd:node-pubkey-hex (getf *cr-w* :winner)))
    (check "and holds no key of its vault" (not (member (nd:node-pubkey (getf *cr-w* :winner)) (lg:vault-keys l) :test #'equalp)))
    (custody-agrees "the ledger" (getf *cr-w* :bus) *cr-id*)))

;;; A wallet on a relay that hands out at most CAP events a query, the newest first, as relays do.

(defclass capped-bus (bus:mock-bus) ((cap :initform 100 :initarg :cap :reader cap) (asked :initform 0 :accessor asked) (cut :initform nil :accessor cut)))
(defmethod bus:bus-fetch ((bus capped-bus) filter)
  (incf (asked bus))
  (let ((es (stable-sort (copy-list (call-next-method)) #'> :key #'cl-nostr.event:event-created-at)))
    (values (subseq es 0 (min (length es) (cap bus) (or (cl-nostr.filter::filter-limit filter) (cap bus)))) (cut bus))))

(defun cr-publish (bus u at &optional (key 777777))
  (let ((o (ignore-errors (op:decode-operation (up:update-message u)))))
    (bus:bus-publish bus (cl-nostr.event:build-event (w:nostr-keypair (tk key)) w:+kind-update+ (u:base64-encode (up:encode-update u))
                                                     :tags (append (list (list "d" (w:ledger-tag (up:update-ledger-id u))) (list "n" (princ-to-string (up:update-seq u))))
                                                                   (list (list "t" (princ-to-string (nd::%update-kind u))))
                                                                   (mapcar (lambda (d) (list "i" (u:bytes->hex d))) (and o (w::affected-deposit-ids o))))
                                                     :created-at at))))

(defun cr-wallet (bus)
  (let ((nd::*wallet-whole-chain* nil)) (nd:make-wallet :priv (tk 5151515151515151) :bus bus)))   ; not the default
(defun cr-relay (&key (cap 100) without)
  "A relay holding the ledger's updates, each published at its sequence's second, but those WITHOUT is true of."
  (let ((bus (make-instance 'capped-bus :cap cap)) (at (- (nd::unix-now) 1000)))
    (dolist (u *cr-all* bus) (unless (and without (funcall without u)) (cr-publish bus u (+ at (up:update-seq u)))))))

(with-gate ("a wallet reads the operator and the quorum off a relay that hands out pages")
  (let ((bus (cr-relay :cap 5)) (want (first *cr-whole*)))
    (multiple-value-bind (l chain responders) (nd:wallet-ledger (cr-wallet bus) *cr-id*)
      (check "it reads it" (and l (equal (cr-members l) (cr-members want))))
      (check-equal "its operator answers for it" (first responders) (subseq (u:bytes->hex (lg:ledger-operator-key want)) 2))
      (check "the chain it returns ends at the tip" (and chain (= (up:update-seq (car (last chain))) (lg:ledger-sequence want))))
      (check "in several pages" (> (asked bus) 5)))))

(with-gate ("a hidden custody update, and a relay that does not finish, leave a ledger unverified")
  (let ((rotation (cr-rotation)))
    (loop for (name hidden) in (list (list "without the seated key's rotation" (lambda (u) (eq u rotation)))
                                     (list "without its OperatorSeat" (lambda (u) (eql (cr-kind u) 121)))
                                     (list "without its QuorumRemoval" (lambda (u) (eql (cr-kind u) 120)))
                                     (list "without its first QuorumBegin" (lambda (u) (and (eql (cr-kind u) 12) (not (cr-by-winner-p u)))))
                                     (list "without its LedgerOpen" (lambda (u) (eql (cr-kind u) 1))))
          do (multiple-value-bind (l chain responders why) (nd:wallet-ledger (cr-wallet (cr-relay :without hidden)) *cr-id*)
               (declare (ignore chain responders))
               (check (format nil "~a (~a)" name why) (and (null l) (stringp why))))))
  ;; what a relay holds back from the end is another matter: the ledger as it was, which no reading can tell from
  ;; the ledger as it is
  (let* ((rotation (find-if (lambda (u) (and (eql (cr-kind u) 12) (cr-by-winner-p u))) *cr-all*))
         (l (nd:wallet-ledger (cr-wallet (cr-relay :without (lambda (u) (>= (up:update-seq u) (up:update-seq rotation))))) *cr-id*)))
    (check "without the rotation and everything since: the ledger with the key seated and the vault not yet rotated"
           (and l (lg:ledger-seated l) (equalp (lg:ledger-operator-key l) (nd:node-pubkey (getf *cr-w* :winner))))))
  (let* ((bus (cr-relay)) (wal (cr-wallet bus)) (bus:*fetch-timeout* 0))
    (setf (cut bus) t)
    (check "cut short" (null (nd:wallet-ledger wal *cr-id*)))
    (setf (cut bus) nil)
    (check "and then not" (nd:wallet-ledger wal *cr-id*))))

(with-gate ("a flood under the tag changes nothing")
  (let* ((bus (cr-relay)) (now (nd::unix-now)) (k (w:even-y-privkey (tk 424242424242424242)))
         (begun (find-if (lambda (u) (eql (cr-kind u) 12)) *cr-all* :from-end t)) (seat (find 121 *cr-all* :key #'cr-kind)) (tip (car (last *cr-all*))))
    (flet ((junk (n at op height)
             (dotimes (i n)
               (let ((u (up:make-signed-update :operator-id (up:compressed-pubkey k) :ledger-id (hx *cr-id*) :seq (1+ (up:update-seq tip)) :prev-hash (up:chain-hash tip) :block-height (+ height i)
                                               :block-hash (u:sha256 (hx "01")) :message (op:encode-operation op))))
                 (up:sign-operator u k) (cr-publish bus u at 424242)))))
      ;; a stranger seats itself, over and over
      (junk 400 (- now 5) (list* :new-operator (up:compressed-pubkey k) (alexandria:remove-from-plist (op:update-op seat) :new-operator)) 600)
      ;; and in the very second of the rotation, of which the relay then hands out a part
      (junk 150 (+ (- now 1000) (up:update-seq begun)) (op:update-op begun) 5000))
    (let ((l (nd:wallet-ledger (cr-wallet bus) *cr-id*)))
      (check "the wallet reads the ledger" (and l (equal (cr-members l) (cr-members (first *cr-whole*)))))
      (check-equal "and its operator" (and l (u:bytes->hex (lg:ledger-operator-key l))) (nd:node-pubkey-hex (getf *cr-w* :winner))))))

(with-gate ("a lock counts while nothing settled it, by the quorum of its time")
  (let* ((wal (cr-wallet (cr-relay))) (hash (getf *cr-w* :hash)))
    (check-bytes "the one pending" (getf (nd:wallet-verified-lock wal *cr-id* hash (getf *cr-w* :d2)) :transfer-id) (getf *cr-w* :transfer))
    (check "none to another deposit" (null (nd:wallet-verified-lock wal *cr-id* hash (u:sha256 (hx "77")))))
    (check "none behind another hash" (null (nd:wallet-verified-lock wal *cr-id* (u:sha256 (hx "78")) (getf *cr-w* :d2))))))

(with-gate ("the whole chain, read once and kept: the next command adds what is new")
  (let* ((id *cr-id*) (chain (second *cr-whole*)) (n (- (length chain) 3)) (k (w:even-y-privkey (tk 424242424242424242)))
         (forged (let* ((tip (car (last chain)))
                        (u (up:make-signed-update :operator-id (up:compressed-pubkey k) :ledger-id (hx id) :seq (1+ (up:update-seq tip)) :prev-hash (up:chain-hash tip) :block-height 1
                                                  :block-hash (u:sha256 (hx "01")) :message (up:update-message tip))))
                   (up:sign-operator u k) (list u)))
         (bus (make-instance 'capped-bus :cap 1000000)) (at (- (nd::unix-now) 1000)) (dir (scratch "kept/")) (judged 0))
    (flet ((wallet () (let ((w (nd:make-wallet :priv (tk 5151515151515151) :bus bus :store dir))) (setf (nd::wallet-whole-chain w) t) w))
           (whole (w) (multiple-value-list (nd:wallet-ledger w id)))
           (same (got upto) (and (first got) (equal (lg:encode-state (first got)) (lg:encode-state (nd:verified-ledger (subseq chain 0 upto) id))))))
      (loop for u in (subseq chain 0 n) do (cr-publish bus u (+ at (up:update-seq u))))
      (check "the first reading" (same (whole (wallet)) n))
      (sb-int:encapsulate 'nd:verified-ledger 'count (lambda (f us &rest more) (incf judged (length us)) (apply f us more)))
      (unwind-protect
           (progn
             (let ((got (whole (wallet))))
               (check-equal "a second wallet, nothing new, judges nothing again" judged 0)
               (check "and reads the same" (same got n)))
             (setf judged 0)
             (setf at (nd::unix-now))
             (dolist (u (append forged (subseq chain n))) (cr-publish bus u at))
             (let ((got (whole (wallet))))
               (check-equal "what is new alone, and not what a stranger signed onto the tip" judged 3)
               (check "and ends where the whole chain does" (same got (length chain)))))
        (sb-int:unencapsulate 'nd:verified-ledger 'count))
      ;; a file somebody else wrote in is no reading
      (let ((f (first (directory (concatenate 'string dir "chain_*.sexp")))))
        (check "kept" (nd::%kept-chain (wallet) id))
        (let ((text (uiop:read-file-string f))) (with-open-file (o f :direction :output :if-exists :supersede) (write-string (substitute #\1 #\2 text :count 3 :start 100) o)))
        (check "and altered, not used" (null (nd::%kept-chain (wallet) id)))
        (check "the ledger is read again" (same (whole (wallet)) (length chain)))))))

(with-gate ("the custody reading's list of operations is its own, not the judges'")
  ;; Both were +CUSTODY-OPS+ in one package: custody-read.lisp loads after node.lisp, so its numbers replaced the
  ;; judges' keywords, and %OP-TYPE took a QuorumBegin that does not decode for one (found 2026-12-23).
  (let ((u (up:make-signed-update :operator-id (up:compressed-pubkey (w:even-y-privkey (tk 4242))) :ledger-id (u:sha256 (hx "aa")) :seq 3
                                  :prev-hash (u:sha256 (hx "bb")) :block-height 1 :block-hash (u:sha256 (hx "01"))
                                  :message (coerce '(0 1 12 2 8 0) '(vector (unsigned-byte 8))))))
    (check "a QuorumBegin that does not decode is of no type to a judge" (null (nd::%op-type u)))
    (check "the judges' list names operations" (member :quorum-begin nd::+custody-ops+))
    (check "the reading's names their numbers" (member 12 nd::+custody-read-ops+))))

;;;; inspect/sweep-3-test.lisp — what one key, or one member, made others believe (sweep 3, 2026-12-16):
;;;;   1. a stranger's DisputeEnter, DisputeAcquire and copied QuorumBegin made it the custodian of a
;;;;      ledger its reader held no replica of;
;;;;   2. a stranger's own notice and QuorumBegin convicted a receiver that had credited its migration;
;;;;   3. one member's ObligationRecord of such a pair made a confiscation pay it what it invented;
;;;;   4. members cosigned a MigrationCredit of such a pair.
(in-package #:cl-deposits.test)
(load (merge-pathnames "swept-migration-test.lisp" (or *load-truename* *default-pathname-defaults*)))

(defparameter *liar* (w:even-y-privkey (tk 4242424242)) "The key of somebody with no seat and no ledger.")
(defun liar-pub () (up:compressed-pubkey *liar*))
(defun by-key (priv id seq prev o &key (height 1))
  (let ((u (up:make-signed-update :operator-id (up:compressed-pubkey priv) :ledger-id id :seq seq :prev-hash prev :block-height height
                                  :block-hash (w-block height) :message (op:encode-operation o))))
    (up:sign-operator u priv) u))
(defun liar-entry (msats) (let ((d (format nil "pk(~a)" (u:bytes->hex (liar-pub))))) (list :deposit-id (op:deposit-id d) :amount msats :fees (op:make-fees) :descriptor d)))

(defun forged-pair (accept to manifest txid vout &key (priv *liar*) (id (u:sha256 (hx "babe"))) (offered manifest) premium
                                                      (hash (op:field (op:update-op accept) :manifest-hash)) (vault 0) (migrated-to to))
  "A notice carrying ACCEPT and the QuorumBegin that consumed it, signed by PRIV on a ledger nobody has."
  (let* ((n (by-key priv id 1 (u:sha256 (hx "01"))
                    (append (list :type :dormancy-notice :rotation-height 5 :migration-receiver to :manifest-hash hash
                                  :migration-manifest offered :dormancy-accept (up:encode-update accept))
                            (and premium (list :premium premium)))))
         (q (by-key priv id 2 (u:sha256 (hx "02"))
                    (append (list :type :quorum-begin :reserves-id "bcrt1qx" :spending-txid txid :new-outpoint-txid txid :new-outpoint-vout vault
                                  :amount 0 :collateral-amount 0 :quorum-expiry 9000 :ledger-hash id :quorum-members (list (up:compressed-pubkey (tk 5151)))
                                  :consumed-notice (u:sha256 (up:update-message n)))
                            (and manifest (list :migration-manifest manifest :migration-receiver migrated-to :migration-vout vout))))))
    (list n q)))

(defun pair-of (w sl)
  "The notice and QuorumBegin of SL's latest migration, off its own ledger."
  (declare (ignore w))
  (multiple-value-bind (qu nu) (fr:latest-migration (reverse (nd:record-history sl))) (list nu qu)))

(defun base-vault (la) (let ((o (op:update-op (nd::record-latest la :quorum-begin)))) (list (op:field o :new-outpoint-txid) (op:field o :new-outpoint-vout))))
(defun paid-to (tx spk) (loop for o in (btx:tx-outputs tx) when (equalp (btx:txout-script o) spk) sum (btx:txout-value o)))
(defun k-spk (e) (lg:pk-key-path-spk (getf e :descriptor)))

(with-gate ("a stranger's custody change moves no ledger its reader holds no replica of")
  (multiple-value-bind (w a ms la) (offer-world "s3-chain")
    (declare (ignore ms))
    (let* ((reader (add-outsider w 50)) (id (w-id w)) (me (liar-pub)) (want (mapcar #'up:chain-hash (reverse (nd:record-history la))))
           (tip (nd::tip la)) (seq (lg:ledger-sequence (nd:record-ledger la)))
           (enter (by-key *liar* (hx id) (1+ seq) (up:chain-hash (nd::record-update-at la seq)) (list :type :dispute-enter :last-valid-sequence seq :reason "x") :height *height*))
           (acquire (by-key *liar* (hx id) (+ 2 seq) (up:chain-hash enter) (list :type :dispute-acquire :new-custodian me :claim-txid (u:sha256 (hx "c1")) :new-reserves-address "bcrt1qx") :height *height*))
           (begin (by-key *liar* (hx id) (+ 3 seq) (up:chain-hash acquire) (op:update-op (nd::record-latest la :quorum-begin)) :height *height*)))
      (declare (ignorable tip a))
      (check "its reader has no replica" (null (nd:find-record reader id)))
      (dolist (u (list enter acquire begin)) (bus:bus-publish (w-bus w) (w:update-event (w:nostr-keypair *liar*) u)))
      (check "the custodian's updates, as published, are the stranger's" (equalp me (nd::custody-operator (nd::custody-of (nd::ledger-updates-from-relays reader id)))))
      (check-equal "the chain read is the operator's" (mapcar #'up:chain-hash (nd::relay-chain reader id)) want)
      (check-equal "whichever way round" (mapcar #'up:chain-hash (nd::chain-proved-by reader id (reverse (nd::ledger-updates-from-relays reader id)))) want))))

(with-gate ("a consent request plants no replica of a ledger its history does not open")
  (multiple-value-bind (w a ms la) (offer-world "s3-consent")
    (declare (ignore ms a))
    (let* ((reader (add-outsider w 50)) (id (w-id w)) (real (reverse (nd:record-history la)))
           ;; one chain the stranger may open, under its own id and under the ledger's
           (chain (lambda (under) (list (by-key *liar* under 0 (make-array 32 :element-type '(unsigned-byte 8) :initial-element 0)
                                                (list :type :ledger-open :operator-id (liar-pub) :reserves-id "genesis:liar" :genesis-block 0 :reserves-amount 0 :collateral-amount 0)))))
           (own (op:compute-ledger-id (liar-pub) "genesis:liar" 0))
           (ask (lambda (history)
                  (nd::handle-consent reader (w:request-event (w:nostr-keypair *liar*) (nd:record-id-hex (nd::own-ledger reader)) "consent_request" (w:json-object))
                                      (w:json-object "operator_ledger_id" id "operator_pubkey" (u:bytes->hex (liar-pub))
                                                     "ledger_history" (map 'vector (lambda (u) (u:base64-encode (up:encode-update u))) history))))))
      (check "it holds no replica" (null (nd:find-record reader id)))
      (dolist (h (list (funcall chain own) (funcall chain (hx id)) (append (subseq real 0 1) (funcall chain own))))
        (remhash id (nd:node-ledgers reader))
        (funcall ask h)
        (let ((got (nd:find-record reader id)))
          (check "nothing of the stranger's stands as its replica"
                 (or (null got) (equalp (lg:ledger-operator-key (nd:record-ledger got)) (up:update-operator-id (first real))))))))))

(defun migration-proof (la a pair h)
  (list :type :uncredited-onchain-payment :accused (nd:node-pubkey-hex a) :ledger-id (nd:record-id-hex la)
        :evidence (list :source-notice-update (u:bytes->hex (up:encode-update (first pair))) :source-qb-update (u:bytes->hex (up:encode-update (second pair)))
                        :proof-update (u:bytes->hex (up:encode-update (nd::record-latest la :onchain-credit))) :confirmed-at-block-hash (w-block h))))
(defun verdict (n la proof) (multiple-value-list (nd::verify-proof-here n proof :history (reverse (nd:record-history la)))))
(defun disputing-p (n w) (and (nd:find-fork n (w-id w) (nd:node-pubkey n)) t))

(with-gate ("a receiver is convicted on its source's own chain, and by nobody else's notice")
  (multiple-value-bind (w a ms la) (offer-world "s3-proof")
    (multiple-value-bind (s sl) (add-source w ms)
      (setf (w-nodes w) (append (w-nodes w) (list s)))
      (multiple-value-bind (dep txid vout) (migrate w s sl ms a la)
        (declare (ignore dep vout))
        (let* ((acc (nd::record-latest la :dormancy-accept)) (ao (op:update-op acc)) (to (nd:node-pubkey a)) (real (pair-of w sl)) (h (second (gethash txid (w-txs w))))
               (manifest (op:field (op:update-op (first real)) :migration-manifest)) (spk (op:field ao :exit-address)) (m (first ms)) (judge (add-outsider w 50))
               (own (w-fund w (hx "bad1") 400 spk)) (h1 (second (gethash own (w-txs w)))) (src (op:field ao :source-ledger-id)))
          (mine w 80)
          (nd:credit-onchain a la (w-dep w) 1000 :txid (u:sha256 (hx "f1")))
          ;; not yet credited: the real pair convicts, and each other one is refused for its own reason
          (check "the migration left uncredited convicts" (first (verdict m la (migration-proof la a real h))))
          (loop for (name why pair hh) in
                (list (list "a ledger of the stranger's" "not of the source ledger" (forged-pair acc to (list (liar-entry 400000)) own 0) h1)
                      (list "the accept's source, with a manifest of its own" "manifest" (forged-pair acc to (list (liar-entry 400000)) own 0 :id src) h1)
                      (list "the accepted manifest offered, another entry migrated" "does not list" (forged-pair acc to (list (liar-entry 400000)) own 0 :id src :offered manifest) h1)
                      (list "the accepted manifest, and no vault of its own" "pay the vault" (forged-pair acc to manifest own 0 :id src) h1)
                      (list "the real migration's output, signed for again" "pay the vault" (forged-pair acc to manifest txid (op:field (op:update-op (second real)) :migration-vout) :id src) h))
                do (let ((v (verdict m la (migration-proof la a pair hh))))
                     (check (format nil "~a: refused (~a)" name (second v)) (and (null (first v)) (null (third v)) (search why (second v))))))
          ;; the source's ledger withheld from the relays: no verdict yet, until somebody brings its chain
          (let* ((proof (migration-proof la a real h)) (chain (map 'vector (lambda (u) (u:bytes->hex (up:encode-update u))) (reverse (nd:record-history sl))))
                 (with (lambda (c) (let ((p (copy-tree proof))) (setf (getf p :evidence) (append (getf p :evidence) (list :source-chain c))) p))) (sid (nd:record-id-hex sl)))
            (sb-int:encapsulate 'nd::ledger-updates-from-relays 'withheld (lambda (f n id &rest r) (unless (string= id sid) (apply f n id r))))
            (unwind-protect
                 (progn
                   (check "withheld: not judged yet" (eq :unknown (third (verdict judge la proof))))
                   (check "the chain brought beside it: convicted" (first (verdict judge la (funcall with chain))))
                   (check "and through its JSON" (first (verdict judge la (fr:json->proof (w:parse-json (w:json (fr:proof->json (funcall with chain))))))))
                   (check "as the watcher of the source attaches it" (first (verdict judge la (fr:with-source-chain proof (reverse (nd:record-history sl))))))
                   (check "one too long for an event is left out" (let ((fr::*carried-chain-hex* 100)) (eq proof (fr:with-source-chain proof (reverse (nd:record-history sl))))))
                   (check "it is no part of the proof's hash" (equalp (fr:proof-hash proof) (fr:proof-hash (funcall with chain))))
                   (check "a chain cut short of the migration: not yet" (eq :unknown (third (verdict judge la (funcall with (subseq chain 0 (- (length chain) 1)))))))
                   (check "one without its LedgerOpen: not yet" (eq :unknown (third (verdict judge la (funcall with (subseq chain 1))))))
                   (check "one of junk" (null (first (verdict judge la (funcall with (vector "00")))))))
              (sb-int:unencapsulate 'nd::ledger-updates-from-relays 'withheld)))
          ;; credited, nothing convicts and no member moves
          (nd::dormancy-credit a la (nd:record-id-hex sl))
          (mine w 80)
          (nd:credit-onchain a la (w-dep w) 1000 :txid (u:sha256 (hx "f2")))
          (check "credited: the real pair convicts nobody" (null (first (verdict m la (migration-proof la a real h)))))
          (nd::dispatch-fraud m (migration-proof la a (forged-pair acc to (list (liar-entry 400000)) own 0) h1))
          (check "no member disputes on a stranger's" (not (disputing-p m w))))))))

(defun unsourced (accept)
  "ACCEPT without its source, signed again by its receiver."
  (let ((o (op:update-op accept)))
    (loop for (k v) on o by #'cddr unless (eq k :source-ledger-id) append (list k v))))

(with-gate ("an accept that names no source is refused, and is evidence against nobody")
  (multiple-value-bind (w a ms la) (offer-world "s3-unsourced")
    (multiple-value-bind (s sl) (add-source w ms)
      (setf (w-nodes w) (append (w-nodes w) (list s)))
      (let* ((m (list (liar-entry 400000))) (id (lg:ledger-id (nd:record-ledger sl))) (hash (u:sha256 (hx "0f"))))
        (check-signals "its receiver makes none" error (nd::dormancy-accept a la m hash 400000))
        (let ((o (progn (nd::dormancy-accept a la m hash 400000 :source-ledger id) (unsourced (nd::record-latest la :dormancy-accept)))))
          (multiple-value-bind (ok why) (handler-case (progn (nd::check-dormancy-accept a la o (w:json-object "migration_manifest" (u:bytes->hex (op:encode-manifest m)))) t)
                                          (error (e) (values nil (princ-to-string e))))
            (check (format nil "nor do its members cosign one (~a)" why) (and (not ok) (search "source ledger" why))))
          (let ((u (by-key (nd::node-priv a) (hx (w-id w)) 9 hash o)))
            (check-signals "the source takes none" error (nd::check-accept-source u id))
            (check-signals "nor one that names another ledger" error (nd::check-accept-source (nd::record-latest la :dormancy-accept) hash))
            (check "and takes one that names it" (null (nd::check-accept-source (nd::record-latest la :dormancy-accept) id)))))))))

(with-gate ("members cosign a MigrationCredit only of the migration its source's chain records")
  (multiple-value-bind (w a ms la) (offer-world "s3-credit")
    (multiple-value-bind (s sl) (add-source w ms)
      (setf (w-nodes w) (append (w-nodes w) (list s)))
      (migrate w s sl ms a la)
      (let* ((acc (nd::record-latest la :dormancy-accept)) (ao (op:update-op acc)) (to (nd:node-pubkey a)) (own (w-fund w (hx "bad1") 400 (op:field ao :exit-address))) (src (op:field ao :source-ledger-id)))
        (flet ((credit (pair) (handler-case (progn (nd:append-operation a la (list :type :migration-credit :source-notice-update (up:encode-update (first pair)) :source-qb-update (up:encode-update (second pair)))) t)
                                (error () (nd::clear-rotation a la) nil))))
          (check "invented deposits" (not (credit (forged-pair acc to (list (liar-entry 400000)) own 0))))
          (check "invented deposits, under the source's id" (not (credit (forged-pair acc to (list (liar-entry 400000)) own 0 :id src))))
          (check "an end to the accept with nothing credited" (not (credit (forged-pair acc to nil own 0))))
          (check "the same under the source's id" (not (credit (forged-pair acc to nil own 0 :id src))))
          (check "the real one" (credit (pair-of w sl))))))))

(defun confiscate-with (name records &key (real t) (msats 420000))
  "A world whose ledger has accepted a migration, REAL when its source made it, and is confiscated with
   RECORDS on the members' forks: of (accept to real-pair vault-spk world) the pairs each member records,
   by position.  (values world confiscation real-entry members)."
  (multiple-value-bind (w a ms la) (offer-world name)
    (know-pledges w)
    (multiple-value-bind (s sl) (add-source w ms)
      (setf (w-nodes w) (append (w-nodes w) (list s)))
      (let (entry)
        (if real
            (progn (migrate w s sl ms a la :msats msats) (setf entry (first (op:field (op:update-op (second (pair-of w sl))) :migration-manifest))))
            (let ((m (list (list :deposit-id (op:deposit-id "pk(x)") :amount 400000 :fees (op:make-fees) :descriptor "pk(x)"))))
              (nd::dormancy-accept a la m (u:sha256 (hx "0f")) 400000 :source-ledger (u:sha256 (hx "50")))))
        (let* ((acc (nd::record-latest la :dormancy-accept)) (vault (base-vault la))
               (pairs (funcall records acc (nd:node-pubkey a) (and real (pair-of w sl)) (op:field (op:update-op acc) :exit-address) w)))
          (sb-int:encapsulate 'nd::record-obligations 'theirs
                              (lambda (f node fork) (declare (ignore f))
                                (dolist (p (nth (or (position node ms) 99) pairs))
                                  (nd::commit-update node fork (nd::new-update node fork (list :type :obligation-record :source-notice-update (up:encode-update (first p))
                                                                                               :source-qb-update (up:encode-update (second p))))))))
          (unwind-protect (progn (lapse-and-arm w ms) (second-winner w ms))
            (sb-int:unencapsulate 'nd::record-obligations 'theirs))
          (values w (apply #'spender-of w vault) entry ms acc))))))

(with-gate ("a confiscation pays no migration one member invented")
  (multiple-value-bind (w tx) (confiscate-with "s3-inv" (lambda (acc to real spk w) (declare (ignore real))
                                                          (list (list (forged-pair acc to (list (liar-entry 9000000)) (w-fund w (hx "bad1") 400 spk) 0))))
                                               :real nil)
    (declare (ignore w))
    (check "it confirmed" tx)
    (check-equal "the liar is paid" (and tx (paid-to tx (k-spk (liar-entry 1)))) 0)
    (check-equal "and nothing of its was swept" (and tx (length (btx:tx-inputs tx))) 1)))

(with-gate ("an honest member's record of the real migration is paid, whatever stands beside it")
  (dolist (c (list (list "alone" (lambda (acc to real spk w) (declare (ignore acc to spk w)) (list (list real))))
                   (list "recorded by all" (lambda (acc to real spk w) (declare (ignore acc to spk w)) (list (list real) (list real) (list real))))
                   (list "recorded twice by one" (lambda (acc to real spk w) (declare (ignore acc to spk w)) (list (list real real))))
                   (list "beside invented ones"
                         (lambda (acc to real spk w)
                           (let* ((qo (op:update-op (second real))) (m (op:field qo :migration-manifest)) (src (up:update-ledger-id (second real)))
                                  (bad (list (forged-pair acc to (list (liar-entry 9000000)) (w-fund w (hx "bad1") 400 spk) 0)
                                             ;; the real output, signed for again with another amount
                                             (forged-pair acc to (list (list* :amount 419000 (loop for (k v) on (first m) by #'cddr unless (eq k :amount) append (list k v))))
                                                          (op:field qo :new-outpoint-txid) (op:field qo :migration-vout) :id src)
                                             (forged-pair acc to m (op:field qo :new-outpoint-txid) (op:field qo :migration-vout) :id src)
                                             ;; an output the vault cannot spend, and one that is on no chain
                                             (forged-pair acc to m (w-fund w (hx "bad2") 420 (k-spk (liar-entry 1))) 0 :id src)
                                             (forged-pair acc to m (u:sha256 (hx "dead")) 0 :id src))))
                             (list bad (list real) (reverse bad)))))))
    (multiple-value-bind (w tx e) (confiscate-with (format nil "s3-~a" (substitute #\- #\Space (first c))) (second c))
      (declare (ignore w))
      (check (format nil "~a: it confirmed" (first c)) tx)
      (when tx
        (check-equal "  the deposit is paid, once" (loop for o in (btx:tx-outputs tx) when (equalp (btx:txout-script o) (k-spk e)) collect (btx:txout-value o)) (list (nth-value 1 (lg:owed-spk-sats e))))
        (check-equal "  the migration's output was swept" (length (btx:tx-inputs tx)) 2)
        (check-equal "  nobody else is" (paid-to tx (k-spk (liar-entry 1))) 0)))))


(defun s3-drive (ms) (dolist (m ms) (nd::drive-accusations m)))

(with-gate ("a receiver has its response window to answer, from when its members could first judge the proof")
  ;; Its members judge, and the source's ledger was kept from the relays until the deadline had passed.
  (loop for answers in '(t nil) do
    (multiple-value-bind (w a ms la) (offer-world (format nil "s3-late-~a" answers))
      (multiple-value-bind (s sl) (add-source w ms)
        (setf (w-nodes w) (append (w-nodes w) (list s)))
        (multiple-value-bind (dep txid) (migrate w s sl ms a la)
          (mine w 80)
          (nd:credit-onchain a la (w-dep w) 1000 :txid (u:sha256 (hx "f1")))
          (let* ((real (pair-of w sl)) (proof (migration-proof la a real (second (gethash txid (w-txs w))))) (window (fr:answer-window proof (reverse (nd:record-history la)))) (sid (nd:record-id-hex sl))
                 (from *height*))
            (check-equal "the window is the receiver's own terms" window 72)
            (dolist (m ms) (nd::dispatch-fraud m proof))
            (check "they judge it, and do not enter yet" (and (first (verdict (first ms) la proof)) (notany (lambda (m) (disputing-p m w)) ms)))
            ;; a copy that anybody can spoil (the chain it carries is no part of its hash) ends nothing, before it or after
            (dolist (m ms)
              (dolist (copy (spoiled proof))
                (check "the copy has its hash" (equalp (fr:proof-hash copy) (fr:proof-hash proof)))
                (ignore-errors (nd::dispatch-fraud m copy))))
            (check "the proof still waits for its answer" (every (lambda (m) (= 1 (hash-table-count (nd::accusations m)))) ms))
            ;; one unpaid migration is accused once, however many updates the accused signs after it
            (incf *height* 10)
            (nd:credit-onchain a la (w-dep w) 1000 :txid (u:sha256 (hx "f2")))
            (let ((later (migration-proof la a real (second (gethash txid (w-txs w))))))
              (check "a later update makes another proof" (not (equalp (fr:proof-hash later) (fr:proof-hash proof))))
              (dolist (m ms)
                (nd::dispatch-fraud m later)
                (check-equal "of one accusation, whose window is the first one's"
                             (loop for a being the hash-values of (nd::accusations m) collect (getf a :until)) (list (+ from window)))))
            (setf *height* (+ from window -1)) (s3-drive ms)
            (check "nor a block before the window closes" (notany (lambda (m) (disputing-p m w)) ms))
            ;; one that was down, or could not judge, past the time it is kept once judged still has it
            (unless answers
              (let ((m (first ms)))
                (setf *height* (+ from window 200))
                (let ((*chain-read* nil)) (s3-drive (list m)))
                (check "not judged, it is held" (= 1 (hash-table-count (nd::accusations m))))
                (check "and nothing entered" (not (disputing-p m w)))
                ;; nor when its source cannot be read, and the proof held brings none of it
                (let ((held (gethash sid (nd::node-ledgers m))))
                  (remhash sid (nd::node-ledgers m))
                  (sb-int:encapsulate 'nd::ledger-updates-from-relays 'unread
                                      (lambda (f node id &rest keys) (if (string-equal id sid) (error "the relays do not answer") (apply f node id keys))))
                  (unwind-protect
                       (progn (check "the proof held brings no source" (notany (lambda (a) (fr::carried-source-chain (fr:json->proof (w:parse-json (getf a :proof)))))
                                                                               (loop for a being the hash-values of (nd::accusations m) collect a)))
                              (s3-drive (list m))
                              (check "its source not read: no verdict, and it is held" (= 1 (hash-table-count (nd::accusations m))))
                              (check "still nothing entered" (not (disputing-p m w))))
                    (sb-int:unencapsulate 'nd::ledger-updates-from-relays 'unread)
                    (when held (setf (gethash sid (nd::node-ledgers m)) held))))))
            ;; a member that restarts remembers when it saw it first
            (when answers
              (nd::dispatch-fraud a (fr:with-source-chain proof (reverse (nd:record-history sl))))
              (check "the accused, shown the proof, credits the migration" (plusp (or (balance-on w a dep) 0)))
              (check "late, it answers the proof" (null (first (verdict (first ms) la proof)))))
            (setf *height* (+ from window)) (s3-drive ms)
            (if answers
                (check "nobody disputes it" (and sid (notany (lambda (m) (disputing-p m w)) ms)))
                (progn
                  (check "unanswered, every member disputes it" (every (lambda (m) (disputing-p m w)) ms))
                  (check-signals "and cosigns no credit after it" error (nd::dormancy-credit a la sid))))))))))

;; A source of 5,000 updates takes more than a minute to read and fold (2026-12-17).
(with-gate ("the worker goes on while the ledger a proof rests on is read")
  (multiple-value-bind (w a ms la) (offer-world "s3-aside")
    (multiple-value-bind (s sl) (add-source w ms)
      (setf (w-nodes w) (append (w-nodes w) (list s)))
      (multiple-value-bind (dep txid) (migrate w s sl ms a la)
        (declare (ignore dep))
        (mine w 80)
        (nd:credit-onchain a la (w-dep w) 1000 :txid (u:sha256 (hx "f1")))
        (let* ((proof (migration-proof la a (pair-of w sl) (second (gethash txid (w-txs w))))) (m (first ms)) (reads 0) (during nil) (reading nil) (worker nil)
               (wait (lambda (f) (loop repeat 200 until (funcall f) do (sleep 0.05)) (funcall f))))
          (sb-int:encapsulate 'nd::source-chains 'test
                              (lambda (f &rest args)
                                (incf reads) (setf reading t) (sleep 1.5)
                                (multiple-value-prog1 (apply f args) (setf reading nil))))
          (unwind-protect
               (progn
                 (setf worker (bt:make-thread (lambda () (nd::worker-loop m))) (nd::node-worker m) worker)
                 (nd::enqueue-proof m (lambda () (nd::dispatch-fraud m proof)))
                 (check "its source is being read" (funcall wait (lambda () reading)))
                 (nd::enqueue m (lambda () (setf during (if reading :during :after))))
                 (check "what else the worker has to do is done meanwhile" (funcall wait (lambda () during)))
                 (check-equal "not after it" during :during)
                 (nd::enqueue-proof m (lambda () (nd::dispatch-fraud m proof)))     ; heard again
                 (check "then the proof is judged: it waits for its answer" (funcall wait (lambda () (= 1 (hash-table-count (nd::accusations m))))))
                 (check "and no longer for the chain" (funcall wait (lambda () (zerop (hash-table-count (nd::node-parked-proofs m))))))
                 (check "nothing is being read any more" (funcall wait (lambda () (null (nd::node-slow-now m)))))
                 (check "nor was it for each time it was heard" (<= reads 2) reads))
            (setf (nd::node-worker m) nil)
            (when worker (ignore-errors (bt:destroy-thread worker)))
            (sb-int:unencapsulate 'nd::source-chains 'test)))))))

;; One answers cosign requests, the other is the watch: neither waits while a long ledger is read.
(with-gate ("the credit of a migration from a long ledger is cosigned, and a held accusation judged")
  (multiple-value-bind (w a ms la) (offer-world "s3-long")
    (multiple-value-bind (s sl) (add-source w ms)
      (let* ((m (first ms)) (slow nil) (wait nd::*reading-wait*))
        (multiple-value-bind (dep txid) (migrate w s sl ms a la)
          (declare (ignore dep))
          (sb-int:encapsulate 'nd::source-chains 'test (lambda (f &rest args) (when slow (sleep 3)) (apply f args)))
          (unwind-protect
               (destructuring-bind (notice qb) (pair-of w sl)
                 (setf nd::*reading-wait* 0.3 slow t)
                 (flet ((timed (fn) (let* ((from (get-internal-real-time)) (said (handler-case (funcall fn) (error (e) (princ-to-string e)))))
                                      (values said (/ (- (get-internal-real-time) from) internal-time-units-per-second)))))
                   (let ((credit (list :type :migration-credit :source-notice-update (up:encode-update notice) :source-qb-update (up:encode-update qb))))
                     (multiple-value-bind (said took) (timed (lambda () (nd::check-migration-credit m (nd:record-ledger (base m w)) credit)))
                       (check "asked to cosign the credit, a member that has yet to read the source says so" (and (stringp said) (search "not yet" said)) said)
                       (check "at once" (< took 2) took))
                     (sleep 3.5)
                     (multiple-value-bind (said took) (timed (lambda () (nd::check-migration-credit m (nd:record-ledger (base m w)) credit)))
                       (check-equal "asked again, it would cosign" said t)
                       (check "at once too" (< took 2) took)))
                   (mine w 80)
                   (nd:credit-onchain a la (w-dep w) 1000 :txid (u:sha256 (hx "f2")))
                   (let ((m (second ms)) (proof (migration-proof la a (list notice qb) (second (gethash txid (w-txs w))))))
                     (setf slow nil)
                     (nd::dispatch-fraud m proof)
                     (check-equal "the proof waits for its answer" (hash-table-count (nd::accusations m)) 1)
                     (mine w 80)
                     (clrhash (nd::node-readings m))
                     (setf slow t)
                     (multiple-value-bind (said took) (timed (lambda () (nd::drive-accusations m)))
                       (declare (ignore said))
                       (check "its window closed: the watch does not wait for the source" (< took 2) took)
                       (check-equal "and the accusation is held" (hash-table-count (nd::accusations m)) 1)
                       (check "undecided" (not (disputing-p m w))))
                     (sleep 3.5)
                     (nd::drive-accusations m)
                     (check "once it is read, the member disputes" (disputing-p m w)))))
            (setf nd::*reading-wait* wait)
            (sb-int:unencapsulate 'nd::source-chains 'test)))))))

(defun reading-takes (ids fn)
  "To read one of the ledgers IDS whole on the relays calls FN first."
  (sb-int:encapsulate 'nd::ledger-updates-from-relays 'test
                      (lambda (f node id &rest args) (when (and (null args) (member id ids :test #'string=)) (funcall fn)) (apply f node id args))))

;; Ledgers of 10,000 updates and more take half a minute and longer to read, and others pick them: the receiver of
;; our migration, an operator about to be disputed, or anybody, in a proof that names one.
(with-gate ("no thread waits for a long ledger that others picked")
  (multiple-value-bind (w a ms la) (offer-world "s3-picked")
    (multiple-value-bind (s sl) (add-source w ms)
      (migrate w s sl ms a la)
      (let* ((m (first ms)) (slow 3) (wait nd::*reading-wait*) (began nil))
        (setf (nd::node-block-hash-fn s) (lambda (h) (w-block h)))
        (reading-takes (list (w-id w) (nd:record-id-hex sl)) (lambda () (setf began t) (sleep slow)))
        (unwind-protect
             (flet ((timed (fn) (let* ((from (get-internal-real-time)) (said (handler-case (multiple-value-list (funcall fn)) (error (e) (princ-to-string e)))))
                                  (values said (/ (- (get-internal-real-time) from) internal-time-units-per-second)))))
               (setf nd::*reading-wait* 0.3)
               (multiple-value-bind (said took) (timed (lambda () (nd::drive-migration-watch s)))
                 (declare (ignore said))
                 (check "the migration watch reads the receiver's ledger" began)
                 (check "and does not wait for it" (< took 2) (float took)))
               ;; anybody's: it is judged on the worker
               (let ((proof (list :type :unauthorized-vault-spend :accused (nd:node-pubkey-hex a) :ledger-id (nd:record-id-hex la)
                                  :evidence (list :spent-ledger-id (nd:record-id-hex sl) :governing-quorumbegin-seq 1 :spend-block-hash (w-block 5) :prevouts '()
                                                  :spend-tx-hex (u:bytes->hex (btx:serialize-tx (btx:make-tx :version 2 :locktime 0 :outputs (list (btx:make-txout :value 0 :script (hx "6a")))
                                                                                                  :inputs (list (btx:make-txin :prev-hash (u:sha256 (hx "77")) :prev-index 0 :script (hx "") :sequence 0)))))))))
                 (multiple-value-bind (said took) (timed (lambda () (nd::vault-spend-proof-verdict m proof)))
                   (check-equal "a proof that names a long ledger is undecided" (third said) :unknown)
                   (check "at once" (< took 2) (float took)))
                 (sleep 3.5)
                 (check "and judged once that is read" (not (third (timed (lambda () (nd::vault-spend-proof-verdict m proof))))))
                 ;; the reading has a thread of its own, and what it knows goes with what it read
                 (clrhash (nd::node-readings m)) (clrhash (nd::node-vault-spend-verdicts m)) (setf nd::*reading-wait* 5 slow 0)
                 (sb-int:encapsulate 'nd::source-chains 'cut (lambda (f &rest args) (multiple-value-prog1 (apply f args) (setf nd::*cut-read* t))))
                 (check-equal "not on a part of it, though: the relays did not finish" (third (multiple-value-list (nd::vault-spend-proof-verdict m proof))) :unknown)
                 (clrhash (nd::node-readings a))
                 (check "nor is a migration missing that is not in that part"
                        (handler-case (progn (nd::migration-source-updates a (list :hash (hx "00")) (nd:record-id-hex sl)) nil) (nd::chain-unread () t)))
                 (sb-int:unencapsulate 'nd::source-chains 'cut)))
          (setf nd::*reading-wait* wait)
          (sb-int:unencapsulate 'nd::source-chains 'cut)
          (sb-int:unencapsulate 'nd::ledger-updates-from-relays 'test))))))

(defun answers-heard (w)
  "A function of an event id: the response to it that went over W's bus from now on, or NIL.  (The bus keeps none.)"
  (let ((heard (make-hash-table :test #'equal :synchronized t)))
    (bus:bus-subscribe (w-bus w) (cl-nostr.filter:make-filter :kinds (list w:+kind-response+))
                       (lambda (e) (setf (gethash (cl-nostr.event:first-tag-value e "e") heard) e)))
    (lambda (id) (values (gethash id heard)))))

;; Anybody sends a false proof that an operator signed a theft of a ledger's vault, and names any ledger; or asks, as
;; an operator, for our consent on one.  The worker, which answers every consent request, read it whole: one of 10,000
;; updates took half a minute, and there is no end of such messages.
(with-gate ("consent requests are answered under a stream of messages that name long ledgers")
  (dolist (what '(:false-proofs :consent-requests))
    (multiple-value-bind (w a ms la) (offer-world (format nil "s3-stream-~(~a~)" what))
      (let* ((m (first ms)) (own (nd:record-id-hex (nd::own-ledger m))) (named 0) (reads 0) (stop nil) (worker nil) (sender nil) (slowest 0) (late 0) (consents 0) (answered (answers-heard w))
             (stranger 987654321987654321)
             (tx (u:bytes->hex (btx:serialize-tx (btx:make-tx :version 2 :locktime 0 :outputs (list (btx:make-txout :value 0 :script (hx "6a")))
                                                              :inputs (list (btx:make-txin :prev-hash (u:sha256 (hx "77")) :prev-index 0 :script (hx "") :sequence 0)))))))
        (sb-int:encapsulate 'nd::ledger-updates-from-relays 'test
                            (lambda (f node id &rest args) (when (search "fa15e" id) (incf reads) (sleep 8)) (apply f node id args)))
        (unwind-protect
             (flet ((asks (key ledger operator)
                      (w:request-event key own "consent_request" (w:json-object "operator_ledger_id" ledger "operator_pubkey" operator "n" (random 1000000000)))))
               (setf worker (bt:make-thread (lambda () (nd::worker-loop m))) (nd::node-worker m) worker
                     sender (bt:make-thread
                             (lambda ()
                               (loop until stop
                                     do (let ((id (format nil "fa15e~59,'0x" (incf named))))
                                          (if (eq what :false-proofs)
                                              (let ((proof (list :type :unauthorized-vault-spend :accused (nd:node-pubkey-hex a) :ledger-id (nd:record-id-hex la)
                                                                 :evidence (list :spent-ledger-id id :governing-quorumbegin-seq 1
                                                                                 :spend-block-hash (w-block 5) :prevouts '() :spend-tx-hex tx))))
                                                (nd::enqueue-proof m (lambda () (nd::dispatch-fraud m proof))))
                                              ;; each under a key of its own: they cost nothing
                                              (let ((k (w:even-y-privkey (tk (+ stranger named)))))
                                                (bus:bus-publish (w-bus w) (asks (w:nostr-keypair k) id (u:bytes->hex (up:compressed-pubkey k)))))))
                                        (sleep 0.1)))))
               (sleep 1)
               (dotimes (i 12)
                 (let ((event (asks (nd::node-keypair a) (w-id w) (nd:node-pubkey-hex a))) (from (get-internal-real-time)))
                   (bus:bus-publish (w-bus w) event)
                   (loop repeat 1000 until (funcall answered (cl-nostr.event:event-id event)) do (sleep 0.01))
                   (let ((took (/ (- (get-internal-real-time) from) internal-time-units-per-second)))
                     (setf slowest (max slowest took))
                     (when (> took 4) (incf late)))
                   (let ((e (funcall answered (cl-nostr.event:event-id event))))
                     (when (and e (search "CONSENT_GRANTED" (cl-nostr.event:event-content e))) (incf consents))))
                 (sleep 0.5))
               (check (format nil "~(~a~): the ledgers they name are read meanwhile" what) (>= reads 2) (list named reads))
               (check (format nil "~(~a~): every request of an operator of ours is answered within 4 s" what) (zerop late) (list late (float slowest)))
               (check-equal (format nil "~(~a~): and with a consent" what) consents 12)
               (check-equal "what we read for ourselves keeps its places" (hash-table-count (nd::node-readings m)) 0))
          (setf stop t)
          (when sender (ignore-errors (bt:join-thread sender)))
          (setf (nd::node-worker m) nil)
          (when worker (ignore-errors (bt:destroy-thread worker)))
          (sb-int:unencapsulate 'nd::ledger-updates-from-relays 'test))))))

;; The stream of one key has one place, so an operator we have not met gets its turn.
(with-gate ("nobody's stream of consent requests shuts out an operator whose ledger we do not hold")
  (multiple-value-bind (w a ms la) (offer-world "s3-consent-turn")
    (declare (ignore ms))
    (let* ((o (w-node w (gen-priv w 60))) (own (nd:record-id-hex (nd:open-ledger o :reserves-id "genesis:o"))) (worker nil) (sender nil) (stop nil) (named 0)
           (answered (answers-heard w)) (stranger (tk 987654321987654321)) (key (w:nostr-keypair (w:even-y-privkey stranger)))
           (asks (lambda (key ledger operator) (w:request-event key own "consent_request" (w:json-object "operator_ledger_id" ledger "operator_pubkey" operator "ledger_sequence" 0 "n" (random 1000000000))))))
      (sb-int:encapsulate 'nd::ledger-updates-from-relays 'test (lambda (f node id &rest args) (when (search "fa15e" id) (sleep 4)) (apply f node id args)))
      (unwind-protect
           (progn (setf worker (bt:make-thread (lambda () (nd::worker-loop o))) (nd::node-worker o) worker
                        sender (bt:make-thread (lambda () (loop until stop do (bus:bus-publish (w-bus w) (funcall asks key (format nil "fa15e~59,'0x" (incf named))
                                                                                                                  (u:bytes->hex (up:compressed-pubkey (w:even-y-privkey stranger)))))
                                                                              (sleep 0.02)))))
                  (sleep 2)
                  (check "more than have a place" (> named 40) named)
                  (let ((event (funcall asks (nd::node-keypair a) (w-id w) (nd:node-pubkey-hex a))))
                    (bus:bus-publish (w-bus w) event)
                    (let ((answer (loop repeat 600 thereis (funcall answered (cl-nostr.event:event-id event)) do (sleep 0.01))))
                      (check "asked once, it consents" (and answer (search "CONSENT_GRANTED" (cl-nostr.event:event-content answer))) (and answer (cl-nostr.event:event-content answer)))))
                  (check "of a ledger the relays know nothing of, nothing is kept" (notany (lambda (id) (search "fa15e" id)) (alexandria:hash-table-keys (nd::node-ledgers o)))))
        (setf stop t)
        (when sender (ignore-errors (bt:join-thread sender)))
        (setf (nd::node-worker o) nil)
        (when worker (ignore-errors (bt:destroy-thread worker)))
        (sb-int:unencapsulate 'nd::ledger-updates-from-relays 'test)))))

;; Such a request is taken up again once the ledger is read, and the operator gets its consent.
(with-gate ("an operator whose long ledger we do not hold gets our consent")
  (multiple-value-bind (w a ms la) (offer-world "s3-consent-long")
    (declare (ignore ms))
    (let* ((o (w-node w (gen-priv w 60))) (own (nd:record-id-hex (nd:open-ledger o :reserves-id "genesis:o"))) (worker nil) (answered (answers-heard w))
           (event (w:request-event (nd::node-keypair a) own "consent_request"
                                   (w:json-object "operator_ledger_id" (w-id w) "operator_pubkey" (nd:node-pubkey-hex a) "ledger_sequence" (lg:ledger-sequence (nd:record-ledger la))))))
      (reading-takes (list (w-id w)) (lambda () (sleep 3)))
      (unwind-protect
           (progn (setf worker (bt:make-thread (lambda () (nd::worker-loop o))) (nd::node-worker o) worker)
                  (bus:bus-publish (w-bus w) event)
                  (let ((answer (loop repeat 1500
                                      thereis (funcall answered (cl-nostr.event:event-id event))
                                      do (sleep 0.01))))
                    (check "it answers" answer)
                    (check "and consents" (and answer (search "CONSENT_GRANTED" (cl-nostr.event:event-content answer))) (and answer (cl-nostr.event:event-content answer)))))
        (setf (nd::node-worker o) nil)
        (when worker (ignore-errors (bt:destroy-thread worker)))
        (sb-int:unencapsulate 'nd::ledger-updates-from-relays 'test)))))

(with-gate ("an arm waits for a long source, and not past its window")
  ;; The operator about to be disputed picked the ledger its accept names.
  (dolist (late '(nil t))
    (multiple-value-bind (w a ms la) (offer-world (format nil "s3-arm~a" late))
     (let ((others (loop for i from 71 to 73 collect (w-node w (gen-priv w i)))))     ; our members hold no replica of the source
      (dolist (o others) (nd:open-ledger o :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex o))))
      (multiple-value-bind (s sl) (add-source w others)
        (migrate w s sl others a la)
        (let* ((m (first ms)) (base (base m w)) (wait nd::*reading-wait*))
          (reading-takes (list (nd:record-id-hex sl)) (lambda () (sleep (if late 30 3))))
          (sb-int:encapsulate 'nd::drive-dispute-now 'test (constantly nil))   ; it would arm before we look
          (unwind-protect
               (flet ((timed (fn) (let* ((from (get-internal-real-time)) (said (handler-case (progn (funcall fn) t) (error (e) (princ-to-string e)))))
                                    (values said (/ (- (get-internal-real-time) from) internal-time-units-per-second)))))
                 (setf nd::*reading-wait* 0.3)
                 (nd::enter-dispute m base (lg:ledger-sequence (nd:record-ledger base)) :reason "equivocation")
                 (when late (setf *height* (1- (nd:dispute-arm-closes m base))))
                 (let ((fork (nd:find-fork m (w-id w) (nd:node-pubkey m))))
                   (flet ((recorded () (length (nd::fork-own-updates fork :obligation-record))))
                     (multiple-value-bind (said took) (timed (lambda () (nd::arm-dispute m fork)))
                       (check "the thread is not held" (< took 3) (float took))
                       (if late
                           (check-equal "its window about to close, it arms without the migration" said t)
                           (check "it does not arm yet" (and (stringp said) (search "not arming yet" said)) said))
                       (check-equal "no migration on the fork" (recorded) 0))
                     (unless late
                       (sleep 3.5)
                       (check-equal "once the source is read it arms" (timed (lambda () (nd::arm-dispute m fork))) t)
                       (check-equal "with the migration on its fork" (recorded) 1)))))
            (setf nd::*reading-wait* wait)
            (sb-int:unencapsulate 'nd::drive-dispute-now 'test)
            (sb-int:unencapsulate 'nd::ledger-updates-from-relays 'test))))))))

(defun flip-cosigners (u)
  "A copy of U with some of its cosigners' parity bytes flipped that still verifies; or NIL."
  (loop for mask from 1 below (ash 1 (length (up:update-cosignatures u)))
        do (let ((c (up:decode-update (up:encode-update u))))
             (loop for x in (up:update-cosignatures c) for i from 0
                   when (logbitp i mask) do (let ((k (copy-seq (up:cosig-pubkey x)))) (setf (aref k 0) (logxor 1 (aref k 0)) (up:cosig-pubkey x) k)))
             (when (and (up:authentic-p c) (equalp (up:chain-hash c) (up:chain-hash u))) (return c)))))

(with-gate ("a chain of which anybody copied every update is walked once")
  ;; Such a copy has its update's hash, so each is a fork, and at each fork both branches were walked to their
  ;; ends: 300 copies in a ledger of 1,000 updates made 1.5 s of reading 21.
  (multiple-value-bind (w a ms) (offer-world "s3-copies")
    (multiple-value-bind (s sl) (add-source w ms)
      (dotimes (i 400) (nd:append-operation s sl (list :type :quorum-join :operator-id (nd:node-pubkey a) :ledger-id "x" :membership-expires 5000)))
      (let* ((id (nd:record-id-hex sl)) (reader (first ms)) (us (nd::ledger-updates-from-relays reader id)) (copies (remove nil (mapcar #'flip-cosigners us))))
        (flet ((timed (us) (clrhash nd::*proved-chains*)
                 (let* ((from (get-internal-real-time)) (chain (nd::chain-proved-by reader id us)))
                   (values (mapcar #'up:chain-hash chain) (/ (- (get-internal-real-time) from) internal-time-units-per-second)))))
          (check "most updates can be copied" (> (length copies) 390) (length copies))
          (timed us)                    ; each signature is judged once
          (multiple-value-bind (chain took) (timed us)
            (multiple-value-bind (again with) (timed (append copies us))
              (check "the same chain" (equalp chain again) (length again))
              (check "in about the time" (< with (+ 1 (* 4 took))) (list (float took) (float with))))))))))

(with-gate ("the window is the receiver's own terms, though memory holds its ledger's newest update alone")
  (sb-int:encapsulate 'nd:append-operation 'terms
                      (lambda (f node rec o &rest more) (apply f node rec (if (eq (op:operation-type o) :quorum-add-member) (append o (list :service-response-blocks 160)) o) more)))
  (unwind-protect
       (multiple-value-bind (w a ms la) (offer-world "s3-cold" :dirs t)
         (multiple-value-bind (s sl) (add-source w ms)
           (setf (w-nodes w) (append (w-nodes w) (list s)))
           (multiple-value-bind (dep txid) (migrate w s sl ms a la)
             (declare (ignore dep))
             (mine w 170)
             (nd:credit-onchain a la (w-dep w) 1000 :txid (u:sha256 (hx "f1")))
             (let ((proof (migration-proof la a (pair-of w sl) (second (gethash txid (w-txs w))))) (from *height*) (m (first ms)))
               (dolist (m ms)
                 (let ((rec (base m w)) (nd::*history-retain* 1) (nd::*compact-threshold* 0))
                   (nd::save-record m rec)
                   (nd::compact-record rec (merge-pathnames (nd::record-file-name rec) (nd:node-data-dir m)) :force t)
                   (check-equal "a member holds the newest update alone" (length (nd::record-hot rec)) 1)))
               (check-equal "of itself that says nothing of the terms" (fr:answer-window proof (nd::record-hot (base m w))) 72)
               (dolist (m ms) (nd::dispatch-fraud m proof))
               (check-equal "the accused has its own 160 blocks" (loop for x being the hash-values of (nd::accusations m) collect (getf x :until)) (list (+ from 160)))
               (setf *height* (+ from 159)) (s3-drive ms)
               (check "nobody disputes it before" (notany (lambda (m) (disputing-p m w)) ms))
               (setf *height* (+ from 160)) (s3-drive ms)
               (check "and then all do" (every (lambda (m) (disputing-p m w)) ms))))))
    (sb-int:unencapsulate 'nd:append-operation 'terms)))

(with-gate ("a member's duty to enter on an uncredited migration runs from its accused's window later: the shared vector")
  (let* ((v (w:parse-json (uiop:read-file-string (vector-path "migration_dereliction.json")))) (us (lambda (l) (map 'list (lambda (h) (up:decode-update (hx h))) l))) (n 0)
         (blocks (map 'list (lambda (l) (uiop:split-string l :separator " ")) (w:jget v "blocks"))) (chain nil) (source (funcall us (w:jget v "source"))))
    (loop for o across (w:jget v "outputs") do (setf chain (output-line (uiop:split-string o :separator " ") (lambda (b) (parse-integer (third (find (u:bytes->hex b) blocks :key #'second :test #'equal)))) chain)))
    (loop for c across (w:jget v "cases") for p = (fr:json->proof (w:jget c "proof")) do
      (incf n)
      (check-equal (format nil "~a: its hash" (w:jget c "name")) (u:bytes->hex (fr:proof-hash p)) (w:jget c "proof_hash"))
      ;; whatever the chain its own caller is judged on
      (multiple-value-bind (ok why) (fr:verify-dispute-dereliction p (funcall us (w:jget c "member_ledger")) (constantly 1) :defrauded-updates (funcall us (w:jget v "defrauded_updates")) :output-in-block chain
                                                                   :source-chains (lambda (id carried) (declare (ignore id carried)) (list source)))
        (check-equal (format nil "~a~@[ (~a)~]" (w:jget c "name") why) (if ok "ok" "not derelict") (w:jget c "expect"))))
    (check-equal "every case" n 3)))

(with-gate ("a member remembers across a restart when it first judged a proof")
  (multiple-value-bind (w a ms la) (offer-world "s3-restart" :dirs t)
    (declare (ignore a))
    (let* ((m (first ms)) (proof (list :type :uncredited-onchain-payment :accused "02" :ledger-id (w-id w) :evidence (list :source-notice-update "" :source-qb-update "00" :proof-update "" :confirmed-at-block-hash (w-block 1)))))
      ;; an older build filed them by proof: of two about one migration the first window counts
      (setf (gethash "j" (nd::accusations m)) (list :until 5020 :mine nil :proof (w:json (fr:proof->json proof)))
            (gethash "k" (nd::accusations m)) (list :until 5000 :mine nil :proof (w:json (fr:proof->json proof))))
      (nd::save-accusations m)
      (setf (nd::node-accusations m) nil)
      (let* ((all (loop for a being the hash-values of (nd::accusations m) collect a)) (a (first all)))
        (check-equal "one of them, and its window" (mapcar (lambda (a) (getf a :until)) all) '(5000))
        (check "and the proof" (and la (equalp (fr:proof-hash (fr:json->proof (w:parse-json (getf a :proof)))) (fr:proof-hash proof))))))))

(with-gate ("a seated member's offer names a payment between strangers")
  ;; The evidence shows that a seated member cosigned an offer naming an address, and that the address
  ;; was paid: not that the operator made the offer, nor that anyone paid the operator.  The operator's
  ;; own signature is missing (DEP-10; docs/RULINGS.md 3).
  (multiple-value-bind (w a ms la) (offer-world "s3-offer")
    (let* ((m (first ms)) (payee (lot:key-path-spk (up:x-only (up:compressed-pubkey (tk 777777))))) (txid (w-fund w (hx "ee01") 9000 payee)))
      (incf *height*) (setf (second (gethash txid (w-txs w))) *height*)
      (let* ((block (w-block *height*)) (desc (getf (liar-entry 1) :descriptor)) (address (cl-consensus.encoding:segwit-encode "bcrt" 1 (subseq payee 2)))
             (offer-id (u:sha256 (hx "0ff3"))) (hash (u:sha256 (hx "11"))) (deadline (+ *height* 144))
             (sig (secp256k1-fast.schnorr:schnorr-sign (nd::node-priv m) (lg:offer-cosign-digest (w-id w) offer-id (op:deposit-id desc) (nd:node-pubkey a) address deadline hash)))
             (offer (w:json-object "offer_id" (u:bytes->hex offer-id) "deposit_id" (u:bytes->hex (op:deposit-id desc)) "operator_id" (nd:node-pubkey-hex a) "funding_address" address
                                   "deadline_block" deadline "cosigner_pubkey" (nd:node-pubkey-hex m) "cosigner_ledger_hash" (u:bytes->hex hash) "cosign_signature" (u:bytes->hex sig))))
        (mine w 80)
        (nd:credit-onchain a la (w-dep w) 1000 :txid (u:sha256 (hx "f1")))
        (let ((proof (offer-proof w offer desc txid block 9000)) (vault (base-vault la)))
          (nd::broadcast-fraud m proof)
          (dolist (x ms) (nd::dispatch-fraud x proof))
          (check "no member disputes the honest operator" (notany (lambda (x) (disputing-p x w)) ms))
          (dolist (x ms) (nd:drive-disputes x))
          (mine w 1)
          (when (nd:find-fork m (w-id w) (nd:node-pubkey m))
            (setf *height* (max *height* (1+ (nd:dispute-arm-closes m (nd:find-record m (w-id w))))))
            (second-winner w ms))
          (let ((tx (apply #'spender-of w vault)))
            (check "its vault pays the liar nothing" (or (null tx) (zerop (paid-to tx (k-spk (liar-entry 1))))))))))))

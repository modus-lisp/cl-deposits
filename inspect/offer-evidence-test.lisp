;;;; inspect/offer-evidence-test.lisp — DEP-06 §The payment, §The cosigner: whose offer, and what our own
;;;; chain says of its payment, through whole nodes (inspect/acquire-world.lisp).  The verdicts
;;;; themselves are inspect/vectors/offer_evidence.json, the confiscation offer_confiscation.json, both
;;;; shared with deposits-rust.
(in-package #:cl-deposits.test)
(load (merge-pathnames "acquire-world.lisp" (or *load-truename* *default-pathname-defaults*)))

(with-gate ("nobody outside the quorum, and nothing the chain does not hold, frames an honest operator")
  (multiple-value-bind (w a ms la) (offer-world "framed")
    ;; both under the operator's own signature: what stops these is the cosigner's seat and the chain
    (let* ((desc (nd::wallet-descriptor (w-wallet w))) (addr (cl-consensus.encoding:segwit-encode "tb" 1 (up:x-only (up:compressed-pubkey (tk 7))))) (own (nd::node-priv a))
           (by-stranger (made-up-offer w a (tk 777) addr :operator-key own)) (by-member (made-up-offer w a (nd::node-priv (second ms)) addr :operator-key own)))
      (multiple-value-bind (txid block) (pay-offer w by-stranger 9000)
        (mine w 80)
        (nd:credit-onchain a la (w-dep w) 1000 :txid (u:sha256 (hx "f1")))
        (flet ((refused (what offer txid sats)
                 (send-proof ms (offer-proof w offer desc txid block sats))
                 (check (format nil "~a: no member disputes the operator" what) (notany (lambda (m) (fork-of-ours w m)) ms) (last-log (first ms) "proof"))
                 (check (format nil "~a: and none waits to" what) (every (lambda (m) (zerop (hash-table-count (nd::node-parked-proofs m)))) ms))))
          (refused "a stranger's cosignature on a real payment" by-stranger txid 9000)
          (refused "a payment that never was" by-member (u:sha256 (hx "dead")) 9000)
          (refused "more than was paid" by-member txid 90000))))))

;; DEP-10 §Completion.  The evidence against an operator is its cosigned offer and any output that pays
;; the offer's address by its deadline: no completion need ever have been sent, and what the operator
;; remembers of the offer is nothing to a verifier.  This operator kept its offers in memory, credited
;; only when told, and only the first payment: restarted, or paid twice, it left a real payment
;; uncredited and the proof of it was true.
(with-gate ("an operator credits every payment its offers are owed, told or not, and across a restart")
  (multiple-value-bind (w a ms la) (offer-world "watched" :dirs t)
    (declare (ignorable ms la))
    (let* ((wallet (w-wallet w)) (dep (op:deposit-id (nd::wallet-descriptor wallet)))
           (offer (nd:wallet-make-offer wallet (w-id w) 4000))
           (balance (lambda (n) (lg:deposit-balance (lg:find-deposit (nd:record-ledger (base n w)) dep))))
           (credits (lambda (n) (length (nd::record-updates-of (base n w) :onchain-credit)))))
      (pay-offer w offer 3000 :seed "b1")
      (check-equal "a payment nobody named is credited by the watch" (list (nd::drive-offer-watch a) (funcall balance a)) '(1 3000000))
      (pay-offer w offer 2000 :seed "b2")
      (check-equal "and so is a second payment to the same offer" (list (nd::drive-offer-watch a) (funcall balance a)) '(1 5000000))
      (incf *height*)
      (check-equal "neither of them twice" (list (nd::drive-offer-watch a) (funcall credits a)) '(0 2))
      (let ((a (w-restart w a (gen-priv w 0))))
        (check "the restarted operator still holds the offer"
               (gethash (u:hex->bytes (w:jget offer "offer_id")) (nd::record-offers (base a w))))
        (let ((txid (pay-offer w offer 1500 :seed "b3")))
          (check "and honours a completion of a third payment"
                 (ignore-errors (nd:wallet-complete-offer wallet (w-id w) (w:jget offer "offer_id") (u:bytes->hex (reverse txid)) 0)))
          (check-equal "crediting it" (funcall balance a) 6500000)
          (incf *height*)
          (check-equal "once: its watch finds nothing left to credit" (list (nd::drive-offer-watch a) (funcall credits a)) '(0 3))
          ;; what the payments it had credited before the restart are known by
          (nd::complete-offer a (base a w) (u:hex->bytes (w:jget offer "offer_id")) txid 0)
          (check-equal "a completion repeated credits nothing more" (funcall credits a) 3))
        ;; past the deadline nothing is owed
        (setf *height* (+ (w:jget offer "deadline_block") 1))
        (pay-offer w offer 4000 :seed "b4")
        (check-equal "a payment confirmed after the deadline is not credited, however far the watch reads"
                     (list (loop repeat 12 sum (nd::drive-offer-watch a)) (funcall balance a) (nd::ow-scanned (nd::offer-watch-state a)))
                     (list 0 6500000 *height*))))))

;; The watch reads each block once and matches its outputs against every watched address.  It used to
;; ask bitcoind for the coins at each offer's address, a scantxoutset per offer per block: that flushes
;; the chainstate under cs_main (regtest, 2026-12: getblockcount waited 13 s behind back-to-back scans)
;; and cannot see a payment that was spent before it looked.
(with-gate ("the offer watch reads blocks: a spent payment, a reorganisation, a restart, and no call per offer")
  (multiple-value-bind (w a ms la) (offer-world "blocks" :dirs t)
    (declare (ignorable ms la))
    (clrhash *forks*)
    (let* ((wallet (w-wallet w)) (dep (op:deposit-id (nd::wallet-descriptor wallet)))
           (balance (lambda (n) (lg:deposit-balance (lg:find-deposit (nd:record-ledger (base n w)) dep))))
           (drain (lambda (n) (loop repeat 20 sum (nd::drive-offer-watch n))))
           (offer (nd:wallet-make-offer wallet (w-id w) 4000)))
      (funcall drain a)
      ;; paid, and spent again before the watch looks
      (let ((txid (pay-offer w offer 3000 :seed "c1")))
        (setf (gethash (okey txid 0) (w-spent w)) t)
        (check "the coin is gone from the UTXO set" (null (w-utxo w txid 0)))
        (check-equal "a payment spent before the watch saw it is credited" (list (nd::drive-offer-watch a) (funcall balance a)) '(1 3000000)))
      ;; chain calls: one read per new block, whatever the number of offers, and no UTXO scan
      (flet ((reads (blocks)
               (setf *block-reads* 0 *utxo-scans* 0)
               (dotimes (i blocks) (incf *height*) (nd::drive-offer-watch a))
               (list *block-reads* *utxo-scans*)))
        (check-equal "one offer: five blocks are five reads and no UTXO scan" (reads 5) '(5 0))
        (dotimes (i 12) (nd:wallet-make-offer wallet (w-id w) 300))   ; with the first, within the half of the room unbacked promises may hold
        (check-equal "thirteen offers" (hash-table-count (nd::record-offers (base a w))) 13)
        (check-equal "thirteen offers: five blocks are still five reads and no UTXO scan" (reads 5) '(5 0))
        (setf *block-reads* 0)
        (nd::drive-offer-watch a)
        (check-equal "and a pass with no new block reads none" *block-reads* 0))
      ;; a reorganisation: the block we scanned is replaced by one that pays the offer
      (let ((h *height*) (before (funcall balance a)))
        (setf (gethash h *forks*) "aa")
        (let ((txid (w-fund w (hx "c2") 2000 (nd:address->spk (w:jget offer "funding_address")))))
          (setf (second (gethash txid (w-txs w))) h))
        (incf *height*)
        (funcall drain a)
        (check-equal "a payment in the block that replaced one we had scanned is credited" (- (funcall balance a) before) 2000000)
        (check-equal "and the scan is back at the tip" (nd::ow-scanned (nd::offer-watch-state a)) *height*))
      ;; a credit that fails for now (no cosigner answers) is kept, not lost and not in the scan's way
      (let ((before (funcall balance a)))
        (dolist (m ms) (nd:stop-node m))
        (pay-offer w offer 1200 :seed "c4")
        (check-equal "with its quorum silent the payment is read and not credited"
                     (list (nd::drive-offer-watch a) (length (nd::ow-owed (nd::offer-watch-state a))) (nd::ow-scanned (nd::offer-watch-state a)))
                     (list 0 1 *height*))
        (loop for m in ms for i from 1 do (w-restart w m (gen-priv w i)))
        (check-equal "it is not tried again before a new block" (nd::drive-offer-watch a) 0)
        (incf *height*)
        (check-equal "and is credited at the next, the quorum back"
                     (list (nd::drive-offer-watch a) (- (funcall balance a) before) (nd::ow-owed (nd::offer-watch-state a)))
                     (list 1 1200000 nil)))
      (let ((scanned (nd::ow-scanned (nd::offer-watch-state a))) (before (funcall balance a)))
        (nd:stop-node a)
        (pay-offer w offer 1500 :seed "c3")
        (incf *height* 60)
        (let ((a (w-node w (gen-priv w 0) :dir t)))
          (setf (w-nodes w) (cons a (rest (w-nodes w))))
          (check-equal "the restarted watch knows where it stopped" (nd::ow-scanned (nd::offer-watch-state a)) scanned)
          (setf *block-reads* 0)
          (nd::drive-offer-watch a)
          (check-equal "it reads a bounded number of blocks a pass" *block-reads* nd::*offer-watch-blocks-per-pass*)
          (funcall drain a)
          (check-equal "and credits what was paid while it was down" (- (funcall balance a) before) 1500000)
          (check-equal "having read each block once" *block-reads* 61)
          ;; the scan on record lost: it starts again from the offers' own heights, and credits nothing twice
          (setf (nd::node-offer-watch a) (nd::make-offer-watch))
          (let ((credits (length (nd::record-updates-of (base a w) :onchain-credit))))
            (check-equal "a scan started over credits nothing twice"
                         (list (funcall drain a) (length (nd::record-updates-of (base a w) :onchain-credit)) (nd::ow-scanned (nd::offer-watch-state a)))
                         (list 0 credits *height*))))))))

(with-gate ("payments the operator never credited convict it, and the confiscation pays each")
  (multiple-value-bind (w ms proofs) (owed-world "owed")
    (let* ((id (w-id w)) (m (first ms)) (ids (mapcar (lambda (p) (u:bytes->hex (fr::offer-deposit-id p))) proofs)))
      (check "every member disputes it" (every (lambda (m) (fork-of-ours w m)) ms))
      (check-equal "and records each payment before it arms"
                   (mapcar (lambda (m) (length (nd::record-updates-of (fork-of-ours w m) :obligation-record))) ms) '(3 3 3))
      (flet ((built (m) (mapcar (lambda (o) (cons (btx:txout-value o) (u:bytes->hex (btx:txout-script o))))
                                (btx:tx-outputs (nd::build-confiscation m id :respectful (nd::dispute-respectful-p m id))))))
        (let* ((outs (built m)) (pays (remove-if-not (lambda (o) (member (car o) '(1414 1914 2914))) outs)))
          (check "every member builds the same" (every (lambda (m) (equal (built m) outs)) ms))
          ;; each less its own output's 86 sats
          (check-equal "by deposit id, and one deposit's by value" (mapcar #'car pays)
                       (if (string< (first ids) (third ids)) '(1914 2914 1414) '(1414 1914 2914)))
          (check-equal "each to its deposit's own script" (mapcar #'cdr pays)
                       (mapcar (lambda (v) (u:bytes->hex (lg:owed-spk-sats (fr::payment-entry (find (+ v 86) proofs :key (lambda (p) (fr::e p :amount-sats)))))))
                               (mapcar #'car pays))))
        (clrhash nd::*obligations-memo*)
        (let ((*chain-read* nil))
          (check-signals "none is built while the chain cannot show a payment" nd:node-error (built m)))
        (check "and it is once the chain can" (built m)))
      ;; what a restart forgets
      (clrhash (nd::node-obligation-proofs m))
      (let ((*chain-read* nil))
        (check "nor does a member arm on a payment it cannot read"
               (search "not arming yet" (handler-case (princ-to-string (nd::arm-dispute m (fork-of-ours w m) :round 2)) (error (e) (princ-to-string e))))))
      (nd::hold-entered-payment m (fork-of-ours w m))
      (check-equal "and then it holds the payment again" (length (gethash id (nd::node-obligation-proofs m))) 1)
      (let ((win (second-winner w ms)))
        (check "the members acquire the ledger" win)
        ;; what the winner owes, its confiscation having paid nothing (and swept, or not, a migration)
        (let* ((fork (or (winner-fork w win) (fork-of-ours w win))) (acquire (nd::record-latest fork :dispute-acquire))
               (accept (list :resolved nil :source (u:sha256 (hx "50")) :hash (u:sha256 (hx "55")) :expires 100000 :total 2000000))
               (entry (list :deposit-id (op:deposit-id "pk(x)") :amount 1000000 :descriptor "pk(x)" :fees (op:make-fees)))
               (qb (up:make-signed-update :operator-id (nd:node-pubkey win) :ledger-id (u:hex->bytes id) :seq 1 :prev-hash (u:sha256 (hx "51")) :block-height 1 :block-hash (u:sha256 (hx "52"))
                                         :message (op:encode-operation (list :type :quorum-begin :reserves-id "x" :spending-txid (u:sha256 (hx "53")) :new-outpoint-txid (u:sha256 (hx "beef")) :new-outpoint-vout 0
                                                                             :amount 0 :quorum-expiry 1 :ledger-hash (u:sha256 (hx "54")) :quorum-members '() :collateral-amount 0 :migration-vout 1
                                                                             :migration-manifest (list entry))))))
          (sb-int:encapsulate 'nd::migration-source-updates 'test (lambda (f &rest args) (declare (ignore f args)) (values qb qb)))
          (sb-int:encapsulate 'lg:migration-evidence 'test (lambda (f &rest args) (declare (ignore f args)) (values (op:update-op qb) (op:update-op qb) qb t)))
          (flet ((owed (&rest swept)
                   (multiple-value-list
                    (nd::residue-owed win fork acquire
                                      (btx:make-tx :version 2 :locktime 0 :outputs '()
                                                   :inputs (mapcar (lambda (txid) (btx:make-txin :prev-hash txid :prev-index 1 :script (hx "") :sequence 0)) swept)))))
                 (kinds (items) (mapcar (lambda (i) (list (getf i :kind) (getf i :duty) (getf i :msats))) items)))
            (unwind-protect
                 (progn (let ((*chain-read* nil))
                          (destructuring-bind (items undecided) (owed)
                            (check-equal "nothing is owed on records alone" items '())
                            (check-equal "but three payments are still to be read" (length undecided) 3)))
                        (check-equal "each payment its chain shows is" (kinds (first (owed)))
                                     (mapcar (lambda (p) (list :payment t (* 1000 (fr::e p :amount-sats)))) proofs))
                        (setf (lg:ledger-dormancy-accept (nd:record-ledger fork)) accept)
                        (let ((read (nd::node-tx-fn win)))
                          (dolist (silent (list (lambda (txid) (declare (ignore txid)) (values nil nil "bitcoind gave no answer")) (lambda (txid) (declare (ignore txid)) (error "timed out"))))
                            (setf (nd::node-tx-fn win) silent)
                            (destructuring-bind (items undecided) (owed)
                              (check "a migration our chain is not read for is not yet, not nothing"
                                     (and (notany (lambda (i) (eq (getf i :kind) :migration)) items) (some (lambda (u) (search "not read" u)) undecided)) undecided))
                            (check-equal "one the confiscation swept needs no reading" (first (kinds (first (owed (u:sha256 (hx "beef")))))) '(:migration t 1000000)))
                          (setf (nd::node-tx-fn win) read)
                          (check-equal "read, the chain says it was not made, and nothing waits" (second (owed)) '()))
                        (check-equal "a migration nothing shows to have been made is not" (count :migration (first (owed)) :key (lambda (i) (getf i :kind))) 0)
                        (check-equal "and one the confiscation swept is" (first (kinds (first (owed (u:sha256 (hx "beef")))))) '(:migration t 1000000)))
              (setf (lg:ledger-dormancy-accept (nd:record-ledger fork)) nil)
              (sb-int:unencapsulate 'nd::migration-source-updates 'test) (sb-int:unencapsulate 'lg:migration-evidence 'test))))))))

;; A relay that answers with its newest few, as relays do.
(defclass capped-bus (bus:mock-bus) ((cap :initform 10 :reader cap)
                                      (short :initform nil :accessor short-in)))   ; the answer, so many from now, that is cut short
(defmethod bus:bus-fetch ((b capped-bus) filter)
  (let ((all (stable-sort (copy-list (call-next-method)) #'< :key #'cl-nostr.event:event-created-at))) (if (and (short-in b) (zerop (decf (short-in b)))) (values (last all 2) :cut) (last all (cap b)))))

(with-gate ("false proofs crowd a true one out of nobody's reach")
  (multiple-value-bind (w a ms la) (offer-world "crowd")
    (let ((owed (owe w 3000 "a1")) (m (first ms)) (now (get-universal-time)) (nd::*parked-proofs-per-ledger* 4))
      (mine w 80)
      (nd:credit-onchain a la (w-dep w) 1000 :txid (u:sha256 (hx "f1")))
      (let* ((p (apply #'offer-proof w owed))
             ;; what anybody can make of it: the same offer, truly signed, and payments that never were
             (false (loop for i from 1 to 24 collect (let ((c (copy-tree p))) (setf (getf (getf c :evidence) :txid) (format nil "~64,'0x" i)) c)))
             (relay (make-instance 'capped-bus)) (parked (lambda () (gethash (w-id w) (nd::node-parked-proofs m)))))
        (setf (bus:mock-bus-events relay)     ; newest first; the true one is the oldest
              (reverse (loop for x in (cons p false) for at from 1800000000
                             collect (cl-nostr.event:build-event (nd::node-keypair m) w:+kind-fraud-proof+ (w:json (fr:broadcast->json x))
                                                                 :tags (list (list "d" (subseq (w-id w) 0 16))) :created-at at))))
        (check-equal "one answer of the relay does not hold it" (length (bus:bus-fetch relay (cl-nostr.filter:make-filter :kinds (list w:+kind-fraud-proof+)))) 10)
        (setf (nd::node-bus m) relay)
        (check-equal "read to the end, it is there" (let ((n 0)) (nd::map-fraud-events m (w-id w) (lambda (page) (incf n (length page)))) n) 25)
        (nd::note-newly-cosigned m t)     ; it has cosigned this ledger all along
        (let ((*chain-read* nil))
          (dolist (f (subseq false 0 4)) (nd::dispatch-fraud m f))
          (nd::dispatch-fraud m p)
          (check-equal "the set is full of false ones" (length (funcall parked)) 4)
          (check-equal "and no more are said to wait for a verdict" (length (nd:awaited m)) 4)
          (check "and the true one is not in it" (notany (lambda (e) (equalp (fr:proof-hash (getf e :proof)) (fr:proof-hash p))) (funcall parked))))
        ;; the true one is the oldest of 25, at ten a page: three pages, of which a pass reads one, and one is cut short
        (let ((pages (sb-ext:symbol-global-value 'nd::*fraud-event-pages*)) (at (+ now 90)) (ends '()))
          (unwind-protect
               (progn
                 (setf (sb-ext:symbol-global-value 'nd::*fraud-event-pages*) 2 (short-in relay) 4)
                 (loop repeat 9 until (fork-of-ours w m)
                       do (nd::rejudge-parked-proofs m (incf at 60))
                          (loop repeat 600 until (zerop (hash-table-count (nd::node-proof-catch-ups m))) do (sleep 0.05))
                          (push (car (gethash (w-id w) (nd::node-crowded-unread m))) ends)))
            (setf (sb-ext:symbol-global-value 'nd::*fraud-event-pages*) pages))
          (check "the chain back, it is read again to the end, and the member disputes" (fork-of-ours w m))
          (format t "    read down to: ~s~%" (reverse ends))
          (check "from where the last pass had come" (and (cdr ends) (apply #'<= (mapcar (lambda (e) (or e 0)) ends))))
          (loop repeat 4 do (nd::rejudge-parked-proofs m (incf at 60))
                            (loop repeat 600 until (zerop (hash-table-count (nd::node-proof-catch-ups m))) do (sleep 0.05)))
          (check "and no more once it was" (zerop (+ (hash-table-count (nd::node-crowded-unread m)) (hash-table-count (nd::node-crowded-proofs m))))))))))

;; Whoever sends them, and however long one takes.
(with-gate ("judging proofs takes a quarter of the worker's time, and what came after them goes first in the rest")
  (multiple-value-bind (w a ms la) (offer-world "share")
    (declare (ignore w a la))
    (let ((m (first ms)) (done '()) (from (get-internal-real-time)))
      (setf (nd::node-inbox m) '())
      (dotimes (i 3) (nd::enqueue-proof m (lambda () (sleep 0.2) (push :proof done))))
      (nd::enqueue m (lambda () (push :other done)))
      (nd::enqueue-proof m (lambda () (push :of-a-member done)) :first t)
      (let ((worker (bt:make-thread (lambda () (nd::worker-loop m)))))
        (unwind-protect
             (progn
               (loop repeat 200 until (= (length done) 5) do (sleep 0.05))
               (check-equal "in turn" (reverse done) '(:of-a-member :proof :other :proof :proof))
               (check "with three times as long between as each took" (>= (- (get-internal-real-time) from) (* 1.75 internal-time-units-per-second))))
          (bt:destroy-thread worker))))))

;; Copies of a true proof take every place a proof of its hash has, before it comes, and more of them come all the time.
(with-gate ("a stream of spoiled copies holds off no true proof")
  (multiple-value-bind (w a ms la) (offer-world "stream")
    (let ((owed (owe w 3000 "a1")) (m (first ms)) (relay (make-instance 'capped-bus)) (sent 0) (nd::*chain-rejudge-seconds* 2))
      (mine w 80)
      (nd:credit-onchain a la (w-dep w) 1000 :txid (u:sha256 (hx "f1")))
      (let ((p (apply #'offer-proof w owed)))
        (labels ((event (proof) (cl-nostr.event:build-event (nd::node-keypair a) w:+kind-fraud-proof+ (w:json (fr:broadcast->json proof))
                                                            :tags (list (list "d" (subseq (w-id w) 0 16))) :created-at (+ 1800000000 sent)))
                 (comes (proof)
                   (incf sent)
                   (let ((e (event proof))) (push e (bus:mock-bus-events relay)) (nd::handle-fraud m e)))
                 (spoiled ()           ; of the same hash, and waiting for an update that never comes
                   (let ((c (copy-tree p))) (setf (getf (getf c :evidence) :proof-sequence) (+ 1000000 sent)) c)))
          (check-equal "a copy has its hash" (fr:proof-hash (spoiled)) (fr:proof-hash p))
          (nd::note-newly-cosigned m t)
          (setf (nd::node-bus m) relay)
          (let ((*chain-read* nil))
            (loop repeat nd::*parked-proof-variants* do (comes (spoiled)))
            (comes p))
          (check-equal "the true one found no room" (length (gethash (w-id w) (nd::node-parked-proofs m))) nd::*parked-proof-variants*)
          (loop repeat 60 until (fork-of-ours w m)
                do (comes (spoiled))
                   (nd::rejudge-parked-proofs m)
                   (sleep 0.2))
          (check "it is read again and judged all the same" (fork-of-ours w m) sent))))))

;; Anybody can make a key, a ledger, and a proof that names it.
(with-gate ("proofs that come faster than they are judged take bounded room, and a true one among them is found")
  (multiple-value-bind (w a ms la) (offer-world "queue")
    (let* ((owed (owe w 3000 "a1")) (m (first ms)) (id (w-id w)) (relay (make-instance 'capped-bus))
           (comes (cdr (find-if (lambda (s) (eq (cdr s) (nd::node-subscription m))) (bus::subscriptions (nd::node-bus m)))))
           (stuck (bt:make-thread (lambda () (sleep 600)))))
      (mine w 80)
      (nd:credit-onchain a la (w-dep w) 1000 :txid (u:sha256 (hx "f1")))
      (let* ((p (apply #'offer-proof w owed))
             (events (loop for i from 0 to 400
                           collect (let ((c (copy-tree p)) (pad (if (> i 300) 300000 0)))
                                     (unless (= i 300) (setf (getf (getf c :evidence) :txid) (format nil "~64,'0x" i)))   ; the true one is the 300th
                                     (let ((j (fr:broadcast->json c)))
                                       (when (plusp pad) (setf (gethash "padding" j) (make-string pad :initial-element #\x)))
                                       (cl-nostr.event:build-event (nd::node-keypair a) w:+kind-fraud-proof+ (w:json j)
                                                                   :tags (list (list "d" (subseq id 0 16))) :created-at (+ 1800000000 i)))))))
        (nd::note-newly-cosigned m t)         ; it has cosigned this ledger all along
        (setf (nd::node-worker m) stuck)      ; busy with something long
        (dolist (e events) (funcall comes e))
        (check-equal "of 401 proofs 128 wait" (list (length (nd::node-inbox m)) (nd::node-fraud-queued m)) '(128 128))
        (check-equal "the rest are to be read from the first that found no room" (nd::node-fraud-missed m) 1800000128)
        (setf (nd::node-inbox m) '() (nd::node-fraud-queued m) 0 (nd::node-fraud-queued-bytes m) 0)
        (dolist (e (subseq events 301)) (funcall comes e))
        (check "large ones are fewer" (<= (nd::node-fraud-queued-bytes m) nd::*fraud-queue-bytes*))
        (check "but some" (< 5 (length (nd::node-inbox m)) 30))
        (setf (bus:mock-bus-events relay) (reverse events) (nd::node-bus m) relay)
        (bt:destroy-thread stuck)
        (setf (nd::node-worker m) (bt:make-thread (lambda () (nd::worker-loop m))))
        (loop repeat 600 while (or (nd::node-inbox m) (nd::node-busy m)) do (sleep 0.05))
        (check-equal "the queue is worked off, and the true one was not in it" (list (nd::node-fraud-queued m) (nd::node-fraud-queued-bytes m) (and (fork-of-ours w m) t)) '(0 0 nil))
        ;; three pages at a time, and the eighth answer is cut short
        (let ((pages (sb-ext:symbol-global-value 'nd::*fraud-event-pages*))
              (reread (lambda ()
                        (nd::rejudge-parked-proofs m (get-universal-time))
                        (loop repeat 1200 until (zerop (hash-table-count (nd::node-proof-catch-ups m))) do (sleep 0.05)))))
          (unwind-protect
               (progn
                 (setf (sb-ext:symbol-global-value 'nd::*fraud-event-pages*) 3 (short-in relay) 8)
                 (funcall reread)
                 (check "cut short, the rest is yet to be read" (and (nd::node-fraud-unread m) (not (fork-of-ours w m))))
                 (check "from where it was cut, not from the newest" (< 1800000300 (cdr (nd::node-fraud-unread m)) 1800000399))
                 (funcall reread))
            (setf (sb-ext:symbol-global-value 'nd::*fraud-event-pages*) pages)))
        (check "read on the relays, the member disputes on it" (fork-of-ours w m))
        (check "nothing is missed any more" (not (or (nd::node-fraud-missed m) (nd::node-fraud-unread m))))
        (bt:destroy-thread (nd::node-worker m))
        (setf (nd::node-worker m) nil)))))

(with-gate ("a proof one member heard is judged by all, off its DisputeEnter")
  (multiple-value-bind (w a ms la) (offer-world "carried")
    (let ((owed (owe w 3000 "a1")) (m (first ms)))
      (mine w 80)
      (nd:credit-onchain a la (w-dep w) 1000 :txid (u:sha256 (hx "f1")))
      ;; nobody else is sent it, and the relays have no event of it
      (nd::handle-fraud m (w:fraud-event (nd::node-keypair a) (w-id w) (u:bytes->hex (nd:node-pubkey a)) (fr:broadcast->json (apply #'offer-proof w owed))))
      (check "it enters" (fork-of-ours w m))
      (check-equal "there is no event of the proof" (count w:+kind-fraud-proof+ (bus:mock-bus-events (nd::node-bus m)) :key #'cl-nostr.event:event-kind) 0)
      (check "and so do the rest" (every (lambda (x) (fork-of-ours w x)) ms))
      (check "each once" (every (lambda (x) (= 1 (count-if (lambda (u) (eq (op:update-type u) :dispute-enter)) (nd::fork-own-pool (fork-of-ours w x) (nd:node-pubkey x))))) ms)))))

(with-gate ("proofs about ledgers we do not hold take no more room than one ledger's")
  (multiple-value-bind (w a ms la) (offer-world "strange")
    (let* ((owed (owe w 3000 "a1")) (m (first ms)) (id (w-id w)) (now (get-universal-time)) (nd::*fraud-event-pages* 200)
           (say (lambda (proof by at &optional (pad 0))
                  (let ((j (fr:broadcast->json proof)))
                    (when (plusp pad) (setf (gethash "padding" j) (make-string pad :initial-element #\x)))
                    (cl-nostr.event:build-event (nd::node-keypair by) w:+kind-fraud-proof+ (w:json j)
                                                :tags (list (list "d" (subseq (getf proof :ledger-id) 0 16))) :created-at at))))
           (held (lambda () (loop for set being the hash-values of (nd::node-parked-proofs m) append set)))
           (bytes (lambda () (reduce #'+ (funcall held) :key (lambda (p) (length (getf p :content))))))
           (wait (lambda () (loop repeat 600 until (zerop (hash-table-count (nd::node-proof-catch-ups m))) do (sleep 0.05)))))
      (mine w 80)
      (nd:credit-onchain a la (w-dep w) 1000 :txid (u:sha256 (hx "f1")))
      ;; 300 keys, each with its own ledger, accuse our operator of cosigning a fault there
      (flet ((strange (i pad)
               (let* ((by (nd:make-node :priv (tk (+ 90000 i)) :bus (bus:make-mock-bus)))
                      (u (up:make-signed-update :operator-id (nd:node-pubkey by) :ledger-id (u:sha256 (u:ascii->bytes (format nil "ledger ~a" i))) :seq 7
                                                :prev-hash (u:sha256 (hx "0f")) :block-height 1 :block-hash (u:sha256 (hx "0e"))
                                                :message (op:encode-operation (list :type :deposit-close :deposit-id (subseq (u:sha256 (hx "0d")) 0 16))))))
                 (up:sign-operator u (nd::node-priv by))
                 (funcall say (fr:make-non-conforming-cosignature-proof (nd:node-pubkey a) (u:sha256 (u:ascii->bytes (format nil "named ~a" i))) u 3)
                          by (+ 1800000000 i) pad))))
        (dotimes (i 300) (nd::handle-fraud m (strange i 0)))
        (check-equal "of 300 proofs 32 wait" (length (funcall held)) 32)
        (check-equal "under our own ledger, which is marked to be read again" (list (alexandria:hash-table-keys (nd::node-parked-proofs m)) (alexandria:hash-table-keys (nd::node-crowded-proofs m)))
                     (list (list id) (list id)))
        (clrhash (nd::node-parked-proofs m))
        (dotimes (i 60) (nd::handle-fraud m (strange i 40000)))
        (check "large ones are fewer" (< 0 (funcall bytes) (1+ nd::*parked-proof-bytes-per-ledger*)) (funcall bytes))
        (clrhash (nd::node-parked-proofs m)) (clrhash (nd::node-crowded-proofs m))
        ;; a true proof about a ledger we do not cosign yet, behind a crowd
        (let* ((rec (nd:find-record m id)) (p (apply #'offer-proof w owed)) (relay (make-instance 'capped-bus))
               (events (cons (funcall say p a 1800000000)
                             (loop for i from 1 to 60 collect (let ((c (copy-tree p))) (setf (getf (getf c :evidence) :txid) (format nil "~64,'0x" i)) (funcall say c a (+ 1800000000 i)))))))
          (nd::note-newly-cosigned m t)
          (remhash id (nd:node-ledgers m))
          (nd::rejudge-parked-proofs m now)
          (dolist (e events) (nd::handle-fraud m e))
          (check-equal "none of them is kept" (list (length (funcall held)) (hash-table-count (nd::node-crowded-proofs m))) '(0 0))
          (setf (bus:mock-bus-events relay) (reverse events) (nd::node-bus m) relay
                (gethash id (nd:node-ledgers m)) rec)
          (check "not disputed" (null (fork-of-ours w m)))
          (nd::rejudge-parked-proofs m (+ now 1)) (funcall wait)
          (check "once we cosign it, it is found, and the member disputes" (fork-of-ours w m)))
        (let ((nd::*log-lines-kept* 100))
          (dotimes (i 1000) (nd::log! m "line ~a" i))
          (check "what it logs of them it keeps the newest of" (and (<= 100 (length (nd:node-log m)) 200) (string= (first (nd:node-log m)) "line 999"))))
        ;; what answers a challenge, about ledgers nobody here holds
        (dotimes (i 200) (nd::note-arm-manifest m (format nil "~64,'0x" i) 1 "aa" '() "bb" '()))
        (check-equal "the manifests of 64 such ledgers are kept" (hash-table-count (nd::node-arm-manifests m)) 64)))))

;; What is not on a fork before its arm is not owed by the confiscation.  A relay that did not answer was
;; taken for one with no proofs, and the member armed at once without them.
(with-gate ("a member whose relays do not answer waits to arm, and not past its window")
  (multiple-value-bind (w a ms la) (offer-world "unread")
    (let ((m (first ms)) (late (second ms)) (silent (third ms)) (owed (list (owe w 3000 "a1") (owe w 2000 "a2"))))
      (mine w 80)
      (nd:credit-onchain a la (w-dep w) 1000 :txid (u:sha256 (hx "f1")))
      (let ((proofs (mapcar (lambda (o) (apply #'offer-proof w o)) owed)) (how (make-hash-table)))
        (sb-int:encapsulate 'nd::map-fraud-events 'silent
                            (lambda (f node id fn &rest more)
                              (case (gethash node how) (:short :short) (:cut (apply f node id fn more) :cut) (:error (error "no relay answers")) (t (apply f node id fn more)))))
        (flet ((armed (m) (let ((f (fork-of-ours w m))) (and f (nd::record-updates-of f :dispute-armed) t)))
               (recorded (m) (length (nd::record-updates-of (fork-of-ours w m) :obligation-record)))
               (drive (m) (nd:drive-disputes m)))
          (unwind-protect
               (progn
                 (setf (gethash m how) :short (gethash late how) :error (gethash silent how) :cut)
                 ;; the bus hands a proof to every member at once, so the second is one that came to none of them
                 (nd::broadcast-fraud m (first proofs))
                 (sb-int:encapsulate 'nd::dispatch-fraud 'missed (lambda (f &rest more) (declare (ignore f more)) nil))
                 (nd::broadcast-fraud m (second proofs))
                 (sb-int:unencapsulate 'nd::dispatch-fraud 'missed)
                 (dolist (m ms) (drive m))
                 (check "all three dispute" (every (lambda (m) (fork-of-ours w m)) ms))
                 (check-equal "an answer cut short, none, or one past the last page we read: none arms" (mapcar #'armed ms) '(nil nil nil))
                 (setf (gethash m how) nil)
                 (drive m)
                 (check-equal "read, it arms, with the payment only the relays told of on record" (list (armed m) (recorded m)) '(t 2))
                 (let ((closes (nd:dispute-arm-closes late (nd:find-record late (w-id w)))))
                   (setf *height* (- closes 3)) (dolist (m (rest ms)) (drive m))
                   (check-equal "three blocks before the window closes the others still wait" (mapcar #'armed (rest ms)) '(nil nil))
                   (setf *height* (- closes 2)) (dolist (m (rest ms)) (drive m))
                   (check-equal "two before, they arm with what they have" (mapcar (lambda (m) (list (armed m) (recorded m))) (rest ms)) '((t 1) (t 2)))
                   (check "and say what that may cost" (last-log late "WITHOUT ALL THAT MAY BE OWED"))))
            (sb-int:unencapsulate 'nd::map-fraud-events 'silent)))))))

(with-gate ("a proof our chain cannot judge yet is kept, and judged again")
  (multiple-value-bind (w a ms la) (offer-world "silent")
    (let ((owed (owe w 3000 "a1")) (m (first ms)) (now (get-universal-time)))
      (mine w 80)
      (nd:credit-onchain a la (w-dep w) 1000 :txid (u:sha256 (hx "f1")))
      (let ((p (apply #'offer-proof w owed)))
        (let ((*chain-read* nil))
          (nd::dispatch-fraud m p)
          (check "not disputed" (null (fork-of-ours w m)))
          (check-equal "but parked" (length (gethash (w-id w) (nd::node-parked-proofs m))) 1)
          ;; anyone can copy it with a term its hash does not cover spoiled
          (let ((copy (copy-tree p)))
            (setf (getf (getf copy :evidence) :cosign-signature) (make-string 128 :initial-element #\1))
            (check "a spoiled copy has its hash" (equalp (fr:proof-hash copy) (fr:proof-hash p)))
            (nd::dispatch-fraud m copy)
            (check-equal "and is refused without it" (length (gethash (w-id w) (nd::node-parked-proofs m))) 1))
          (check-equal "asked again only after a minute" (nd::rejudge-parked-proofs m (+ now 30)) 0)
          (check-equal "then asked" (nd::rejudge-parked-proofs m (+ now 90)) 1)
          (check-equal "and still parked" (length (gethash (w-id w) (nd::node-parked-proofs m))) 1))
        (check-equal "a minute later the chain answers" (nd::rejudge-parked-proofs m (+ now 180)) 1)
        (check "the member disputes" (fork-of-ours w m))
        (check "nothing waits any more" (null (gethash (w-id w) (nd::node-parked-proofs m))))
        ;; its DisputeEnter, as a cosigner of the lottery judges it
        (let* ((judge (second ms)) (fork (progn (nd::ledger-updates-from-relays judge (w-id w)) (nd:find-fork judge (w-id w) (nd:node-pubkey m))))
               (view (nd::dispute-view judge (w-id w) (nd::ledger-updates-from-relays judge (w-id w)))) (fork (or fork (nd:find-fork view (w-id w) (nd:node-pubkey m)))))
          (flet ((grounds () (clrhash (nd::node-grounds-verdicts judge)) (clrhash (nd::node-grounds-verdicts view)) (values (nd::arm-grounds view (w-id w) fork))))
            (check-equal "its grounds are unknown to a member whose chain is silent" (let ((*chain-read* nil)) (grounds)) :unknown)
            (check-equal "and good to one whose chain is not" (grounds) :grounded)))))))

(with-gate ("what a new operator credits is what its own chain holds")
  (multiple-value-bind (w a ms la) (offer-world "residue")
    (declare (ignore ms la))
    (let ((owed (owe w 3000 "a1")))
      ;; a migration its source recorded and never made
      (let ((conf (btx:make-tx :version 2 :locktime 0 :inputs (list (btx:make-txin :prev-hash (third owed) :prev-index 0 :script #() :sequence 0)) :outputs '())))
        (flet ((qb (txid sats) (list :new-outpoint-txid txid :migration-vout 0 :migration-manifest (list (list :amount (* 1000 sats))))))
          (check "nor a migration that never was" (not (nd::migration-paid-p a (qb (u:sha256 (hx "beef")) 3000) conf)))
          (check "but one the confiscation swept" (nd::migration-paid-p a (qb (third owed) 3000) conf))
          (let ((conf (btx:make-tx :version 2 :locktime 0 :inputs '() :outputs '())))
            (check "or one confirmed on its chain" (nd::migration-paid-p a (qb (third owed) 3000) conf))
            (check "not for less than it migrated" (not (nd::migration-paid-p a (qb (third owed) 3001) conf)))))))))

(with-gate ("bitcoind that does not know a transaction is told from one that did not answer")
  (flet ((why (says)
           (uiop:with-temporary-file (:pathname p :stream s :direction :output)
             (format s "echo '~a' >&2; exit 5~%" says) (finish-output s)
             (multiple-value-list (funcall (cl-deposits.daemon:bitcoin-cli-tx-fn (format nil "sh ~a" (namestring p))) (u:sha256 (hx "01")))))))
    (check-equal "unknown" (third (why "error code: -5: No such mempool or blockchain transaction. Use gettransaction for wallet transactions.")) nil)
    (check "not answered" (search "Could not connect" (or (third (why "error: Could not connect to the server")) "")))
    (check "nor when it says nothing" (third (why "")))))

;;; An offer paid again and again (2026-12-16, found by review; docs/ADVERSARIAL.md).  Every output that
;;; pays an offer's address by its deadline is owed its own credit, and the promise accounting holds the
;;; offer's maximum once.  Whoever held one offer paid it until the credits filled the reserves, then
;;; once more: the honest operator could not credit that payment, all three members disputed it on the
;;; proof, and the confiscation paid the payer back.  An operator now credits what its room holds, and
;;; 1 msat out of a slack nothing else may take when it holds nothing: DEP-06 judges that a credit names
;;; the output, not its amount.  What is owed for such a payment is still open, for a ruling.
(with-gate ("an offer paid past the ledger's room is credited what the room holds, and convicts no one")
  (multiple-value-bind (w a ms la) (offer-world "repeat")
    (let* ((payer (nd:make-wallet :priv (tk (gen-priv w 98)) :bus (w-bus w)))
           (id (w-id w)) (res (lg:ledger-reserves-amount (nd:record-ledger la)))
           (max (floor res 2000))
           (offer (nd:wallet-make-offer payer id max)) (desc (nd::wallet-descriptor payer))
           (paid (loop for i from 1 to 5 collect (multiple-value-list (pay-offer w offer max :seed (format nil "e~a" i)))))
           (credits (lambda () (loop for u in (reverse (nd::record-history la))
                                     when (eq (op:update-type u) :onchain-credit) collect (op:field (op:update-op u) :amount)))))
      (check-equal "a stranger gets one offer for half the room" max 7800)
      (check-signals "and no more than that" nd:node-error (nd:wallet-make-offer payer id (1+ max)))
      (loop repeat 85 do (nd::drive-offer-watch a) (mine w 1))
      (check-equal "five payments: one in full, what the room had left, then 1 msat each from the slack"
                   (funcall credits) (list (* 1000 max) (- (* 1000 max) nd::*repeat-credit-slack-msat*) 1 1 1))
      (check-equal "none is left owed" (nd::ow-owed (nd::offer-watch-state a)) nil)
      (check "the operator says what it holds back for the payer" (last-log a "owed back to its payer on the chain"))
      (nd:wallet-open-deposit (nd:make-wallet :priv (tk (gen-priv w 97)) :bus (w-bus w)) id)   ; any later update of the operator's
      (let ((proofs (loop for p in paid collect (offer-proof w offer desc (first p) (second p) max))))
        (check-equal "no payment's proof convicts"
                     (loop for p in proofs count (nd::verify-proof-here (first ms) p :history (reverse (nd:record-history la)))) 0)
        (dolist (p proofs) (nd::broadcast-fraud (first ms) p) (dolist (m ms) (nd::dispatch-fraud m p)))
        (check-equal "and no member disputes the operator" (count-if (lambda (m) (fork-of-ours w m)) ms) 0))
      ;; the limit: the slack is that many payments.  Past it the payment cannot be credited and convicts, as before.
      (check-equal "the slack left" (- res (lg:total-obligations (nd:record-ledger la))) (- nd::*repeat-credit-slack-msat* 3))
      (let ((nd::*repeat-credit-slack-msat* 0))
        (setf (lg:ledger-reserves-amount (nd:record-ledger la)) (lg:total-obligations (nd:record-ledger la)))
        (multiple-value-bind (txid block) (pay-offer w offer max :seed "e9")
          (loop repeat 80 do (nd::drive-offer-watch a) (mine w 1))
          (check-equal "with no slack left a payment stays owed" (length (nd::ow-owed (nd::offer-watch-state a))) 1)
          (let ((other (nd:make-wallet :priv (tk (gen-priv w 96)) :bus (w-bus w))))
            (check-signals "which the operator signs nothing to prove" nd:node-error (nd:wallet-open-deposit other id))
            (setf (getf (nd::node-adversary a) :withhold-credit) t)
            (nd:wallet-open-deposit other id))
          (check "and still convicts (OPEN: what such a payment is owed needs a ruling)"
                 (nd::verify-proof-here (first ms) (offer-proof w offer desc txid block max) :history (reverse (nd:record-history la)))))))))

;;; The slack as a setting, and the operator told while there is time (2026-12-16).
(with-gate ("the slack is a setting, and the operator is told when half of it is gone")
  (check-equal "1,000,000 msat unless it is set" (mapcar #'nd::slack-setting '(nil "" "x" "-1" "18446744073709551616")) (loop repeat 5 collect 1000000))
  (check-equal "what is set, zero too" (mapcar #'nd::slack-setting '("0" "1000" "18446744073709551615")) (list 0 1000 (1- (expt 2 64))))
  (check-equal "said at half, and at each half of that, once"
               (let ((last nil)) (loop for left from 10 downto 0 when (nd::slack-alarm-p 10 left last) do (setf last left) and collect left)) '(5 2 1 0))
  (check "a slack of nothing says nothing" (not (nd::slack-alarm-p 0 0 nil)))
  (multiple-value-bind (w a ms la) (offer-world "alarm")
    (declare (ignore ms))
    (let* ((nd::*repeat-credit-slack-msat* 6) (payer (nd:make-wallet :priv (tk (gen-priv w 98)) :bus (w-bus w)))
           (id (w-id w)) (res (lg:ledger-reserves-amount (nd:record-ledger la))) (max (floor res 2000)) (offer (nd:wallet-make-offer payer id max))
           (said (lambda () (last-log a "SLACK RUNNING OUT")))
           (pay (lambda (i) (pay-offer w offer max :seed (format nil "a~a" i)) (loop repeat 8 do (nd::drive-offer-watch a) (mine w 1)))))
      (dolist (i '(1 2 3 4)) (funcall pay i))
      (check "a full ledger and two payments past it: a third is gone, nothing said" (not (funcall said)))
      (funcall pay 5)
      (check "a third payment: half is gone, and it says so" (and (funcall said) (search "3 of 6 msat left" (funcall said))) (funcall said))
      (funcall pay 6)
      (check "not again at once" (search "3 of 6" (funcall said)))
      (funcall pay 7)
      (check "again when half of that is gone" (search "1 of 6" (funcall said)) (funcall said))))
  ;; Raised under a promise already made: whoever pays what was promised is credited it, not 999 sats less.
  (multiple-value-bind (w a ms la) (offer-world "raised")
    (declare (ignore ms))
    (let* ((id (w-id w)) (res (lg:ledger-reserves-amount (nd:record-ledger la))) (max (1- (floor res 2000)))
           (payer (nd:make-wallet :priv (tk (gen-priv w 98)) :bus (w-bus w))) (dep (nd:wallet-open-deposit payer id)) (offer nil)
           (credits (lambda () (loop for u in (reverse (nd::record-history la))
                                     when (eq (op:update-type u) :onchain-credit) collect (op:field (op:update-op u) :amount)))))
      (let ((nd::*repeat-credit-slack-msat* 1000))
        (setf offer (nd:wallet-make-offer payer id max))
        (nd:credit-onchain a la dep (- res (* 1000 max) 1000) :txid (u:sha256 (hx "c0"))))   ; the rest of the room
      (pay-offer w offer max :seed "c1")
      (loop repeat 8 do (nd::drive-offer-watch a) (mine w 1))
      (check-equal "the first payment whole, out of the slack" (second (funcall credits)) (* 1000 max))
      (check "and the operator is told what is left" (last-log a "1000 of 1000000 msat left"))
      (pay-offer w offer max :seed "c9")
      (loop repeat 8 do (nd::drive-offer-watch a) (mine w 1))
      (check-equal "a second payment of one takes 1 msat" (third (funcall credits)) 1)))
  ;; A payment whose credit failed when it was read, tried again after its offer closed, is held as a
  ;; promise: that room is its own to use.
  (multiple-value-bind (w a ms la) (offer-world "late")
    (declare (ignore ms))
    (let* ((id (w-id w)) (res (lg:ledger-reserves-amount (nd:record-ledger la))) (max (1- (floor res 2000)))
           (payer (nd:make-wallet :priv (tk (gen-priv w 98)) :bus (w-bus w))) (dep (nd:wallet-open-deposit payer id))
           (offer (nd:wallet-make-offer payer id max)) (owed (- res nd::*repeat-credit-slack-msat*)))
      (nd:credit-onchain a la dep (- owed (* 1000 max)) :txid (u:sha256 (hx "c0")))
      (let ((txid (pay-offer w offer max :seed "c1")) (h (nd::height a)) (st (nd::offer-watch-state a)))
        (mine w (+ 100 (- (w:jget offer "deadline_block") h)))
        (setf (nd::ow-scanned st) (nd::height a) (nd::ow-hashes st) nil
              (nd::ow-owed st) (list (list (hx (w:jget offer "offer_id")) txid 0 max h))))
      (nd::drive-offer-watch a)
      (check-equal "a payment credited after its offer closed is credited whole"
                   (lg:total-obligations (nd:record-ledger la)) owed))))

;;; One payment, credited once (2026-12-16, found by review).  A wallet names its payment (complete_offer)
;;; as the operator's watch reads the block.  Each found the output uncredited before the append lock
;;; and neither looked again under it: two OnchainCredits naming one outpoint, both cosigned, and 3000
;;; sats paid stood as 6000 on every replica.  An honest wallet does this by accident.
(with-gate ("a payment named by its wallet as the watch reads it is credited once")
  (multiple-value-bind (w a ms la) (offer-world "once" :dirs t)
    (declare (ignorable ms))
    (let* ((wallet (w-wallet w)) (dep (op:deposit-id (nd::wallet-descriptor wallet)))
           (offer (nd:wallet-make-offer wallet (w-id w) 4000)) (oid (w:jget offer "offer_id"))
           (balance (lambda (n) (lg:deposit-balance (lg:find-deposit (nd:record-ledger (base n w)) dep))))
           (credits (lambda () (length (nd::record-updates-of la :onchain-credit)))))
      (nd::drive-offer-watch a)
      (let ((txid (pay-offer w offer 3000 :seed "d1")) (answers '()))
        ;; a cosigner's answer takes a third of a second, as on a real relay
        (sb-int:encapsulate 'nd::handle-cosign 'slow (lambda (f &rest r) (sleep 0.3) (apply f r)))
        (unwind-protect
             (let ((threads (append (list (bt:make-thread (lambda () (nd::drive-offer-watch a))))
                                    ;; the wallet's own request, through the node's handler, twice over
                                    (loop repeat 2 collect (bt:make-thread (lambda () (push (ignore-errors (nd:wallet-complete-offer wallet (w-id w) oid (u:bytes->hex (reverse txid)) 0)) answers))))
                                    (list (bt:make-thread (lambda () (nd::drive-offer-watch a)))))))
               (mapc #'bt:join-thread threads))
          (sb-int:unencapsulate 'nd::handle-cosign 'slow))
        (check-equal "one credit on the ledger" (funcall credits) 1)
        (check-equal "3000 sats paid are 3000 sats owed, at the operator and at a member"
                     (list (funcall balance a) (funcall balance (first ms))) '(3000000 3000000))
        (check-equal "and the offer's own record holds it once" (length (getf (gethash (u:hex->bytes oid) (nd::record-offers (base a w))) :credits)) 1)
        ;; a crash between the credit and its record: the ledger holds the credit, the offer file does not
        (let ((txid2 (pay-offer w offer 1000 :seed "d2")))
          (sb-int:encapsulate 'nd::save-offers 'crash (lambda (f &rest r) (declare (ignore f r)) (error "the process died here")))
          (unwind-protect (nd::drive-offer-watch a) (sb-int:unencapsulate 'nd::save-offers 'crash))
          (check-equal "the second payment's credit is on the ledger" (funcall credits) 2)
          (let ((a (w-restart w a (gen-priv w 0))))
            (check-equal "restarted, the offer's record does not hold it"
                         (length (getf (gethash (u:hex->bytes oid) (nd::record-offers (base a w))) :credits)) 1)
            (setf (nd::node-offer-watch a) (nd::make-offer-watch))      ; and the watch reads the block again
            (loop repeat 20 do (nd::drive-offer-watch a))
            (ignore-errors (nd:wallet-complete-offer wallet (w-id w) oid (u:bytes->hex (reverse txid2)) 0))
            (check-equal "and still it is credited once"
                         (list (length (nd::record-updates-of (base a w) :onchain-credit))
                               (lg:deposit-balance (lg:find-deposit (nd:record-ledger (base a w)) dep)))
                         '(2 4000000))
            ;; Member policy (never judged): no cosignature for a second credit of a payment to an offer.
            ;; A credit that names no address is the operator's own word, and may repeat its outpoint.
            (let ((la (base a w)) (seed (u:sha256 (hx "5eed"))))
              (check-signals "the members cosign no second credit of the same payment to the same address" nd:node-error
                (nd:credit-onchain a la dep 1000 :txid txid2 :vout 0 :funding-address (w:jget offer "funding_address")))
              (check-equal "nothing was committed" (length (nd::record-updates-of la :onchain-credit)) 2)
              (check "a credit naming no address is cosigned" (nd:credit-onchain a la dep 1000 :txid seed))
              (check "and again, for the same outpoint, as ledgers were seeded" (nd:credit-onchain a la dep 1000 :txid seed))
              (check-equal "both on every replica" (lg:deposit-balance (lg:find-deposit (nd:record-ledger (base (first ms) w)) dep)) 4002000))))))))


(with-gate ("a spoiled copy of a proof ends no wait of the true one, whichever came first")
  ;; every field of the evidence that the proof's hash leaves out, a member for each
  (let ((left 1) (n 0))
    (loop while (plusp left) for round from 0 do
      (multiple-value-bind (w a ms la) (offer-world (format nil "spoiled-~a" round))
        (let* ((owed (owe w 3000 "a1")) (proof (progn (mine w 80) (nd:credit-onchain a la (w-dep w) 1000 :txid (u:sha256 (hx "f1"))) (apply #'offer-proof w owed)))
               (tries (loop for c in (spoiled proof) collect (list :after proof c) collect (list :before c proof)))
               (now (get-universal-time)))
          (loop for m in ms for (order . proofs) in (nthcdr n tries)
                do (let ((*chain-read* nil)) (dolist (p proofs) (nd::dispatch-fraud m p)))
                   (nd::rejudge-parked-proofs m (+ now 90))
                   (check (format nil "copy ~a, come ~(~a~) the true one: the member disputes" (floor n 2) order) (fork-of-ours w m))
                   (incf n))
          (setf left (- (length tries) n)))))
    (check "there are some" (>= n 6))))

(report)

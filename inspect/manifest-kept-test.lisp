;;;; inspect/manifest-kept-test.lisp — an arm signed after a confiscation hides which arms it was built
;;;; from, and then only its manifest shows it was honest (regtest c57e78a0: none on the relay, and its
;;;; signers stand accused).  The relay here loses every manifest; whoever signed has to bring it back.
(in-package #:cl-deposits.test)
(load (merge-pathnames "acquire-world.lisp" (or *load-truename* *default-pathname-defaults*)))

(defvar *read-cut* nil "Whether the relay cuts every read short.")
(defmethod bus:bus-fetch :around ((bus bus:mock-bus) filter)
  (declare (ignore filter))
  (if *read-cut* (values '() :cut) (call-next-method)))
(defun manifest-event-p (e) (and (= (cl-nostr.event:event-kind e) w:+kind-challenge-answer+) (search "\"arms\"" (cl-nostr.event:event-content e))))
(defun manifests-on (w) (count-if #'manifest-event-p (bus:mock-bus-events (w-bus w))))
(defun lose-manifests (w) (setf (bus:mock-bus-events (w-bus w)) (remove-if #'manifest-event-p (bus:mock-bus-events (w-bus w)))))
(defun confiscated-world (name then)
  "Members of NAME's ledger armed and confiscated it; one of them then signs another arm, with
   another commitment and over another coin it has had since before the dispute, and dates it inside the arm window.  THEN: the world, its members, the spend, its height."
  (catch 'stop
    (acquired-world name :dirs t
      :before-confiscation
      (lambda (w ms)
        (let ((id (w-id w)) (early nil) (coin (w-fund w (u:cat (nd:node-pubkey (third ms)) (hx "03")) 70000 (lot:key-path-spk (up:x-only (nd:node-pubkey (third ms)))))))
          (dolist (m ms)
            (let ((send (nd::node-broadcast-fn m)))
              (setf (nd::node-broadcast-fn m)
                    (lambda (b) (when (zerop (manifests-on w)) (setf early t)) (funcall send b)))))
          (dolist (m ms) (nd:drive-disputes m))
          (check "its manifest is on the relay before the spend is" (and (plusp (manifests-on w)) (not early)))
          (mine w 1)
          (let* ((tx (loop for m in ms thereis (loop for (x) in (gethash id (nd::node-signed-confiscations m)) when (plusp (or (confs w (btx:tx-txid x)) 0)) return x)))
                 (at *height*) (m (third ms)) (fork (nd:find-fork m id (nd:node-pubkey m)))
                 (armed (car (last (nd::record-updates-of fork :dispute-armed)))) (o (op:update-op armed)) (dated (up:update-block-height armed))
                 (u (nd::new-update m fork (list :type :dispute-armed :armed-block dated :commitment-hash (subseq (u:sha256 (hx "07")) 0 20)
                                                 :target-reserves (op:field o :target-reserves)
                                                 :replacement-collateral-txid coin :replacement-collateral-vout 0
                                                 :replacement-collateral-amount 70000)
                                    :height dated)))
            (up:sign-operator u (nd::node-priv m))
            (bus:bus-publish (w-bus w) (w:update-event (nd::node-keypair m) u))
            (funcall then w ms tx at)
            (throw 'stop nil)))))))
(defun judged (w tx at)
  "A judge that held nothing, over what the relay holds now."
  (clrhash nd::*rebuilt-confiscations*) (clrhash nd::*rebuilt-misses*)
  (let ((j (w-node w 88888888888888888887)))
    (and (nd::rebuilt-confiscation-p j (w-id w) tx :spend-height at :updates (nd::ledger-updates-from-relays j (w-id w))) t)))
(defun challenge (w m tx)
  (nd::handle-spend-challenge m (w:spend-challenge-event (cl-nostr.keys:generate-keypair) (w-id w) (u:bytes->hex (btx:tx-txid tx))
                                                         (u:bytes->hex (cl-deposits.rotation:anchor-of tx)) "")))

(with-gate ("manifest kept: a later arm and a relay that lost the manifest; its signer, restarted, answers the challenge with it")
  (confiscated-world "kept"
    (lambda (w ms tx at)
      (check "with the manifest the spend is excused" (judged w tx at))
      (lose-manifests w)
      (check "without it, it is not" (not (judged w tx at)))
      (let* ((i (position-if (lambda (m) (gethash (w-id w) (nd::node-kept-manifests m))) ms))
             (m (w-restart w (nth i ms) (gen-priv w (1+ i)))))
        (lose-manifests w)
        (check "after a restart it holds its own" (gethash (w-id w) (nd::node-kept-manifests m)))
        (challenge w m tx)
        (let ((n (manifests-on w)))
          (check "challenged, it publishes it" (plusp n))
          (check "and the spend is excused" (judged w tx at))
          (challenge w m tx)
          (check-equal "a second challenge puts nothing new on the relay"
                       (length (remove-duplicates (mapcar #'cl-nostr.event:event-id (remove-if-not #'manifest-event-p (bus:mock-bus-events (w-bus w)))) :test #'equal)) n))))))

(with-gate ("manifest kept: every member that signed puts back what the relay lost, unasked, and nothing it still has")
  (confiscated-world "mended"
    (lambda (w ms tx at)
      (let ((signers (remove-if-not (lambda (m) (gethash (w-id w) (nd::node-kept-manifests m))) ms)))
        (check "more than its builder kept one" (> (length signers) 1))
        (dolist (m signers)
          (lose-manifests w)
          (check-equal "one a read did not finish for sends nothing" (let ((*read-cut* t)) (nd::mend-manifests m :force t)) 0)
          (check "it sends them again" (plusp (nd::mend-manifests m :force t)))
          (check "and the spend is excused" (judged w tx at))
          (check-equal "with them there it sends nothing" (nd::mend-manifests m :force t) 0)
          (lose-manifests w)
          (check-equal "nor does it look again within the hour" (nd::mend-manifests m) 0))))))

(with-gate ("manifest kept: where one signature is enough no voter publishes it: the builder does, before its spend can be seen")
  (catch 'stop
    (acquired-world "alone" :dirs t
      :before-confiscation
      (lambda (w ms)
        (let* ((m (first ms)) (send (nd::node-broadcast-fn m)) (seen '()))
          (setf *height* (+ (w-expiry w) 760)
                (nd::node-broadcast-fn m) (lambda (b) (push (list (manifests-on w) (and (gethash (w-id w) (nd::node-kept-manifests m)) t)) seen) (funcall send b)))
          (loop repeat 12 until seen do (nd:drive-disputes m) (mine w 1))
          (check "it confiscates" seen)
          (check "its manifest was on the relay" (plusp (first (car (last seen)))))
          (check "and on its disk" (second (car (last seen))))
          (throw 'stop nil))))))

;;;; inspect/equivocation-accused-test.lisp — decision 57, option (f): an Equivocation of a draft and its
;;;; re-stage convicts its operator alone, and a member cosigns no other update at a sequence it cosigned.  With
;;;; inspect/acquire-world.lisp.  An operator re-stages one draft, every member cosigns both versions (as a
;;;; re-stage asks), the operator signs both and publishes the pair.  Under the old reading every member was
;;;; accused by its own dispute's grounds, nobody could win the lottery, and the vault waited for its time tiers,
;;;; the first of which the operator's key alone spends at expiry + 720.
(in-package #:cl-deposits.test)

(with-gate ("equivocation: a re-staged draft cosigned twice convicts the operator alone, and its vault is confiscated")
  (multiple-value-bind (w a ms la) (offer-world "equiv-accused" :dirs t)
    (let* ((id (w-id w))
           (op (list :type :delivery-embed :request-hash (u:sha256 (u:int->be 7 4)) :target-ledger-id (u:hex->bytes id)
                     :target-operator (nd:node-pubkey a)))
           (h *height*) (d1 (nd::new-update a la op :height h)) (d2 (nd::new-update a la op :height (1+ h))))
      (multiple-value-bind (required signers) (lg:cosign-requirement (nd:record-ledger la) op h)
        (declare (ignore required))
        (incf *height*)
        (nd::solicit-cosignatures a la d1 signers (length signers))
        (nd::solicit-cosignatures a la d2 signers (length signers))
        (check "every member cosigned both drafts at one sequence"
               (every (lambda (d) (= (length (up:update-cosignatures d)) (length ms))) (list d1 d2)))
        ;; another operation at that sequence: no member that cosigned the draft cosigns it
        (let* ((other (list :type :delivery-embed :request-hash (u:sha256 (u:int->be 8 4)) :target-ledger-id (u:hex->bytes id)
                            :target-operator (nd:node-pubkey a)))
               (d3 (nd::new-update a la other :height (1+ h))))
          (ignore-errors (nd::solicit-cosignatures a la d3 signers (length signers)))
          (check-equal "and none cosigns another update there" (length (up:update-cosignatures d3)) 0)
          ;; it is on disk: a member restarted still refuses
          (let ((m (first ms)))
            (remhash (cons (nd:node-pubkey-hex m) :loaded) nd::*cosign-memory*)
            (remhash (cons (nd:node-pubkey-hex m) (nd::cosign-key (nd:find-record m id))) nd::*cosign-memory*)
            (check "after a restart too" (nd::cosign-memory-refusal m (nd:find-record m id) (up:update-seq d3) (nd::restage-digest d3)))
            (check "but not the re-stage" (null (nd::cosign-memory-refusal m (nd:find-record m id) (up:update-seq d2) (nd::restage-digest d2))))))
        (up:sign-operator d1 (nd::node-priv a)) (up:sign-operator d2 (nd::node-priv a))
        (let ((proof (fr:make-equivocation-proof (nd:node-pubkey a) (u:hex->bytes id) d1 d2)))
          (check "the pair is an equivocation" (fr:verify-proof proof :history (nd:record-history la)))
          (check-equal "it accuses its operator alone" (mapcar #'u:bytes->hex (fr:proof-accused-keys proof))
                       (list (u:bytes->hex (up:x-only (nd:node-pubkey a)))))
          ;; the operator publishes it: every member disputes on it
          (bus:bus-publish (w-bus w) (w:fraud-event (nd::node-keypair a) id (u:bytes->hex (nd:node-pubkey a)) (fr:broadcast->json proof)))
          (dolist (m ms) (nd:drive-disputes m))
          (mine w 1)
          (check "every member disputes" (every (lambda (m) (nd::find-fork m id (nd:node-pubkey m))) ms))
          (setf *height* (max *height* (1+ (nd:dispute-arm-closes (first ms) (nd:find-record (first ms) id)))))
          (let ((m (first ms)))
            (check-equal "the members keep their arms" (length (nd::lottery-armers m id)) (length ms))
            (let ((built (handler-case (progn (nd::build-confiscation m id) t) (error (e) (princ-to-string e)))))
              (check "the confiscation builds" (eq built t) built)))
          (loop repeat 8 until (winner w) do (dolist (m ms) (nd:drive-disputes m)) (mine w 1))
          (check "a member wins the lottery, and the operator loses its vault"
                 (and (winner w) (member (winner w) ms) (not (eq (winner w) a)))))))))

(report)

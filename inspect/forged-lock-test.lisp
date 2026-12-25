;;;; inspect/forged-lock-test.lisp -- a lock nobody but the ledger's operator signed, which is not on its chain: a wallet
;;;; that takes it for the other leg of its payment gives its secret for nothing (review 2026-12-24).
(load (merge-pathnames "acquire-world.lisp" (or *load-truename* *default-pathname-defaults*)))
(in-package #:cl-deposits.test)
(with-gate ("a lock the operator alone made up, at a sequence before its first quorum, is not shown as pending")
  (multiple-value-bind (w a ms la) (offer-world "forged-lock")
    (declare (ignore ms))
    (let* ((id (w-id w)) (wal (w-wallet w)) (dep (w-dep w)) (preimage (u:sha256 (hx "77"))) (hash (u:sha256 preimage)) (tn (u:sha256 (hx "78")))
           (qb (nd::latest-quorum-begin-seq la)) (seq 1) (src (subseq (u:sha256 (hx "79")) 0 16)) (tid (u:sha256 (hx "7a"))))
      (dotimes (i 3) (nd:credit-onchain a la dep 1000 :txid (u:sha256 (u:int->be (+ 900 i) 4))))
      (let* ((op (list :type :transfer-lock :transfer-nonce tn :source-deposit-id src :destination-deposit-id dep :amount 5000000 :fee 0
                       :completion-script (format nil "sha256(~a)" (u:bytes->hex hash)) :timeout-height (+ *height* 144) :transfer-id tid
                       :nonce 1 :expiry (+ *height* 144) :witness (list (make-array 64 :element-type '(unsigned-byte 8) :initial-element 7))))
             (g (find 0 (nd:record-history la) :key #'up:update-seq))
             (u (up:make-signed-update :operator-id (nd:node-pubkey a) :ledger-id (hx id) :seq seq :prev-hash (up:chain-hash g)
                                       :block-height (up:update-block-height g) :block-hash (up:update-block-hash g) :message (op:encode-operation op))))
        (up:sign-operator u (nd::node-priv a))
        (check "it has no cosignature, claims a sequence before the first QuorumBegin, and is authentic"
               (and (null (up:update-cosignatures u)) (< seq qb) (up:authentic-p u)))
        (bus:bus-publish (w-bus w) (w:update-event (nd::node-keypair a) u))
        (flet ((shown (x) (nd:wallet-verified-lock x id hash dep))
               (fresh () (nd:make-wallet :priv (tk (gen-priv w 99)) :bus (w-bus w))))
          (check "a wallet, as it is made, does not take it for pending" (null (shown (fresh))))
          ;; what makes the check above one: the custody reading, which is asked for by name, does (DEP-04 "What this
          ;; does not prove").  When that reading refuses it too, this is to say so.
          (check "the custody reading does" (shown (let ((nd::*wallet-whole-chain* nil)) (fresh)))))
        wal))))

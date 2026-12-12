;;;; redteam/invalid-branch.lisp — invalid sibling branches, DEEPER than the valid chain, for a ledger.
;;;;   sbcl --non-interactive --load redteam/invalid-branch.lisp -- KEYFILE LEDGER-HEX DEPOSIT-HEX [BRANCHES [DEPTH]]
;;;;   env: CLD_RELAYS
;;;; Fetches LEDGER-HEX's updates from the relays and forks at the update BEFORE the tip, so each
;;;; branch's first update is a sibling of the tip.  Each branch is DEPTH updates (default 12) whose
;;;; first re-opens DEPOSIT-HEX, which is open: "Deposit already exists", so no branch validates
;;;; past its first update.  BRANCHES (default 20) of them are signed by KEYFILE's key (a stranger:
;;;; operator_id is that key), each first update dated one block later than the last so every
;;;; branch is distinct; one more is FORGED: operator_id is the ledger's operator and the operator
;;;; signature is random bytes.  Nothing here is signed by anyone the ledger trusts and nothing is
;;;; cosigned, so a replica that checks signatures takes none of it; one that walks the deepest
;;;; branch by previous_hash alone (deposits-rust's reimport, eb7bbb0) takes it and must exclude
;;;; it.  Prints (:published N :branches B :depth D :fork F :tip T).
(require :asdf)
(handler-bind ((warning #'muffle-warning)) (asdf:load-system "cl-deposits"))
(let* ((args (cdr (member "--" sb-ext:*posix-argv* :test #'string=)))
       (keyfile (first args)) (id-hex (second args)) (dep (cl-deposits.util:hex->bytes (third args)))
       (branches (if (fourth args) (parse-integer (fourth args)) 20))
       (depth (if (fifth args) (parse-integer (fifth args)) 12))
       (_ (progn (ensure-directories-exist keyfile)
                 (unless (probe-file keyfile) (cl-deposits.wire:write-new-key-file keyfile))))
       (priv (cl-deposits.wire:even-y-privkey (cl-deposits.wire:read-key-file keyfile)))
       (pub (cl-deposits.update:compressed-pubkey priv))
       (bus (cl-deposits.nostr-bus:make-nostr-bus (uiop:split-string (or (uiop:getenv "CLD_RELAYS") "ws://127.0.0.1:7777") :separator ",")))
       (*print-pretty* nil))
  (declare (ignore _))
  (cl-deposits.nostr-bus:wait-for-bus bus)
  (let* ((events (cl-deposits.bus:bus-fetch bus (cl-nostr.filter:make-filter
                                                 :kinds (list cl-deposits.wire:+kind-update+)
                                                 :tags (list (cons "d" (list (subseq id-hex 0 16)))))))
         (updates (remove-if-not (lambda (u) (string= (cl-deposits.util:bytes->hex (cl-deposits.update:update-ledger-id u)) id-hex))
                                 (mapcar #'cl-deposits.wire:event->update events)))
         (operator (cl-deposits.update:update-operator-id (find 0 updates :key #'cl-deposits.update:update-seq)))
         ;; The operator's own chain (a dispute fork's updates are other keys'), by sequence.
         (chain (sort (remove-if-not (lambda (u) (equalp (cl-deposits.update:update-operator-id u) operator)) updates)
                      #'< :key #'cl-deposits.update:update-seq))
         (tip (car (last chain)))
         (fork (or (find (1- (cl-deposits.update:update-seq tip)) chain :key #'cl-deposits.update:update-seq)
                   (error "no update before the tip")))
         (open (or (find-if (lambda (u) (let ((o (cl-deposits.operation:update-op u)))
                                         (and (eq (getf o :type) :deposit-open) (equalp (getf o :deposit-id) dep))))
                            chain)
                   (error "no DepositOpen of ~a on the ledger" (third args))))
         (open-op (cl-deposits.operation:update-op open))
         (n 0))
    (labels ((mk (prev seq height op &key forged)
               (let ((u (cl-deposits.update:make-signed-update
                         :operator-id (if forged operator pub) :ledger-id (cl-deposits.util:hex->bytes id-hex)
                         :seq seq :prev-hash (cl-deposits.update:chain-hash prev) :block-height height
                         :block-hash (cl-deposits.update:update-block-hash prev)
                         :message (cl-deposits.operation:encode-operation op))))
                 (if forged
                     (setf (cl-deposits.update:update-operator-sig u)
                           (let ((b (make-array 64 :element-type '(unsigned-byte 8)))) (dotimes (i 64 b) (setf (aref b i) (random 256)))))
                     (cl-deposits.update:sign-operator u priv))
                 u))
             (branch (k &key forged)
               (let ((prev fork) (h (+ (cl-deposits.update:update-block-height fork) k)))
                 (dotimes (i depth)
                   (let* ((op (if (zerop i)
                                  (copy-list open-op)   ; re-opens the open deposit: the state transition fails
                                  (let ((o (copy-list open-op)))
                                    (setf (getf o :deposit-id) (subseq (cl-deposits.util:sha256 (cl-deposits.util:ascii->bytes (format nil "~a/~a/~a" k i (random 1000000)))) 0 16))
                                    o)))
                          (u (mk prev (+ (cl-deposits.update:update-seq fork) 1 i) h op :forged forged)))
                     (cl-deposits.bus:bus-publish bus (cl-deposits.wire:update-event (cl-deposits.wire:nostr-keypair priv) u))
                     (incf n) (setf prev u))))))
      (dotimes (k branches) (branch k))
      (branch branches :forged t)
      (format t "~s~%" (list :published n :branches (1+ branches) :depth depth
                             :fork (cl-deposits.update:update-seq fork) :tip (cl-deposits.update:update-seq tip)))))
  (sleep 5) (cl-deposits.nostr-bus:close-nostr-bus bus))

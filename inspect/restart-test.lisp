;;;; inspect/restart-test.lisp — a node is a process: it dies mid-flow and comes
;;;; back from its data dir.  Every phase below restarts nodes from disk before
;;;; the next one, and the next one must work exactly as if nothing happened.
(in-package #:cl-deposits.test)
(defvar *height* 1000)

(defvar *dirs* (make-hash-table))
(defvar *run* (random 1000000000 (make-random-state t)))   ; a fresh image's RANDOM repeats: dirs would be reused across runs

(defun dir-for (priv)
  (or (gethash priv *dirs*)
      (setf (gethash priv *dirs*) (scratch "cl-deposits-restart-~a/~a/" *run* priv))))

(defun boot (priv bus hf)
  "A fresh node (process) for PRIV, reloading whatever its data dir holds."
  (let ((n (nd:make-node :priv (tk priv) :bus bus :height-fn hf :data-dir (dir-for priv))))
    (nd:load-data-dir n)
    n))

(defun restart-all (nodes privs bus hf)
  "Stop NODES and boot fresh ones from the same keys and data dirs.  (The node
   normalizes its key to even-Y, so the original PRIVS name the dirs.)"
  (mapcar (lambda (n priv) (nd:stop-node n) (boot priv bus hf)) nodes privs))

(with-gate ("restart: a ledger of one update (its file is one line, [\"...\"]) reloads")
  ;; The startup scan read the first line for the owner and trimmed "[", quote and "," but not
  ;; "]": a ledger holding only its LedgerOpen failed to load ("bad base64 char"), and a fresh
  ;; member lost its own ledger at its first restart (regtest, 2026-10-24).
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*)) (p 77777777777777777777)
         (n (boot p bus hf))
         (id (nd:record-id-hex (nd:open-ledger n :reserves-id "genesis:one-update"))))
    (let ((n2 (progn (nd:stop-node n) (boot p bus hf))))
      (check "the one-update ledger reloads, owned" (let ((r (nd:find-record n2 id))) (and r (nd:record-owned-p r))))
      (nd:stop-node n2))))

(with-gate ("restart: a file that loads only in part is kept whole when it is rewritten")
  ;; One damaged entry ends the load there, and the next save wrote the file anew from what had
  ;; loaded: the good updates behind it were gone, with only the relays to refill them from.
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*)) (p 66666666666666666661) (q 66666666666666666662)
         (n (boot p bus hf)) (m (boot q bus hf))
         (la (nd:open-ledger n :reserves-id "genesis:kept")) (id (nd:record-id-hex la))
         (path (merge-pathnames (nd::record-file-name la) (dir-for p)))
         (kept (lambda () (directory (merge-pathnames "superseded/*.*" (dir-for p))))))
    (nd:open-ledger m :reserves-id "genesis:kept-member")
    (nd:add-member n la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m))
    (nd:stop-node m)
    (let ((top (lg:ledger-sequence (nd:record-ledger la))))
      (check "several updates are on file" (>= top 1))
      (nd:stop-node n)
      (let ((n2 (boot p bus hf)))
        (nd::save-record n2 (nd:find-record n2 id))
        (setf (nd::record-persisted (nd:find-record n2 id)) 0)
        (nd::save-record n2 (nd:find-record n2 id))
        (check "a rewrite that loses nothing keeps nothing" (null (funcall kept)))
        ;; the record as a load that stopped at seq 0 has it
        (let* ((rec (nd:find-record n2 id)) (before (uiop:read-file-string path)) (first (nd::record-update-at rec 0)))
          (setf (nd:record-ledger rec) (lg:replay (list first)) (nd::record-history rec) (list first) (nd::record-persisted rec) 0)
          (nd::index-record rec)
          (nd::save-record n2 rec)
          (check-equal "the file now ends at seq 0" (up:update-seq (nd::newest-update-on-file path)) 0)
          (check-equal "the old one is kept, whole" (mapcar #'uiop:read-file-string (funcall kept)) (list before))
          (check "and the log says so" (some (lambda (l) (search "the old file is kept as" l)) (nd::node-log n2))))
        (nd:stop-node n2)))))

(with-gate ("restart: write-ahead -- killed between the save and the publish, the boot publishes the saved bytes")
  ;; An update of ours is on our disk before any relay sees it (COMMIT-UPDATE), so a node killed in
  ;; between comes back holding it and publishes THOSE bytes; it never signs another at that seq.
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*)) (p 88888888888888888888) (q 99999999999999999999)
         (n (boot p bus hf)) (m (boot q bus hf))
         (la (nd:open-ledger n :reserves-id "genesis:write-ahead")) (id (nd:record-id-hex la))
         (pk (nd:node-pubkey n))
         (_ (nd:open-ledger m :reserves-id "genesis:write-ahead-member"))
         (ours (lambda (seq)
                 (remove-duplicates
                  (loop for e in (bus:mock-bus-events bus)
                        for u = (and (= (cl-nostr.event:event-kind e) w:+kind-update+) (ignore-errors (w:event->update e)))
                        when (and u (nd::same-party-p (up:update-operator-id u) pk) (equalp (up:update-ledger-id u) (u:hex->bytes id))
                                  (= (up:update-seq u) seq))
                          collect (up:encode-update u))
                  :test #'equalp)))
         (seq (1+ (lg:ledger-sequence (nd:record-ledger la))))
         (killed nil))
    (declare (ignore _))
    (let ((nd::*before-publish-hook* (lambda (node rec u) (declare (ignore u))      ; only N, on its ledger: the member commits too
                                             (when (and (eq node n) (eq rec la)) (throw :killed :killed)))))
      (setf killed (catch :killed (nd:add-member n la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)) :survived)))
    (check-equal "the node was killed between its save and its publish" killed :killed)
    (check-equal "nothing of ours at that seq reached the relay" (length (funcall ours seq)) 0)
    (let ((saved (nd:tip (nd:find-record n id))))
      (nd:stop-node n)
      (incf *height* 5)       ; it comes back later: a fresh signature would carry another header
      (let* ((n2 (boot p bus hf)) (r2 (nd:find-record n2 id)))
        (check "the saved update is the tip after the restart"
               (and r2 (equalp (up:encode-update (nd:tip r2)) (up:encode-update saved)) (= (up:update-seq saved) seq)))
        (check-equal "the boot published it, once" (length (funcall ours seq)) 1)
        (check "and published the saved bytes, not a re-signing" (equalp (as-signed-by (first (funcall ours seq)) pk) (up:encode-update saved)))
        (check "nothing left pending" (null (directory (merge-pathnames "pending_*.b64" (dir-for p)))))
        (let ((n3 (progn (nd:stop-node n2) (boot p bus hf))))
          (check-equal "a second boot publishes nothing more" (length (funcall ours seq)) 1)
          (check-equal "the next update chains on, at the next seq"
                       (let ((m2 (boot 12121212121212121212 bus hf)))
                                (nd:open-ledger m2 :reserves-id "genesis:write-ahead-member-2")
                                (nd:add-member n3 (nd:find-record n3 id) (nd:node-pubkey m2) :member-ledger-id (nd::node-member-ledger-hex m2))
                                (nd:stop-node m2)
                              (up:update-seq (nd:tip (nd:find-record n3 id))))
                       (1+ seq))
          (nd:stop-node n3))
        (nd:stop-node m)))))

(with-gate ("restart: quorum, deposits, transfer, and a removal across node restarts")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (pa 11111111111111111111) (pb 22222222222222222222) (pc 33333333333333333333) (pd 44444444444444444444)
         (a (boot pa bus hf)) (b (boot pb bus hf)) (c (boot pc bus hf)) (d (boot pd bus hf))
         (la (nd:open-ledger a :reserves-id "genesis:restart" :reserves 15600000 :collateral 23400000))
         (id (nd:record-id-hex la)))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m))))
    (dolist (m (list b c d)) (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "f00d5")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000)
    ;; --- Phase 1: everyone restarts right after QuorumBegin.
    (destructuring-bind (a b c d) (restart-all (list a b c d) (list pa pb pc pd) bus hf)
      (let ((la (nd:find-record a id)))
        (check "operator reloaded its ledger as owned" (and la (nd:record-owned-p la)))
        (check-equal "operator's member-ledger pointer restored" (nd::node-member-ledger-hex a) id)
        (check "members reloaded their own ledger pointer"
               (every (lambda (m) (and (nd::node-member-ledger-hex m) (nd:record-owned-p (nd:own-ledger m)))) (list b c d)))
        (check "members hold A as a replica at the same tip"
               (every (lambda (m) (equalp (lg:ledger-chain-tip (nd:record-ledger (nd:find-record m id))) (lg:ledger-chain-tip (nd:record-ledger la)))) (list b c d)))
        (let* ((w1 (nd:make-wallet :priv (tk 55555555555555555555) :bus bus)) (w2 (nd:make-wallet :priv (tk 66666666666666666666) :bus bus))
               (d1 (nd:wallet-open-deposit w1 id)) (d2 (nd:wallet-open-deposit w2 id)))
          (check "credit after restart needs cosignatures and gets them"
                 (nd:credit-onchain a la d1 100000 :txid (u:sha256 (hx "c0ffee5"))))
          ;; --- Phase 2: restart again, then a wallet transfer (lock + complete, both cosigned).
          (destructuring-bind (a b c d) (restart-all (list a b c d) (list pa pb pc pd) bus hf)
            (let ((la (nd:find-record a id)))
              (check-equal "d1 balance survives the restart" (nd:wallet-balance w1 id d1) 100000)
              (multiple-value-bind (tid pre) (nd:wallet-transfer w1 id d1 d2 40000 :height *height*)
                (check "transfer locked after restart" tid)
                (check-equal "balance and locked part" (multiple-value-list (nd:wallet-balance w1 id d1)) '(100000 40000))
                ;; Everyone restarts with the transfer in flight; the wallet then completes it.
                (destructuring-bind (a2 b2 c2 d2n) (restart-all (list a b c d) (list pa pb pc pd) bus hf)
                  (setf a a2 b b2 c c2 d d2n la (nd:find-record a id)))
                (check "transfer completed after a mid-transfer restart" (nd:wallet-complete-transfer w1 id tid pre))
                (check-equal "balances after the transfer" (list (nd:wallet-balance w1 id d1) (nd:wallet-balance w2 id d2)) '(60000 40000)))
              (check "members' replicas at A's tip"
                     (every (lambda (m) (equalp (lg:ledger-chain-tip (nd:record-ledger (nd:find-record m id))) (lg:ledger-chain-tip (nd:record-ledger la)))) (list b c d)))
              ;; --- Phase 3: the operator equivocates; the members remove it (DEP-23 §5); then they restart.
              (let* ((seq (1+ (lg:ledger-sequence (nd:record-ledger la))))
                     (mk (lambda (amount)
                           (let ((u (up:make-signed-update :operator-id (nd:node-pubkey a) :ledger-id (u:hex->bytes id) :seq seq
                                                           :prev-hash (lg:ledger-chain-tip (nd:record-ledger la))
                                                           :message (op:encode-operation (list :type :onchain-credit :txid (u:sha256 (hx "ee")) :vout 0
                                                                                               :deposit-id d1 :amount amount :funding-address "x")))))
                             (up:sign-operator u (nd::node-priv a)) u)))
                     (proof (fr:make-equivocation-proof (nd:node-pubkey a) (u:hex->bytes id) (funcall mk 1) (funcall mk 2))))
                (nd:broadcast-fraud b proof)
                (dolist (m (list b c d)) (nd::drive-removals m))
                (let ((rm (nd::record-latest (nd:find-record b id) :quorum-removal)))
                  (check "the removal of the operator is recorded" (and rm (eql (op:field (op:update-op rm) :vacate-reason) 1)))
                  (check "by a key of the vault (member or standby), not the operator"
                         (and rm (not (equalp (up:update-operator-id rm) (nd:node-pubkey a)))
                              (nd::vault-record-p (nd::pre-update-view (nd:find-record b id) (up:update-seq rm)) rm)))
                  (nd:stop-node a)                          ; the operator is gone for good
                  (destructuring-bind (b c d) (restart-all (list b c d) (list pb pc pd) bus hf)
                    (check "every member reloaded the removal, byte for byte"
                           (every (lambda (m) (let ((r (nd::record-latest (nd:find-record m id) :quorum-removal)))
                                                (and r rm (equalp (up:encode-update r) (up:encode-update rm)))))
                                  (list b c d)))
                    (check "and still acts on it" (every (lambda (m) (disputing-p m id)) (list b c d)))
                    (check "the replicas agree on the tip"
                           (= 1 (length (remove-duplicates (mapcar (lambda (m) (lg:ledger-chain-tip (nd:record-ledger (nd:find-record m id)))) (list b c d))
                                                           :test #'equalp))))
                    (check "the operator is no longer the ledger's"
                           (notany (lambda (m) (equalp (lg:ledger-operator-key (nd:record-ledger (nd:find-record m id))) (nd:node-pubkey a))) (list b c d)))
                    ;; the proof again, and the drive again: nothing more is signed
                    (let ((tip (lg:ledger-sequence (nd:record-ledger (nd:find-record b id)))))
                      (nd:broadcast-fraud c proof)
                      (dolist (m (list b c d)) (nd::drive-removals m))
                      (check-equal "the removal is recorded once" (mapcar (lambda (m) (lg:ledger-sequence (nd:record-ledger (nd:find-record m id)))) (list b c d))
                                   (list tip tip tip)))
                    ;; The property, over everything on the relay: no two signatures of any
                    ;; member share (ledger, seq) with different content.
                    (let ((seen (make-hash-table :test #'equalp)) (twice 0))
                      (dolist (e (bus:mock-bus-events bus))
                        (let ((u (and (= (cl-nostr.event:event-kind e) w:+kind-update+) (ignore-errors (w:event->update e)))))
                          (when (and u (member (up:update-operator-id u) (list (nd:node-pubkey b) (nd:node-pubkey c) (nd:node-pubkey d)) :test #'equalp))
                            (let* ((k (list (up:update-operator-id u) (up:update-ledger-id u) (up:update-seq u)))
                                   (v (up:encode-update u)) (old (gethash k seen)))
                              (if (and old (not (equalp old v))) (incf twice) (setf (gethash k seen) v))))))
                      (check-equal "no two of a member's signatures share (ledger, seq) with different content" twice 0)))))
              )))))))


(with-gate ("restart: a cosign draft that falls behind the window is re-stamped on retry (write-ahead holds)")
  ;; Regtest 1121-101522: an operator on a loaded box drafted seq 5 of fbe37fad at 35890; by its
  ;; cosign request the members stood at 35897, the reference refused "block_height 35890 is more
  ;; than 6 blocks from our height 35897" three times -- every retry resent the identical draft --
  ;; and the post-expiry rotation never formed.  The cosigners here enforce DEP-02's 6-block
  ;; window (HANDLE-COSIGN).  The operator's draft is unsigned until its cosignatures are in, so
  ;; re-dating it signs nothing twice; checked below from what reached the relay.
  (let* ((bus (bus:make-mock-bus))
         (*height* 5000) (op-height nil)          ; op-height: the operator's own (lagging) view, or NIL = *height*
         (hf (lambda () *height*)) (ohf (lambda () (or op-height *height*)))
         (pa 13131313131313131313) (pb 14141414141414141414) (pc 15151515151515151515) (pd 16161616161616161616)
         (a (boot pa bus ohf)) (b (boot pb bus hf)) (c (boot pc bus hf)) (d (boot pd bus hf))
         (la (nd:open-ledger a :reserves-id "genesis:restamp" :reserves 15600000 :collateral 23400000))
         (id (nd:record-id-hex la)) (pk (nd:node-pubkey a))
         (ours (lambda (seq)
                 (remove-duplicates
                  (loop for e in (bus:mock-bus-events bus)
                        for u = (and (= (cl-nostr.event:event-kind e) w:+kind-update+) (ignore-errors (w:event->update e)))
                        when (and u (nd::same-party-p (up:update-operator-id u) pk) (equalp (up:update-ledger-id u) (u:hex->bytes id))
                                  (= (up:update-seq u) seq))
                          collect u)
                  :test #'equalp :key #'up:encode-update)))
         (logged (lambda (n what) (some (lambda (l) (search what l)) (nd::node-log n)))))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m))))
    (dolist (m (list b c d)) (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "f00d7")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000)
    (let* ((w1 (nd:make-wallet :priv (tk 17171717171717171717) :bus bus))
           (d1 (nd:wallet-open-deposit w1 id)))
      ;; 1. Seven blocks arrive between the draft and its first cosign request (everyone sees them).
      (let* ((seq (1+ (lg:ledger-sequence (nd:record-ledger la)))) (drafted *height*) (bumped nil)
             (nd::*before-cosign-request-hook*
               (lambda (node rec u attempt) (declare (ignore u))
                 (when (and (eq node a) (eq rec la) (zerop attempt) (not bumped)) (setf bumped t) (incf *height* 7))))
             (r (handler-case (nd:credit-onchain a la d1 100000 :txid (u:sha256 (hx "c0ffee7")))
                  (error (e) (format nil "~a" e)))))
        (check "a credit drafted 7 blocks behind the members is recorded" (and r (not (stringp r))) r)
        (let ((pub (funcall ours seq)))
          (check-equal "one update of ours at that seq reached the relay" (length pub) 1)
          (check-equal "dated at the tip, not at the stale draft's height"
                       (and pub (up:update-block-height (first pub))) (+ drafted 7))
          (check "carries a majority of cosignatures over the re-stamped bytes"
                 (and pub (>= (length (up:update-cosignatures (first pub))) 2)
                      (every (lambda (cs) (up:verify-cosignature (first pub) cs)) (up:update-cosignatures (first pub)))))
          (check "nothing of ours dated at the stale height was ever published"
                 (notany (lambda (u) (= (up:update-block-height u) drafted)) pub)))
        (check "the operator logged the re-stamp" (funcall logged a "re-stamping seq"))
        (check "the members' replicas follow" (every (lambda (m) (= seq (lg:ledger-sequence (nd:record-ledger (nd:find-record m id))))) (list b c d)))
        (check "nothing left pending" (null (directory (merge-pathnames "pending_*.b64" (dir-for pa))))))
      ;; 2. The operator's own view lags the members' by 7 (a stale height cache under load): the
      ;; first request is REFUSED for its height, the refusal is logged with the cosigner's reason,
      ;; and once our view catches up the retry is re-stamped -- a rotation's first step, the
      ;; QuorumAddMember the regtest run lost.
      (let* ((e (boot 18181818181818181818 bus hf))
             (_ (nd:open-ledger e :reserves-id "genesis:restamp-e"))
             (seq (1+ (lg:ledger-sequence (nd:record-ledger la))))
             (__ (setf op-height *height* *height* (+ *height* 7)))
             (nd::*before-cosign-request-hook*
               (lambda (node rec u attempt) (declare (ignore u))
                 (when (and (eq node a) (eq rec la) (= attempt 1)) (setf op-height nil))))
             (r (handler-case (nd:add-member a la (nd:node-pubkey e) :member-ledger-id (nd::node-member-ledger-hex e))
                  (error (x) (format nil "~a" x)))))
        (declare (ignore _ __))
        (setf op-height nil)
        (check "a QuorumAddMember refused for its height is re-stamped and recorded" (and r (not (stringp r))) r)
        (check "the cosigner's stale-height refusal is in the operator's log"
               (funcall logged a "below our tip"))
        (let ((pub (funcall ours seq)))
          (check-equal "one QuorumAddMember of ours at that seq" (length pub) 1)
          (check-equal "dated at the tip" (and pub (up:update-block-height (first pub))) *height*))
        (nd:stop-node e))
      ;; 3. Write-ahead: a re-stamped update killed between its save and its publish comes back as
      ;; THOSE bytes, and is never re-dated again; and an update already signed is never re-stamped.
      (let* ((seq (1+ (lg:ledger-sequence (nd:record-ledger la)))) (bumped nil)
             (killed (let ((nd::*before-cosign-request-hook*
                             (lambda (node rec u attempt) (declare (ignore u))
                               (when (and (eq node a) (eq rec la) (zerop attempt) (not bumped)) (setf bumped t) (incf *height* 7))))
                           (nd::*before-publish-hook* (lambda (node rec u) (declare (ignore u))
                                                        (when (and (eq node a) (eq rec la)) (throw :killed :killed)))))
                       (catch :killed (nd:credit-onchain a la d1 50000 :txid (u:sha256 (hx "c0ffee8"))) :survived)))
             (saved (nd:tip la)))
        (check-equal "killed after the re-stamped save, before its publish" killed :killed)
        (check-equal "nothing of ours at that seq on the relay yet" (length (funcall ours seq)) 0)
        (check "an update already signed is never re-stamped"
               (handler-case (progn (nd::check-restampable la saved) nil) (error () t)))
        (check "an unsigned draft at the next seq may be"
               (nd::check-restampable la (nd::new-update a la (list :type :deposit-close :deposit-id (subseq (u:sha256 (hx "01")) 0 16)))))
        (nd:stop-node a)
        (incf *height* 7)
        (let* ((a2 (boot pa bus ohf)) (pub (funcall ours seq)))
          (check-equal "the boot published it, once" (length pub) 1)
          (check "as the saved bytes, not a re-dating" (and pub (equalp (as-signed-by (first pub) pk) (up:encode-update saved))))
          (nd:stop-node a2))))
    (dolist (n (list b c d)) (nd:stop-node n))))


(report)

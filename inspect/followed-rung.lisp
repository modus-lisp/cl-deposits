;;;; inspect/followed-rung.lisp — DEP-05 §When a rotation takes effect, "Disputes" (confirmed-vault-v10):
;;;; a dispute follows the rung of a pending rotation that confirmed.  The shared vector
;;;; followed_rung.json (written here with CL_DEPOSITS_WRITE_VECTORS; deposits-rust reads the same
;;;; updates and compares the same answers) and the node's own chain view of it.  Loaded after
;;;; rotation-node-test.lisp, whose builders it uses.
(in-package #:cl-deposits.test)

(defun fo-enter (chain i lvs &key (reason "fraud") (height 1400) anchor)
  "Member I's DisputeEnter off CHAIN at LVS."
  (let* ((parent (nth lvs chain))
         (u (up:make-signed-update
             :operator-id (re-pub i) :ledger-id (re-lid) :seq (1+ lvs) :prev-hash (up:chain-hash parent)
             :block-height height :block-hash (re-txid (format nil "re block ~a" height))
             :message (op:encode-operation (append (list :type :dispute-enter :last-valid-sequence lvs :reason reason)
                                                   (when anchor (list :anchor-block-hash (re-txid (format nil "re block ~a" anchor))
                                                                      :anchor-block-height anchor)))))))
    (up:sign-operator u (re-priv i)) u))

(defun fo-older-name-chain ()
  "The vector's chain with a rotation that names an earlier ruleset than the ledger's."
  (let ((steps (re-prefix "confirmed-vault-v10")))
    (setf (getf (second (car (last steps))) :protocol-version) "yield-evidence-v9")
    (loop for (u verdict) in (re-fold "confirmed-vault-v10" steps) when (string= verdict "ok") collect u)))

(defun fo-cases ()
  "((name updates spends) ...), SPENDS the txids a spend of the vault may name."
  (let* ((fund (rn-fund)) (r2 (re-rungs "qb2")) (r3 (re-rungs "qb3")) (either (cons fund r2))
         (at13 (re-ok-chain "confirm" 14)) (two (re-ok-chain "supersede" 18)))
    (flet ((c (name chain spends &rest enters) (list name (append chain enters) spends)))
      (list (c "forked_at_the_rotation" at13 either (fo-enter at13 1 13) (fo-enter at13 2 13))
            (let ((on (re-ok-chain "confirm" 15))) (c "a_credit_after_it" on either (fo-enter on 1 14) (fo-enter on 4 14)))
            (c "one_forked_below_it" at13 either (fo-enter at13 1 10) (fo-enter at13 2 13))
            (c "every_one_forked_below_it" at13 either (fo-enter at13 1 10) (fo-enter at13 2 12))
            (c "two_pending" two (append either r3) (fo-enter two 1 17) (fo-enter two 2 17))
            (c "superseded_past_the_fork" two (append either r3) (fo-enter two 1 14) (fo-enter two 2 16))
            (c "expiry" at13 either
               (fo-enter at13 1 13 :reason "quorum_expired" :height 5100 :anchor 5100)
               (fo-enter at13 2 13 :reason "quorum_expired" :height 6100 :anchor 6100))
            (let ((on (fo-older-name-chain))) (c "names_an_earlier_ruleset" on either (fo-enter on 1 13)))
            (let ((on (re-ok-chain "v9_contrast" 14))) (c "v9_contrast" on either (fo-enter on 1 10) (fo-enter on 2 13)))))))

(defun fo-spend (txid)
  (btx:make-tx :version 2 :locktime 0 :segwit-p t
               :inputs (list (btx:make-txin :prev-hash txid :prev-index 0 :script (u:octets) :sequence 0))
               :outputs (list (btx:make-txout :value 1000 :script (u:octets 81)))))

(defun fo-read (node)
  "What NODE, a view of a disputed ledger, reads of its dispute."
  (let* ((id (u:bytes->hex (re-lid))) (lvs (nd::dispute-last-valid-seq node id)) (l (nd::dispute-ledger node id lvs))
         (forks (sort (copy-list (nd::dispute-forks node id)) #'string< :key (lambda (f) (u:bytes->hex (nd::record-fork-operator f))))))
    (multiple-value-bind (seq rung) (nd::followed-rotation node id)
      (list (cons "followed" (and seq (arr (list seq (u:bytes->hex rung)))))
            (cons "q" (nd::dispute-q node id (nd::dispute-top node id)))
            (cons "fork_point" lvs)
            (cons "ruleset" (nd::ruleset-at-fork-point node id))
            (cons "voters" (arr (re-sorted-hex (nd::dispute-voters node id))))
            (cons "quorum_expiry" (lg:ledger-quorum-expiry l))
            (cons "reserves" (lg:ledger-reserves-amount l))
            (cons "collateral" (lg:ledger-collateral-amount l))
            (cons "obligations" (lg:total-obligations l))
            (cons "disputants" (arr (loop for f in forks
                                          collect (arr (list (u:bytes->hex (nd::record-fork-operator f))
                                                             (string-downcase (symbol-name (nd::arm-grounds node id f))))))))))))

(defun fo-judge (updates txid)
  (let ((id (u:bytes->hex (re-lid))))
    (fo-read (nd::dispute-view (rn-node) id (nd::dispute-scope updates) :spend (fo-spend txid)))))

(defun fo-text (v) (with-output-to-string (o) (re-json-value v o)))

(with-gate ("DEP-05 \"Disputes\": a dispute follows the rung that confirmed (shared followed_rung vector)")
  (let ((cases (loop for (name updates spends) in (fo-cases)
                     collect (list name updates (loop for s in spends collect (cons s (fo-judge updates s)))))))
    (flet ((got (name n key) (cdr (assoc key (cdr (nth n (third (find name cases :key #'first :test #'string=)))) :test #'string=))))
      (check-equal "the old vault spent: the quorum in effect" (got "forked_at_the_rotation" 0 "q") 4)
      (check-equal "and every exit still owed" (got "forked_at_the_rotation" 0 "obligations") 700000000)
      (check-equal "a rung spent: the rotation's quorum" (got "forked_at_the_rotation" 2 "q") 13)
      (check-equal "its expiry" (got "forked_at_the_rotation" 2 "quorum_expiry") 6000)
      (check-equal "the exit it paid is owed no more" (got "forked_at_the_rotation" 2 "obligations") 650000000)
      (check-equal "its ruleset is not the dispute's" (got "names_an_earlier_ruleset" 1 "ruleset") "confirmed-vault-v10")
      (check-equal "an entry below the rotation is of another vault" (got "one_forked_below_it" 1 "fork_point") 13)
      (check-equal "none above it: nothing is followed" (got "every_one_forked_below_it" 1 "followed") nil)
      (check-equal "a rotation recorded past the fork point is not followed" (got "superseded_past_the_fork" 3 "followed") nil)
      (check-equal "the expiry that governs is the rotation's: member 1 entered before it"
                   (third (find (u:bytes->hex (re-pub 1)) (rest (got "expiry" 1 "disputants")) :key #'second :test #'string=)) "ungrounded")
      (check-equal "v9 (control): recorded, it governs whatever is spent" (got "v9_contrast" 0 "q") 13))
    (when (uiop:getenv "CL_DEPOSITS_WRITE_VECTORS")
      (with-open-file (o (vector-path "followed_rung.json") :direction :output :if-exists :supersede)
        (format o "{~%  \"description\": \"DEP-05 When a rotation takes effect, Disputes (confirmed-vault-v10): what a dispute is read as when the vault's spend names the vault in effect at its fork point, or a rung of a rotation pending there. Shared by cl-deposits and deposits-rust, generated by cl-deposits (inspect/followed-rung.lisp with CL_DEPOSITS_WRITE_VECTORS). updates: a ledger's, its disputants' among them, in any order. spends: for each txid (internal byte order) the spend's input may name, followed (the rotation's sequence and the rung, null for none), Q and the fork point of DEP-03 The dispute, the ruleset it is judged under, the recovery voters, the quorum_expiry, reserves, collateral and obligations (msat) its confiscation is built from, and each disputant counted with its DisputeEnter's grounds.\",~%  \"cases\": [~%")
        (loop for ((name updates spends) . more) on cases
              do (format o "    {\"name\": ~s,~%     \"updates\": " name)
                 (re-json-value (arr (mapcar (lambda (u) (u:bytes->hex (up:encode-update u))) updates)) o)
                 (format o ",~%     \"spends\": [~%")
                 (loop for ((txid . read) . more) on spends
                       do (write-string "       " o) (re-json-value (acons "input" (u:bytes->hex txid) read) o) (format o "~:[~;,~]~%" more))
                 (format o "     ]}~:[~;,~]~%" more))
        (format o "  ]~%}~%")))
    (let ((n 0))
      (loop for c across (w:jget (w:parse-json (uiop:read-file-string (vector-path "followed_rung.json"))) "cases")
            for updates = (map 'list (lambda (h) (up:decode-update (u:hex->bytes h))) (w:jget c "updates"))
            do (loop for s across (w:jget c "spends")
                     for txid = (u:hex->bytes (w:jget s "input"))
                     do (incf n)
                        (loop for us in (list updates (reverse updates))
                              do (check-equal (format nil "the file's ~a, ~a" (w:jget c "name") (subseq (w:jget s "input") 0 8))
                                              (w:json (w:parse-json (fo-text (acons "input" (w:jget s "input") (fo-judge us txid))))) (w:json s)))))
      (check-equal "every spend is in the file" n (loop for c in cases sum (length (third c)))))))

(with-gate ("DEP-05 \"Disputes\": our own chain says which rung confirmed")
  (let* ((id (u:bytes->hex (re-lid))) (r1 (second (re-rungs "qb2")))
         (chain (re-ok-chain "confirm" 14)) (enters (list (fo-enter chain 1 13) (fo-enter chain 2 13))))
    (flet ((node (&rest args)
             (let ((n (apply #'rn-node args)))
               ;; a live node's record and forks, as a view of the same updates holds them
               (setf (nd::node-ledgers n) (nd::node-ledgers (nd::dispute-view n id (append chain enters))))
               n))
           (vault (node) (multiple-value-list (nd::disputed-reserves node (nd::find-record node id)))))
      (let ((n (node :chain (list (cons (rn-fund) 0)))))
        (check-equal "no rung confirmed: nothing is followed" (nd::followed-rotation n id) nil)
        (check-bytes "the vault in effect is the dispute's" (second (vault n)) (rn-fund)))
      (let ((n (node :chain (list (cons r1 0)) :tx-heights (list (cons r1 1310)))))
        (check-equal "a rung confirmed: followed" (nd::followed-rotation n id) 13)
        (check-bytes "its output is the dispute's vault" (second (vault n)) r1)
        (check-equal "with the rotation's quorum" (length (nd::dispute-voters n id)) 3)
        (check-equal "and not held" (nd::confiscation-held-p n id) nil))
      (let* ((n (node :tx-heights (list (cons r1 1310)))))
        (check-bytes "once that vault is spent, still its" (second (vault n)) r1))
      (let ((n (node :height 1320)))
        (check-bytes "the vault in effect spent by no rung: still its" (second (vault n)) (rn-fund))))))

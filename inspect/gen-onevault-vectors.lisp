;;;; inspect/gen-onevault-vectors.lisp — writes the DEP-23 vectors of inspect/vectors/:
;;;;   fold_passed_over.json, fold_staging_cosign.json, operator_seat.json   (onevault-vectors.lisp)
;;;;   vault_signature_refusal.json, removal_fraud.json                      (the removal world)
;;;;   linked_dereliction.json                                               (the linked world)
;;;; Run after harness.lisp:  inspect/run-onevault.sh inspect/gen-onevault-vectors.lisp
;;;; The first three are a function of their source alone.  The others come from whole nodes over
;;;; a mock bus, whose signatures differ from run to run: they are written once and checked from
;;;; the file (onevault-vector-test.lisp).  Each expectation is written out by hand below.

(load (merge-pathnames "onevault-vectors.lisp" (or *load-truename* *default-pathname-defaults*)))
(load (merge-pathnames "removal-world.lisp" (or *load-truename* *default-pathname-defaults*)))
(load (merge-pathnames "linked-world.lisp" (or *load-truename* *default-pathname-defaults*)))

(in-package #:cl-deposits.test)

(setf nd::*rung-sign-timeout* 3)

(defun gv-write (name text)
  (with-open-file (s (vector-path name) :direction :output :if-exists :supersede) (write-string text s))
  (format t "wrote ~a~%" (vector-path name)))

(defun gv-hex (u) (u:bytes->hex (up:encode-update u)))
(defun gv-ledger (updates) (format nil "[~{\"~a\"~^, ~}]" (mapcar #'gv-hex (sort (copy-list updates) #'< :key #'up:update-seq))))
(defun gv-with (proof &rest kvs) (let ((q (copy-tree proof))) (loop for (k v) on kvs by #'cddr do (setf (getf (getf q :evidence) k) v)) q))
(defun gv-case (name verdict proof &rest more)
  "MORE: further members, as JSON text after their names."
  (format nil "{\"name\": ~s, \"verdict\": ~s~{, ~s: ~a~}, \"hash\": \"~a\",~%     \"proof\": ~a}"
          name (ecase verdict (:proven "proven") (:invalid "invalid") (:unknown "no verdict")) more
          (u:bytes->hex (fr:proof-hash proof)) (w:json (fr:proof->json proof))))

;;; ---------------------------------------------------------------------------
;;; A removal for fraud, its move, and the key that signs none of it

(defun gv-removal-world ()
  (with-removal-world ()
    (let ((fraud (rw-equivocation a la)) (r0 (nd:find-record m0 id)))
      ;; M1, S0 and S1 sign no move of D's vault, and S1 nothing anywhere
      (dolist (k (list m1 s0 s1)) (setf (getf (nd:node-adversary k) :withhold-rungs) id))
      (setf (getf (nd:node-adversary s1) :refuse-cosign) t)
      (let* ((before (copy-list (nd::defrauded-updates m0 r0)))
             (r (rw-without (s0) (nd:record-removal m0 r0 :reason 1 :proofs (rw-proofs-text fraud))))
             (o (op:update-op r)))
        ;; ---- removal_fraud.json
        (multiple-value-bind (rungs prevouts cur next plan) (nd::removal-ladder m0 (nd::pre-update-view r0 (up:update-seq r)) o (up:update-prev-hash r))
          (declare (ignore cur next))
          (let ((in (first (btx:tx-inputs (first rungs)))))
            (gv-write "removal_fraud.json"
                      (format nil "{~%  \"description\": ~s,~%  \"ledger_id\": \"~a\",~%  \"ledger\": ~a,~%  \"removal\": \"~a\",~%  \"recorder\": \"~a\", \"vacate_reason\": 1, \"removed_keys\": [],~%  \"quorum_members\": [~{\"~a\"~^, ~}],~%  \"quorum_standbys\": [~{\"~a\"~^, ~}],~%  \"spent_vault\": {\"txid\": \"~a\", \"vout\": ~a, \"sats\": ~a, \"script\": \"~a\"},~%  \"reserves_amount_msats\": ~a, \"collateral_amount_msats\": ~a,~%  \"rungs\": [~%~{    ~a~^,~%~}~%  ]~%}~%"
                              "DEP-23 5 and 6: a QuorumRemoval that removes a ledger's operator for fraud (vacate_reason 1, an Equivocation in removal_proofs), and its move. ledger is every update before it (DEP-02 TLV, hex, oldest first); removal extends the last of them, the update before the fault, and carries the cosignatures of T = 3 of the vault's five keys, the recorder's own among them. The ledger takes it. Its move spends spent_vault (the vault of the ledger's QuorumBegin) into the vault of the keys left, which holds what the ledger owes (nothing here, so the dust floor), and splits the forfeited stake equally among the five keys, none convicted, in the order of their x-only keys, the remainder to the first. rungs are the fee ladder, unsigned: tx is each rung without witnesses, txid its id in the byte order of rotation_rungs (type 286), which lists them in this order; new_outpoint_txid is rung 0's. Output 0 of each rung is the next vault, the same script on every rung; the last output is the anchor, which carries the chain hash the removal extends. The removal names reserves_amount_msats and collateral_amount_msats (0: a vacant ledger has no collateral). cl-deposits inspect/gen-onevault-vectors.lisp."
                              id (gv-ledger before) (gv-hex r) (u:bytes->hex (up:update-operator-id r))
                              (mapcar #'u:bytes->hex (op:field o :quorum-members)) (mapcar #'u:bytes->hex (op:field o :quorum-standbys))
                              (u:bytes->hex (btx:txin-prev-hash in)) (btx:txin-prev-index in) (car (aref prevouts 0)) (u:bytes->hex (cdr (aref prevouts 0)))
                              (ov:plan-reserves-msats plan) (ov:plan-collateral-msats plan)
                              (loop for tx in rungs
                                    collect (format nil "{\"txid\": \"~a\", \"outputs\": [~{~a~^, ~}],~%     \"tx\": \"~a\"}"
                                                    (u:bytes->hex (btx:tx-txid tx))
                                                    (mapcar (lambda (out) (format nil "{\"sats\": ~a, \"script\": \"~a\"}" (btx:txout-value out) (u:bytes->hex (btx:txout-script out))))
                                                            (btx:tx-outputs tx))
                                                    (u:bytes->hex (btx:serialize-tx tx :witness nil))))))))
        ;; ---- vault_signature_refusal.json
        (incf *height* 100)
        (let ((inside (rw-open m1 l1)))
          (incf *height* 44)
          (rw-open m1 l1)
          (nd::watch-pass m0)
          (let* ((p (or (first (rw-published bus :vault-signature-refusal)) (error "no refusal was reported")))
                 (all (copy-list (nd::defrauded-updates m0 r0)))
                 (rungs (fr:rotation-rungs o)))
            (gv-write "vault_signature_refusal.json"
                      (format nil "{~%  \"description\": ~s,~%  \"ledger_id\": \"~a\",~%  \"accused\": \"~a\",~%  \"dispute_response_blocks\": 144,~%  \"ledger\": ~a,~%  \"cases\": [~%~{    ~a~^,~%~}~%  ]~%}~%"
                              "DEP-06 proof type 12, VaultSignatureRefusal (DEP-23 10). ledger is the verifier's copy of the ledger the proof names (DEP-02 TLV, hex, oldest first): it ends at a QuorumRemoval for fraud, final with the cosignatures of T = 3 keys of the vault, the accused's among them, whose move has two signatures of three and has not confirmed. The accused signed the record (so visibility_update is the record and causal_path is empty) and, 144 blocks later, an update of a ledger it operates (active_update); it declared no dispute_response_blocks, so its window is the default. Each case is a proof, its DEP-06 hash, and the verdict of a verifier whose chain shows the transactions in confirmed (txids as in rotation_rungs) and that holds the accused's signatures on the record's rungs when answered is true: proven, invalid, or no verdict (it cannot be judged yet, which is no reason to reject it). without_sequence: the verifier's copy lacks the update at that sequence. A proven refusal is ground to remove the accused from every other vault it sits in and, as operator, from every ledger of its own (vacate_reason 1); never on the ledger it names. cl-deposits inspect/gen-onevault-vectors.lisp."
                              id (getf p :accused) (gv-ledger all)
                              (list (gv-case "the accused signed the record, none of its rungs, and an update past its window" :proven p
                                             "confirmed" "[]" "answered" "false")
                                    (gv-case "its only later update is inside the window" :invalid (gv-with p :active-update (gv-hex inside))
                                             "confirmed" "[]" "answered" "false")
                                    (gv-case "no later update at all: the record it signed is given as its activity" :invalid (gv-with p :active-update (gv-hex r))
                                             "confirmed" "[]" "answered" "false")
                                    (gv-case "a rung of the record's move has confirmed: lapsed" :invalid p
                                             "confirmed" (format nil "[\"~a\"]" (u:bytes->hex (second rungs))) "answered" "false")
                                    (gv-case "the accused's signatures on the rungs are held: answered" :invalid p
                                             "confirmed" "[]" "answered" "true")
                                    (gv-case "the same evidence against a key that signed none of it" :invalid
                                             (let ((q (copy-tree p))) (setf (getf q :accused) (nd:node-pubkey-hex s1)) q)
                                             "confirmed" "[]" "answered" "false")
                                    (gv-case "a verifier whose copy lacks the update the record extends" :unknown p
                                             "confirmed" "[]" "answered" "false" "without_sequence" (format nil "~a" (1- (up:update-seq r)))))))))))))

;;; ---------------------------------------------------------------------------
;;; A linked dereliction

(defun gv-linked-world ()
  (multiple-value-bind (p proof disc link vis inside active theirs all bus nodes recs) (ld-convicts nil)
    (declare (ignore proof disc active bus nodes))
    (destructuring-bind (la l0 l1 l2) recs
      (declare (ignore l0 l2))
      (gv-write "linked_dereliction.json"
                (format nil "{~%  \"description\": ~s,~%  \"defrauded_ledger\": \"~a\",~%  \"member_ledger\": \"~a\",~%  \"accused\": \"~a\",~%  \"dispute_response_blocks\": 144,~%  \"ledgers\": {~%    \"~a\": ~a,~%    \"~a\": ~a~%  },~%  \"cases\": [~%~{    ~a~^,~%~}~%  ]~%}~%"
                        "DEP-06 proof type 4, DisputeDereliction, in its linked form (DEP-06 Proof Construction; DEP-23 5 and 10). ledgers holds the verifier's copies (DEP-02 TLV, hex, oldest first) of the defrauded ledger D, whose operator signed one sequence twice (the Equivocation the proof carries as original_proof), and of member_ledger, the ledger the accused operates and declared to D's vault. A co-key recorded a DisputeEnter carrying the proof on its own ledger (disclosure_update; record_path is what followed it there). The accused signed an update of its own ledger over that co-key's cosignature, which cites the end of the record path (link_sequence); it then cosigned an update of D's operator citing its own ledger at or past the link (visibility_update), and 144 blocks later signed again (member_active_sequence) without a DisputeEnter of its own. It declared no dispute_response_blocks. The proof's ledger_id is member_ledger: the ledger it is convicted on is one it operates. Each case is a proof, its DEP-06 hash and the verdict: proven, invalid, or no verdict (it cannot be judged yet). defrauded_below: the verifier's copy of D holds only the updates below that sequence. cl-deposits inspect/gen-onevault-vectors.lisp."
                        (nd:record-id-hex la) (nd:record-id-hex l1) (getf p :accused)
                        (nd:record-id-hex la) (gv-ledger all) (nd:record-id-hex l1) (gv-ledger theirs)
                        (list (gv-case "the accused signed over the disclosure, cosigned the operator again, and signed past its window without entering" :proven p)
                              (gv-case "its later update is inside the window" :invalid (gv-with p :member-active-sequence (up:update-seq inside)))
                              (gv-case "original_fraud_hash is not the hash of the proof carried" :invalid
                                       (gv-with p :original-fraud-hash (u:bytes->hex (u:sha256 (hx "00")))))
                              (gv-case "the disclosure is no DisputeEnter" :invalid (gv-with p :disclosure-update (gv-hex link)))
                              (gv-case "the link is given a sequence earlier: no cosignature there cites the disclosure" :invalid
                                       (gv-with p :link-sequence (1- (up:update-seq link))))
                              (gv-case "a verifier whose copy of D stops short of the visibility update" :unknown p
                                       "defrauded_below" (format nil "~a" (up:update-seq vis)))))))))

(loop for (name . fn) in *vv-files* do (gv-write name (funcall fn)))
(gv-removal-world)
(gv-linked-world)
(uiop:quit 0)

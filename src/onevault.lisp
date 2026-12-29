;;;; src/onevault.lisp — DEP-23, One Vault, One Move.
;;;;
;;;; A vault is one threshold of the quorum's keys (members and standbys) with no timelock, and
;;;; the operator holds none of them.  Every spend is a move rebuilt from one ledger record: a
;;;; rotation (QuorumBegin) or a removal (QuorumRemoval).  When the operator is removed the vault
;;;; stays with the quorum and a later block's hash draws the member that operates next.
;;;;
;;;; The first half of this file is arithmetic that names no transaction format: thresholds,
;;;; the keys left after a removal, a removal's amounts (§6), the draw (§8.3) and its rounds
;;;; (§8.1).  The second half is the Bitcoin vault (§3) and the removal's transaction (§6).

(defpackage #:cl-deposits.onevault
  (:use #:cl #:cl-deposits.util)
  (:local-nicknames (#:rs #:cl-deposits.reserves) (#:rot #:cl-deposits.rotation) (#:up #:cl-deposits.update) (#:lg #:cl-deposits.ledger)
                    (#:tr #:cl-consensus.taproot-script) (#:btx #:cl-consensus.tx) (#:bw #:cl-consensus.wire)
                    (#:schnorr #:secp256k1-fast.schnorr))
  (:export #:+ruleset+ #:+family+ #:threshold #:shape-p #:+shapes+ #:keys-left
           #:removal-plan #:removal-short #:plan-rung #:rung-next-vault #:rung-stakes #:plan-credits #:plan-reserves-msats
           #:plan-collateral-msats #:plan-rungs #:plan-rung-fees
           #:succession-seed #:succession-score #:draw-winner #:succession-candidates #:round-end
           #:+succession-blocks+ #:+key-notice-blocks+ #:final-depth #:+dust+
           #:vault #:build-vault #:vault-keys #:vault-threshold #:vault-leaf #:vault-spk #:vault-address
           #:vault-chain-keys #:vault-commitment #:vault-parity #:vault-control-block #:sign-vault #:attach-vault-witness #:vault-signers
           #:pay-to-key-spk #:removal-vsize #:removal-fee-fn #:build-removal #:ledger-removal-plan))
(in-package #:cl-deposits.onevault)

(defparameter +ruleset+ "one-vault-v10")
(defparameter +family+ "one-vault-v1")
(defconstant +succession-blocks+ 144 "DEP-23 §1: one round of succession.")
(defconstant +key-notice-blocks+ 144 "DEP-23 §1: notice before a new key can hold a vault.")
(defconstant +dust+ 330 "Sats: the smallest output a move makes.")

(defun final-depth (network)
  "DEP-23 §1: confirmations after which a move or a deciding block is final."
  (ecase network (:mainnet 6) ((:testnet :signet) 3) (:regtest 1)))

;;; ---------------------------------------------------------------------------
;;; §2: shapes and thresholds

(defparameter +shapes+ lg:+one-vault-shapes+ "(members . standbys) a QuorumBegin may seat.")

(defun threshold (n)
  "T = floor(N / 2) + 1 over the keys a vault has."
  (1+ (floor n 2)))

(defun shape-p (members standbys) (lg:one-vault-shape-p members standbys))

(defun keys-left (members standbys removed)
  "§5: removed keys leave, and each member seat they empty is filled by the first standby left,
   in STANDBYS order.  Returns (values members standbys)."
  (lg:keys-left members standbys removed))

;;; ---------------------------------------------------------------------------
;;; §6: a removal's amounts.  Amounts are base units (sats) unless named msats.

(defstruct (plan (:constructor %plan))
  rungs            ; list of (next-vault . stake-amounts), rung 0 first
  credits          ; msats credited to each `uncredited` entry, in its order
  reserves-msats collateral-msats)

;; §6 "needs a splice-in": told from any other failure, so the recorder can supply one
(define-condition removal-short (error)
  ((what :initarg :what :reader removal-short-what))
  (:report (lambda (c s) (format s "removal: ~a; it needs a splice-in" (removal-short-what c)))))

(defun plan-rung (plan i) (nth i (plan-rungs plan)))
(defun plan-rung-fees (plan)
  "Sats each rung of PLAN leaves the next vault below rung 0's (DEP-03 §Fee ladder), rung order: the
   rung's extra fee when the operator stays, 0 where the stake outputs bear it."
  (let ((v0 (car (first (plan-rungs plan)))))
    (mapcar (lambda (r) (- v0 (car r))) (plan-rungs plan))))
(defun rung-next-vault (rung) (car rung))
(defun rung-stakes (rung) (cdr rung))

(defun removal-plan (&key case vault splice obligations-msats reserves-msats fee-fn (dust +dust+)
                          uncredited recipients (max-rungs rot:+rungs+))
  "DEP-23 §6.  CASE is :stays (the operator keeps its seat), :vacant (the ledger has no operator
   already), :fraud or :absent (the operator is removed; :absent covers expiry and resignation).
   VAULT and SPLICE are the spent vault's and the splice-in's values.  FEE-FN takes a rung and the
   number of stake outputs and returns that rung's fee.  UNCREDITED is a list of msats proven
   uncredited (:fraud only) and RECIPIENTS the number of keys that share a forfeited stake.
   Signals an error where §6 says MUST and the amounts do not allow it."
  (let* ((x (or splice 0)) (in (+ vault x)))
    (flet ((fee (i n) (funcall fee-fn i n))
           (short (what) (error 'removal-short :what what)))
      (ecase case
        (:stays
         (let* ((v0 (- in (fee 0 0)))
                (collateral (- (* 1000 v0) reserves-msats)))
           (when (or (minusp collateral) (< v0 dust)) (short "the collateral does not cover the fee"))
           (%plan :reserves-msats reserves-msats :collateral-msats collateral
                  :rungs (cons (list v0)
                               (loop for i from 1 below max-rungs
                                     for v = (- in (fee i 0))
                                     while (and (>= v dust) (<= (* 1000 (- v0 v)) collateral))
                                     collect (list v))))))
        (:vacant
         (let ((v0 (- in (fee 0 0))))
           (when (or (< v0 dust) (< (* 1000 v0) obligations-msats)) (short "nothing pays the fee"))
           (%plan :reserves-msats (* 1000 v0) :collateral-msats 0 :rungs (list (list v0)))))
        ((:fraud :absent)
         (let* ((n (if (eq case :fraud) recipients 1))
                (owed (ceiling obligations-msats 1000))
                ;; whether there are stake outputs changes the fee, so try with them first
                (with (plusp n)))
           (labels ((amounts (n-out)
                      (let* ((stake (- in (fee 0 n-out) owed)))
                        (when (minusp stake) (short "the vault does not cover what is owed and the fee"))
                        (let* ((sum-u (reduce #'+ uncredited))
                               (credits (if (<= sum-u (* 1000 stake))
                                            (copy-list uncredited)
                                            (mapcar (lambda (u) (floor (* u 1000 stake) sum-u)) uncredited)))
                               (owed* (+ obligations-msats (reduce #'+ credits)))
                               (keep (max dust (ceiling owed* 1000))))
                          (values credits keep))))
                    (stakes (e)
                      (when (>= e 0)
                        (if (eq case :fraud)
                            (multiple-value-bind (q r) (floor e n)
                              (cons (+ q r) (make-list (1- n) :initial-element q)))
                            (list e)))))
             (multiple-value-bind (credits keep) (amounts (if with n 0))
               (let* ((e0 (- in (fee 0 n) keep))
                      (s0 (and with (stakes e0))))
                 (if (and s0 (every (lambda (s) (>= s dust)) s0))
                     (%plan :credits credits :reserves-msats (* 1000 keep) :collateral-msats 0
                            :rungs (cons (cons keep s0)
                                         (loop for i from 1 below max-rungs
                                               for s = (stakes (- in (fee i n) keep))
                                               while (and s (every (lambda (a) (>= a dust)) s))
                                               collect (cons keep s))))
                     ;; no stake outputs: one rung, everything stays in the vault
                     (multiple-value-bind (credits keep) (amounts 0)
                       (let ((v0 (- in (fee 0 0))))
                         (when (< v0 keep) (short "the vault does not cover what is owed and the fee"))
                         (%plan :credits credits :reserves-msats (* 1000 v0) :collateral-msats 0
                                :rungs (list (list v0)))))))))))))))

;;; ---------------------------------------------------------------------------
;;; §8: the draw and its rounds

(defun succession-seed (ledger-id block-hash)
  "§8.3: seed = tagged_hash(\"deposits/succession\", ledger_id || block_hash)."
  (tagged-hash "deposits/succession" ledger-id block-hash))

(defun succession-score (seed key33)
  (tagged-hash "deposits/succession/score" seed key33))

(defun draw-winner (ledger-id block-hash candidates)
  "§8.3: the candidate with the lowest score, compared as big-endian numbers.  NIL if none."
  (let ((seed (succession-seed ledger-id block-hash)) (best nil) (best-score nil))
    (dolist (k candidates best)
      (let ((s (succession-score seed k)))
        (when (or (null best) (bytes< s best-score)) (setf best k best-score s))))))

(defun succession-candidates (&key members standbys drawn caps floor-msats)
  "§8.2: who can be drawn this round.  MEMBERS and STANDBYS are the vault's keys as it stands below
   the deciding block, DRAWN the keys drawn in earlier rounds of this vacancy, CAPS an alist of
   key -> succession_max_msats, FLOOR-MSATS the collateral the vault's reserves need.  The pool's
   members, else its standbys; with neither, the keys drawn earlier are allowed again.  Returns
   (values candidates again-p)."
  (flet ((able (k) (>= (or (cdr (assoc k caps :test #'equalp)) 0) floor-msats)))
    (flet ((pick (drawn)
             (flet ((in (ks) (remove-if (lambda (k) (or (member k drawn :test #'equalp) (not (able k)))) ks)))
               (or (in members) (in standbys)))))
      (let ((fresh (pick drawn)))
        (if fresh (values fresh nil) (values (pick '()) (and drawn t)))))))

(defun round-end (deciding-height &key winner seated-and-staged rotated
                                       (succession +succession-blocks+) (notice +key-notice-blocks+))
  "§8.1: the height at which round r ends and its winner is passed over, or NIL if the succession
   is over.  D_r + s with no winner, or one that has not by then recorded its OperatorSeat and
   staged a full quorum; D_r + 2s + w if it has, and has not by then recorded its rotation."
  (cond ((or (null winner) (not seated-and-staged)) (+ deciding-height succession))
        ((not rotated) (+ deciding-height (* 2 succession) notice))
        (t nil)))

;;; ---------------------------------------------------------------------------
;;; §3: the vault on Bitcoin

(defstruct (vault (:constructor %vault))
  keys chain-keys threshold ledger-hash network leaf commitment spk parity address)

(defun push-bytes (b) (cat (octets (length b)) b))

(defun build-vault (&key keys ledger-hash (network :mainnet) threshold)
  "§3.  KEYS are the 33-byte keys of the members and standbys, in any order.  A P2TR output with
   the NUMS internal key and two leaves at depth 1: the signing leaf, T of the keys' x-only keys in
   ascending order, and the unspendable commitment to LEDGER-HASH."
  (let* ((chain (sort (mapcar #'up:x-only keys) #'bytes<))
         (n (length chain))
         (th (or threshold (threshold n))))
    (unless (<= 1 n 16) (error "a vault has 1 to 16 keys, not ~a" n))
    (loop for (a b) on chain while b when (equalp a b) do (error "two keys of a vault share an x-only key"))
    (let* ((leaf (apply #'cat (push-bytes (first chain)) (octets #xac)
                        (append (loop for k in (rest chain) collect (cat (push-bytes k) (octets #xba)))
                                (list (rs:push-int th) (octets #xa2)))))
           (commitment (cat (push-bytes ledger-hash) (octets #x75 0)))
           (root (tr::tapbranch-hash (tr::tapleaf-hash leaf) (tr::tapleaf-hash commitment))))
      (multiple-value-bind (spk parity) (tr::taproot-output-spk-from-root rs:+nums-point+ root)
        (%vault :keys keys :chain-keys chain :threshold th :ledger-hash ledger-hash :network network
                :leaf leaf :commitment commitment :spk spk :parity parity
                :address (cl-consensus.encoding:segwit-encode (rs:hrp-for network) 1 (subseq spk 2)))))))

(defun vault-control-block (v)
  (cat (octets (logior #xc0 (vault-parity v))) rs:+nums-point+ (tr::tapleaf-hash (vault-commitment v))))

(defun sign-vault (tx in-index prevouts v privkeys &key (aux (make-array 32 :element-type '(unsigned-byte 8))))
  "Signatures for the signing leaf, parallel to its key order: 64 bytes where PRIVKEYS (alist
   x-only -> private key) holds the key, NIL where it does not."
  (let ((msg (rot:leaf-sighash tx in-index prevouts (vault-leaf v))))
    (loop for k in (vault-chain-keys v)
          collect (let ((priv (cdr (assoc k privkeys :test #'equalp))))
                    (and priv (schnorr:schnorr-sign priv msg aux))))))

(defun attach-vault-witness (tx in-index v signatures)
  "Witness = [sig_{N-1} ... sig_0 (empty where absent), leaf, control block]."
  (let* ((stack (append (mapcar (lambda (s) (or s (octets))) (reverse signatures))
                        (list (vault-leaf v) (vault-control-block v))))
         (witnesses (let ((w (copy-list (btx:tx-witnesses tx))))
                      (when (< (length w) (length (btx:tx-inputs tx)))
                        (setf w (append w (make-list (- (length (btx:tx-inputs tx)) (length w))))))
                      (setf (nth in-index w) stack) w)))
    (btx:parse-tx (bw:make-reader
                   (btx:serialize-tx
                    (btx:make-tx :version (btx:tx-version tx) :inputs (btx:tx-inputs tx) :outputs (btx:tx-outputs tx)
                                 :locktime (btx:tx-locktime tx) :witnesses witnesses :segwit-p t))))))

(defun vault-signers (tx in-index v)
  "The x-only keys whose signatures are in the witness of input IN-INDEX: the non-empty items,
   read against the leaf's key order.  What a judge convicts (§10)."
  (let* ((w (nth in-index (btx:tx-witnesses tx)))
         (sigs (reverse (butlast w 2))))
    (loop for k in (vault-chain-keys v) for s in sigs
          when (plusp (length s)) collect k)))

(defun pay-to-key-spk (key33)
  "§6, \"to a key\": the BIP-86 output of the key, key path only."
  (values (tr::taproot-output-spk-from-root (up:x-only key33) (octets))))

;;; ---------------------------------------------------------------------------
;;; §6: the removal's transaction on Bitcoin

(defun removal-vsize (voters n-stakes splice-p &key return-spk)
  "DEP-03's rotation_vsize over a removal's outputs: the next vault (34), the stake outputs (34
   each, or RETURN-SPK's length for a named return) and the anchor (34)."
  (rot:rotation-vsize voters
                      (append (list 34)
                              (if return-spk (list (length return-spk)) (make-list n-stakes :initial-element 34))
                              (list 34))
                      splice-p))

(defun removal-fee-fn (voters feerate splice-p &key return-spk)
  "The FEE-FN REMOVAL-PLAN takes: rung i pays FEERATE x 2^i x the removal's vsize."
  (lambda (rung n-stakes)
    (* feerate (expt 2 rung)
       (removal-vsize voters n-stakes splice-p :return-spk (and (plusp n-stakes) return-spk)))))

(defun build-removal (&key vault-txid vault-vout splice next-vault-spk stake-spks rung anchor)
  "The unsigned transaction of one RUNG of a removal plan: version 2, nLockTime 0; input 0 the
   vault and input 1 SPLICE (txid vout sats); output 0 the next vault, then the stake outputs to
   STAKE-SPKS in order, last the anchor."
  (unless (= (length stake-spks) (length (rung-stakes rung)))
    (unless (null (rung-stakes rung)) (error "a removal pays one output per stake")))
  (btx:parse-tx
   (bw:make-reader
    (btx:serialize-tx
     (btx:make-tx :version 2 :locktime 0 :segwit-p t
                  :inputs (cons (btx:make-txin :prev-hash vault-txid :prev-index vault-vout :script (octets)
                                               :sequence rot:+sequence-rbf+)
                                (when splice
                                  (list (btx:make-txin :prev-hash (first splice) :prev-index (second splice)
                                                       :script (octets) :sequence rot:+sequence-rbf+))))
                  :outputs (append (list (btx:make-txout :value (rung-next-vault rung) :script next-vault-spk))
                                   (loop for spk in stake-spks for sats in (rung-stakes rung)
                                         collect (btx:make-txout :value sats :script spk))
                                   (list (btx:make-txout :value 0 :script (rot:anchor-script anchor))))
                  :witnesses (make-list (if splice 2 1)))))))

;;; ---------------------------------------------------------------------------
;;; A removal of a ledger's vault

(defun ledger-removal-plan (ledger case uncredited recipients splice-msats &key return-spk (short 0))
  "The §6 plan of a QuorumRemoval of LEDGER's vault: the vault holds what the governing record says
   less SHORT sats, the extra fee of the rung of that record's move that confirmed (DEP-03 §Fee
   ladder: 0 for rung 0), and the fee is at its reference feerate."
  (removal-plan :case case
                :vault (- (floor (+ (lg:ledger-reserves-amount ledger) (lg:ledger-collateral-amount ledger)) 1000) short)
                :splice (floor splice-msats 1000)
                :obligations-msats (lg:total-obligations ledger)
                :reserves-msats (lg:ledger-reserves-amount ledger)
                :fee-fn (removal-fee-fn (length (lg:vault-keys ledger))
                                        (or (lg:ledger-reference-feerate ledger) rot:+default-feerate+)
                                        (plusp splice-msats) :return-spk return-spk)
                :uncredited uncredited :recipients recipients))

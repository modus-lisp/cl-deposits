;;;; src/reserves.lisp — DEP-23 §3 reserves: the Taproot output a ledger's funds live in.
;;;;
;;;; The internal key is a NUMS point (no key path).  The script tree has two leaves: the vault's
;;;; leaf, a T-of-N CHECKSIGADD script over the x-only keys of the quorum's members and standbys
;;;; (no timelock; the operator holds no key), and a commitment leaf (<ledger_hash> OP_DROP OP_0,
;;;; unspendable), so the output commits to the chain hash at its record.

(defpackage #:cl-deposits.reserves
  (:use #:cl #:cl-deposits.util)
  (:local-nicknames (#:tr #:cl-consensus.taproot-script) (#:enc #:cl-consensus.encoding)
                    (#:up #:cl-deposits.update))
  (:export #:reserves #:make-reserves #:reserves-p #:build-reserves
           #:reserves-leaf #:reserves-keys #:reserves-threshold #:reserves-root #:reserves-spk #:reserves-address
           #:reserves-internal-key #:reserves-parity #:reserves-voters #:reserves-operator #:reserves-members #:reserves-standbys
           #:reserves-ruleset #:reserves-quorum-expiry #:reserves-ledger-hash #:reserves-network
           #:vault-threshold #:leaf-script #:reserves-control-block #:+nums-point+
           #:script-num #:push-int #:hrp-for))
(in-package #:cl-deposits.reserves)

(defparameter +nums-point+
  (hex->bytes "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0")
  "BIP-341's suggested unspendable internal key: H = lift_x(sha256(G))... as used by the reference.")

(defstruct (reserves (:constructor %make-reserves))
  operator members standbys voters ruleset quorum-expiry ledger-hash network
  keys threshold leaf commitment root internal-key spk parity address)

(defun make-reserves (&rest args) (apply #'build-reserves args))

(defun vault-threshold (n)
  "DEP-23 §3: T of a vault of N keys, a majority (3 of 5, 5 of 9, 6 of 11)."
  (1+ (floor n 2)))

;;; ---------------------------------------------------------------------------
;;; Script assembly

(defun script-num (n)
  "CScriptNum: minimal little-endian, sign bit padded.  Positive heights only here."
  (if (zerop n)
      (octets)
      (let ((bytes '()))
        (loop for v = n then (ash v -8) while (plusp v) do (push (logand v #xff) bytes))
        (setf bytes (nreverse bytes))
        (when (logbitp 7 (car (last bytes))) (setf bytes (append bytes (list 0))))
        (apply #'octets bytes))))

(defun push-int (n)
  "rust-bitcoin Builder::push_int: OP_0/OP_1..OP_16 where possible, else a data push."
  (cond ((zerop n) (octets 0))
        ((<= 1 n 16) (octets (+ #x50 n)))
        (t (let ((b (script-num n))) (cat (octets (length b)) b)))))

(defun push-bytes (b) (cat (octets (length b)) b))   ; all pushes here are <= 75 bytes

(defconstant +op-drop+ #x75) (defconstant +op-checksig+ #xac)
(defconstant +op-checksigadd+ #xba) (defconstant +op-greaterthanorequal+ #xa2)

(defun sorted-xonly (keys33) (sort (mapcar #'up:x-only keys33) #'bytes<))

(defun leaf-script (threshold keys)
  "The vault's leaf: THRESHOLD of KEYS (x-only, sorted), no timelock."
  (apply #'cat (push-bytes (first keys)) (octets +op-checksig+)
         (append (loop for k in (rest keys) collect (cat (push-bytes k) (octets +op-checksigadd+)))
                 (list (push-int threshold) (octets +op-greaterthanorequal+)))))

(defun commitment-leaf (ledger-hash) (cat (push-bytes ledger-hash) (octets +op-drop+ 0)))

(defun hrp-for (network) (ecase network (:mainnet "bc") ((:testnet :signet) "tb") (:regtest "bcrt")))

(defun build-reserves (&key operator members standbys ledger-hash quorum-expiry (ruleset "one-vault-v10")
                            (network :mainnet) (internal-key +nums-point+))
  "The vault of a quorum (DEP-23 §3): its keys are the MEMBERS and the STANDBYS, and the OPERATOR
   holds none.  QUORUM-EXPIRY and RULESET are carried for the judge; neither is in the script."
  (unless (member ruleset cl-deposits.ledger:+rulesets+ :test #'equal) (error "unknown ruleset ~s" ruleset))
  (let* ((voters (append members standbys))
         (keys (sorted-xonly voters))
         (threshold (vault-threshold (length keys)))
         (leaf (leaf-script threshold keys))
         (commitment (commitment-leaf ledger-hash))
         (root (tr::tapbranch-hash (tr::tapleaf-hash leaf) (tr::tapleaf-hash commitment))))
    (multiple-value-bind (spk parity) (tr::taproot-output-spk-from-root internal-key root)
      (%make-reserves :operator operator :members members :standbys standbys :voters voters :ruleset ruleset
                      :quorum-expiry quorum-expiry :ledger-hash ledger-hash :network network
                      :keys keys :threshold threshold :leaf leaf :commitment commitment
                      :root root :internal-key internal-key :spk spk :parity parity
                      :address (enc:segwit-encode (hrp-for network) 1 (subseq spk 2))))))

(defun reserves-control-block (r)
  "The control block of R's leaf: its sibling is the commitment leaf."
  (cat (octets (logior #xc0 (reserves-parity r))) (reserves-internal-key r)
       (tr::tapleaf-hash (reserves-commitment r))))

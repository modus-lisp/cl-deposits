;;;; inspect/gen-splice-witness-vector.lisp — writes inspect/vectors/removal_splice_witnesses.json:
;;;; what a key verifies of a removal's splice-in before it signs the record (DEP-23 §6).
;;;; Run after harness.lisp:  inspect/run-onevault.sh inspect/gen-splice-witness-vector.lisp
;;;; The Schnorr signatures differ from run to run (their nonce is random): the file is written
;;;; once and checked from the file (onevault-vector-test.lisp, and deposits-rust's copy).
;;;; The keys are public test integers.

(in-package #:cl-deposits.test)

(defun sw-der (r s)
  "The DER encoding of an ECDSA signature (r, s)."
  (flet ((int (n) (let* ((b (u:int->be n 32)) (b (subseq b (or (position 0 b :test-not #'eql) 31)))
                         (b (if (>= (aref b 0) #x80) (u:cat (u:octets 0) b) b)))
                    (u:cat (u:octets 2 (length b)) b))))
    (let ((body (u:cat (int r) (int s)))) (u:cat (u:octets #x30 (length body)) body))))

(defun sw-p2wpkh (key33) (u:cat (u:octets 0 20) (cl-consensus.wire:hash160 key33)))

(defun sw-p2wpkh-witness (secret key33 tx amount &optional (hashtype 1))
  "The P2WPKH witness of input 1 of TX under SECRET, whose public key is KEY33."
  (let* ((code (u:cat (u:octets #x76 #xa9 20) (cl-consensus.wire:hash160 key33) (u:octets #x88 #xac)))
         (h (cl-consensus.script::bip143-sighash tx 1 code amount hashtype)))
    (multiple-value-bind (r s) (secp256k1-fast::ecdsa-sign-raw secret h)
      (list (u:cat (sw-der r s) (u:octets hashtype)) key33))))

(defun sw-json (witnesses)
  (format nil "[~{[~{\"~a\"~^, ~}]~^, ~}]" (mapcar (lambda (w) (mapcar #'u:bytes->hex w)) witnesses)))

(let* ((base (w:parse-json (uiop:read-file-string (vector-path "removal_splice.json"))))
       (sv (w:jget base "spent_vault"))
       (rung0 (btx:parse-tx (cl-consensus.wire:make-reader (hx (w:jget (aref (w:jget base "rungs") 0) "tx")))))
       ;; a second rung, made up for this vector: 100 sats more fee, off output 0
       (rung1 (let ((outs (btx:tx-outputs rung0)))
                (btx:make-tx :version (btx:tx-version rung0) :inputs (btx:tx-inputs rung0)
                             :outputs (cons (btx:make-txout :value (- (btx:txout-value (first outs)) 100)
                                                            :script (btx:txout-script (first outs)))
                                            (rest outs))
                             :locktime (btx:tx-locktime rung0) :witnesses (list nil nil))))
       (rungs (list rung0 rung1))
       (k-secret 99000000000000000031) (j-secret 99000000000000000032)
       (k (nd:make-node :priv (tk k-secret) :bus (bus:make-mock-bus) :height-fn (constantly 1)))
       (j (nd:make-node :priv (tk j-secret) :bus (bus:make-mock-bus) :height-fn (constantly 1)))
       (kp (nd:node-pubkey k)) (jp (nd:node-pubkey j))
       (kp-other (let ((b (copy-seq kp))) (setf (aref b 0) (logxor 1 (aref b 0))) b))
       ;; a node holds the secret of its key's even form
       (k-own (nd::node-priv k)) (j-own (nd::node-priv j))
       (k-other (let ((d (gossamer:pooled-copy k-own))) (secp256k1-fast:seckey-negate-into d d :negate t) d))
       (vault (cons (w:jget sv "sats") (hx (w:jget sv "script"))))
       (sats 2000)
       (tr-k (ov:pay-to-key-spk kp)) (tr-j (ov:pay-to-key-spk jp))
       (wpkh-k (sw-p2wpkh kp)) (wpkh-other (sw-p2wpkh kp-other))
       (cases '()))
  (flet ((key-path (node spk) (mapcar (lambda (tx) (list (nd::key-path-signature node tx 1 (vector vault (cons sats spk))))) rungs))
         (add (name verdict spk witnesses)
           (push (format nil "{\"name\": ~s, \"verdict\": ~s,~%     \"splice_in_script\": \"~a\",~%     \"splice_witnesses\": ~a}"
                         name verdict (u:bytes->hex spk) (sw-json witnesses))
                 cases)))
    (let ((good (key-path k tr-k)))
      (add "a key-path output of the recorder's key, signed for both rungs" "signs" tr-k good)
      (add "the second rung's witness is missing" "refuses" tr-k (list (first good)))
      (add "no witness at all" "refuses" tr-k '())
      (add "the first rung's signature given for both rungs" "refuses" tr-k (list (first good) (first good)))
      (add "the second rung's signature has one bit changed" "refuses" tr-k
           (list (first good) (list (let ((s (copy-seq (first (second good))))) (setf (aref s 40) (logxor 1 (aref s 40))) s))))
      (add "a second item follows the signature" "refuses" tr-k
           (list (append (first good) (list (u:octets #x50 1))) (second good))))
    (add "signed by another key" "refuses" tr-k (key-path j tr-k))
    (add "an output of another key, signed by that key for both rungs" "refuses" tr-j (key-path j tr-j))
    (add "a P2WPKH output of the recorder's key, signed for both rungs" "signs" wpkh-k
         (mapcar (lambda (tx) (sw-p2wpkh-witness k-own kp tx sats)) rungs))
    (add "a P2WPKH output of the other form of the recorder's key (the same x), signed for both rungs" "signs" wpkh-other
         (mapcar (lambda (tx) (sw-p2wpkh-witness k-other kp-other tx sats)) rungs))
    (add "a P2WPKH output of the recorder's key, the second rung signed with SIGHASH_NONE" "refuses" wpkh-k
         (list (sw-p2wpkh-witness k-own kp rung0 sats) (sw-p2wpkh-witness k-own kp rung1 sats 2)))
    (add "a P2WPKH output of the recorder's key, the witness naming another key" "refuses" wpkh-k
         (mapcar (lambda (tx) (sw-p2wpkh-witness j-own jp tx sats)) rungs)))
  (with-open-file (out (vector-path "removal_splice_witnesses.json") :direction :output :if-exists :supersede)
    (format out "{~%  \"description\": ~s,~%  \"recorder\": \"~a\",~%  \"spent_vault\": {\"sats\": ~a, \"script\": \"~a\"},~%  \"splice_in_sats\": ~a,~%  \"rungs\": [~{\"~a\"~^,~%            ~}],~%  \"cases\": [~%~{    ~a~^,~%~}~%  ]~%}~%"
            "DEP-23 6: what a key of the vault verifies of a removal's splice-in before it signs the record. The recorder's witness for input 1 of every rung of the move comes with the request to cosign the record (cosign_update, splice_witnesses: for each rung, in rung order, the witness as an array of hex stack items). rungs are the move's rungs, unsigned, as the key rebuilds them: rung 0 is the rung of removal_splice.json, and rung 1, made up for this vector, pays 100 sats more fee off output 0. Input 0 spends spent_vault; input 1 spends the splice-in, an output of splice_in_sats sats whose script the key reads from its own chain (splice_in_script, given per case). recorder is the key that records the removal. A key signs the record only when the script is an output of the recorder's own key (the BIP-86 key-path output of its x-only key, or P2WPKH of that key in either form) and every rung has a witness that spends it under Bitcoin's rules with a signature over the whole transaction (SIGHASH_DEFAULT or SIGHASH_ALL): one signature for a key-path output, a signature and the key for P2WPKH. verdict is signs or refuses. cl-deposits inspect/gen-splice-witness-vector.lisp."
            (u:bytes->hex kp) (car vault) (u:bytes->hex (cdr vault)) sats
            (mapcar (lambda (tx) (u:bytes->hex (btx:serialize-tx tx :witness nil))) rungs)
            (reverse cases)))
  (format t "wrote ~a~%" (vector-path "removal_splice_witnesses.json")))
(uiop:quit 0)

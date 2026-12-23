;;;; inspect/gen-receive-witness.lisp — writes inspect/vectors/receive_witness.json (OUT=file, with
;;;; witness-cases.lisp): DEP-08 §Receive authorization, a receive_witness judged under a deposit's
;;;; descriptor at a height.  What each case should give is stated here, not computed.
(in-package #:cl-deposits.test)
(let* ((dep (bytes 16 17)) (t1 (bytes 32 34)) (t2 (bytes 32 35)) (l1 (bytes 32 76)) (l2 (bytes 32 77))
       (a (k 101)) (b (k 102)) (pa (format nil "pk(~a)" a)) (and2 (format nil "and(pk(~a),pk(~a))" a b))
       (inv '(:invoice 1000000)) (offer (list :offer 2000 1000 144 pa))
       (cases '()) (sequences '()))
  (labels ((s (n &key (request inv) (nonce 1) (expiry 1144) (ledger l1) (network "signet"))
             (u:bytes->hex (first (d17::%sign-preimage (tk n) (cl-deposits.conformance:receive-preimage dep ledger network request nonce expiry)))))
           (sigs (&rest kv) (format nil "{~{\"~a\":\"~a\"~^,~}}" kv))
           (wit (sg &key (nonce 1) (expiry 1144)) (format nil "{\"nonce\":~a,\"expiry\":~a,\"signatures\":~a}" nonce expiry sg))
           (req (r) (ecase (first r)
                      (:invoice (format nil "{\"kind\":\"invoice\",\"amount_msats\":~a}" (second r)))
                      (:offer (destructuring-bind (mx mn bv d) (rest r)
                                (format nil "{\"kind\":\"offer\",\"max_sats\":~a,\"min_sats\":~a,\"blocks_valid\":~a,\"descriptor\":~s}" mx mn bv d)))
                      (:transfer (format nil "{\"kind\":\"transfer\",\"transfer_id\":\"~a\"}" (u:bytes->hex (second r))))))
           (case* (name descriptor witness accepted &key (request inv) (height 1000) (balance 50000) (window 1008))
             (push (format nil "{\"name\":~s,\"descriptor\":~s,\"deposit_id\":\"~a\",\"ledger_id\":\"~a\",\"network\":\"signet\",~
                                \"request\":~a,\"height\":~a,\"window\":~a,~
                                \"readings\":{\"balance\":~a,\"last_signed_activity\":900,\"opened_at_block\":100},~
                                \"receive_witness\":~a,\"accepted\":~:[false~;true~]}"
                           name descriptor (u:bytes->hex dep) (u:bytes->hex l1) (req request) height window
                           balance (or witness "null") accepted)
                   cases))
           (st (witness accepted &key (request inv) (height 1000) restart (instance 0))
             (format nil "{\"height\":~a,\"request\":~a,\"instance\":~a,\"restart_before\":~:[false~;true~],\"receive_witness\":~a,\"accepted\":~:[false~;true~]}"
                     height (req request) instance restart witness accepted))
           (sequence* (name &rest steps)
             (push (format nil "{\"name\":~s,\"descriptor\":~s,\"deposit_id\":\"~a\",\"ledger_id\":\"~a\",\"network\":\"signet\",\"window\":1008,~
                                \"readings\":{\"balance\":50000,\"last_signed_activity\":900,\"opened_at_block\":100},~
                                \"steps\":[~{~a~^,~}]}"
                           name pa (u:bytes->hex dep) (u:bytes->hex l1) steps)
                   sequences)))
    (case* "the owner's signature" pa (wit (sigs a (s 101))) t)
    (case* "no witness" pa nil nil)
    (case* "a stranger's signature" pa (wit (sigs (k 103) (s 103))) nil)
    (case* "the owner's key, a stranger's signature" pa (wit (sigs a (s 103))) nil)
    (case* "signed for this transfer" pa (wit (sigs a (s 101 :request (list :transfer t1)))) t :request (list :transfer t1))
    (case* "signed for another transfer" pa (wit (sigs a (s 101 :request (list :transfer t2)))) nil :request (list :transfer t1))
    (case* "signed for an invoice, offered for a transfer" pa (wit (sigs a (s 101))) nil :request (list :transfer t1))
    (case* "signed for a transfer, offered for an invoice" pa (wit (sigs a (s 101 :request (list :transfer t1)))) nil)
    (case* "signed for an invoice, offered for an offer" pa (wit (sigs a (s 101))) nil :request offer)
    (case* "signed for an offer, offered for an invoice" pa (wit (sigs a (s 101 :request offer))) nil)
    (case* "signed for this offer" pa (wit (sigs a (s 101 :request offer))) t :request offer)
    (case* "signed for an offer of another max_sats" pa (wit (sigs a (s 101 :request (list :offer 2001 1000 144 pa)))) nil :request offer)
    (case* "signed for an offer of another min_sats" pa (wit (sigs a (s 101 :request (list :offer 2000 999 144 pa)))) nil :request offer)
    (case* "signed for an offer of another blocks_valid" pa (wit (sigs a (s 101 :request (list :offer 2000 1000 145 pa)))) nil :request offer)
    (case* "signed for an offer to another descriptor" pa (wit (sigs a (s 101 :request (list :offer 2000 1000 144 and2)))) nil :request offer)
    (case* "signed for an invoice of another amount" pa (wit (sigs a (s 101))) nil :request '(:invoice 5000000))
    (case* "signed for an invoice of one msat more" pa (wit (sigs a (s 101))) nil :request '(:invoice 1000001))
    (case* "signed for another ledger" pa (wit (sigs a (s 101 :ledger l2))) nil)
    (case* "signed for another network" pa (wit (sigs a (s 101 :network "regtest"))) nil)
    (case* "signed with no ledger and no request (the old witness)" pa
           (wit (sigs a (u:bytes->hex (first (d17::%sign-preimage (tk 101) (d17:operation-preimage (d17::pad-deposit-id dep) "receive" nil 1 1144))))))
           nil)
    (case* "signed under another nonce" pa (wit (sigs a (s 101 :nonce 2))) nil)
    (case* "signed under another expiry" pa (wit (sigs a (s 101 :expiry 1145))) nil)
    (case* "expiry at the height + 6" pa (wit (sigs a (s 101 :expiry 1006)) :expiry 1006) t)
    (case* "expiry at the height + 5, too soon" pa (wit (sigs a (s 101 :expiry 1005)) :expiry 1005) nil)
    (case* "expiry at the height" pa (wit (sigs a (s 101 :expiry 1000)) :expiry 1000) nil)
    (case* "expiry below the height" pa (wit (sigs a (s 101 :expiry 999)) :expiry 999) nil)
    (case* "expiry at the window's end" pa (wit (sigs a (s 101 :expiry 2008)) :expiry 2008) t)
    (case* "expiry past the window" pa (wit (sigs a (s 101 :expiry 2009)) :expiry 2009) nil)
    (case* "expiry the largest" pa (wit (sigs a (s 101 :expiry 4294967295)) :expiry 4294967295) nil)
    (case* "expiry past a narrower window" pa (wit (sigs a (s 101))) nil :window 100)
    (case* "expiry within a narrower window" pa (wit (sigs a (s 101 :expiry 1100)) :expiry 1100) t :window 100)
    (case* "the key in capitals" pa (wit (sigs (string-upcase a) (s 101))) t)
    (case* "the owner's and a stranger's" pa (wit (sigs a (s 101) (k 103) (s 103))) t)
    (case* "the owner's and a key that is no point" pa (wit (sigs a (s 101) (concatenate 'string "02" (make-string 64 :initial-element #\f)) (s 103))) nil)
    (case* "a key of 32 bytes" pa (wit (sigs (subseq a 2) (s 101))) nil)
    (case* "a signature of 63 bytes" pa (wit (sigs a (subseq (s 101) 2))) nil)
    (case* "a signature not hex" pa (wit (sigs a (concatenate 'string "zz" (subseq (s 101) 2)))) nil)
    (case* "the high-s form" pa (wit (sigs a (u:bytes->hex (high (u:hex->bytes (s 101)))))) nil)
    (case* "two keys, both" and2 (wit (sigs a (s 101) b (s 102))) t)
    (case* "two keys, one" and2 (wit (sigs a (s 101))) nil)
    (case* "no signatures" pa (wit "{}") nil)
    (case* "signatures a list" pa (format nil "{\"nonce\":1,\"expiry\":1144,\"signatures\":[\"~a\"]}" (s 101)) nil)
    (case* "a signature not a string" pa (format nil "{\"nonce\":1,\"expiry\":1144,\"signatures\":{\"~a\":7}}" a) nil)
    (case* "no nonce" pa (format nil "{\"expiry\":1144,\"signatures\":~a}" (sigs a (s 101))) nil)
    (case* "no expiry" pa (format nil "{\"nonce\":1,\"signatures\":~a}" (sigs a (s 101))) nil)
    (case* "a negative nonce" pa (wit (sigs a (s 101)) :nonce -1) nil)
    (case* "a fractional nonce" pa (wit (sigs a (s 101)) :nonce "1.5") nil)
    (case* "an expiry past 32 bits" pa (wit (sigs a (s 101)) :expiry 4294967296) nil)
    (case* "a nonce of 64 bits" pa (wit (sigs a (s 101 :nonce 18446744073709551615)) :nonce 18446744073709551615) t)
    (case* "a field nobody reads" pa (format nil "{\"nonce\":1,\"expiry\":1144,\"memo\":\"x\",\"signatures\":~a}" (sigs a (s 101))) t)
    (case* "a witness not an object" pa "\"yes\"" nil)
    (case* "a descriptor that allows only spending"
           (format nil "match(operation_type(),branch(spend,pk(~a)),branch(else,false))" a) (wit (sigs a (s 101))) nil)
    (case* "a descriptor that names receive"
           (format nil "match(operation_type(),branch(spend,pk(~a)),branch(receive,pk(~a)),branch(else,false))" b a) (wit (sigs a (s 101))) t)
    (case* "the balance it reads, within" (format nil "and(pk(~a),balance_at_most(60000))" a) (wit (sigs a (s 101))) t)
    (case* "the balance it reads, beyond" (format nil "and(pk(~a),balance_at_most(60000))" a) (wit (sigs a (s 101))) nil :balance 60001)
    (case* "the age it reads" (format nil "and(pk(~a),blocks_since_activity_at_least(100))" a) (wit (sigs a (s 101))) t)
    (case* "the age it reads, too young" (format nil "and(pk(~a),blocks_since_activity_at_least(101))" a) (wit (sigs a (s 101))) nil)
    (case* "a descriptor that does not parse" (format nil "pk(~a" a) (wit (sigs a (s 101))) nil)
    ;; The operator's memory: each sequence starts with none spent; a step accepted spends its nonce.
    (let ((w1 (wit (sigs a (s 101)))) (w2 (wit (sigs a (s 101 :nonce 2)) :nonce 2)))
      (sequence* "one witness, the same invoice twice" (st w1 t) (st w1 nil))
      (sequence* "one witness, the same invoice after the operator restarts" (st w1 t) (st w1 nil :restart t))
      (sequence* "one witness, twice, a block later" (st w1 t) (st w1 nil :height 1001))
      (sequence* "two witnesses, two nonces, two invoices" (st w1 t) (st w2 t) (st w1 nil :restart t) (st w2 nil))
      (sequence* "a nonce spent on one invoice, signed again for another"
                 (st w1 t) (st (wit (sigs a (s 101 :request '(:invoice 5000000))))  nil :request '(:invoice 5000000)))
      (sequence* "a refused witness spends nothing"
                 (st (wit (sigs a (s 103))) nil) (st w1 t))
      (sequence* "a witness refused for its request spends nothing"
                 (st w1 nil :request '(:invoice 5000000)) (st w1 t))
      (sequence* "one offer's witness, twice"
                 (st (wit (sigs a (s 101 :request offer))) t :request offer)
                 (st (wit (sigs a (s 101 :request offer))) nil :request offer))
      (sequence* "one transfer's witness, twice"
                 (st (wit (sigs a (s 101 :request (list :transfer t1)))) t :request (list :transfer t1))
                 (st (wit (sigs a (s 101 :request (list :transfer t1)))) nil :request (list :transfer t1) :restart t))
      (sequence* "two operator instances on one data dir: each refuses what the other took"
                 (st w1 t) (st w1 nil :instance 1) (st w2 t :instance 1) (st w2 nil))
      (let ((short (wit (sigs a (s 101 :nonce 3 :expiry 1010)) :nonce 3 :expiry 1010))
            (late (wit (sigs a (s 101 :nonce 4 :expiry 1160)) :nonce 4 :expiry 1160)))
        (sequence* "a reorganisation within the margin takes no witness twice"
                   (st short t) (st late t :height 1016) (st short nil :height 1004)))
      (sequence* "the reviewer's replay: one witness for every invoice and offer"
                 (st w1 t) (st w1 nil) (st w1 nil :request '(:invoice 5000000)) (st w1 nil :request offer) (st w1 nil :request offer))))
  (with-open-file (o (or (uiop:getenv "OUT") "inspect/vectors/receive_witness.json") :direction :output :if-exists :supersede)
    (format o "{\"description\":\"DEP-08 Receive authorization: a receive_witness {nonce, expiry, signatures} signs the DEP-17 operation receive of the deposit's id, zero-padded to 32 bytes, with the arguments ledger_id (bytes), network (symbol), kind (symbol invoice, offer or transfer) and what is asked: amount_msats (int) for an invoice; max_sats, min_sats, blocks_valid (ints) and descriptor (bytes) for an offer; transfer_id (bytes) for a transfer. It is refused when it is malformed, when expiry < height + 6, when expiry > height + window, or when the deposit's descriptor, reading the deposit at height, does not authorize it. sequences: one operator, starting with no nonce spent; each accepted step spends its witness's nonce, kept until 6 blocks past its expiry, a step whose nonce is spent is refused, restart_before reloads the operator from what it keeps on disk, and instance names one of two operator instances on one data dir. Generated by cl-deposits inspect/gen-receive-witness.lisp.\",~%\"cases\":[~%~{~a~^,~%~}],~%\"sequences\":[~%~{~a~^,~%~}]}~%" (reverse cases) (reverse sequences))))

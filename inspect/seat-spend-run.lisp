;;;; inspect/seat-spend-run.lisp -- RUN for decision 60 (not a gate): a vault whose quorum seats one party twice
;;;; (02x and 03x) spent by that party's one key filling both of its slots, on cl-consensus's interpreter.
;;;; sbcl --load bin/load.lisp --load inspect/harness.lisp --load inspect/seat-spend-run.lisp
(in-package #:cl-deposits.test)

(defun ssr-keys (n) (loop for i from 1 to n collect (tk (+ 2000000011 (* i 987654321)))))
(defun ssr-flip (k) (let ((c (copy-seq k))) (setf (aref c 0) (logxor 1 (aref c 0))) c))

(with-gate ("RUN: one party in two seats spends the vault")
  (let* ((privs (ssr-keys 5)) (pubs (mapcar #'up:compressed-pubkey privs))
         (op (first pubs)) (twin (second pubs))
         (keyring (loop for p in privs for k in pubs collect (cons (up:x-only k) p)))
         (expiry 5000) (amount 39000000) (prev-txid (u:sha256 (hx "f00e")))
         ;; the operator and four members, the first of them seated again in its other parity: 6 voters
         (r (rs:build-reserves :operator op :members (append (rest pubs) (list (ssr-flip twin))) :ledger-hash (u:sha256 (hx "aa"))
                               :quorum-expiry expiry :network :signet))
         (honest (rs:build-reserves :operator op :members (rest pubs) :ledger-hash (u:sha256 (hx "aa"))
                                    :quorum-expiry expiry :network :signet))
         (dest (rs:reserves-spk (rs:build-reserves :operator op :members (list twin) :ledger-hash (u:sha256 (hx "bb")) :quorum-expiry 9000 :network :signet))))
    (flet ((spend (res tier signers &key (locktime 0))
             (let* ((prevouts (vector (cons amount (rs:reserves-spk res))))
                    (tx (rot:build-spend :prev-txid prev-txid :prev-vout 0 :reserves-amount amount :destination-spk dest :fee-rate 2 :locktime locktime))
                    (ring (remove-if-not (lambda (kv) (member (cdr kv) signers)) keyring))
                    (sigs (rot:sign-tier tx 0 prevouts res tier ring)))
               (values (rot:verify-spend (rot:attach-tier-witness tx 0 res tier sigs) 0 prevouts) (count-if #'identity sigs)))))
      (format t "~&  operator ~a~%  members ~{~a~^ ~}~%  ledger hash ~a, expiry ~a~%  doubled vault spk ~a~%  vault without the twin seat spk ~a~%"
              (u:bytes->hex op) (mapcar #'u:bytes->hex (rs::reserves-members r)) (u:bytes->hex (u:sha256 (hx "aa"))) expiry
              (u:bytes->hex (rs:reserves-spk r)) (u:bytes->hex (rs:reserves-spk honest)))
      (format t "~&  tiers: ~{~a~^, ~}~%" (mapcar (lambda (tr) (format nil "~a of ~a~@[ from ~a~]" (rs::tier-threshold tr) (length (rs::tier-keys tr)) (and (plusp (rs::tier-locktime tr)) (rs::tier-locktime tr)))) (rs:reserves-tiers r)))
      (multiple-value-bind (ok n) (spend r 1 (list (second privs)) :locktime (+ expiry 720))
        (check (format nil "tier 1 (2 of 6) at expiry+720: the twin's one key alone, ~a signatures in the witness, is accepted" n) ok))
      (check "the same spend one block early is refused (CLTV)" (not (spend r 1 (list (second privs)) :locktime (+ expiry 719))))
      (check "control: tier 1 of the vault without the twin seat (2 of 5): that member alone is refused"
             (not (spend honest 1 (list (second privs)) :locktime (+ expiry 720))))
      (check "control: any other single member alone on the doubled vault's tier 1 is refused"
             (not (spend r 1 (list (third privs)) :locktime (+ expiry 720))))
      (multiple-value-bind (ok n) (spend r 0 (list (first privs) (second privs) (third privs)))
        (check (format nil "tier 0 (4 of 6) now: operator + the twin + one member, 3 parties, ~a signatures, accepted" n) ok))
      (check "control: tier 0 of the vault without the twin seat (3 of 5) with the same 3 parties" (spend honest 0 (list (first privs) (second privs) (third privs)))))))
(report)

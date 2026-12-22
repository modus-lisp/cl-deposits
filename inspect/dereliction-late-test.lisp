;;;; inspect/dereliction-late-test.lisp — vector dereliction_late.json, shared with deposits-rust: the accused's
;;;; entry or arm answers a dereliction proof at whatever height it was signed (DEP-19 §6, proposed decision 47).
(in-package #:cl-deposits.test)
(with-gate ("dereliction_late.json: an entry after the window still answers")
  (let* ((v (w:parse-json (uiop:read-file-string (vector-path "dereliction.json")))) (more (w:parse-json (uiop:read-file-string (vector-path "dereliction_late.json"))))
         (blocks (w:jget v "blocks")) (c (elt (w:jget v "cases") 0)) (decode (lambda (x) (up:decode-update (u:hex->bytes x)))) (all (map 'list decode (w:jget v "defrauded_updates"))))
    (flet ((ok (&rest keys)
             (and (fr:verify-dispute-dereliction (fr:json->proof (w:jget c "proof")) (map 'list decode (w:jget c "member_ledger")) (lambda (hash) (gethash (u:bytes->hex hash) blocks))
                                                 :defrauded-updates (append (mapcar (lambda (k) (funcall decode (w:jget more k))) keys) all))
                  t)))
      (check "the member did not answer" (ok))
      (check "an entry long after its window answers" (not (ok "late_entry")))
      (check "so does an arm" (not (ok "late_arm")))
      (check "a quorum-expiry entry does not" (ok "late_expiry")))))

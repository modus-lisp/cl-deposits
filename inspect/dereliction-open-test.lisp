;;;; inspect/dereliction-open-test.lisp — vector dereliction_open.json, shared with deposits-rust: a stranger's
;;;; update at sequence 0 does not make a ledger one that changed hands.
(in-package #:cl-deposits.test)
(with-gate ("dereliction_open.json: what a stranger signs at sequence 0 takes no member's answer away")
  (let* ((v (w:parse-json (uiop:read-file-string (vector-path "dereliction.json")))) (more (w:parse-json (uiop:read-file-string (vector-path "dereliction_open.json"))))
         (blocks (w:jget v "blocks")) (c (elt (w:jget v "cases") 0)) (decode (lambda (x) (up:decode-update (u:hex->bytes x)))) (all (map 'list decode (w:jget v "defrauded_updates"))))
    (flet ((ok (&rest keys)
             (and (fr:verify-dispute-dereliction (fr:json->proof (w:jget c "proof")) (map 'list decode (w:jget c "member_ledger")) (lambda (hash) (gethash (u:bytes->hex hash) blocks))
                                                 :defrauded-updates (append (mapcar (lambda (k) (funcall decode (w:jget more k))) keys) all))
                  t)))
      (check "the member did not answer" (ok))
      (check "nor does a stranger's update change that" (ok "stranger_open"))
      (check "an earlier dispute of its own answers" (not (ok "early_act")))
      (check "and still does beside the stranger's" (not (ok "stranger_open" "early_act"))))))

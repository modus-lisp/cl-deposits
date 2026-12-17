;;;; inspect/gen-request-auth.lisp — writes inspect/vectors/request_auth.json: whose word a request to a
;;;; quorum is (DEP-04 §Who may ask).  The same file is deposits-rust's
;;;; deposits-core/tests/vectors/request_auth.json, byte for byte.
(in-package #:cl-deposits.test)
(let* ((zero (make-array 32 :element-type '(unsigned-byte 8) :initial-element 0))
       (keys (loop for n in '(1 2 3) collect (w:even-y-privkey (tk n))))
       (xs (mapcar (lambda (k) (u:bytes->hex (up:x-only (up:compressed-pubkey k)))) keys))
       (op (u:bytes->hex (up:compressed-pubkey (first keys)))))
  (flet ((sign (by whom) (u:bytes->hex (secp:schnorr-sign (nth by keys) (u:sha256 (u:ascii->bytes (concatenate 'string "nostr301:" (nth whom xs)))) zero))))
    (with-open-file (s (asdf:system-relative-pathname "cl-deposits" "inspect/vectors/request_auth.json")
                       :direction :output :if-exists :supersede)
      (format s "{\"asked_by_the_operator\": [\"cosign_invoice\", \"cosign_offer\", \"cosign_update\"],~% \"operator\": \"~a\", \"cases\": [~%" op)
      (loop for ((name sender v va ok) . more)
              on (list (list "the operator's key" (first xs) nil nil t)
                       (list "a key alone" (second xs) nil nil nil)
                       (list "a key the operator's attests" (second xs) (first xs) (sign 0 1) t)
                       (list "another key with that attestation" (third xs) (first xs) (sign 0 1) nil)
                       (list "a key some other account attests" (second xs) (third xs) (sign 2 1) nil)
                       (list "a key that attests itself in the operator's name" (second xs) (first xs) (sign 1 1) nil)
                       (list "an account and no signature" (second xs) (first xs) nil nil)
                       (list "a signature cut short" (second xs) (first xs) (subseq (sign 0 1) 0 126) nil))
            do (format s "  {\"name\": \"~a\", \"sender\": \"~a\", \"v\": ~:[null~;~:*\"~a\"~], \"va\": ~:[null~;~:*\"~a\"~], \"operators\": ~:[false~;true~]}~:[~;,~]~%"
                       name sender v va ok more))
      (format s "]}~%"))))

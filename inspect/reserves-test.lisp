;;;; inspect/reserves-test.lisp — DEP-03 reserves: the script pieces.  (The vault itself, one
;;;; leaf and the commitment leaf, is checked in onevault-test.lisp.)

(in-package #:cl-deposits.test)

(with-gate ("reserves: script pieces")
  (check-bytes "script-num 720" (rs:script-num 720) (hx "d002"))
  (check-bytes "script-num 958719 (sign-bit padded)" (rs:script-num 958719) (hx "ffa00e"))
  (check-bytes "script-num 128 pads" (rs:script-num 128) (hx "8000"))
  (check-bytes "push-int 3 is OP_3" (rs:push-int 3) (hx "53"))
  (check-bytes "push-int 16 is OP_16" (rs:push-int 16) (hx "60"))
  (check-bytes "push-int 17 is a data push" (rs:push-int 17) (hx "0111")))



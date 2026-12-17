;;;; inspect/decoder-diff.lisp — what our decoders say of the lines of $DIFF_IN (`op HEX` or
;;;; `update HEX`), written to $DIFF_OUT to compare with deposits-rust's (deposits-protocol's
;;;; decoder_diff test, the same two variables).  Not a gate: it needs both.
(in-package #:cl-deposits.test)

(with-open-file (in (uiop:getenv "DIFF_IN"))
  (with-open-file (out (uiop:getenv "DIFF_OUT") :direction :output :if-exists :supersede)
    (loop for line = (read-line in nil) while line
          do (let* ((sp (position #\Space line)) (b (hx (subseq line (1+ sp)))))
               (handler-case
                   (format out "ok ~a~%" (u:bytes->hex (if (string= "op" line :end2 sp)
                                                          (op:encode-operation (op:decode-operation b))
                                                          (up:encode-update (up:decode-update b)))))
                 (error (e) (format out "no ~a~%" (substitute #\Space #\Newline (princ-to-string e)))))))))

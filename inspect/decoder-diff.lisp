;;;; inspect/decoder-diff.lisp — what our decoders say of the lines of $DIFF_IN (`op HEX`,
;;;; `update HEX`, or `text HEX`: an update's base64, as bytes), written to $DIFF_OUT to compare with
;;;; deposits-rust's (deposits-protocol's decoder_diff test, the same two variables).  Not a gate: it
;;;; needs both.  inspect/decoder-diff.sh runs the two over inspect/decoder-corpus.lisp's lines.
(in-package #:cl-deposits.test)

(with-open-file (in (uiop:getenv "DIFF_IN"))
  (with-open-file (out (uiop:getenv "DIFF_OUT") :direction :output :if-exists :supersede)
    (loop for line = (read-line in nil) while line
          do (let* ((sp (position #\Space line)) (b (hx (subseq line (1+ sp)))))
               (handler-case
                   (format out "ok ~a~%" (u:bytes->hex (cond ((string= "op" line :end2 sp) (op:encode-operation (op:decode-operation b)))
                                                            ((string= "update" line :end2 sp) (up:encode-update (up:decode-update b)))
                                                            (t (up:encode-update (up:decode-update (u:base64-decode (sb-ext:octets-to-string b :external-format :utf-8))))))))
                 (error (e) (format out "no ~a~%" (substitute #\Space #\Newline (princ-to-string e)))))))))

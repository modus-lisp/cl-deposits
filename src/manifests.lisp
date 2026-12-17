;;;; src/manifests.lisp — our own arm manifests, kept as long as the spends they explain.
;;;;
;;;; Where a later arm hides which arms a confiscation was built from, only its manifest shows that it
;;;; was honest, and its signers stand accused without it (regtest c57e78a0).  A relay may drop it, or
;;;; never have had it.  So whoever signed keeps the very event on disk, sends it again when a relay
;;;; no longer has it, and with every answer to a challenge of the spend.  The same event each time: a
;;;; relay that still holds it stores nothing new, and no flood of challenges makes us write more.

(in-package #:cl-deposits.node)

(defparameter *manifest-mend-interval* 3600 "Seconds between reads of what the relays still hold of our manifests.")

(defun kept-manifests-file (node) (and (node-data-dir node) (merge-pathnames "arm-manifests.sexp" (node-data-dir node))))

(defun keep-manifest (node id-hex round txid-hex event)
  "Keep EVENT, the arm manifest we publish for ID-HEX's spend TXID-HEX into ROUND, and write it down
   before anyone can hold that spend."
  (bt:with-lock-held ((node-manifest-lock node))
    (push (list round txid-hex (ev:event->json event)) (gethash id-hex (node-kept-manifests node)))
    (let ((f (kept-manifests-file node)))
      (when f
        (ensure-directories-exist f)
        (with-open-file (out f :direction :output :if-exists :append :if-does-not-exist :create)
          (with-standard-io-syntax (let ((*print-readably* nil)) (prin1 (list id-hex round txid-hex (ev:event->json event)) out)) (terpri out)))))))

(defun load-kept-manifests (node)
  "Read our manifests back, also as arm sets we hold.  A line cut short by a crash ends the read of it alone."
  (let ((f (kept-manifests-file node)))
    (when (and f (probe-file f))
      (with-open-file (in f)
        (loop for line = (read-line in nil) while line
              do (ignore-errors
                  (destructuring-bind (id round txid json)
                      (with-standard-io-syntax (let ((*read-eval* nil)) (read-from-string line)))
                    (push (list round txid json) (gethash id (node-kept-manifests node)))
                    (handle-challenge-answer node (ev:json->event json) (list (node-author node))))))))))

(defun send-kept-manifests (node id-hex &key txid-hex except)
  "Publish our kept manifests of ID-HEX again, of the spend TXID-HEX alone if given, but those whose
   event ids are in EXCEPT.  Returns how many."
  (loop for (nil txid json) in (gethash id-hex (node-kept-manifests node))
        for event = (and (or (null txid-hex) (equal txid txid-hex)) (ev:json->event json))
        when (and event (not (member (ev:event-id event) except :test #'equal)))
          do (bus:bus-publish (node-bus node) event) and count t))

(defun mend-manifests (node &key force)
  "Once an hour: what each relay holds of our own manifests, and again to the relays what one has not.
   A read a relay did not finish says nothing about what it lacks.  Returns how many were sent."
  (let ((now (get-universal-time)) (sent 0))
    (when (or force (> (- now (node-manifests-mended node)) *manifest-mend-interval*))
      (setf (node-manifests-mended node) now)
      (dolist (id (loop for k being the hash-keys of (node-kept-manifests node) collect k))
        (let ((held :none))
          (dolist (relay (bus:bus-each (node-bus node)))
            (let* ((has '())
                   (end (%read-pages relay (lambda (es) (dolist (e es) (push (ev:event-id e) has))) (make-hash-table :test #'equal)
                                     (list w:+kind-challenge-answer+) (list (cons "d" (list (subseq id 0 16))))
                                     nil (list (node-author node)) *missed-pages*)))
              ;; held: what every relay that finished has
              (when (eq end t) (setf held (if (eq held :none) has (intersection held has :test #'equal))))))
          (unless (eq held :none)
            (let ((n (send-kept-manifests node id :except held)))
              (when (plusp n) (incf sent n)
                (log! node "~a of our arm manifests of ~a were missing from a relay: sent again" n (subseq id 0 8))))))))
    sent))

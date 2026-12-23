;;;; src/relays-gone.lisp — nobody is convicted of silence while a relay that may hold its answer is gone
;;;; (DEP-06 §Spend challenge, "A relay that is gone"), and until when what is sent once is sent again.
;;;;
;;;; What the other relays give is read and acted on as always.  But that nobody answered, or that a member
;;;; did not enter, is known only where every relay has been asked.  Such a verdict waits for a relay that has
;;;; been gone for a short time, and not for good, or one dead relay would protect every thief: for half the
;;;; blocks we have to enter a dispute ourselves, so that the other half is left.  deposits-rust:
;;;; relays_gone.rs, lasting_events.rs, the same rules and numbers.

(in-package #:cl-deposits.node)

(defparameter *relay-wait-remembered* 2016 "For how many blocks it is remembered since when a verdict waited.")

(defstruct (relays-gone (:conc-name rg-))
  (gone '())        ; ((url . height) ...): since which height of ours each relay not there has been gone
  (said '())        ; ((url . height) ...): when it was last said that one is gone for longer than anybody waits
  (waiting '()))    ; ((what . height) ...): since when a verdict has waited for one; it waits once, whatever comes and goes

(defun rg-note (g gone tip)
  "GONE, urls, are the relays not there at TIP."
  (setf (rg-gone g) (sort (loop for url in (remove-duplicates gone :test #'string=)
                                collect (or (assoc url (rg-gone g) :test #'string=) (cons url tip)))
                          #'string< :key #'car)
        (rg-waiting g) (remove-if-not (lambda (w) (< tip (+ (cdr w) *relay-wait-remembered*))) (rg-waiting g))))

(defun rg-waits (g what tip limit)
  "Whether the verdict on WHAT waits at TIP: (url blocks-gone blocks-left-at-most), or NIL."
  (let ((last nil))
    (dolist (r (rg-gone g)) (when (or (null last) (>= (cdr r) (cdr last))) (setf last r)))
    (when (and last (< (- tip (cdr last)) limit))
      (let* ((first (cdr (or (assoc what (rg-waiting g) :test #'string=) (first (push (cons what tip) (rg-waiting g))))))
             (left (min (- limit (- tip (cdr last))) (- limit (- tip first)))))
        (when (plusp left) (list (car last) (- tip (cdr last)) left))))))

(defun relays-gone-file (node) (and (node-data-dir node) (merge-pathnames "relays-gone.sexp" (node-data-dir node))))

(defun call-with-relays-gone (node then)
  (bt:with-lock-held ((node-relays-gone-lock node))
    (let* ((f (relays-gone-file node))
           (g (or (node-relays-gone node)
                  (setf (node-relays-gone node)
                        (or (ignore-errors
                             (with-open-file (in f)
                               (destructuring-bind (gone waiting) (with-standard-io-syntax (let ((*read-eval* nil)) (read in)))
                                 (make-relays-gone :gone gone :waiting waiting))))
                            (make-relays-gone)))))
           (before (list (rg-gone g) (rg-waiting g))))
      (multiple-value-prog1 (funcall then g)
        (when (and f (not (equal before (list (rg-gone g) (rg-waiting g)))))
          (handler-case
              (let ((tmp (make-pathname :type "tmp" :defaults f)))
                (ensure-directories-exist f)
                (with-open-file (out tmp :direction :output :if-exists :supersede)
                  (with-standard-io-syntax (prin1 (list (rg-gone g) (rg-waiting g)) out)))
                (rename-file tmp f))
            (error (e) (log! node "since when relays are gone is not on disk: ~a" e))))))))

(defun patience (declared)
  "Half of the fewest blocks we have said we enter a dispute within (DECLARED, NIL where we said nothing), the
   other half being left to do it: whatever we declared, a wait is over before our own time is."
  (floor (reduce #'min (remove-if-not #'integerp declared) :initial-value fr::+default-dispute-response-blocks+) 2))

(defun relay-patience (node)
  (patience (loop for rec in (loop for r being the hash-values of (node-ledgers node) collect r)
                  for m = (and (record-ledger rec) (find (node-pubkey node) (lg:ledger-quorum-members (record-ledger rec)) :key #'lg:member-pubkey :test #'same-party-p))
                  when m collect (lg:member-dispute-response-blocks m))))

(defun rg-overdue (g tip limit)
  "((url . since) ...), those gone for longer than anybody waits: each once a day."
  (let ((late (remove-if (lambda (r) (< (- tip (cdr r)) (max limit 1))) (rg-gone g))))
    (setf (rg-said g) (remove-if-not (lambda (s) (assoc (car s) late :test #'string=)) (rg-said g)))
    (loop for r in late for said = (assoc (car r) (rg-said g) :test #'string=)
          when (or (null said) (>= tip (+ (cdr said) fr::+default-dispute-response-blocks+)))
            do (if said (setf (cdr said) tip) (push (cons (car r) tip) (rg-said g))) and collect r)))

(defun note-relays-gone (node)
  "Which relays are gone, each pass: one that is asked about only when somebody is judged would count as gone
   since then."
  (let ((gone (bus:bus-relays-gone (node-bus node))) (tip (height node)))
    (when (plusp tip)
      (loop for (url . since) in (call-with-relays-gone node (lambda (g) (rg-note g gone tip) (rg-overdue g tip (relay-patience node))))
            do (log! node "~a has been gone since block ~a: no verdict waits for it any more.  If it does not come back, take it out of our relays" url since)))))

(defun unheard (node what)
  "Why nobody is convicted in WHAT yet of having said nothing, if a relay is gone; else NIL."
  (let ((gone (and (node-bus node) (bus:bus-relays-gone (node-bus node)))))
    (when gone
      (let* ((tip (height node))
             (waits (if (plusp tip)
                        (call-with-relays-gone node (lambda (g) (rg-note g gone tip) (rg-waits g what tip (relay-patience node))))
                        (return-from unheard "a relay is gone, and no height was read"))))
        (when waits
          (destructuring-bind (url blocks left) waits
            (format nil "~a has been gone for ~a blocks, and may hold what nobody else does; judged without it in ~a blocks at most"
                    url blocks left)))))))

(defun awaits-a-relay-p (node)
  "Whether something parked may be waiting for a relay."
  (let ((g (node-relays-gone node)) (tip (height node)))
    (when g
      (let ((limit (relay-patience node)))
        (flet ((young (x) (< (- tip (cdr x)) limit))) (and (some #'young (rg-gone g)) (some #'young (rg-waiting g))))))))

;;; ---------------------------------------------------------------------------
;;; What is sent once (outbox.lisp): until when.

(defparameter *weed-interval* 60)

(defun weed-outbox (node)
  "Once a minute: give up the events nobody needs any more."
  (when (>= (get-universal-time) (+ (node-outbox-weeded node) *weed-interval*))
    (setf (node-outbox-weeded node) (get-universal-time))
    (loop for (event) in (bus:bus-lasting (node-bus node))
          for why = (ignore-errors (no-use node event))
          when why do (log! node "a kind ~a event is not sent again: ~a" (ev:event-kind event) why)
                      (bus:bus-give-up (node-bus node) event))))

(defun vault-spend-entry (node ledger-id txid)
  "What we owe of the spend TXID (bytes) of LEDGER-ID's vault, if anything."
  (loop for e being the hash-values of (node-reported-vault-spend node)
          thereis (and (listp e) (equal (getf e :id) ledger-id) (getf e :tx)
                       (equalp txid (btx:tx-txid (btx:parse-tx (bw:make-reader (hex->bytes (getf e :tx))))))
                       e)))

(defun no-use (node event)
  "Why nobody needs EVENT any more, or NIL.  A proof of a fault, an entry into a dispute, an arm and an answer
   are needed for as long as a relay lacks them: however late they come, they convict or excuse somebody."
  (let* ((kind (ev:event-kind event)) (v (and (/= kind w:+kind-update+) (w:parse-json (ev:event-content event)))))
    (cond ((eql kind w:+kind-fraud-proof+)
           (let* ((p (fr:json->broadcast v)) (rec (and (eq (getf p :type) :quorum-expired) (find-record node (getf p :ledger-id)))))
             (and rec (> (or (lg:ledger-quorum-expiry (record-ledger rec)) 0) (getf (getf p :evidence) :quorum-expiry))
                  "the quorum has been renewed")))
          ((eql kind w:+kind-lottery-reveal+)
           (let ((fork (find-fork node (w:jget v "ledger_id") (node-pubkey node))))
             (and fork (fork-op fork :dispute-yield) "our part in the lottery is over")))
          ((eql kind w:+kind-rotation-tx+)
           (let* ((rec (find-record node (w:jget v "ledger_id"))) (begun (and rec (latest-quorum-begin-seq rec)))
                  (at (and (node-tx-height-fn node) (funcall (node-tx-height-fn node) (btx:tx-txid (btx:parse-tx (bw:make-reader (hex->bytes (w:jget v "tx")))))))))
             (cond ((and begun (> begun (w:jget v "sequence"))) "a later QuorumBegin has followed")
                   ((and (integerp at) (plusp at)) "it is in a block"))))
          ((eql kind w:+kind-spend-challenge+)
           (let ((e (vault-spend-entry node (w:jget v "challenged_ledger_id") (hex->bytes (w:jget v "txid")))))
             (and e (getf e :done) "the spend is settled"))))))

(defun challenge-unheard-p (node ledger-id txid)
  "Whether no relay has taken our challenge of the spend TXID yet: its window has not begun, and nobody who
   could answer has heard it."
  (loop for (event . everywhere) in (bus:bus-lasting (node-bus node))
          thereis (and everywhere (eql (ev:event-kind event) w:+kind-spend-challenge+)
                       (let ((v (w:parse-json (ev:event-content event))))
                         (and (equal (w:jget v "challenged_ledger_id") ledger-id) (equal (w:jget v "txid") (bytes->hex txid)))))))

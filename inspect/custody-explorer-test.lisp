;;;; inspect/custody-explorer-test.lisp — PROPOSED (decision 22): whose a ledger is to a wallet that
;;;; asks an explorer about custody changes, and to one with none (vector custody_explorer.json).

(in-package #:cl-deposits.test)

(defun ce-cases ()
  (coerce (w:jget (w:parse-json (uiop:read-file-string (asdf:system-relative-pathname "cl-deposits" "inspect/vectors/custody_explorer.json"))) "cases") 'list))
(defun ce-updates (c) (map 'list (lambda (h) (up:decode-update (u:hex->bytes h))) (w:jget c "updates")))
(defun ce-txid (hex) (reverse (u:hex->bytes hex)))
(defun ce-tx (hex) (cl-consensus.tx:parse-tx (cl-consensus.wire:make-reader (u:hex->bytes hex))))
(defun ce-explorer (c)
  (let ((txs (w:jget c "explorer")))
    (if (not (vectorp txs))
        (lambda (txid) (declare (ignore txid)) (error "down"))
        (lambda (txid)
          (let ((x (find txid txs :key (lambda (x) (ce-txid (w:jget x "txid"))) :test #'equalp)))
            (and x (values (ce-tx (w:jget x "tx")) (eq t (w:jget x "confirmed")))))))))
(defun ce-whose (ledger) (and ledger (u:bytes->hex (lg:ledger-operator-key ledger))))
(defun ce-want (c k) (let ((x (w:jget c k))) (and (stringp x) x)))

(with-gate ("custody by an explorer (shared vector)")
  (let ((cases (ce-cases)))
    (check-equal "cases" (length cases) 15)
    (dolist (c cases)
      (let ((us (ce-updates c)) (id (w:jget c "ledger_id")))
        (check-equal (w:jget c "name") (ce-whose (nd::custody-checked-ledger us id (ce-explorer c))) (ce-want c "operator"))
        (check-equal "  and with no explorer" (ce-whose (nd::custody-checked-ledger us id nil)) (ce-want c "operator_without"))))))

(with-gate ("custody by an explorer: a wallet sends nothing to a deposed operator")
  (let* ((c (second (ce-cases))) (id (w:jget c "ledger_id")) (bus (bus:make-mock-bus)) (sent 0)
         (wal (lambda (e) (nd:make-wallet :priv (tk 515151) :bus bus :explorer e))))
    (dolist (u (ce-updates c)) (bus:bus-publish bus (w:update-event (nd::node-keypair (nd:make-node :priv (tk 515152) :bus bus :height-fn (constantly 1200))) u)))
    (bus:bus-subscribe bus (cl-nostr.filter:make-filter :kinds (list w:+kind-request+)) (lambda (e) (declare (ignore e)) (incf sent)))
    (flet ((ask (wal) (multiple-value-list (nd::wallet-request wal id "make_offer" (w:json-object) :timeout 0.2))))
      (let ((r (ask (funcall wal nil))))
        (check "with no explorer: refused, and why" (and (null (first r)) (search "set an explorer" (third r))))
        (check-equal "nothing was sent" sent 0))
      (let ((r (ask (funcall wal (lambda (x) (declare (ignore x)) (error "no route"))))))
        (check "with one that does not answer: the same" (and (search "did not answer" (third r)) (zerop sent))))
      (let ((wal (funcall wal (ce-explorer c))))
        (check-equal "with one that does: the custodian's" (ce-whose (nd:wallet-ledger wal id)) (ce-want c "operator"))
        (ask wal)
        (check-equal "and the request goes out" sent 1)))))

(with-gate ("custody by an explorer: the esplora API, over HTTP")
  (let* ((c (second (ce-cases))) (x (elt (w:jget c "explorer") 0)) (txid (w:jget x "txid")) (hits 0)
         (l (usocket:socket-listen "127.0.0.1" 0 :reuse-address t :element-type '(unsigned-byte 8)))
         (url (format nil "http://127.0.0.1:~a/api/" (usocket:get-local-port l)))
         (th (bt:make-thread
              (lambda ()
                (ignore-errors
                 (loop
                   (let* ((s (usocket:socket-accept l)) (st (usocket:socket-stream s))
                          (line (with-output-to-string (o) (loop for b = (read-byte st) until (= b 10) do (write-char (code-char b) o))))
                          (path (second (uiop:split-string line :separator " ")))
                          (body (cond ((not (search txid path)) nil)
                                      ((search "/hex" path) (w:jget x "tx"))
                                      (t "{\"confirmed\":true,\"block_height\":7}"))))
                     (loop with n = 0 until (= n 2) for b = (read-byte st) do (case b (10 (incf n)) (13) (t (setf n 0))))
                     (incf hits)
                     (write-sequence (sb-ext:string-to-octets (format nil "HTTP/1.1 ~a X~c~cContent-Length: ~a~c~cConnection: close~c~c~c~c~a"
                                                                      (if body 200 404) #\Return #\Newline (length (or body "no such")) #\Return #\Newline
                                                                      #\Return #\Newline #\Return #\Newline (or body "no such")))
                                     st)
                     (finish-output st) (usocket:socket-close s)))))))
         (e (nd::esplora-explorer url)))
    (unwind-protect
         (progn
           (multiple-value-bind (tx in-block) (funcall e (ce-txid txid))
             (check "a transaction it has, in a block" (and tx in-block (equalp (cl-consensus.tx:tx-txid tx) (ce-txid txid)))))
           (funcall e (ce-txid txid))
           (check-equal "asked for once" hits 2)
           (check "one it does not have" (null (funcall e (make-array 32 :element-type '(unsigned-byte 8) :initial-element 9)))))
      (ignore-errors (bt:destroy-thread th)) (ignore-errors (usocket:socket-close l)))
    (check-signals "an explorer that is gone" error (funcall e (make-array 32 :element-type '(unsigned-byte 8) :initial-element 8)))))

(report)

;;;; redteam/courier.lisp — a cl courier (DEP-13) as a process of its own, and its customer's side.
;;;;   sbcl --non-interactive --load redteam/courier.lisp -- serve DIR LEDGER LEDGER ...
;;;;       The courier: key, routes and log in DIR.  Opens (or finds again) its deposit on each ledger,
;;;;       prints (:courier PUBKEY :deposits ((LEDGER DEPOSIT) ...)), serves them, advertises once a
;;;;       minute, and prints (:route KEY :state STATE) whenever one changes.  Runs until killed.
;;;;   ... -- send KEYFILE COURIER SOURCE DEST FROM-DEPOSIT TO-DEPOSIT MSAT HEIGHT [ptlc]
;;;;       Asks for a route and locks leg 1: (:leg1 ID :secret HEX :forward MSAT).
;;;;   ... -- leg2 KEYFILE LEDGER TO-DEPOSIT SECRET SECONDS [ptlc]
;;;;       Waits for leg 2 on the ledger's verified chain: (:leg2 ID :amount MSAT :timeout HEIGHT).
;;;;   ... -- transfer KEYFILE LEDGER ID    what that chain says of one: (:transfer ID :state STATE).
;;;;   env: CLD_RELAYS, CLD_NETWORK; serve also CLD_BITCOIN_CLI.
;;;; Used by redteam/check-courier-rust.sh.
(require :asdf)
(handler-bind ((warning #'muffle-warning)) (asdf:load-system "cl-deposits"))
(defpackage #:courier-run
  (:use #:cl)
  (:local-nicknames (#:nd #:cl-deposits.node) (#:cr #:cl-deposits.courier) (#:u #:cl-deposits.util) (#:w #:cl-deposits.wire)
                    (#:nb #:cl-deposits.nostr-bus) (#:lg #:cl-deposits.ledger) (#:up #:cl-deposits.update) (#:op #:cl-deposits.operation)))
(in-package #:courier-run)

(defun env (name &optional default) (or (uiop:getenv name) default))
(defun say (form) (let ((*print-pretty* nil)) (format t "~s~%" form) (finish-output)))
(defun key-of (file)
  (ensure-directories-exist file)
  (unless (probe-file file) (w:write-new-key-file file))
  (w:read-key-file file))
(defun connect ()
  (let ((bus (nb:make-nostr-bus (uiop:split-string (env "CLD_RELAYS" "ws://127.0.0.1:7777") :separator ","))))
    (unless (nb:wait-for-bus bus :seconds 20) (error "no relay"))
    bus))
(defun wallet-of (file bus)
  (let ((wal (nd:make-wallet :priv (key-of file) :bus bus)))
    (setf (nd::wallet-nonce wal) (get-universal-time))      ; one process a command: nonces must still climb
    wal))
(defun retrying (times thunk)
  (loop for i from 1 do (handler-case (return (funcall thunk)) (error (e) (if (< i times) (sleep 5) (error e))))))

(defun serve (dir ledgers)
  (let* ((dir (uiop:ensure-directory-pathname dir)) (keyfile (merge-pathnames "courier.key" dir))
         (known (merge-pathnames "deposits.sexp" dir)) (bus (connect)) (cli (env "CLD_BITCOIN_CLI"))
         (node (nd:make-node :priv (key-of keyfile) :bus bus :network (env "CLD_NETWORK" "regtest") :data-dir dir
                             :height-fn (cl-deposits.daemon:bitcoin-cli-height-fn cli)))
         (wallet (wallet-of keyfile bus))
         ;; as the daemon does: until its data dir is loaded a node answers nothing
         (courier (progn (nd:load-data-dir node) (nd:catch-up-all node) (cr:make-courier node)))
         (deposits (and (probe-file known) (with-open-file (in known) (read in)))))
    (dolist (l ledgers)
      (unless (assoc l deposits :test #'string=)
        (push (list l (u:bytes->hex (retrying 6 (lambda () (nd:wallet-open-deposit wallet l))))) deposits)))
    (with-open-file (out known :direction :output :if-exists :supersede) (prin1 deposits out))
    (loop for (l d) in deposits do (cr:courier-serve courier l (u:hex->bytes d) wallet))
    (cr:start-courier courier)
    (say (list :courier (nd:node-pubkey-hex node) :deposits deposits))
    (let ((told (make-hash-table :test #'equalp)) (logged 0))
      (loop for i from 0
            do (when (zerop (mod i 30)) (ignore-errors (cr:advertise-courier courier :network (env "CLD_NETWORK" "regtest"))))
               (loop for key being the hash-keys of (cr:courier-routes courier) using (hash-value r)
                     unless (eq (gethash key told) (getf r :state))
                       do (say (list :route (u:bytes->hex key) :state (setf (gethash key told) (getf r :state)))))
               (let* ((log (nd:node-log node)) (new (- (length log) logged)))
                 (when (plusp new)
                   (dolist (line (reverse (subseq log 0 new))) (format t "~a~%" line))
                   (finish-output))
                 (setf logged (length log)))
               (sleep 2)))))

(defun send (keyfile courier source dest from to msat height &optional ptlc)
  (multiple-value-bind (leg1 secret forward)
      (cr:wallet-route (wallet-of keyfile (connect)) courier source dest (u:hex->bytes from) (u:hex->bytes to) (parse-integer msat)
                       :height (parse-integer height) :ptlc (and ptlc t))
    (say (list :leg1 (u:bytes->hex leg1) :secret (u:bytes->hex secret) :forward forward))))

(defun leg2 (keyfile ledger to secret seconds &optional ptlc)
  (let* ((wal (wallet-of keyfile (connect))) (to (u:hex->bytes to)) (secret (u:hex->bytes secret))
         (script (if ptlc
                     (format nil "pointlock(~a)" (u:bytes->hex (up:scalar-point secret)))
                     (format nil "sha256(~a)" (u:bytes->hex (u:sha256 secret))))))
    (loop with end = (+ (get-universal-time) (parse-integer seconds))
          for l = (nd:wallet-ledger wal ledger :refresh t)
          do (when l
               (loop for tid being the hash-keys of (lg:ledger-pending-transfers l) using (hash-value p)
                     when (and (equalp (getf p :destination) to) (string= (getf p :completion-script) script))
                       do (say (list :leg2 (u:bytes->hex tid) :amount (getf p :amount) :timeout (getf p :timeout-height)))
                          (return-from leg2)))
             (when (> (get-universal-time) end) (return (say (list :status :error :message "no leg 2"))))
             (sleep 3))))

(defun transfer (keyfile ledger id)
  "On the verified chain: :completed, :failed, :pending or :absent.  How many locks carry its script too:
   a courier that locked twice shows here."
  (multiple-value-bind (l chain) (nd:wallet-ledger (wallet-of keyfile (connect)) ledger :refresh t)
    (let ((id (u:hex->bytes id)) (state :absent) (script nil) (ops (mapcar (lambda (u) (op:decode-operation (up:update-message u))) chain)))
      (dolist (o ops)
        (when (and (member (op:operation-type o) '(:transfer-lock :transfer-complete :transfer-fail))
                   (equalp (op:field o :transfer-id) id))
          (when (eq (op:operation-type o) :transfer-lock) (setf script (op:field o :completion-script)))
          (setf state (ecase (op:operation-type o) (:transfer-lock :pending) (:transfer-complete :completed) (:transfer-fail :failed)))))
      (say (list :transfer (u:bytes->hex id) :state (if l state :unread)
                 :locks (count-if (lambda (o) (and script (eq (op:operation-type o) :transfer-lock)
                                                   (equal (op:field o :completion-script) script)))
                                  ops))))))

(destructuring-bind (what &rest args) (cdr (member "--" sb-ext:*posix-argv* :test #'string=))
  (handler-case
      (cond ((string= what "serve") (serve (first args) (rest args)))
            ((string= what "send") (apply #'send args))
            ((string= what "leg2") (apply #'leg2 args))
            ((string= what "transfer") (apply #'transfer args))
            (t (error "serve | send | leg2 | transfer")))
    (error (e) (say (list :status :error :message (princ-to-string e))))))
(finish-output)
(sb-ext:exit :code 0 :abort t)      ; the relay pool's threads do not hold the process up

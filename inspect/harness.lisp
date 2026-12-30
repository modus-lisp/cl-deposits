;;;; inspect/harness.lisp — the tiny check/report harness shared by every gate
;;;; (same shape as cl-consensus's and cl-payments's inspect/ suites).

(defpackage #:cl-deposits.test
  (:use #:cl)
  (:local-nicknames (#:u #:cl-deposits.util) (#:tlv #:cl-deposits.tlv)
                    (#:up #:cl-deposits.update) (#:op #:cl-deposits.operation)
                    (#:lg #:cl-deposits.ledger) (#:d17 #:cl-deposits.dep17) (#:d16 #:cl-deposits.dep16) (#:rs #:cl-deposits.reserves) (#:rot #:cl-deposits.rotation) (#:ov #:cl-deposits.onevault)
                    (#:btx #:cl-consensus.tx) (#:nd #:cl-deposits.node) (#:w #:cl-deposits.wire)
                    (#:bus #:cl-deposits.bus) (#:box #:cl-deposits.outbox) (#:ln #:cl-deposits.lightning) (#:fr #:cl-deposits.fraud) (#:cr #:cl-deposits.courier)
                    (#:secp #:secp256k1-fast.schnorr) (#:own #:cl-deposits.owner))
  (:export #:check #:check-equal #:check-bytes #:check-signals #:with-gate #:report
           #:*failures* #:*checks* #:tk #:hx #:read-json-string-array #:vector-path #:scratch-id #:scratch))
(in-package #:cl-deposits.test)
;; The gates' nodes run with no chain backend, as only test rigs may (src/node.lisp VAULT-WATCH-WAIVED-P); the gate
;; that refuses a seat without one unsets it.
(sb-posix:setenv "CLD_ALLOW_NO_VAULT_WATCH" "1" 1)

;; Most gates' nodes have no chain at all; those about what a member sees on chain bind this T.
(setf nd::*require-chain-view* nil)
;; Their nodes say they are on signet, over chains a few blocks long: a payment is credited at one
;; confirmation, but in inspect/deposit-depth-test.lisp, which is about the networks' own depths.
(setf nd::*deposit-depth* 1)

;; A fresh image's RANDOM repeats, so two suites running at once named the same scratch directory and
;; one deleted the other's (2026-12-16: "cannot open /tmp/cld-scan-test-404711915/fake-cli.sh").
(defvar *scratch-state* (make-random-state t))
(defun scratch-id ()
  "A name for a scratch directory that no other run, at the same time or before, has."
  (format nil "~d-~d" (sb-posix:getpid) (random 1000000000 *scratch-state*)))

;; Scratch directories are made off the root disk, which every run on the machine shares and which the gates'
;; leavings filled (2026-12-23: 1,350 directories of gates that had passed): under CLD_GATE_TMP, else
;; /mnt/lisp/tmp-suites where there is one, else TMPDIR, else /tmp; all of one gate's in one directory, which
;; REPORT removes when nothing failed.  A gate that fails, or ends without its report, keeps it and says where.
(defvar *scratch-root* nil)
(defun scratch-base ()
  (flet ((dir (s) (and s (plusp (length s)) (uiop:directory-exists-p (uiop:ensure-directory-pathname s)))))
    (namestring (or (let ((s (uiop:getenv "CLD_GATE_TMP")))
                      (and s (plusp (length s)) (ensure-directories-exist (uiop:ensure-directory-pathname s))))
                    (let ((d (dir "/mnt/lisp/tmp-suites"))) (and d (zerop (sb-posix:access (namestring d) sb-posix:w-ok)) d))
                    (dir (uiop:getenv "TMPDIR"))
                    #p"/tmp/"))))
(defun scratch-root ()
  (or *scratch-root*
      (let ((d (format nil "~acl-deposits-scratch-~a/" (scratch-base) (scratch-id))))
        (ensure-directories-exist d)
        (setf *scratch-root* d))))
(defun scratch (control &rest args)
  "The name (a string) of a scratch file or directory of this gate: CONTROL and ARGS as FORMAT takes them, under
   the gate's own scratch directory.  Every gate file names its scratch through this; none writes \"/tmp/\"."
  (concatenate 'string (scratch-root) (apply #'format nil control args)))
(defun scratch-done (clean)
  (when *scratch-root*
    (if clean
        (handler-case (progn (uiop:delete-directory-tree (pathname *scratch-root*) :validate t :if-does-not-exist :ignore)
                             (setf *scratch-root* nil))
          (error (e) (format t "~&;; scratch not removed (~a): ~a~%" e *scratch-root*)))
        (progn (format t "~&;; scratch kept: ~a~%" *scratch-root*) (setf *scratch-root* nil)))
    (finish-output)))
(push (lambda () (scratch-done nil)) sb-ext:*exit-hooks*)   ; an end that is not REPORT's with no failure

(defvar *checks* 0)
(defvar *failures* '())
(defvar *gate* "")

(defun tk (k)
  "A test private key as the fixed 32-byte buffer the signers take.  K is a PUBLIC
test integer (or already such a buffer, returned as is).  Tests only."
  (if (integerp k) (gossamer:pooled-copy (u:int->be k 32)) k))

(defun hx (s)
  "The bytes S spells, spaces aside.  The odd last digit of a seed such as \"f00d2\" counts for nothing, as it did
   in U:HEX->BYTES when the vectors were written."
  (let ((s (remove-if (lambda (ch) (member ch '(#\Space #\Newline))) s))) (u:hex->bytes (subseq s 0 (* 2 (floor (length s) 2))))))

;; DEP-23 §2: a quorum is three members and two standbys (or 5 + 4, 7 + 4).  Most gates are about
;; something else and stage only the members they name.  For those, a quorum staged with no
;; standby gets its shape's standbys here, as nodes of their own on the operator's bus, before the
;; vault is planned or recorded; a ledger's later quorums get the same ones (a new key needs
;; notice, §4).  A gate that stages a standby itself is left as it is.
(defvar *auto-standbys* t)
(defvar *standby-seed* 91000000000000000000)
(defvar *standbys* (make-hash-table :test #'equal) "ledger id -> its standby nodes")

(defun stage-standbys (node rec)
  (let* ((staged (lg:ledger-next-quorum-members (nd:record-ledger rec)))
         (want (cdr (assoc (length staged) lg:+one-vault-shapes+))))
    (when (and *auto-standbys* want (notany (lambda (m) (eql (lg:member-role m) 1)) staged))
      (let ((nodes (or (gethash (list (nd::node-bus node) (nd:record-id-hex rec)) *standbys*)   ; per relay: a gate may rebuild the same ledger
                       (setf (gethash (list (nd::node-bus node) (nd:record-id-hex rec)) *standbys*)
                             (loop repeat want
                                   collect (let ((s (nd:make-node :priv (tk (incf *standby-seed* 1111)) :bus (nd::node-bus node)
                                                                  :height-fn (nd::node-height-fn node))))
                                             (nd:open-ledger s :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex s)))
                                             s))))))
        ;; an asynchronous relay: the standbys' ledgers arrive before they are asked to consent
        (when (typep (nd::node-bus node) 'bus:chaos-bus) (bus:bus-settle (nd::node-bus node)))
        (dolist (s nodes)
          (nd:add-member node rec (nd:node-pubkey s) :member-ledger-id (nd::node-member-ledger-hex s) :role 1))
        (when (typep (nd::node-bus node) 'bus:chaos-bus) (bus:bus-settle (nd::node-bus node)))))))

(defun standbys-of (node rec)
  "The standby nodes STAGE-STANDBYS gave REC's ledger on NODE's relay."
  (gethash (list (nd::node-bus node) (nd:record-id-hex rec)) *standbys*))

(dolist (f '(nd:prepare-quorum nd:rotate-vault nd:begin-quorum))
  (sb-int:encapsulate f 'standbys (lambda (fn node rec &rest args) (stage-standbys node rec) (apply fn node rec args))))

;; DEP-23 §5: a dispute forks nothing.  A key that judged grounds against a ledger keeps them
;; until the removal they ask for is recorded.
(defun disputing-p (node id)
  "NODE acts on grounds against ledger ID: it holds them for a removal, or holds the removal."
  (and (or (gethash id (nd::node-pending-removals node))
           (let ((r (nd:find-record node id))) (and r (nd::record-latest r :quorum-removal))))
       t))

(defun vector-path (name)
  (merge-pathnames (concatenate 'string "inspect/vectors/" name)
                   (asdf:system-source-directory "cl-deposits")))

(defun read-json-string-array (path)
  "The fixtures are JSON arrays of plain strings; this reads exactly that, and
   nothing more, so the gate needs no JSON library."
  (let ((text (with-open-file (in path) (let ((s (make-string (file-length in)))) (subseq s 0 (read-sequence s in)))))
        (out '()) (pos 0))
    (loop for start = (position #\" text :start pos)
          while start
          do (let ((end (position #\" text :start (1+ start))))
               (push (subseq text (1+ start) end) out)
               (setf pos (1+ end))))
    (nreverse out)))

(defvar *twin-bus-mode* (uiop:getenv "CLD_TEST_TWIN_BUS"))
(defvar *by-name* nil "Inside READS-BY-NAME on a relay of copies: a box of the labels of the checks that failed there.")
(defvar *by-name-unjudged* 0)
(defmacro reads-by-name ((&key row unjudged) &body body)
  "BODY's checks are of a read by name: of a member's acts or a node's own updates asked for under their own
   name, so that no stranger's flood hides them.  A relay of copies (CLD_TEST_TWIN_BUS) holds none of them under
   that name: it has withheld the party's own event, and what a node does then is ROW of docs/ADVERSARIAL.md
   (the paragraph that begins with that id), not what these checks are of.  Judged again when member-fill is
   merged: the markers then come off, and the checks must pass after a filler's turn.
   Until then, on such a relay, the checks of BODY that fail are printed and fail nothing, and their number is
   pinned: UNJUDGED is how many fail where every update is a copy (all), and one more or one fewer fails the
   gate.  Where half are copies (odd, even) which half depends on hashes that differ from run to run, so there
   it is the most that may: one more fails the gate.  With the switch off this is PROGN."
  (check-type row string) (check-type unjudged (integer 1))
  `(if (not *twin-bus-mode*)
       (progn ,@body)
       (let ((box (list nil)))
         (multiple-value-prog1 (let ((*by-name* box)) ,@body)
           (let ((got (reverse (car box)))
                 (pinned ,unjudged) (exact (string= *twin-bus-mode* "all")))
             (incf *by-name-unjudged* (length got))
             (format t "~&    BY-NAME ~a: ~a not judged (pinned ~:[at most ~;~]~a); judged again when member-fill is merged~{~%      ~a~}~%"
                     ,row (length got) exact pinned got)
             (incf *checks*)
             (unless (if exact (= (length got) pinned) (<= (length got) pinned))
               (%fail (format nil "reads by name (~a): as many unjudged as are pinned for ~a" ,row *twin-bus-mode*)
                      (format nil "expected ~a, got ~a: ~s" pinned (length got) got))))))))
(defun %fail (label detail)
  (cond (*by-name* (push (format nil "~a — ~a" label detail) (car *by-name*))
                   (format t "~&    unjudged  ~a — ~a~%" label detail))
        (t (push (format nil "~a / ~a: ~a" *gate* label detail) *failures*)
           (format t "~&    FAIL  ~a — ~a~%" label detail))))

(defvar *height* 1000)

(defun as-signed-by (update key)
  "UPDATE (or its encoding) encoded with its header key in KEY's form, when the two are one party's: what a test
   that read the relay's raw events compares with the bytes a node saved (a relay may hold the parity copy)."
  (let ((u (up:decode-update (if (typep update 'up::signed-update) (up:encode-update update) update))))
    (when (nd::same-party-p (up:update-operator-id u) key) (setf (aref (up:update-operator-id u) 0) (aref key 0)))
    (up:encode-update u)))

(defun check (label ok &optional detail)
  (incf *checks*)
  (if ok (format t "~&    ok    ~a~%" label) (%fail label (or detail "assertion failed")))
  ok)

(defun check-equal (label actual expected)
  (check label (equalp actual expected) (format nil "expected ~s, got ~s" expected actual)))

(defun check-bytes (label actual expected)
  (check label (equalp actual expected)
         (format nil "expected ~a, got ~a" (u:bytes->hex expected) (and actual (u:bytes->hex actual)))))

(defmacro check-signals (label condition &body body)
  `(check ,label (handler-case (progn ,@body nil) (,condition () t)) "did not signal"))

;;; No gate waits for ever.  One that sat an hour on a busy host (lasting-events, 2026-12-22) hid every gate behind
;;; it.  Past *GATE-SECONDS* a gate is stopped and fails with what each thread was doing; one that will not even
;;; unwind in another minute ends its process, which fails the gate file.
(defvar *gate-seconds* (let ((s (uiop:getenv "CL_GATE_SECONDS"))) (if s (parse-integer s) 1800)))

(define-condition gate-deadline (error) ((seconds :initarg :seconds :reader gate-deadline-seconds))
  (:report (lambda (c s) (format s "no verdict after ~a s: stopped (what each thread was doing is above)" (gate-deadline-seconds c)))))

(defun print-threads (why)
  "Each thread's backtrace but ours, for a gate that has stopped moving."
  (format *error-output* "~&;; ~a; the threads:~%" why)
  (dolist (th (sb-thread:list-all-threads))
    (unless (eq th sb-thread:*current-thread*)
      (ignore-errors
       (sb-thread:interrupt-thread th (let ((name (sb-thread:thread-name th)))
                                        (lambda () (format *error-output* "~&;; thread ~a:~%" name)
                                          (sb-debug:print-backtrace :count 25 :stream *error-output*) (finish-output *error-output*))))))
    (sleep 0.2)))

(defun call-with-deadline (seconds fn)
  (let* ((main sb-thread:*current-thread*) (done nil) (lock (sb-thread:make-mutex)) (gate *gate*)
         (watch (sb-thread:make-thread
                 (lambda ()
                   (loop repeat (* 10 seconds) until done do (sleep 0.1))
                   (unless done
                     (print-threads (format nil "~a: no verdict after ~a s" gate seconds))
                     (sb-thread:with-mutex (lock)
                       (unless done (ignore-errors (sb-thread:interrupt-thread main (lambda () (error 'gate-deadline :seconds seconds))))))
                     (loop repeat 600 until done do (sleep 0.1))
                     (unless done
                       (format *error-output* "~&;; ~a: still stuck a minute after it was stopped; the gate file fails~%" gate)
                       (finish-output *error-output*) (finish-output)
                       (sb-ext:exit :code 3 :abort t))))
                 :name "gate deadline")))
    (unwind-protect (funcall fn)
      (sb-thread:with-mutex (lock) (setf done t))
      (ignore-errors (sb-thread:join-thread watch :default nil)))))

(defmacro with-gate ((name) &body body)
  `(let ((*gate* ,name))
     (format t "~&== ~a ==~%" ,name)
     (handler-case (call-with-deadline *gate-seconds* (lambda () ,@body))
       (error (e) (%fail "gate aborted" (princ-to-string e))))))

;;; A refused update leaves no trace, whatever its operation.  Every gate's nodes fold their live
;;; ledgers through LG:APPLY-UPDATE-ATOMICALLY; here the first few updates of each operation type
;;; that any of them applies are first REFUSED at the worst moment (the whole operation folded,
;;; then a ledger-error), and the ledger's full state (LG:ENCODE-STATE) compared before and after.
;;; The update is then applied for real, so the gates run as they always did.  REPORT fails the
;;; gate file on any difference and prints the types it saw.
(defvar *refusal-probes-per-type* 3)
(defvar *refusal-probed* (make-hash-table :test #'eq))      ; operation type -> how many probed
(defvar *refusal-traces* '())                               ; (type . what differed)
(defvar *refusal-lock* (sb-thread:make-mutex :name "refusal probe"))
(defvar *refuse-after-fold* nil)                            ; bound by the probe, per thread
(defvar *fold-depth* 0)

;; Operations that no node folds on a live ledger in these gates are folded by the ledger's own
;; tests, with LG:APPLY-OPERATION or LG:APPLY-UPDATE on a ledger of their own.  Those are probed
;; here, one level down: the ledger is copied, the operation folded (or refused part-way), the
;; copy restored over it as APPLY-UPDATE-ATOMICALLY restores it, and the state compared.
(defvar *restore-probed* (make-hash-table :test #'eq))

(let ((fold (fdefinition 'lg:apply-operation)))
  (sb-ext:without-package-locks
    (setf (fdefinition 'lg:apply-operation)
          (lambda (ledger o)
            (let ((type (op:operation-type o)))
              (when (and (zerop *fold-depth*) (not *refuse-after-fold*)
                         (sb-thread:with-mutex (*refusal-lock*)
                           (when (< (gethash type *restore-probed* 0) *refusal-probes-per-type*)
                             (incf (gethash type *restore-probed* 0)))))
                (let ((before (lg:encode-state ledger)) (copy (lg:copy-ledger ledger)))
                  (let ((*fold-depth* 1)) (ignore-errors (funcall fold ledger o)))
                  (lg:restore-ledger ledger copy)
                  (unless (string= before (lg:encode-state ledger))
                    (sb-thread:with-mutex (*refusal-lock*)
                      (push (cons type "the state restored differs") *refusal-traces*)))))
              (multiple-value-prog1 (let ((*fold-depth* (1+ *fold-depth*))) (funcall fold ledger o))
                (when (and *refuse-after-fold* (zerop *fold-depth*))
                  (lg::fail :refused-by-the-probe type))))))))

(let ((atomically (fdefinition 'lg:apply-update-atomically)))
  (sb-ext:without-package-locks
    (setf (fdefinition 'lg:apply-update-atomically)
          (lambda (ledger update)
            (let ((type (ignore-errors (op:operation-type (op:decode-operation (up:update-message update))))))
              (when (and type (not *refuse-after-fold*)
                         (= (up:update-seq update) (1+ (lg:ledger-sequence ledger)))
                         (equalp (up:update-prev-hash update) (lg:ledger-chain-tip ledger))
                         (sb-thread:with-mutex (*refusal-lock*)
                           (when (< (gethash type *refusal-probed* 0) *refusal-probes-per-type*)
                             (incf (gethash type *refusal-probed* 0)))))
                (let ((before (lg:encode-state ledger))
                      (refused (handler-case (let ((*refuse-after-fold* t)) (funcall atomically ledger update) nil)
                                 (lg:ledger-error () t))))
                  (unless (and refused (string= before (lg:encode-state ledger)))
                    (sb-thread:with-mutex (*refusal-lock*)
                      (push (cons type (if refused "the state changed" "the probe's refusal did not reach the fold"))
                            *refusal-traces*))))))
            (funcall atomically ledger update)))))

;;; ports of this machine, for relays and servers of a gate's own
(require :sb-bsd-sockets)
(defun free-port ()
  (let ((s (make-instance 'sb-bsd-sockets:inet-socket :type :stream :protocol :tcp)))
    (unwind-protect (progn (sb-bsd-sockets:socket-bind s #(127 0 0 1) 0) (nth-value 1 (sb-bsd-sockets:socket-name s)))
      (sb-bsd-sockets:socket-close s))))
(defun listening-p (port)
  (let ((s (make-instance 'sb-bsd-sockets:inet-socket :type :stream :protocol :tcp)))
    (unwind-protect (handler-case (progn (sb-bsd-sockets:socket-connect s #(127 0 0 1) port) t) (error () nil))
      (sb-bsd-sockets:socket-close s))))

;;; Several tasks at once, as a node has them: a lane each (cl-deposits.owner), so one that waits lets the
;;; others go on.
(defun start-tasks (&rest thunks)
  (loop for f in thunks collect (let ((l (own:make-lane :name "test task" :close-when-empty t))) (own:lane-push l f) l)))
(defun tasks-over (tasks &key (timeout 600))
  "Pump until TASKS are done, or TIMEOUT; T if they are."
  (own:wait-until (lambda () (notany #'own:lane-live-p tasks)) :timeout timeout :step 0.02))
(defun at-once (&rest thunks) (or (tasks-over (apply #'start-tasks thunks)) (error "tasks started at once are not over")))

;;; NO LOCK IS HELD WHILE THE OWNER PUMPS.  A wait runs other lanes' work on this same thread
;;; (cl-deposits.owner): one of them that wants a mutex the waiting task holds can never have it.  With threads
;;; it waited its turn.  Such a lock is to be an OWN:WITH-OWNER-LOCK.  Every gate fails on one, whether or not
;;; anything else wanted it that time.
(defvar *held-mutexes* '() "The names of the mutexes this thread holds.")
(defvar *pumped-holding* (make-hash-table :test #'equal) "(mutex names) -> where, the first time.")
(dolist (f '(sb-thread::call-with-mutex sb-thread::call-with-recursive-lock))
  (sb-int:encapsulate f 'held (lambda (f thunk mutex &rest more)
                                (let ((*held-mutexes* (cons (sb-thread:mutex-name mutex) *held-mutexes*))) (apply f thunk mutex more)))))
(sb-int:encapsulate 'bobbin.owner::%owner-pump 'held
                    (lambda (f &rest args)
                      (let ((held *held-mutexes*))
                        (when (and held (not (gethash held *pumped-holding*)))
                          (setf (gethash held *pumped-holding*)
                                (loop for (name) in (sb-debug:list-backtrace :count 60)
                                      when (and (symbolp name) (symbol-package name)
                                                (uiop:string-prefix-p "CL-DEPOSITS" (package-name (symbol-package name))))
                                        collect name)))
                        (let ((*held-mutexes* '())) (apply f args)))))

(defun report ()
  (when (fboundp 'twin-report) (funcall 'twin-report))   ; CLD_TEST_TWINS (inspect/twin-verifiers.lisp)
  (when *twin-bus-mode*
    (format t "~&TWINBUS ~a: ~a checks of reads by name not judged~%" *twin-bus-mode* *by-name-unjudged*))
  (let ((*gate* "a refused update leaves no trace")
        (types (sort (loop for k being the hash-keys of *refusal-probed* collect k) #'string<))
        (restored (sort (loop for k being the hash-keys of *restore-probed* collect k) #'string<)))
    (when restored
      (format t "~&~a~%  folded on a copy's original, then restored: ~(~{~a~^ ~}~)~%" *gate* restored)
      (unless types
        (check (format nil "~a operation types folded and restored: the state is as before" (length restored))
               (null *refusal-traces*) (format nil "~s" *refusal-traces*))))
    (when types
      (format t "~&~a~%  refused once folded, then applied: ~(~{~a~^ ~}~)~%" *gate* types)
      (check (format nil "~a operation types, each refused after its whole fold: the state is as before" (length types))
             (null *refusal-traces*) (format nil "~s" *refusal-traces*))))
  (let ((*gate* "no lock is held while the owner pumps"))
    (loop for held being the hash-keys of *pumped-holding* using (hash-value where)
          do (check (format nil "~{~a~^, ~} held across a wait" held) nil (format nil "~{~a~^ < ~}" where))))
  (format t "~&~%~a checks, ~a failures~%" *checks* (length *failures*))
  (dolist (f (reverse *failures*)) (format t "  ~a~%" f))
  (scratch-done (null *failures*))
  (finish-output)
  (uiop:quit (if *failures* 1 0)))

(defun output-line (w height-of &optional beside)
  "The chain view an \"output txid vout block script sats\" line (split into W) gives a verifier: that one
   output, what BESIDE, the view of the lines before it, has, and every block HEIGHT-OF knows."
  (destructuring-bind (txid vout blk spk sats) (rest w)
    (lambda (tx v b)
      (let ((h (funcall height-of (or b (hx blk)))))
        (cond ((null h) (values :no-block 1000000))
              ((and (equalp tx (hx txid)) (= v (parse-integer vout)) (or (null b) (equalp b (hx blk)))) (values :paid h (hx spk) (parse-integer sats)))
              (beside (funcall beside tx v b))
              (t :absent))))))

;; CLD_TEST_TWINS=1: every verifier call of every gate is made again with parity copies (inspect/twin-verifiers.lisp).
(when (uiop:getenv "CLD_TEST_TWINS")
  (load (merge-pathnames "inspect/twin-verifiers.lisp" (asdf:system-source-directory "cl-deposits"))))

;; CLD_TEST_TWIN_BUS=all|odd|even: every mock relay of every gate holds, in place of each update event published to
;; it (all; or those whose sha256(chain-hash) is odd, or even), the update's operator-flipped parity copy under a
;; stranger's name (review 2026-12-23).  The node paths no verifier wrapper sees (which update a node takes in, what
;; it keeps one of, what it does once a proof fails) are then exercised by every world any gate builds.  A gate that
;; reads the relay's events byte for byte fails under it by construction; the rest must pass as on the plain relay.
(let ((mode (uiop:getenv "CLD_TEST_TWIN_BUS")))
  (when mode
    (let ((pick (cond ((string= mode "all") (constantly t))
                      ((string= mode "odd") (lambda (u) (oddp (aref (u:sha256 (up:chain-hash u)) 0))))
                      ((string= mode "even") (lambda (u) (evenp (aref (u:sha256 (up:chain-hash u)) 0))))
                      (t (error "CLD_TEST_TWIN_BUS is all, odd or even, not ~s" mode))))
          (stranger nil))
      (defmethod bus:bus-publish :around ((bus bus:mock-bus) event)
        (let* ((u (and (eql (cl-nostr.event:event-kind event) w:+kind-update+) (ignore-errors (w:event->update event))))
               ;; whatever a gate publishes that will not make a copy (junk that decodes and does not encode) goes as it is
               (c (ignore-errors
                   (and u (funcall pick u)
                        (let ((c (up:decode-update (up:encode-update u))))
                          (setf (aref (up:update-operator-id c) 0) (logxor 1 (aref (up:update-operator-id c) 0)))
                          (up:decode-update (up:encode-update c)))))))
          ;; nor does the hook signal on an authentic update whose operation no event can be made of
          (let ((e (and c (ignore-errors (up:authentic-p c))
                        (ignore-errors (w:update-event (or stranger (setf stranger (w:nostr-keypair (tk 424242424242424241)))) c
                                                       :created-at (cl-nostr.event:event-created-at event))))))
            (if e (call-next-method bus e) (call-next-method))))))))

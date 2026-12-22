;;;; inspect/arms-exchange-test.lisp — DEP-03 §Arm manifests, "When builder and voter hold different arms":
;;;; what a voter answers to a proposed set (vector arms_exchange.json), and whole nodes of which one lacks an
;;;; arm.  All three members must sign, so one that holds other arms than the builder stops the confiscation.
(in-package #:cl-deposits.test)
(load (merge-pathnames "deaf-world.lisp" (or *load-truename* *default-pathname-defaults*)))

(defun exchange-vector ()
  (w:parse-json (uiop:read-file-string (merge-pathnames "inspect/vectors/arms_exchange.json" (asdf:system-source-directory "cl-deposits")))))

(with-gate ("arms exchange: what a voter answers and a builder attaches (vector arms_exchange.json)")
  (flet ((l (v) (coerce v 'list)) (b (v) (and v (not (eq v :false)) (not (eq v :null)))))
    (let ((v (exchange-vector)))
      (check-equal "the most one message attaches" nd::*most-attached* (w:jget v "most_bytes"))
      (check-equal "cases" (length (w:jget v "answers")) 17)
      (loop for c across (w:jget v "answers")
            for a = (w:jget c "answer")
            do (check-equal (w:jget c "name")
                            (nd::arms-answer
                             (loop for h across (w:jget c "held")
                                   for coin = (w:jget h "coin") for bytes = (w:jget h "bytes")
                                   collect (list :arm (l (w:jget h "arm")) :height (w:jget h "height") :taken (b (w:jget h "taken"))
                                                 :coin (and (vectorp coin) (list (elt coin 0) (b (elt coin 1)))) :bytes (and (integerp bytes) bytes)))
                             (map 'list #'l (w:jget c "named")) (w:jget c "tip") (w:jget c "closes"))
                            (cond ((b (w:jget a "sign")) (list :sign))
                                  ((w:jget a "not_yet") (list :not-yet (intern (string-upcase (w:jget a "not_yet")) :keyword)))
                                  ((w:jget a "lacks") (list :lacks (map 'list #'l (w:jget a "lacks"))))
                                  ((w:jget a "attach") (list :attach (l (w:jget a "attach"))))
                                  (t (list :refuse (l (w:jget a "refuse")))))))
      (loop for c across (w:jget v "attaches")
            do (check-equal (w:jget c "name")
                            (nd::arms-that-fit (map 'list (lambda (x) (cons (l (elt x 0)) (elt x 1))) (w:jget c "chains")) (map 'list #'l (w:jget c "asked")))
                            (map 'list #'l (w:jget c "attached")))))))

(defun signed-by (k types)
  "Whether an event holds an update of one of TYPES that K signed."
  (lambda (e) (let ((u (ignore-errors (w:event->update e))))
                (and u (equalp (up:update-operator-id u) k) (member (ignore-errors (op:update-type u)) types)))))

(defun vanish (w k &optional (types '(:dispute-enter :dispute-armed)))
  "No relay holds what K signed of the dispute any more."
  (setf (bus:mock-bus-events (w-bus w)) (remove-if (signed-by k types) (bus:mock-bus-events (w-bus w)))))

(defun third-member (w m o) (find-if-not (lambda (n) (or (eq n m) (eq n o))) (rest (w-nodes w))))

(defun requests (w)
  (count-if (lambda (e) (and (= (cl-nostr.event:event-kind e) w:+kind-request+) (equal (w:event-action e) "confiscation_sign"))) (bus:mock-bus-events (w-bus w))))

(defun spent-over (w by arms what)
  "BY confiscates, with every member's signature, over ARMS arms, and a judge that has only the relay excuses it."
  (let ((id (w-id w)))
    (multiple-value-bind (tx lottery)
        ;; a pass whose read brings news proposes nothing
        (loop repeat 3
              do (handler-case (multiple-value-bind (tx l) (nd::confiscate by id) (when tx (return (values tx l))))
                   (error (e) (format t "~&    not yet: ~a~%" e))))
      (check (format nil "~a: confiscated" what) tx)
      (when tx
        (check-equal (format nil "~a: the lottery" what) (length (lot:lottery-participants lottery)) arms)
        (mine w 1)
        (check (format nil "~a: a judge excuses it" what)
               ;; one that reads past a flood: its own read stops there (docs/ADVERSARIAL.md, `short-reads-node`)
               (let ((*page* nil)) (eq t (nd::rebuilt-confiscation-p (w-node w 88888888888888888887) id tx :spend-height *height*))))))))

(with-gate ("arms exchange: a builder that lacks an arm is sent it, and proposes again at once")
  (deaf-world "lacks"
    (lambda (w m o)
      (let ((c (third-member w m o)))
        (nd:read-dispute m (w-id w))   ; what it missed of its fellow
        (vanish w (nd:node-pubkey c))
        (remhash (nd::fork-key (w-id w) (nd:node-pubkey c)) (nd::node-ledgers m))
        (check-equal "it lacks one arm" (armers m w) 2)
        (mine w 8)
        (spent-over w m 3 "sent by a voter")
        (check "by its second proposal" (plusp (said m "a voter holds other arms, proposing again")))))))

(with-gate ("arms exchange: a voter that lacks an arm is sent it")
  (deaf-world "voter"
    (lambda (w m o)
      (let ((c (third-member w m o)))
        (nd:read-dispute m (w-id w))
        (vanish w (nd:node-pubkey c))
        (remhash (nd::fork-key (w-id w) (nd:node-pubkey c)) (nd::node-ledgers m))
        (mine w 8)
        (spent-over w o 3 "sent by the builder")
        (check "by its second proposal" (plusp (said o "a voter holds other arms, proposing again")))))))

(with-gate ("arms exchange: two arms of one member, one shown to each, hold nobody up")
  (dolist (builder '(:new :old))
    (deaf-world (format nil "two~(~a~)" builder)
      (lambda (w m o)
        (let ((c (let ((*deaf* (nd:node-pubkey o))) (hand-armed w m o 0))))   ; M reads the new arm, O holds the one before
          (vanish w c)
          (mine w 8)
          (check "they hold different arms" (not (equalp (third (find c (nd::proposed-cut m (nd::dispute-in-force m (w-id w)) (w-id w)) :key #'first :test #'equalp))
                                                         (third (find c (nd::proposed-cut o (nd::dispute-in-force o (w-id w)) (w-id w)) :key #'first :test #'equalp)))))
          (spent-over w (if (eq builder :new) m o) 3 (format nil "the builder has the ~(~a~) one" builder)))))))

(with-gate ("arms exchange: a flood between two members' reads takes nobody's arm")
  (dolist (builder '(:deaf :had-read))
    (deaf-world (format nil "between~(~a~)" builder)
      (lambda (w m o)
        (let* ((c (third-member w m o)) (now (nd::unix-now)) (nd::*most-of-one* 1200) (*page* 50))
          (loop for i below 3000
                do (bus:bus-publish (w-bus w)
                                    (cl-nostr.event:build-event (nd::node-keypair c) w:+kind-update+ (format nil "junk ~a" i)
                                                                :tags (list (list "d" (subseq (w-id w) 0 16)) (list "t" "57")) :created-at (+ now 10 (floor i 25)))))
          (check "the read is whole" (nd:read-dispute m (w-id w)))
          (check-equal "who read after the flood lacks the arm, who read before holds it" (list (armers m w) (armers o w)) '(2 3))
          (mine w 8)
          (spent-over w (if (eq builder :deaf) m o) 3 (format nil "~(~a~) proposes" builder)))))))

(with-gate ("arms exchange: with a build from before it, as before")
  (dolist (old '(:builder :voter))
    (deaf-world (format nil "old~(~a~)" old)
      (lambda (w m o)
        (let* ((c (third-member w m o)) (events (bus:mock-bus-events (w-bus w))))
          (nd:read-dispute m (w-id w))
          (vanish w (nd:node-pubkey c))
          (remhash (nd::fork-key (w-id w) (nd:node-pubkey c)) (nd::node-ledgers m))
          (mine w 8)
          (setf (nd::node-adversary (if (eq old :builder) m o)) (list :before-exchange t))
          (if (eq old :builder)
              ;; it can't read the answer, and waits for the arm as it did
              (check "refused, and not proposed again" (and (handler-case (progn (nd::confiscate m (w-id w)) nil) (error () t))
                                                            (zerop (said m "proposing again"))))
              (check "an old voter says nothing of use" (or (handler-case (progn (nd::confiscate m (w-id w)) t) (error () nil)) t)))
          (when (eq old :builder)
            (setf (bus:mock-bus-events (w-bus w)) (union events (bus:mock-bus-events (w-bus w))))
            (nd:read-dispute m (w-id w))
            (spent-over w m 3 "once all hold the same")))))))

;; One left behind enters again, and the builder does not hear of it: it would draw without the member, at
;; the same fork point.  The voter that did sends it both updates.
(load (merge-pathnames "fork-point-world.lisp" (or *load-truename* *default-pathname-defaults*)))
(with-gate ("arms exchange: a member that entered again unseen by the builder is in its next proposal")
  (multiple-value-bind (ms id a low tip) (fp-world "genesis:fp-exchange")
    (declare (ignore a))
    (destructuring-bind (b c d) ms
      (let ((*height* (+ *height* 104)))
        (fp-enter d id low) (fp-enter b id tip) (fp-enter c id tip)
        (let ((closes (nd:dispute-arm-closes b (fp-base b id))) (heard nil))
          (incf *height*)
          (sb-int:encapsulate 'nd::handle-event 'unheard
            (lambda (f n e)
              (if (and (eq n b) (= (cl-nostr.event:event-kind e) w:+kind-update+)
                       (equalp (up:update-operator-id (w:event->update e)) (nd:node-pubkey d)))
                  (push e heard)
                  (funcall f n e))))
          (unwind-protect (progn (check "d enters again" (nd::enter-again d (fp-base d id) (fp-fork d id))) (fp-arm d id))
            (sb-int:unencapsulate 'nd::handle-event 'unheard))
          (check "b was told nothing" heard)
          (check-equal "a second entry does not move the window's end (the voter's reading)" (nd:dispute-arm-closes c (fp-base c id)) closes)
          (setf *height* closes)
          (flet ((cut (n) (nd::proposed-cut n (nd::dispute-in-force n id) id)))
            (check-equal "b would draw two" (length (cut b)) 2)
            (let ((e (handler-case (progn (nd::dispute-proposed c id (cut b)) nil) (nd::proposal-refused (e) e))))
              (check "c refuses, for it holds a third" (and e (search "leaves out the armer" (princ-to-string e))) e)
              (let ((got (and e (nd::read-attached (w:jget (nd::refused-says e) "attached") id))))
                (check "and attaches what d signed" (and got (every (lambda (u) (equalp (up:update-operator-id u) (nd:node-pubkey d))) got)))
                (nd::take-attached b id got)))
            (check-equal "b now draws all three" (length (cut b)) 3)
            (check "which c signs" (nd::dispute-proposed c id (cut b)))
            (check-equal "and the window ended where it did" (nd:dispute-arm-closes b (fp-base b id)) closes)))))))

;; Nobody claims round 1, and its winner's fellow floods the dispute.  M arms round 2 hearing nothing of O's arm,
;; which no relay holds; its proposal leaves it out, the others send it, and round 2 is drawn over every arm.
(with-gate ("arms exchange: a later round after a flood counts every arm")
  (deaf-world "round2"
    (lambda (w m o)
      (let* ((id (w-id w)) (c (third-member w m o)) (now (nd::unix-now)) (nd::*most-of-one* 300) (*page* 50)
             (second-arm (lambda (n k) (find-if (lambda (a) (and (equalp (first a) (nd:node-pubkey k)) (eql (seventh a) 2))) (nd::%all-arms n id)))))
        (nd:read-dispute m id) (mine w 8)
        (check "round 1 is confiscated" (handler-case (nd::confiscate o id) (error (e) (format t "~a~%" e) nil)))
        (mine w 1)
        (dolist (n (list m o c)) (nd:drive-disputes n))
        (loop for i below 1500
              do (bus:bus-publish (w-bus w)
                                  (cl-nostr.event:build-event (nd::node-keypair c) w:+kind-update+ (format nil "junk ~a" i)
                                                              :tags (list (list "d" (subseq id 0 16)) (list "t" "57")) :created-at (+ now 10 (floor i 25)))))
        (mine w 60)
        (let ((lottery (nd::current-lottery m id)) (closes (nd:dispute-arm-closes o (nd:find-record o id))))
          (check "nobody has claimed it" lottery)
          (loop repeat 200 until (and (funcall second-arm o o) (funcall second-arm m m))
                do (let ((*deaf* (nd:node-pubkey m)))
                     (nd::drive-rearm o id) (nd::drive-rearm c id)
                     (vanish w (nd:node-pubkey o) '(:dispute-armed)))
                   (nd::drive-rearm m id) (mine w 3))
          (check "both have armed round 2" (and (funcall second-arm o o) (funcall second-arm m m)))
          (check-equal "an arm of a later round does not open the dispute's own window again"
                       (nd:dispute-arm-closes o (nd:find-record o id)) closes)
          (check "and one has not heard of the other's" (null (funcall second-arm m o)))
          (loop repeat 200 until (gethash (okey (btx:tx-txid lottery) 0) (w-spent w))
                do (mine w 3) (nd::drive-rearm m id))
          (check "the proposer was told" (plusp (count-if (lambda (x) (eq (car x) :chains)) (gethash id (nd::node-arms-exchange m)))))
          (let ((arms (loop for (round nil arms) in (gethash id (nd::node-arm-manifests m)) when (eql round 2) maximize (length arms))))
            (check "round 2 is drawn over every arm" (and arms (>= arms 2) (= arms (length (remove-duplicates (mapcar #'first (remove 2 (nd::%all-arms o id) :key #'seventh :test-not #'eql)) :test #'equalp)))))))))))

(with-gate ("arms exchange: no voter signs before the arm window closes by its own chain")
  (deaf-world "early"
    (lambda (w m o)
      (nd:read-dispute m (w-id w))
      (let* ((id (w-id w)) (closes (nd:dispute-arm-closes o (nd:find-record o id))) (all (nd::proposed-cut m m id)))
        (loop for h from (- closes 5) to closes
              do (let* ((*height* h) (why (handler-case (progn (nd::dispute-proposed o id all) nil) (error (e) (princ-to-string e)))))
                   (if (< (+ h 2) closes)
                       (check (format nil "~a blocks before" (- closes h)) (and why (search "not yet: the arm window" why)))
                       (check (format nil "~a blocks before: not for that" (- closes h)) (not (and why (search "arm window" why)))))))))))

(with-gate ("arms exchange: an attachment is held to its size before anything in it is read")
  (deaf-world "bound"
    (lambda (w m o)
      (declare (ignore m))
      (let* ((id (w-id w)) (arm (first (nd::proposed-cut o o id))) (chain (nd::chain-json (nd::named-chain (nd::dispute-updates-held o id) arm))))
        (check-equal "the chain, read back" (length (nd::read-attached chain id)) (length chain))
        (check-equal "of another ledger" (nd::read-attached chain (make-string 64 :initial-element #\0)) nil)
        (check-equal "one byte string too many"
                     (nd::read-attached (concatenate 'vector chain (list (make-string (+ 8 (floor (* 4 nd::*most-attached*) 3)) :initial-element #\A))) id) nil)
        (check-equal "too many" (nd::read-attached (make-array 129 :initial-element (elt chain 0)) id) nil)))))

(report)

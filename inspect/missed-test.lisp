;;;; inspect/missed-test.lisp — a member that was not listening while the others acted on a dispute.
;;;; The mock bus replays its whole store to a new subscriber, and a relay is asked only for the last
;;;; minute, so no gate that restarts a node on it ever missed anything.  Here a node is DEAF: nothing
;;;; is delivered to it, and all of it stays on the relay.
(in-package #:cl-deposits.test)
(load (merge-pathnames "acquire-world.lisp" (or *load-truename* *default-pathname-defaults*)))

(defvar *deaf* nil "The key of the node nothing is delivered to.")
(defvar *hears* nil "The operator whose updates reach it all the same: its world forms its quorum while it is deaf.")
(defvar *fetch-fault* nil "(filter) -> :cut for a read the relays do not finish, or NIL.")
(defvar *page* nil "The most events a read returns, the newest, as a relay's own limit does.")
(sb-int:encapsulate 'nd::handle-event 'deaf
  (lambda (f n e)
    (unless (and *deaf* (equalp (nd:node-pubkey n) *deaf*) (<= 9100 (cl-nostr.event:event-kind e) 9112)
                 (not (and *hears* (= (cl-nostr.event:event-kind e) w:+kind-update+)
                           (nd::same-party-p (up:update-operator-id (w:event->update e)) *hears*))))   ; by x: on a relay of copies too (CLD_TEST_TWIN_BUS)
      (funcall f n e))))
(defmethod bus:bus-fetch :around ((bus bus:mock-bus) filter)
  (let ((fault (and *fetch-fault* (funcall *fetch-fault* filter))))
    (if fault
        (values '() fault)
        (let ((es (call-next-method)))
          (if *page* (let ((new (stable-sort (reverse es) #'> :key #'cl-nostr.event:event-created-at))) (reverse (subseq new 0 (min *page* (length new))))) es)))))

(defun deaf-world (name then &key (deaf 3))
  "ACQUIRED-WORLD's ledger at the close of its members' arms, member DEAF having heard of no other's entry
   or arm: THEN is called with the world, that member and a fellow, and the world stops there."
  (flet ((key (i) (let ((w (make-world :name name :bus (bus:make-mock-bus)))) (nd:node-pubkey (w-node w (gen-priv w i))))))
    (setf *deaf* (key deaf) *hears* (key 0)))
  (catch 'stop
    (acquired-world name :before-confiscation
      (lambda (w ms)
        (setf *deaf* nil *hears* nil)
        (let* ((m (nth (1- deaf) ms)) (o (find m ms :test-not #'eq)))
          (funcall then w m o)
          (throw 'stop nil))))))

(defun armers (n w) (length (nd::armers-of n (w-id w))))
(defun lottery-size (n w)
  (let ((e (first (gethash (w-id w) (nd::node-signed-confiscations n))))) (and e (length (lot:lottery-participants (cdr e))))))
(defun alone-tier (w) "Past expiry + 720 one signature of three is enough: no voter is asked."
  (setf *height* (+ (w-expiry w) 760)))
(defun said (n text) (count-if (lambda (l) (search text l)) (nd::node-log n)))

(with-gate ("missed: a member that was down while the others armed confiscates with them in the lottery")
  (deaf-world "down"
    (lambda (w m o)
      (check-equal "it holds its own arm only, its fellow all three" (list (armers m w) (armers o w)) '(1 3))
      (nd:catch-up-all m)
      (check-equal "catch-up applies the operator's updates, not the members'" (armers m w) 1)
      (alone-tier w)
      (nd:drive-disputes m)
      (check "the pass that finds what it had missed proposes nothing" (null (lottery-size m w)))
      (check-equal "and holds it now" (armers m w) 3)
      (nd:drive-disputes m)
      (check-equal "the next one confiscates over all three" (lottery-size m w) 3))))

(with-gate ("missed: what was published while it was down is taken in at the start, and the mark moves past it")
  (deaf-world "boot"
    (lambda (w m o)
      (declare (ignore o))
      (check "the read finishes" (nd:read-missed m))
      (check-equal "it holds every arm before any drive" (armers m w) 3)
      (check "the mark is now" (and (nd::node-missed-mark m) (<= (- (nd::unix-now) (nd::node-missed-mark m)) 5)))
      (let ((fetches 0))
        (let ((*fetch-fault* (lambda (f) (declare (ignore f)) (incf fetches) nil))) (nd:read-missed m))
        (check-equal "nothing is read again until the interval is over" fetches 0)))))

(with-gate ("missed: a connection that drops and comes back, with no restart")
  ;; the member's read has finished once, hours ago; then it hears nothing while the others enter and arm
  (deaf-world "dropped"
    (lambda (w m o)
      (declare (ignore o))
      (setf (nd::node-missed-mark m) (- (nd::unix-now) 7200) (nd::node-missed-whole-p m) t)
      (let ((asked nil))
        ;; still down: a watch pass reads nothing whole and keeps the mark
        (let ((*fetch-fault* (lambda (f) (declare (ignore f)) (setf asked t) :cut)) (mark (nd::node-missed-mark m)))
          (nd::watch-pass m)
          (check "while it is down each pass tries" asked)
          (check-equal "and the mark stays" (nd::node-missed-mark m) mark))
        (check-equal "it has only its own arm" (armers m w) 1))
      ;; back: nobody tells the node, its next pass finds out
      (nd::watch-pass m)
      (check-equal "the first pass after it is back holds every arm" (armers m w) 3)
      (alone-tier w)
      (nd:drive-disputes m)
      (check-equal "and it confiscates over all three" (lottery-size m w) 3))))

(with-gate ("missed: a read the relays did not finish: nothing is proposed, nothing signed, and the log says since when")
  (deaf-world "cut"
    (lambda (w m o)
      (let ((*fetch-fault* (lambda (f) (declare (ignore f)) :cut)))
        (check "the start's read is not finished" (not (nd:read-missed m)))
        (check "and leaves no mark" (null (nd::node-missed-mark m)))
        (alone-tier w)
        (nd:drive-disputes m)
        (check "it proposes nothing" (null (lottery-size m w)))
        (check "the log says what it waits for and since when" (plusp (said m "waiting since 20")))
        ;; a voter: a fellow's proposal names arms it does not hold
        (setf (gethash (w-id w) (nd::node-dispute-reads m)) nil)
        (let ((n (length (gethash (w-id w) (nd::node-signed-confiscations m))))
              (answer (%capture-acq m (lambda ()
                                        (nd::handle-confiscation-sign
                                         m (w:request-event (nd::node-keypair o) (w-id w) "confiscation_sign" (w:json-object)) (w:json-object "unsigned_tx" "00"))))))
          (check "it signs nothing for another, and says why"
                 (and (= n (length (gethash (w-id w) (nd::node-signed-confiscations m)))) answer (null (first answer))
                      (search "have not finished giving us the dispute" (second answer))))))
      (nd:drive-disputes m) (nd:drive-disputes m)
      (check-equal "once they finish, it confiscates over all three" (lottery-size m w) 3)
      (check "and the log says how long it waited" (plusp (said m "read whole from the relays, waited since"))))))

(with-gate ("missed: a read cut in any one part is not whole")
  (dolist (kind (list w:+kind-update+ w:+kind-fraud-proof+ w:+kind-lottery-reveal+))
    (deaf-world (format nil "part~a" kind)
      (lambda (w m o)
        (declare (ignore o))
        (let ((*fetch-fault* (lambda (f) (and (member kind (cl-nostr.filter::filter-kinds f)) :cut))))
          (check (format nil "kind ~a" kind) (not (nd:read-dispute m (w-id w)))))))))

(with-gate ("missed: a relay that answers with its newest few, and a stranger's flood, hide nothing")
  (deaf-world "flood"
    (lambda (w m o)
      (declare (ignore o))
      (let ((stranger (w-node w 424242424242)) (now (nd::unix-now)))
        ;; as many as fill the pages read of everyone, all newer than the members' arms
        (loop for i below 60
              do (bus:bus-publish (w-bus w)
                                  (cl-nostr.event:build-event (nd::node-keypair stranger) w:+kind-update+ (format nil "junk ~a" i)
                                                              :tags (list (list "d" (subseq (w-id w) 0 16)) (list "t" "57")) :created-at (+ now 100 i))))
        (let ((*page* 2)) (check "the dispute is read whole" (nd:read-dispute m (w-id w))))
        (reads-by-name (:row "BY-NAME" :unjudged 1) (check-equal "every member's arm is in it" (armers m w) 3))))))

(with-gate ("missed: a stranger's events too large for a full page to arrive in time cut no read")
  (deaf-world "large"
    (lambda (w m o)
      (declare (ignore o))
      (let ((*page* 8)
            (*fetch-fault* (lambda (f) (let ((n (cl-nostr.filter::filter-limit f))) (and (or (null n) (> n 8)) :cut)))))
        (check "the dispute is read whole" (nd:read-dispute m (w-id w))))
      (check-equal "every member's arm is in it" (armers m w) 3))))

(with-gate ("missed: a stranger's events dated into the second of a member's arm do not hide it")
  (deaf-world "crowd"
    (lambda (w m o)
      (let* ((stranger (w-node w 424242424243))
             (arm (find-if (lambda (e) (and (= (cl-nostr.event:event-kind e) w:+kind-update+)
                                            (let ((u (ignore-errors (w:event->update e))))
                                              (and u (eq (op:update-type u) :dispute-armed) (nd::same-party-p (up:update-operator-id u) (nd:node-pubkey o))))))
                           (bus:mock-bus-events (w-bus w)))))
        (loop for i below 600
              do (bus:bus-publish (w-bus w)
                                  (cl-nostr.event:build-event (nd::node-keypair stranger) w:+kind-update+ (format nil "junk ~a" i)
                                                              :tags (list (list "d" (subseq (w-id w) 0 16)) (list "t" "57")) :created-at (cl-nostr.event:event-created-at arm))))
        (let ((*page* 500))
          (check-equal "read of everyone, it says what it did not see"
                       (nd::read-pages (w-bus w) #'identity (list w:+kind-update+) (list (cons "d" (list (subseq (w-id w) 0 16))))) :crowded)
          (check "the dispute is read whole, its parties by name" (nd:read-dispute m (w-id w))))
        (reads-by-name (:row "BY-NAME" :unjudged 1) (check-equal "every member's arm is in it" (armers m w) 3))))))

(with-gate ("missed: a member that floods the dispute loses its arm there and stops nobody")
  (deaf-world "member-flood"
    (lambda (w m o)
      (let* ((ms (rest (w-nodes w))) (flooder (find-if-not (lambda (n) (or (eq n m) (eq n o))) ms)) (now (nd::unix-now))
             (nd::*most-of-one* 1200) (*page* 500))
        (loop for i below 3000
              do (bus:bus-publish (w-bus w)
                                  (cl-nostr.event:build-event (nd::node-keypair flooder) w:+kind-update+ (format nil "junk ~a" i)
                                                              :tags (list (list "d" (subseq (w-id w) 0 16)) (list "t" "57")) :created-at (+ now 10 (floor i 600)))))
        (dolist (n (list m o)) (check "its read is whole all the same" (nd:read-dispute n (w-id w))))
        (check-equal "who was deaf and who was not leave out the same arm"
                     (mapcar (lambda (n) (mapcar #'first (nd::proposed-cut n n (w-id w)))) (list m o))
                     (let ((both (sort (mapcar #'nd:node-pubkey (list m o)) #'u:bytes<))) (list both both)))
        (check "a voter signs what leaves it out" (handler-case (nd::dispute-proposed o (w-id w) (nd::proposed-cut m m (w-id w))) (error (e) (print e) nil)))
        (alone-tier w)
        (nd:drive-disputes m) (nd:drive-disputes m) (mine w 1)
        (let ((tx (car (find-if (lambda (e) (plusp (or (confs w (btx:tx-txid (car e))) 0))) (gethash (w-id w) (nd::node-signed-confiscations m))))))
          (check-equal "it confiscates over the two" (lottery-size m w) 2)
          (check "and a judge that reads past the flood excuses it" (and tx (let ((*page* nil)) (nd::rebuilt-confiscation-p (w-node w 88888888888888888887) (w-id w) tx :spend-height *height*)))))))))

;;; A judge counts nothing dated above the spend's block.  A builder and a voter did: one member whose arm was
;;; dated ahead of the chain was in the lottery, no judge could rebuild the spend, and its honest signers were
;;; convicted at the lapse (found 2026-12-17, live until then).
(defun hand-armed (w m o ahead)
  "The third member's entry and arm, signed again AHEAD blocks above the chain, take the place of those the
   relay holds; M, which had heard neither, reads them.  The member's key."
  (let* ((id (w-id w)) (c (find-if-not (lambda (n) (or (eq n m) (eq n o))) (rest (w-nodes w)))) (k (nd::node-priv c))
         (fork (nd:find-fork o id (nd:node-pubkey c))) (arm (nd::record-latest fork :dispute-armed)) (enter (nd::record-latest fork :dispute-enter))
         (prev (up:update-prev-hash enter)) (at (+ *height* ahead)))
    (setf (bus:mock-bus-events (w-bus w))
          (remove-if (lambda (e) (let ((u (ignore-errors (w:event->update e))))
                                   (and u (nd::same-party-p (up:update-operator-id u) (nd:node-pubkey c)) (member (ignore-errors (op:update-type u)) '(:dispute-enter :dispute-armed)))))
                     (bus:mock-bus-events (w-bus w))))
    (dolist (u (list enter arm))
      (let ((op (copy-list (op:update-op u))))
        ;; an arm of its own, or the first would stand in for it
        (when (eq u arm) (setf (getf op :commitment-hash) (subseq (u:sha256 (hx "c0")) 0 20)))
        (let ((v (up:make-signed-update :operator-id (nd:node-pubkey c) :ledger-id (u:hex->bytes id) :seq (up:update-seq u) :prev-hash prev
                                        :block-height at :block-hash (w-block at) :message (op:encode-operation op))))
          (up:sign-operator v k)
          (setf prev (up:chain-hash v))
          (bus:bus-publish (w-bus w) (w:update-event (nd::node-keypair c) v)))))
    (nd:read-dispute m id)
    (nd:node-pubkey c)))

(with-gate ("DEP-03 nothing dated above our tip is in what we build or sign")
  (dolist (ahead '(0 2000))
    (deaf-world (format nil "ahead~a" ahead)
      (lambda (w m o)
        (let* ((id (w-id w)) (c (hand-armed w m o ahead)) (in (lambda (n) (and (find c (nd::proposed-cut n (nd::dispute-in-force n id) id) :key #'first :test #'equalp) t))))
          (check-equal (format nil "~a ahead: its arm counts" ahead) (funcall in m) (zerop ahead))
          (let ((*height* (+ *height* ahead))) (check-equal (format nil "~a ahead: once the chain is there" ahead) (funcall in m) t))
          ;; what a build from before proposed
          (let ((all (sort (mapcar (lambda (a) (list (first a) (sixth a) (eighth a))) (nd::armers-of m id)) #'u:bytes< :key #'first)))
            (check-equal "three arms are held" (length all) 3)
            (check-equal (format nil "~a ahead: a voter signs a proposal naming it" ahead) (and (ignore-errors (nd::dispute-proposed m id all)) t) (zerop ahead)))
          (alone-tier w) (nd:drive-disputes m) (nd:drive-disputes m) (mine w 1)
          (let ((tx (car (find-if (lambda (e) (plusp (or (confs w (btx:tx-txid (car e))) 0))) (gethash id (nd::node-signed-confiscations m))))))
            (check-equal (format nil "~a ahead: the lottery is over" ahead) (lottery-size m w) (if (zerop ahead) 3 2))
            (check (format nil "~a ahead: a judge excuses the spend" ahead)
                   (and tx (eq t (nd::rebuilt-confiscation-p (w-node w 88888888888888888887) id tx :spend-height *height*))))))))))

;;; The operator signs one more update past the dispute's fork point, with nobody's cosignature.  In
;;; deposits-rust every voter took it for the chain's tip and found the entries stale (found 2026-12-17).
(with-gate ("an update the operator signs alone stops no confiscation")
  (deaf-world "lone"
    (lambda (w m o)
      (let* ((id (w-id w)) (op (first (w-nodes w))) (rec (nd:find-record op id)) (tip (nd::record-update-at rec (lg:ledger-sequence (nd::record-ledger rec))))
             (u (up:make-signed-update :operator-id (nd:node-pubkey op) :ledger-id (u:hex->bytes id) :seq (1+ (up:update-seq tip)) :prev-hash (up:chain-hash tip)
                                       :block-height *height* :block-hash (w-block *height*) :message (up:update-message (nd::record-latest rec :quorum-begin)))))
        (up:sign-operator u (nd::node-priv op))
        (bus:bus-publish (w-bus w) (w:update-event (nd::node-keypair op) u))
        (dolist (n (list m o)) (check "the dispute is read whole" (nd:read-dispute n id)))
        (let ((arms (nd::proposed-cut m (nd::dispute-in-force m id) id)))
          (check-equal "every arm is in it" (length arms) 3)
          (check "and a voter signs it" (handler-case (nd::dispute-proposed o id arms) (error (e) (print e) nil))))))))

;;; Past quorum_expiry + 720 one member's cosignature is enough to change the quorum, so the operator and one
;;; member date such a change there while the chain is short of it, and that member enters on it.  Built one
;;; block before and confirmed at that height, the spend is still the one a judge rebuilds: the arms it names
;;; chain to the entries it was built from.  As deposits-rust's a_quorum_change_dated_ahead_moves_no_spend.
(with-gate ("DEP-03 a quorum change dated ahead moves no spend")
  ;; the entry on it dated as it was signed, which a replica refuses (heights fall) and a judge does not, or as the change is
  (dolist (as-the-change '(nil t))
   (deaf-world (format nil "change~a" as-the-change)
    (lambda (w m o)
      (let* ((id (w-id w)) (last (+ (w-expiry w) 720)) (op (first (w-nodes w))) (rec (nd:find-record op id))
             (c (find-if-not (lambda (n) (or (eq n m) (eq n o))) (rest (w-nodes w))))
             (tip (nd::record-update-at rec (lg:ledger-sequence (nd::record-ledger rec))))
             (entry (op:update-op (nd::record-latest (nd:find-fork o id (nd:node-pubkey c)) :dispute-enter)))
             (make (lambda (by prev at op) (up:make-signed-update :operator-id (nd:node-pubkey by) :ledger-id (u:hex->bytes id) :seq (1+ (up:update-seq prev)) :prev-hash (up:chain-hash prev)
                                                                   :block-height at :block-hash (w-block at) :message (op:encode-operation op))))
             (change (funcall make op tip last (list :type :quorum-remove-member :quorum-member (nd:node-pubkey o)
                                                     :operator-signature (make-array 64 :element-type '(unsigned-byte 8) :initial-element 0))))
             (enter (let ((e (copy-list entry))) (setf (getf e :last-valid-sequence) (up:update-seq change)) e)))
        (setf (up:update-cosignatures change) (list (up:sign-cosignature change (nd::node-priv c) (nd:node-pubkey c) (u:hex->bytes (nd::node-member-ledger-hex c)))))
        (up:sign-operator change (nd::node-priv op))
        (setf enter (funcall make c change (if as-the-change last *height*) enter))
        (up:sign-operator enter (nd::node-priv c))
        (dolist (u (list change enter)) (bus:bus-publish (w-bus w) (w:update-event (nd::node-keypair (if (eq u change) op c)) u)))
        (setf *height* (1- last))
        (dolist (n (list m o c)) (check "the dispute is read whole" (nd:read-dispute n id)))
        (flet ((fork (closes) (nd::reading-seq (first (nd::dispute-readings (nd::judged-updates (nd::ledger-updates-from-relays o id)) :closes closes)))))
          (check-equal "the judge's own reading moves with the height" (list (fork (1- last)) (fork last)) (list (up:update-seq tip) (up:update-seq change))))
        ;; what is sent once one signature is enough was built before, over arms that lay below the tip then
        (loop repeat 3 do (dolist (n (list o m)) (nd:drive-disputes n)))
        (let* ((ready (gethash (cons (nd:node-pubkey o) id) nd::*prepared-confiscations*))
               (arms (and ready (loop for u in (nd::judged-updates (nd::ledger-updates-from-relays o id)) when (eq (op:update-type u) :dispute-armed) collect (up:update-block-height u)))))
          (check "a spend is ready one block ahead" ready)
          (check-equal "over the three" (and ready (length (lot:lottery-participants (third ready)))) 3)
          (check "each arm below the tip it was built at" (every (lambda (h) (< h last)) arms)))
        (mine w 1)
        ;; The chain is there.  An entry dated below the change it follows is refused by our replica; a judge and
        ;; deposits-rust's builders and voters count it, so ours do: else they start from different fork points.
        (dolist (n (list m o))
          (check-equal (format nil "entry dated ~:[as signed~;as the change~]: we start where a judge does" as-the-change)
                       (nd::reading-seq (nth-value 1 (nd::dispute-in-force n id))) (up:update-seq change)))
        (loop repeat 3 do (dolist (n (list o m)) (nd:drive-disputes n)))
        (mine w 1)
        (let ((tx (loop for n in (list o m) thereis (car (find-if (lambda (e) (plusp (or (confs w (btx:tx-txid (car e))) 0))) (gethash id (nd::node-signed-confiscations n)))))))
          (check "it is sent at + 720" (and tx (= *height* (1+ last))))
          (when tx
            (check-equal "by one signature" (btx:tx-locktime tx) last)
            (check "and a judge excuses it" (eq t (nd::rebuilt-confiscation-p (w-node w 88888888888888888887) id tx :spend-height *height*))))))))))

;;; The limit on one member's events counts what that key published, not who signed the update inside.
(with-gate ("missed: copies of a member's arm that a stranger publishes count against nobody")
  (deaf-world "copies"
    (lambda (w m o)
      (let* ((now (nd::unix-now)) (stranger (cl-nostr.keys:generate-keypair)) (nd::*most-of-one* 1200) (*page* 500)
             (arm (find-if (lambda (e) (and (= (cl-nostr.event:event-kind e) w:+kind-update+)
                                            (let ((u (ignore-errors (w:event->update e))))
                                              (and u (eq (ignore-errors (op:update-type u)) :dispute-armed) (not (nd::same-party-p (up:update-operator-id u) (nd:node-pubkey m)))))))
                           (bus:mock-bus-events (w-bus w)))))
        (check "there is another's arm to copy" arm)
        (dotimes (i 12000)
          (bus:bus-publish (w-bus w) (cl-nostr.event:build-event stranger w:+kind-update+ (cl-nostr.event:event-content arm)
                                                                 :tags (append (cl-nostr.event:event-tags arm) (list (list "x" (princ-to-string i)))) :created-at (+ now 10 (floor i 600)))))
        (check "the read is whole" (nd:read-dispute m (w-id w)))
        (reads-by-name (:row "BY-NAME" :unjudged 1) (check-equal "every arm counts" (length (nd::proposed-cut m m (w-id w))) 3))
        (check-equal "nobody is past the limit" (getf (nd::dispute-read-state m (w-id w)) :flooders) nil)))))

;;; cl's judge asks a relay for a ledger's updates once, unpaged, so on one that gives only its newest 500 a
;;; flood hides a whole dispute from it.  What excuses the honest signers then is what they answered to the
;;; challenge (kind 9112), which the same flood, of updates and of answers, must not hide.  Without their
;;; answers this judge convicts them: docs/ADVERSARIAL.md.
(with-gate ("missed: a flood that hides the dispute from a judge convicts nobody who answered")
  (deaf-world "flood-judge"
    (lambda (w m o)
      (let* ((id (w-id w)) (ms (rest (w-nodes w))) (flooder (find-if-not (lambda (n) (or (eq n m) (eq n o))) ms)) (now (nd::unix-now)) (nd::*most-of-one* 1200)
             (stranger (cl-nostr.keys:generate-keypair)))
        (flet ((junk (key kind i at &rest tags)
                 (bus:bus-publish (w-bus w) (cl-nostr.event:build-event key kind (format nil "{\"junk\":~a}" i)
                                                                        :tags (cons (list "d" (subseq id 0 16)) tags) :created-at (+ now at (floor i 600))))))
          ;; of every type and sequence of the dispute, so that a read by either is full of it
          (dotimes (i 3000)
            (apply #'junk (nd::node-keypair flooder) w:+kind-update+ i 10
                   (append (loop for op in '("54" "55" "56" "57") collect (list "t" op)) (loop for q from 7 to 40 collect (list "n" (princ-to-string q))))))
          (let ((*page* 500)) (nd:read-dispute m id) (nd:read-dispute o id))
          (alone-tier w)
          (let ((*page* 500)) (nd:drive-disputes m) (nd:drive-disputes m))
          (mine w 1)
          (let* ((conf (car (find-if (lambda (e) (plusp (or (confs w (btx:tx-txid (car e))) 0))) (gethash id (nd::node-signed-confiscations m)))))
                 (h *height*) (real (w-block h)) (late (u:sha256 (hx "1a7e")))
                 (prevouts (map 'vector (lambda (in) (let ((u (gethash (okey (btx:txin-prev-hash in) (btx:txin-prev-index in)) (w-utxos w)))) (cons (second u) (third u)))) (btx:tx-inputs conf)))
                 (signer (find-if (lambda (n) (member (up:x-only (nd:node-pubkey n)) (fr::witness-signer-keys conf prevouts) :test #'equalp)) (w-nodes w)))
                 (accuser (w:even-y-privkey (tk 77777777777777777771))))
            (bus:bus-publish (w-bus w) (w:spend-challenge-event (cl-nostr.keys:generate-keypair) id (u:bytes->hex (btx:tx-txid conf)) (u:bytes->hex (rot:anchor-of conf)) ""))
            (dotimes (i 3000) (junk (if (evenp i) (nd::node-keypair flooder) stranger) w:+kind-challenge-answer+ i 100))
            (let* ((judge (nd:make-node :priv (tk 88888888888888888886) :bus (w-bus w) :height-fn (lambda () *height*)
                                        :height-of-block (lambda (b) (cond ((equalp b real) h) ((equalp b late) (+ h 500)) (t nil)))
                                        :tx-fn (lambda (txid) (let ((e (gethash txid (w-txs w)))) (and e (values (first e) (confs w txid)))))
                                        :chain-fn (lambda (txid vout &optional m) (declare (ignore m)) (w-utxo w txid vout)) :output-in-block (w-output w)))
                   (u (up:make-signed-update :operator-id (up:compressed-pubkey accuser) :ledger-id (u:sha256 (hx "acc5")) :seq 7 :prev-hash (u:sha256 (hx "7e")) :block-height 1 :block-hash (u:sha256 (hx "02"))
                                             :message (op:encode-operation (list :type :quorum-challenge :challenged-ledger-id (u:hex->bytes id) :challenged-txid (btx:tx-txid conf) :challenged-anchor (rot:anchor-of conf)))))
                   (proof (progn (up:sign-operator u accuser)
                                 (fr:make-unauthorized-vault-spend-proof (nd:node-pubkey signer) (u:sha256 (hx "a11ce")) (u:hex->bytes id) (up:update-seq (nd::record-latest (nd:find-record m id) :quorum-begin)) conf prevouts real :challenge-update u :lapse-block-hash late))))
              (setf (gethash id (nd::node-ledgers judge)) (nd:find-record (first (w-nodes w)) id))
              (clrhash nd::*rebuilt-confiscations*) (clrhash nd::*rebuilt-misses*)
              (check-equal "a judge on a capped relay, the dispute and the answers flooded"
                           (let ((*page* 500)) (multiple-value-list (nd::vault-spend-proof-verdict judge proof))) (list nil "the spend is answered")))))))))

(with-gate ("missed: a challenge of a confiscation it signed, sent while it was deaf, is answered")
  (deaf-world "challenge"
    (lambda (w m o)
      (alone-tier w) (nd:drive-disputes m) (nd:drive-disputes m) (mine w 1)
      (let* ((tx (car (find-if (lambda (e) (plusp (or (confs w (btx:tx-txid (car e))) 0))) (gethash (w-id w) (nd::node-signed-confiscations m)))))
             (mine (lambda () (count-if (lambda (e) (and (= (cl-nostr.event:event-kind e) w:+kind-challenge-answer+)
                                                         (string= (cl-nostr.event:event-pubkey e) (cl-nostr.keys:public-hex (nd::node-keypair m)))))
                                        (bus:mock-bus-events (w-bus w)))))
             (before (funcall mine)))
        (check "its confiscation confirmed" (and tx t))
        (nd:read-missed m :force t)
        (setf *deaf* (nd:node-pubkey m))
        (bus:bus-publish (w-bus w) (w:spend-challenge-event (nd::node-keypair o) (w-id w) (u:bytes->hex (btx:tx-txid tx)) (u:bytes->hex (nd::dispute-anchor m (w-id w))) ""))
        (check-equal "deaf, it answers nothing" (funcall mine) before)
        (setf *deaf* nil)
        (nd:read-missed m :force t)
        (check "its next read answers it, with no restart" (> (funcall mine) before))))))

(with-gate ("missed: a proof against the operator, sent while it was deaf, has it enter")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*)) (*height* 1000)
         (ns (loop for i below 4 collect (nd:make-node :priv (tk (+ 515151515151 i)) :bus bus :height-fn hf))) (a (first ns)) (m (second ns)))
    (dolist (n (rest ns)) (nd:open-ledger n :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex n))))
    (let* ((la (nd:open-ledger a :reserves-id "genesis:missed-proof" :reserves 40000000 :collateral 40000000)) (id (nd:record-id-hex la))
           (entered (lambda () (and (nd:find-fork m id (nd:node-pubkey m)) t))))
      (dolist (n (rest ns)) (nd:add-member a la (nd:node-pubkey n) :member-ledger-id (nd::node-member-ledger-hex n)))
      (nd:prepare-quorum a la)
      (nd:begin-quorum a la :funding-txid (u:sha256 (hx "aa")) :funding-vout 0 :amount-msats 40000000 :collateral-msats 40000000)
      (nd:credit-onchain a la (nd:wallet-open-deposit (nd:make-wallet :priv (tk 616161616161) :bus bus) id) 1000000 :txid (u:sha256 (hx "c0")))
      (nd:read-missed m)
      (setf *deaf* (nd:node-pubkey m))
      (nd:equivocate a la)
      (check "its fellow enters; deaf, it does not" (and (nd:find-fork (third ns) id (nd:node-pubkey (third ns))) (not (funcall entered))))
      (setf *deaf* nil)
      (nd:read-missed m :force t)
      (check "its next read has it enter" (funcall entered)))))
(setf *deaf* nil)

(with-gate ("missed: a read with no relay connected is not a finished one")
  ;; a node just started, or cut off: the pool answered at once, with nothing, and nothing said so
  (let ((b (cl-deposits.nostr-bus:make-nostr-bus '("ws://127.0.0.1:9/") :timeout 1)))
    (unwind-protect
         (multiple-value-bind (events end) (bus:bus-fetch b (cl-nostr.filter:make-filter :kinds '(9100)))
           (check-equal "nothing read" (length events) 0)
           (check-equal "and the read says it is cut" end :cut))
      (cl-deposits.nostr-bus:close-nostr-bus b))))

(defclass two-relays (bus:bus) ((parts :initarg :parts :reader parts)))
(defmethod bus:bus-each ((b two-relays)) (parts b))
(defmethod bus:bus-fetch ((b two-relays) filter) (values (loop for p in (parts b) append (bus:bus-fetch p filter)) nil))
(with-gate ("missed: each relay is walked by itself")
  ;; paged by the oldest event of any relay's answer, what lay between was never asked of the other
  (let* ((deep (bus:make-mock-bus)) (old (bus:make-mock-bus)) (kp (cl-nostr.keys:generate-keypair)) (n 0) (*page* nd::*least-cap*))   ; as few as a relay may give
    (flet ((put (bus i at) (bus:bus-publish bus (cl-nostr.event:build-event kp 9101 (princ-to-string i) :created-at at))))
      (dotimes (i 70) (put deep i (+ 10000 i)))
      (put old 99 5))
    (check-equal "the read finishes" (nd::read-pages (make-instance 'two-relays :parts (list deep old)) (lambda (es) (incf n (length es))) '(9101) '()) t)
    (check-equal "and holds every event of both" n 71)))

;;; vectors/relay_gives_at_least.json (deposits-rust relay_gives_at_least_vector): what a reader may call
;;; whole from a relay that gives CAP at once, at most the filter's limit (CAP-ALONE: to an ask with SINCE, which
;;; READ-PAGES never makes; CAP-AFTER-TWO: to every answer after its first two).
(defclass capped-bus (bus:mock-bus)
  ((cap :initarg :cap :reader cap) (alone :initarg :alone :reader alone) (after :initarg :after :reader after) (answers :initform 0 :accessor answers)))
(defmethod bus:bus-fetch ((bus capped-bus) filter)
  (let ((es (sort (copy-list (call-next-method)) (lambda (a b) (or (> (cl-nostr.event:event-created-at a) (cl-nostr.event:event-created-at b))
                                                                    (and (= (cl-nostr.event:event-created-at a) (cl-nostr.event:event-created-at b))
                                                                         (string< (cl-nostr.event:event-id a) (cl-nostr.event:event-id b)))))))
        (cap (min (cap bus) (if (cl-nostr.filter::filter-since filter) (or (alone bus) most-positive-fixnum) most-positive-fixnum)
                  (if (>= (shiftf (answers bus) (1+ (answers bus))) 2) (or (after bus) most-positive-fixnum) most-positive-fixnum))))
    (subseq es 0 (min (length es) cap (or (cl-nostr.filter::filter-limit filter) most-positive-fixnum)))))
(with-gate ("missed: a relay gives at least *least-cap* at once (relay_gives_at_least.json)")
  (let ((v (json-simple:parse (uiop:read-file-string (vector-path "relay_gives_at_least.json")))) (kp (cl-nostr.keys:generate-keypair)))
    (check-equal "the same number" nd::*least-cap* (gethash "least_cap" v))
    (check-equal "and in what finds a relay's gaps" nd::*gap-relay-cap* (gethash "least_cap" v))
    (loop for c across (coerce (gethash "cases" v) 'vector)
          do (let ((bus (make-instance 'capped-bus :cap (gethash "cap" c) :alone (gethash "cap_alone" c) :after (gethash "cap_after_two" c)))
                   (n 0) (all (+ (gethash "newer" c 0) (gethash "in_one_second" c) (gethash "older" c))))
               (dotimes (i (gethash "newer" c 0)) (bus:bus-publish bus (cl-nostr.event:build-event kp 9100 (format nil "n~a" i) :created-at (- 100090 i))))
               (dotimes (i (gethash "in_one_second" c)) (bus:bus-publish bus (cl-nostr.event:build-event kp 9100 (format nil "s~a" i) :created-at 100000)))
               (dotimes (i (gethash "older" c)) (bus:bus-publish bus (cl-nostr.event:build-event kp 9100 (format nil "o~a" i) :created-at (- 99000 i))))
               (setf (answers bus) 0)
               (let ((end (nd::read-pages bus (lambda (es) (incf n (length es))) '(9100) '())))
                 (check-equal (gethash "name" c) (eq end t) (and (gethash "whole" c) t))
                 (when (gethash "whole" c)
                   (check-equal (format nil "~a: every event" (gethash "name" c)) n all)))))))

;;; What a flood may not stop either, whoever sends it: the vote, the winner's claim, and the round after a
;;; lottery nobody claimed.  deposits-rust's `flood_stall_tests.rs`, where it did (found 2026-12-17); a node here
;;; confiscates, claims and arms from the ledger and the forks it holds.
(defun flood-dispute (w by n)
  "N events under the dispute's tags, all newer than its own: nothing has to be in them."
  (loop with now = (nd::unix-now) for i below n
        do (bus:bus-publish (w-bus w)
                            (cl-nostr.event:build-event (nd::node-keypair by) w:+kind-update+ (format nil "junk ~a" i)
                                                        :tags (list (list "d" (subseq (w-id w) 0 16)) (list "t" "57")) :created-at (+ now 10 (floor i 25))))))

(dolist (whose '(:stranger :member))
  (dolist (claimed '(t nil))
    (with-gate ((format nil "missed: a ~(~a~)'s flood stops neither the vote nor ~:[a later round~;the winner's claim~]" whose claimed))
      (deaf-world (format nil "stall-~(~a~)-~a" whose claimed)
        (lambda (w m o)
          (let* ((id (w-id w)) (c (find-if-not (lambda (n) (or (eq n m) (eq n o))) (rest (w-nodes w))))
                 (by (if (eq whose :member) c (w-node w 424242424244)))
                 (nd::*most-of-one* 300) (*page* 50) (nd::*rearm-sign-timeout* 5))
            (nd:read-dispute m id) (mine w 8)
            (flood-dispute w by 1500)
            (check "confiscated, all three members signing"
                   (loop repeat 4 thereis (handler-case (nd::confiscate o id) (error (e) (format t "~&    not yet: ~a~%" e) nil))))
            (mine w 1)
            (if claimed
                (check "the winner claims"
                       (loop repeat 12
                             do (dolist (n (list m o c)) (nd:drive-disputes n)) (mine w 1)
                             thereis (some (lambda (n) (nd::record-latest (nd:find-fork n id (nd:node-pubkey n)) :dispute-acquire)) (list m o c))))
                (progn
                  (dolist (n (list m o)) (nd:drive-disputes n))   ; two reveal, and nobody claims
                  (let ((lottery (nd::current-lottery m id)))
                    (check "nobody has claimed it" lottery)
                    (mine w 60)
                    (check "the next round is drawn"
                           (and lottery
                                (loop repeat 160 thereis (gethash (okey (btx:tx-txid lottery) 0) (w-spent w))
                                      do (dolist (n (list m o)) (ignore-errors (nd::drive-rearm n id))) (mine w 2)))))))))))))

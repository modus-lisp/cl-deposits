;;;; devnet/beacon-relay.lisp — the devnet relay: beacon, configured for the devnet.
;;;;
;;;;   sbcl --load devnet/beacon-relay.lisp            serve (env below)
;;;;   sbcl --load devnet/beacon-relay.lisp import F   load relay.py's JSONL store F into the beacon store, then exit
;;;;
;;;; Env: RELAY_PORT (7777), BEACON_DIR (beacon data), RELAY_FAULTS (red-team rules).
;;;;
;;;; What the devnet needs beyond a stock relay, all of it relay.py behaviour:
;;;;  - no result cap: a node fetching a ledger's history asks for every update (no limit);
;;;;  - no rate limits: one bot connection publishes hundreds of events a second;
;;;;  - ephemeral responses (20102) kept 10 min for REQs with `since`: the reference
;;;;    daemon polls for its confiscation_sign replies instead of subscribing first.
;;;;    Requests (20101) are never kept: a node handed stale requests re-executes them;
;;;;  - fault injection: RELAY_FAULTS is a JSON list of rules, re-read when it changes,
;;;;    {"kind": 20101, "author": "hexprefix", "action": "theft_sign", "to": "hex",
;;;;     "drop": true, "delay": 30} — all fields optional, every matching rule applies.
;;;;    drop: refuse (OK false); delay: accept now, deliver/store that many seconds late.
;;;;    action is the "action" tag of 20101/20102 (or "action" in a response's content).
;;;;    For the soak's network chaos (devnet/soak-netchaos.sh), also:
;;;;     "jitter": N   delay each matching event by a random 0..N seconds (reorders them);
;;;;     "dup": N      deliver each matching event to live subscribers again N seconds later;
;;;;     "p": 0..1     apply the rule to that fraction of matching events (lossy, not total);
;;;;     "until": T    unix time after which the rule is ignored (rules expire on their own).
;;;;    Drop wins over dup, dup over delay.
;;;;  - REQ refusal (redteam/check-hostile-relay.sh): a rule with "req": "MESSAGE" never touches an
;;;;    event; it answers every matching REQ (and COUNT) with ["CLOSED", sub, MESSAGE] instead of
;;;;    serving it.  It matches on "kind" (one of the filter's kinds), "tagval" (a prefix of any
;;;;    #l/#d/#p value the filter names, e.g. a ledger id: in practice that ledger's members),
;;;;    "p" and "until" as above.  A REQ carries no node identity, so nothing scopes it to one
;;;;    connection.  {"req": "invalid: too many filters", "tagval": "0aeebcc5", "until": T}

(load (merge-pathnames "quicklisp/setup.lisp" (user-homedir-pathname)))
(let ((*compile-verbose* nil)) (funcall (intern "QUICKLOAD" "QL") :beacon :silent t))

(load (merge-pathnames "update-key.lisp" *load-truename*))   ; which update an event carries (copies, below)

(defpackage #:devnet-relay (:use #:cl))
(in-package #:devnet-relay)

(defun env (k default) (or (sb-posix:getenv k) default))
(defvar *withdrawal-rule*)   ; set below, with the rule

(setf beacon::*default-limit* 100000000
      beacon::*max-limit* 100000000
      beacon::*max-scan* 100000000
      beacon::*max-content-chars* (* 4 1024 1024))

;;; ---- fault rules ------------------------------------------------------------------

(defvar *faults-path* (env "RELAY_FAULTS" "/tmp/cld-relay.jsonl.faults.json"))
(defvar *faults* '())
(defvar *faults-mtime* nil)
(defvar *faults-lock* (sb-thread:make-mutex :name "faults"))

(defun faults ()
  (sb-thread:with-mutex (*faults-lock*)
    (let ((mtime (ignore-errors (file-write-date *faults-path*))))
      (unless (eql mtime *faults-mtime*)
        (setf *faults-mtime* mtime
              ;; (a faults file that is there and does not parse left no rule, silently: a scenario that rests on
              ;;  one then tests nothing.  It is said aloud, each time the file changes.)
              *faults* (or (handler-case
                               (let ((v (beacon::json-parse-string
                                         (with-open-file (s *faults-path* :external-format :utf-8)
                                           (let ((str (make-string (file-length s))))
                                             (subseq str 0 (read-sequence str s)))))))
                                 (cond ((simple-vector-p v) (coerce v 'list))
                                       (t (format *error-output* "~&relay: FAULT RULES: ~a is not a list of rules: NO RULE is in force~%" *faults-path*)
                                          (finish-output *error-output*) nil)))
                             (error (c)
                               (when mtime
                                 (format *error-output* "~&relay: FAULT RULES: ~a was not read (~a): NO RULE is in force~%" *faults-path* (type-of c))
                                 (finish-output *error-output*))
                               nil))
                           '()))
        (format *error-output* "~&relay: ~d fault rules loaded~%" (length *faults*)))
      *faults*)))

(defun tag-values (e name)
  (loop for tag across (beacon:event-tags e)
        when (and (>= (length tag) 2) (string= (svref tag 0) name)) collect (svref tag 1)))

(defun event-action (e)
  (when (member (beacon:event-kind e) '(20101 20102))
    (or (first (tag-values e "action"))
        (ignore-errors (let ((v (beacon::json-get (beacon::json-parse-string (beacon:event-content e)) "action")))
                         (and (stringp v) v)))
        "")))

(defun rule-matches-p (r e)
  (flet ((field (k) (beacon::json-get r k)))
    (and (null (field "req"))   ; a REQ refusal rule (REQ-REFUSAL) never applies to an event
         (or (not (realp (field "until"))) (< (- (get-universal-time) 2208988800) (field "until")))
         (or (not (realp (field "p"))) (< (random 1.0) (field "p")))
         (or (null (field "kind")) (eql (field "kind") (beacon:event-kind e)))
         (or (null (field "author"))
             (let ((pk (beacon:hex-encode (beacon:event-pubkey e))))
               (and (<= (length (field "author")) 64) (string= (field "author") pk :end2 (length (field "author"))))))
         (or (null (field "action")) (equal (field "action") (event-action e)))
         (or (null (field "to")) (member (field "to") (tag-values e "p") :test #'string=)))))

(defun fault-policy (e)
  (let ((drop nil) (dup nil) (delay 0))
    (dolist (r (faults))
      (when (and (listp r) (rule-matches-p r e))
        (when (eq (beacon::json-get r "drop") :true) (setf drop t))
        (let ((d (beacon::json-get r "dup"))) (when (realp d) (setf dup (max (or dup 0) d))))
        (let ((j (beacon::json-get r "jitter"))) (when (and (realp j) (plusp j)) (setf delay (max delay (random (float j))))))
        (let ((d (beacon::json-get r "delay"))) (when (realp d) (setf delay (max delay d))))))
    (cond (drop '(:drop "policy"))
          (dup (list :dup dup))
          ((plusp delay) delay))))

;;; ---- copies of an update this relay holds --------------------------------------------
;;;
;;; A stranger can publish copies of anyone's updates, each a new event (another date, another tag), and a reader
;;; that pages through a ledger pages through all of them: 100,000 copies of one signer's updates held a judge's
;;; verdict at "no verdict" (deposits-rust judge_read_tests, flood_of_one_signers_copies).  An update is one update
;;; whoever publishes it: by its ledger and number, its signer's x-only key and its chain hash (a copy whose key
;;; has the other parity, 02 for 03, is the same update, and verifies).  So the relay keeps the first event that
;;; carries it, and RELAY_COPIES_RESENT (15) more labelled re-sent (DEP-03, t = r<op>) from as many other
;;; publishers; any other copy it refuses, and says so (the refusal log).  The first may be a stranger's: it is the
;;; update all the same, and a reader takes it as the update.  What a member fills in or the operator heals is sent
;;; where no judge's read by name finds it, so the first there, or the next when a filler before it heaped junk over
;;; its copy: one copy more for each hostile filler ahead (review 2026-12-23).  Fillers are the seated keys, now
;;; and next, and the operator: at most 7 + 7 + 1 = 15 (VALID_QUORUM_SIZES tops at 7), so 15 re-sends are kept,
;;; and an honest filler's is never refused behind hostile ones.
;;;
;;; With copies refused, the first is the only one: it is never withdrawn on its publisher's say (WITHDRAWAL-POLICY,
;;; below: no expiring update, no deletion of one), and beacon evicts nothing but ephemeral events.
;;;
;;; What is remembered: of each update seen lately, the publishers kept (*COPIES*, at most RELAY_COPIES_KEPT updates,
;;; 200,000); one that fell out is looked up in the store again, by its d and n tags, when a copy comes.

(defparameter *copies-resent* (parse-integer (env "RELAY_COPIES_RESENT" "15")))
(defparameter *copies-kept* (parse-integer (env "RELAY_COPIES_KEPT" "200000")))
(defvar *copies* (make-hash-table :test #'equal) "update key -> (first-publisher resent-publishers . when-seen)")
(defvar *copies-order* (make-array 0 :adjustable t :fill-pointer t) "keys, oldest first, to forget the oldest")
(defvar *copies-lock* (sb-thread:make-mutex :name "copies"))
(defvar *relay* nil)
(defvar *copies-refused* 0)
(defvar *copies-pending* (make-hash-table :test #'equal :synchronized t)
  "event id (hex) -> update key, of events the rule let through and beacon has not answered for yet.  One beacon
   then refuses (a deleted id, a bad event, a full store) was never held: what the rule remembered of its update
   is forgotten, and the store says (FORGET-REFUSED).  Before, such an event stood as its update's first for 10 s
   and every other copy was refused meanwhile (relay-withdrawal, c34f695).")

(defun forget-refused (id-hex)
  "Beacon refused the event ID-HEX: if the copy rule let it through, what it remembered of that update goes."
  (let ((key (gethash id-hex *copies-pending*)))
    (when key
      (remhash id-hex *copies-pending*)
      (sb-thread:with-mutex (*copies-lock*) (remhash key *copies*)))))

(defun update-key (e)
  "The update kind 9100 event E carries, as a key, and whether E is labelled re-sent; NIL: no update in it, or
   its d and n tags are not the update's (a reader asking by them would not take it anyway)."
  (let ((bytes (devnet-update-key:base64-octets (beacon:event-content e))))
    (multiple-value-bind (id seq op chain) (and bytes (devnet-update-key:update-key-of bytes))
      (when id
        (let ((d (subseq (beacon:hex-encode id) 0 16)) (n (princ-to-string seq)))
          (when (and (equal (tag-values e "d") (list d)) (equal (tag-values e "n") (list n)))
            (values (format nil "~a ~a ~a ~a" d n (beacon:hex-encode (subseq op 1)) (beacon:hex-encode chain))
                    (let ((tv (first (tag-values e "t")))) (and tv (plusp (length tv)) (char= (char tv 0) #\r)))
                    d n)))))))

(defun stored-copies (d n key)
  "(first . resent-publishers) of KEY among what the store holds at D and N, or NIL."
  (when *relay*
    (let* ((store (beacon::relay-store *relay*))
           (filter (beacon::parse-filter `(("kinds" . #(9100)) ("#d" . ,(vector d)) ("#n" . ,(vector n)))))
           (first nil) (resent '()))
      (dolist (serial (reverse (beacon::store-query store (list filter))) (and first (cons first resent)))
        ;; (READ-EVENT-JSON gives its buffer and where the event is in it.  Parsing the whole buffer signalled, the
        ;;  error was swallowed here, and this look found nothing, ever: 10 s after a copy was taken the next was a
        ;;  "first" again.  A record that does not parse is said aloud, and counts as a copy held: never as none.)
        (let ((e (handler-case (multiple-value-bind (buf start end) (beacon::read-event-json store serial)
                                 (when (beacon::serial-deleted-p (beacon::index-columns (beacon::store-index store)) serial)
                                   (format *error-output* "~&~a relay: COPY RULE: the store gave a deleted event at ~a/~a; not counted~%" (utc-stamp) d n)
                                   (finish-output *error-output*)
                                   (setf buf nil))
                                 (and buf (beacon:parse-event-json (subseq buf start end))))
                   (error (c)
                     (format *error-output* "~&~a relay: COPY RULE: stored event ~a at ~a/~a was not read (~a)~%" (utc-stamp) serial d n (type-of c))
                     (finish-output *error-output*)
                     (unless first (setf first "unread"))
                     nil))))
          (when e
            (multiple-value-bind (k r) (update-key e)
              (when (equal k key)
                (let ((by (beacon:hex-encode (beacon:event-pubkey e))))
                  (cond ((null first) (setf first by))
                        (r (pushnew by resent :test #'string=))))))))))))

(defparameter *copy-rule* (not (equal (env "RELAY_COPY_RULE" "1") "0")) "RELAY_COPY_RULE=0: off, to compare.")

(defun copy-policy (e)
  "NIL to take E; (:drop why) for a copy of an update kept often enough already."
  (when (and *copy-rule* (= (beacon:event-kind e) 9100))
    (multiple-value-bind (key resent d n) (update-key e)
      (when key
        (let ((by (beacon:hex-encode (beacon:event-pubkey e))))
          (sb-thread:with-mutex (*copies-lock*)
            (let ((held (let ((h (gethash key *copies*)))
                          ;; what was taken in some seconds ago, the store holds by now, or it never did (its
                          ;; signature failed, the relay was busy): then the store says, not memory
                          (if (and h (< (- (get-internal-real-time) (cddr h)) (* 10 internal-time-units-per-second)))
                              h
                              (let ((s (stored-copies d n key)))
                                (if s
                                    (setf (gethash key *copies*) (list* (car s) (cdr s) (get-internal-real-time)))
                                    (remhash key *copies*))
                                (and s (gethash key *copies*)))))))
              (flet ((keep (h)
                       (when (> (hash-table-count *copies-pending*) 100000) (clrhash *copies-pending*))
                       (setf (gethash (string-downcase (beacon:event-id-hex e)) *copies-pending*) key)
                       (unless (gethash key *copies*) (vector-push-extend key *copies-order*))
                       (setf (gethash key *copies*) h)
                       (when (> (hash-table-count *copies*) *copies-kept*)
                         ;; forget the oldest half: what comes for them is looked up in the store
                         (let ((half (floor (length *copies-order*) 2)))
                           (loop for i below half do (remhash (aref *copies-order* i) *copies*))
                           (setf *copies-order* (let ((v (make-array 0 :adjustable t :fill-pointer t)))
                                                  (loop for i from half below (length *copies-order*)
                                                        do (vector-push-extend (aref *copies-order* i) v))
                                                  v))))
                       nil))
                (cond ((not (beacon::verify-event-signature e)) nil)   ; beacon refuses it; nothing to remember
                      ((null held) (keep (list* by '() (get-internal-real-time))))
                      ((and resent (not (string= by (car held))) (not (member by (cadr held) :test #'string=))
                            (< (length (cadr held)) *copies-resent*))
                       (keep (list* (car held) (cons by (cadr held)) (cddr held))))
                      (t (incf *copies-refused*)
                         (list :drop (format nil "a copy of update ~a/~a, which this relay holds~a" d n
                                             (if resent (format nil " and ~a re-sends of" *copies-resent*) "")))))))))))))

;;; ---- REQ refusal -------------------------------------------------------------------

(defun %as-list (v) (if (listp v) v (and (vectorp v) (coerce v 'list))))

(defun req-rule-matches-p (r filters)
  "Whether the REQ refusal rule R (it has \"req\") applies to a REQ with FILTERS (parsed alists)."
  (flet ((field (k) (beacon::json-get r k)))
    (and (stringp (field "req"))
         (or (not (realp (field "until"))) (< (- (get-universal-time) 2208988800) (field "until")))
         (or (not (realp (field "p"))) (< (random 1.0) (field "p")))
         (let ((k (field "kind")) (tv (field "tagval")))
           (some (lambda (f)
                   (and (listp f)
                        (or (null k) (member k (%as-list (beacon::json-get f "kinds"))))
                        (or (not (stringp tv))
                            (some (lambda (key)
                                    (some (lambda (x) (and (stringp x) (>= (length x) (length tv)) (string= tv x :end2 (length tv))))
                                          (%as-list (beacon::json-get f key))))
                                  '("#l" "#d" "#p")))))
                 filters)))))

(defun req-refusal (msg)
  "The CLOSED message a fault rule answers the REQ/COUNT MSG with, or NIL to serve it."
  (let ((filters (loop for i from 2 below (length msg) collect (svref msg i))))
    (dolist (r (faults))
      (when (and (listp r) (req-rule-matches-p r filters))
        (return (beacon::json-get r "req"))))))

;;; Every event refused is logged, with its id and why: a relay that refused (a fault rule, a limit, a bad event) and
;;; said nothing but a counter lost two of signet's ledger D updates (2026-12-12), and nobody could tell which side lost
;;; them.  Wrapped here, as below, so beacon itself is untouched.  A stranger can send junk as fast as it likes, so the
;;; log is bounded: RELAY_REFUSALS_PER_MINUTE lines a minute (120), each id and reason cut to a line's worth, and what
;;; is left out counted and said once a minute.
(defparameter *refusals-per-minute* (parse-integer (env "RELAY_REFUSALS_PER_MINUTE" "120")))
(defvar *refusals-lock* (sb-thread:make-mutex :name "refusals"))
(defvar *refusals-minute* 0)
(defvar *refusals-logged* 0)
(defvar *refusals-unlogged* 0 "Refused and not logged since that was last said.")

(defun utc-stamp ()
  (multiple-value-bind (s m h d mo y) (decode-universal-time (get-universal-time) 0)
    (format nil "~d-~2,'0d-~2,'0dT~2,'0d:~2,'0d:~2,'0dZ" y mo d h m s)))

(defun say-unlogged ()
  "Say how many refusals were left out of the log, if any."
  (let ((n (sb-thread:with-mutex (*refusals-lock*) (shiftf *refusals-unlogged* 0))))
    (when (plusp n)
      (format *error-output* "~&~a relay: ~d more refused, not logged (over ~d a minute)~%" (utc-stamp) n *refusals-per-minute*)
      (force-output *error-output*))))

(defun log-refusal (id-hex message)
  (let* ((minute (floor (get-universal-time) 60))
         (log (sb-thread:with-mutex (*refusals-lock*)
                (unless (= minute *refusals-minute*) (setf *refusals-minute* minute *refusals-logged* 0))
                (if (< *refusals-logged* *refusals-per-minute*)
                    (incf *refusals-logged*)
                    (progn (incf *refusals-unlogged*) nil)))))
    (when log
      (flet ((cut (x n) (let ((x (princ-to-string x))) (if (> (length x) n) (concatenate 'string (subseq x 0 n) "...") x))))
        (format *error-output* "~&~a relay: refused ~a: ~a~%" (utc-stamp) (cut id-hex 64) (substitute #\Space #\Newline (cut message 200))))
      (force-output *error-output*))))

(defvar *beacon-send-ok* #'beacon::send-ok)
(setf (fdefinition 'beacon::send-ok)
      (lambda (c id-hex ok message)
        (unless ok (ignore-errors (log-refusal id-hex message)))
        ;; (an answer ends the wait either way; a refusal also takes back what the copy rule remembered)
        (handler-case (if ok (remhash (string-downcase id-hex) *copies-pending*) (forget-refused (string-downcase id-hex)))
          (error (c) (format *error-output* "~&~a relay: COPY RULE: a refusal was not taken back (~a)~%" (utc-stamp) (type-of c))))
        (funcall *beacon-send-ok* c id-hex ok message)))

;;; beacon's REQ handler, wrapped here so beacon itself (shared with the signet relay) is untouched.
(defvar *beacon-handle-req-msg* #'beacon::handle-req-msg)
(setf (fdefinition 'beacon::handle-req-msg)
      (lambda (relay c msg count-p)
        (let ((why (and (> (length msg) 2) (beacon::valid-sub-id-p (svref msg 1))
                        (ignore-errors (req-refusal msg)))))
          (if why
              (beacon::send-closed c (svref msg 1) why)
              (funcall *beacon-handle-req-msg* relay c msg count-p)))))

;;; ---- import relay.py's store ----------------------------------------------------------

(defvar *store* nil "The store an import fills: what a deletion names is looked up there, as in a running relay's.")

(defun import-jsonl (path dir)
  "A deletion is checked as a running relay checks it, against what the lines before it put into the store (the
   reviewer, 2026-12-23: with no store to look in the check signalled, every retraction was dropped, counted as
   unparseable, and an advert retracted before the export came back).  What the rule refuses is counted as skipped."
  (let* ((store (beacon:open-store dir :sync :never)) (*store* store) (batch '()) (n 0) (bad 0) (skipped 0) (deletions 0))
    (flet ((flush () (when batch (beacon::store-insert-batch store (nreverse batch)) (setf batch '()))))
      (with-open-file (s path :external-format :utf-8)
        (loop for line = (read-line s nil) while line do
          (let ((e (ignore-errors (beacon:parse-event-json line))))
            (cond ((null e) (incf bad))
                  ((<= 20000 (beacon:event-kind e) 29999))
                  ((and *withdrawal-rule*
                        (progn (when (= (beacon:event-kind e) 5) (flush))   ; what it names is in the store by now, or is not held
                               (safe-withdrawal-policy e)))                 ; no deletion but of adverts, nothing permanent that expires
                   (incf skipped) (when (= (beacon:event-kind e) 5) (incf deletions)))
                  (t (push e batch) (incf n) (when (>= (length batch) 4096) (flush)))))))
      (flush))
    (format t "imported ~:d events (~:d unparseable, ~:d deletion~:p skipped~[~:;, ~:*~:d expiring skipped~]) into ~a; store holds ~:d~%"
            n bad deletions (- skipped deletions) dir (beacon:store-event-count store))
    (beacon::store-fsync store)
    (beacon:close-store store)))

;;; ---- what is never withdrawn --------------------------------------------------------
;;;
;;; Beacon honours NIP-09 deletions by an event's author and NIP-40 expiration.  An operator could take back an
;;; update after its members cosigned it, a member its own DisputeEnter or arm after others relied on it, a
;;; challenger its challenge: each is on the ledger's record, not its publisher's to withdraw, and a reader with no
;;; replica (a judge) would read a hole.  Beacon (another project, ~/modus-lisp/beacon, not this repo's) keeps a
;;; deleted id against its author whether it holds it or not, and applies a deletion in its writer, after this
;;; policy has passed both events: so no check of what is held can be right (a deletion sent first, or at the same
;;; time).  So a deletion is taken only when nothing it names can be anything but an advertisement of its author's
;;; (WITHDRAWN-ADVERTS-ONLY-P): deposits-rust retracts a ledger's advert so (delete_ledger_advertisement, the
;;; advertise_retract admin request: a kind 5 with the advert's ids as "e", its coordinate as "a", and "k" 39100);
;;; cl-deposits publishes no kind 5.  An "e" naming an id the store does not hold refuses the whole deletion, so one
;;; sent before its event, or beside it, is refused: an id is one event's, and that event is held, an advert, or it
;;; is not taken.  And no event of a permanent kind that expires.  The check runs before the fault rules, and an
;;; error inside it refuses the event.  (Beacon evicts nothing else: ephemeral kinds only.)

(defparameter *permanent-kinds*
  '(9100     ; a ledger update: every operation, a DisputeEnter and an arm among them (DEP-02, DEP-03)
    9101     ; a fraud proof (DEP-05)
    9103     ; a ledger dispute notice (deposits-rust KIND_LEDGER_DISPUTE; read by `recovery agree`)
    9104     ; a recovery agreement (deposits-rust KIND_RECOVERY_AGREE)
    9106     ; a lottery reveal (DEP-07): the draw is checked from it
    9107     ; a rung of a rotation (DEP-03 Rotation ordering)
    9111     ; a spend challenge (DEP-06)
    9112)    ; its answer (DEP-06)
  "Kinds whose events this relay keeps whatever their publisher says: none is taken with an expiration tag.  Not
   9115 (a responder delegation: it must expire, and is never published), not 20101/20102 (ephemeral), not
   39100/39102 (adverts, the author's to replace).")

(defparameter *advert-kinds* '(39100 39102 39103 39104)
  "An operator's, a courier's, a swapper's and a bridge's standing offer (DEP-04, DEP-13, DEP-10): its author's to
   take back, as it is its author's to replace, and nothing on a ledger's record.  Not 39101 (the price feed: the
   newest is read, nobody retracts one), 39106 (an endorsement) or 10301 (a subkey list, whose revocations a
   deletion would lift): no program deletes those.")
(defvar *relay* nil "The running relay, for what its store holds.")

(defun held-event (id-hex)
  "The event the store holds under ID-HEX, or NIL."
  (let* ((store (or *store* (beacon::relay-store *relay*)))
         (serial (first (beacon::store-query store (list (beacon::parse-filter `(("ids" . ,(vector id-hex)))))))))
    (and serial (multiple-value-bind (buf start end) (beacon::read-event-json store serial)
                  (beacon:parse-event-json (subseq buf start end))))))

(defun withdrawn-adverts-only-p (e)
  "Deletion E names something, and nothing but advertisements of its own author: every \"k\" an advert kind, every
   \"a\" an advert kind's coordinate under the author's key, every \"e\" an event the store holds, of an advert
   kind, by the author."
  (let ((author (string-downcase (beacon:hex-encode (beacon:event-pubkey e))))
        (es (tag-values e "e")) (as (tag-values e "a")) (ks (tag-values e "k")))
    (flet ((advert-kind-p (text) (let ((k (and (plusp (length text)) (every #'digit-char-p text) (parse-integer text))))
                                   (and k (member k *advert-kinds*) t))))
      (and (or es as)
           (every #'advert-kind-p ks)
           (every (lambda (a) (let* ((c1 (position #\: a)) (c2 (and c1 (position #\: a :start (1+ c1)))))
                                (and c2 (advert-kind-p (subseq a 0 c1)) (string= (string-downcase (subseq a (1+ c1) c2)) author))))
                  as)
           (every (lambda (id) (let ((held (and (= (length id) 64) (every (lambda (c) (digit-char-p c 16)) id)
                                                (held-event (string-downcase id)))))
                                 (and held (member (beacon:event-kind held) *advert-kinds*)
                                      (string= (string-downcase (beacon:hex-encode (beacon:event-pubkey held))) author))))
                  es)))))

(setf *withdrawal-rule* (not (equal (env "RELAY_WITHDRAWAL_RULE" "1") "0")))   ; RELAY_WITHDRAWAL_RULE=0: off, to compare

(defun withdrawal-policy (e)
  "(:drop why) for an event that could withdraw one on a ledger's record: a deletion (kind 5) of anything but its
   author's own advertisements, and an event of a permanent kind that expires.  NIL otherwise."
  (let ((kind (beacon:event-kind e)))
    (cond ((not *withdrawal-rule*) nil)
          ((and (= kind 5) (withdrawn-adverts-only-p e)) nil)
          ((= kind 5) '(:drop "this relay takes no deletion but of its author's own advertisements: what it holds is on a ledger's record, not its publisher's to take back"))
          ((and (member kind *permanent-kinds*) (tag-values e "expiration"))
           (list :drop (format nil "a kind ~a event does not expire here" kind))))))

(defun safe-withdrawal-policy (e)
  "WITHDRAWAL-POLICY, failing closed: an error inside it refuses the event."
  (handler-case (withdrawal-policy e)
    (error (c) (list :drop (format nil "refused: the withdrawal check failed (~a)" (type-of c))))))

(defun safe-copy-policy (e)
  "COPY-POLICY, failing closed: an error inside it refuses the event, and the refusal log says why.  (It was
   IGNORE-ERRORS: an error made the rule a no-op for that event, silently.)  Its publisher sends it again."
  (handler-case (copy-policy e)
    (error (c) (list :drop (format nil "refused: the copy check failed (~a)" (type-of c))))))

(defun event-policy (e)
  (or (safe-withdrawal-policy e) (fault-policy e) (safe-copy-policy e)))

;;; ---- main ---------------------------------------------------------------------------

(defun serve ()
  (setf (sb-ext:bytes-consed-between-gcs) (* 256 1024 1024))
  (let ((relay (beacon:start-relay
                (beacon:make-config :port (parse-integer (env "RELAY_PORT" "7777"))
                                    :dir (env "BEACON_DIR" "./beacon-data/")
                                    :max-message (* 4 1024 1024)
                                    :max-subscriptions 10000 :max-filters 100
                                    :events-per-second 1000000 :event-burst 1000000
                                    :reqs-per-second 1000000 :req-burst 1000000
                                    :io-threads 4 :verify-threads 4 :query-threads 8
                                    :name "cl-deposits devnet"
                                    :event-policy #'event-policy
                                    :retain-ephemeral (lambda (e) (/= (beacon:event-kind e) 20101))
                                    :ephemeral-ttl 600))))
    (setf *relay* relay)   ; the copy rule and the retraction check look in its store
    (faults)
    (loop (sleep (parse-integer (env "RELAY_STATS_EVERY" "60")))
          (ignore-errors (say-unlogged))
          (format *error-output* "~&relay: ~a~%" (sb-ext:octets-to-string (beacon::relay-stats-json relay)))
          (finish-output *error-output*))))

(let ((args (uiop:command-line-arguments)))
  (if (equal (first args) "import")
      (import-jsonl (second args) (env "BEACON_DIR" "./beacon-data/"))
      (serve)))

;;;; inspect/member-fill-verdict-test.lisp — a member-filled act, read by name, through to the verdict.
;;;;
;;;; member-fill-flood-test.lisp reads the acts; this runs DERELICTION-VERDICT, from the shared vector
;;;; inspect/vectors/member_fill_read.json (deposits-rust: member_fill_read_tests.rs; the spec's vectors/).
;;;; The vector's world is node-test's dereliction gate with keys we hold: operator A; B, C, D seated; B disputes
;;;; a fault, C enters within its window, D sits idle.  Each case says what a relay holds beside the ledger: C's
;;;; DisputeEnter only as D's copy, labelled re-sent (t r54); a stranger's junk under the ledger's tag; a seated
;;;; key's heap under its own.  And what a judge that holds the ledger and no copy of C's entry then reads and
;;;; rules.  CL_DEPOSITS_WRITE_VECTORS=1 writes the vector anew (new signatures: copy it to the other two).
;;;; Load after relay-process.lisp.
(in-package #:cl-deposits.test)

(defun mfr-block (h) (u:sha256 (u:ascii->bytes (format nil "block ~a" h))))   ; deposits-rust's test chain (test_net.rs hash_at)

(defun mfr-generate ()
  "The vector's world, built on a mock bus: a JSON object."
  (let* ((bus (bus:make-mock-bus))
         (heights (make-hash-table :test #'equalp))
         (bhf (lambda (h) (let ((hash (mfr-block h))) (setf (gethash hash heights) h) hash)))
         (hob (lambda (hash) (gethash hash heights)))
         (mk (lambda (priv) (nd:make-node :priv (tk priv) :bus bus :height-fn (lambda () *height*) :height-of-block hob :block-hash-fn bhf)))
         (a (funcall mk 11111111111111111261)) (b (funcall mk 22222222222222222262))
         (c (funcall mk 33333333333333333363)) (d (funcall mk 44444444444444444464))
         (la (nd:open-ledger a :reserves-id "genesis:member-fill-read" :reserves 15600000 :collateral 15600000))
         (id (nd:record-id-hex la)) (*height* 1000)
         (hex (lambda (u) (u:bytes->hex (up:encode-update u))))
         (x (lambda (n) (u:bytes->hex (up:x-only (nd:node-pubkey n))))))
    (funcall bhf *height*)
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m))))
    (dolist (m (list b c d)) (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :dispute-response-blocks 5))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "d001")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 15600000)
    (dolist (m (list c d)) (nd::follow-ledger b (nd::node-member-ledger-hex m)))
    (let* ((w (nd:make-wallet :priv (tk 55555555555555555565) :bus bus)) (dep (nd:wallet-open-deposit w id)))
      (nd:credit-onchain a la dep 100000 :txid (u:sha256 (hx "d002")))
      (setf (getf (nd::node-adversary c) :ignore-fraud) t (getf (nd::node-adversary d) :ignore-fraud) t)
      (let* ((rec (nd:find-record b id)) (ledger (nd:record-ledger rec))
             (forged (let ((u (up:make-signed-update :operator-id (nd:node-pubkey a) :ledger-id (u:hex->bytes id)
                                                     :seq (1+ (lg:ledger-sequence ledger)) :prev-hash (lg:ledger-chain-tip ledger) :block-height *height*
                                                     :block-hash (funcall bhf *height*)
                                                     :message (op:encode-operation (list :type :transfer-lock :transfer-nonce (u:sha256 (hx "d004"))
                                                                                         :source-deposit-id dep :destination-deposit-id dep :amount 10000 :fee 0
                                                                                         :completion-script "sha256(00)" :timeout-height (+ *height* 100)
                                                                                         :transfer-id (u:sha256 (hx "d005")) :nonce 7777 :expiry (+ *height* 144) :witness '())))))
                       (up:sign-operator u (nd::node-priv a)) u)))
        (nd::report-non-conforming b rec forged "test: witness-less lock")
        (let* ((watch (gethash id (nd::node-derelict-watch b))) (disc (getf watch :disclosure)) (original (getf watch :proof)))
          (let ((*height* (+ *height* 1))) (funcall bhf *height*)
            (nd:credit-onchain a la dep 1000 :txid (u:sha256 (hx "d006"))))
          (let ((*height* (+ *height* 20))) (funcall bhf *height*)
            (dolist (m (list c d))
              (nd:credit-onchain m (nd:own-ledger m) (nd:wallet-open-deposit (nd:make-wallet :priv (tk (+ 66666666666666666600 (random 99))) :bus bus) (nd::node-member-ledger-hex m))
                                 1000 :txid (u:sha256 (u:int->be (random 100000) 4)))))
          (let ((*height* (+ *height* 3))) (funcall bhf *height*)   ; C enters within its window
            (nd:enter-dispute c (nd:find-record c id) (op:field (op:decode-operation (up:update-message disc)) :last-valid-sequence)
                              :reason "non_conforming_update" :fraud-proof-hash (fr:proof-hash original)))
          (let ((before (length (bus:bus-fetch bus (cl-nostr.filter:make-filter :kinds (list w:+kind-fraud-proof+))))))
            (remhash (nd::fork-key id (nd:node-pubkey c)) (nd::node-ledgers b))   ; B was away when C entered
            (let ((*height* (+ *height* 42))) (nd::drive-dereliction b))
            (let* ((after (bus:bus-fetch bus (cl-nostr.filter:make-filter :kinds (list w:+kind-fraud-proof+))))
                   (der (remove-if-not (lambda (p) (eq :dispute-dereliction (getf p :type)))
                                       (mapcar (lambda (e) (fr:json->broadcast (w:parse-json (cl-nostr.event:event-content e)))) (subseq after before))))
                   (pd (or (find (nd:node-pubkey-hex d) der :key (lambda (p) (getf p :accused)) :test #'string=) (error "D was not reported")))
                   (ev (getf pd :evidence))
                   (vis (up:decode-update (u:hex->bytes (getf ev :visibility-update))))
                   (ledger-of (lambda (n) (reverse (nd::record-history (nd:find-record b (nd::node-member-ledger-hex n))))))
                   (pc (fr:make-dispute-dereliction-proof (nd:node-pubkey c) (u:hex->bytes (nd::node-member-ledger-hex c)) original disc
                                                          (up:decode-update (u:hex->bytes (getf ev :quorum-begin-update))) vis
                                                          (car (last (funcall ledger-of c)))))
                   (enter (first (nd::fork-own-updates (nd:find-fork c id (nd:node-pubkey c)) :dispute-enter)))
                   (fill (w:update-event (nd::node-keypair d) enter :created-at 1766500000))
                   (side (lambda (p n) (w:json-object "proof" (fr:proof->json p) "member_ledger" (coerce (mapcar hex (funcall ledger-of n)) 'vector)))))
              (w:json-object
               "about" "DEP-04 'A seated member fills what a relay lacks' and DEP-03 'Who reads a dispute': a member's DisputeEnter that the relay holds only as another seated key's copy, labelled re-sent, is read by that key's name, behind whatever a stranger publishes under the ledger's tag. The world: `ledger` (operator and three seated members), a fault its member `discloser` disputed, `acted` entered within its window (`entry`, a hex update) and `idle` did not. `defrauded_updates`: every update of the ledger but `entry`, hex; `blocks`: block hash to height. `proofs`: a DisputeDereliction against each of the two, with the accused's own ledger. `parties`: the x-only keys the ledger has seated or been operated by, sorted: each is read by name for t in `filler_labels`, a member's own acts by its name for each of `own_labels` on its own. `fill_event`: `entry` as `idle`'s key published it, a Kind 9100 event. Each case: what the relay holds beside the ledger's own updates and the two members' ledgers (all published as their signers did) — `fill` 1: fill_event; `junk`: so many Kind 9100 events of the stranger's (any key outside `parties`) with tags d=<the ledger's first 16 hex>, n=4, t=`label`, newer than fill_event; `heap`: the same under the key of `by` (a role; its secret key in `secrets`, test keys) — and what a judge that holds the ledger and the members' ledgers, and no copy of `entry`, makes of it: `answer` (1: the read of who acted is one an absence may rest on), `found` (1: entry is among the acts that read gave for `acted`; 0 with no answer), and the verdict on each accused: convicted, not convicted, or no verdict (it asks again). A member's own heap is at its own loss (ruled 2026-12-22): it holds off no verdict on that member."
               "ledger" id
               "operator" (funcall x a) "discloser" (funcall x b) "acted" (funcall x c) "idle" (funcall x d)
               "parties" (coerce (sort (mapcar x (list a b c d)) #'string<) 'vector)
               "own_labels" (vector "54" "57") "filler_labels" (vector (w:resent-label 54) (w:resent-label 57))
               "secrets" (w:json-object "idle" (cl-nostr.keys:secret-hex (nd::node-keypair d)) "discloser" (cl-nostr.keys:secret-hex (nd::node-keypair b)))
               "blocks" (let ((h (w:json-object))) (maphash (lambda (k v) (setf (gethash (u:bytes->hex k) h) v)) heights) h)
               "height" 1100
               "defrauded_updates" (coerce (mapcar hex (remove (up:chain-hash enter) (append (nd::updates-of-ledger b id) (nd::dispute-acts-on-relays b id '()))
                                                               :key #'up:chain-hash :test #'equalp))
                                           'vector)
               "entry" (funcall hex enter)
               "fill_event" (w:parse-json (cl-nostr.event:event->json fill))
               "proofs" (w:json-object "acted" (funcall side pc c) "idle" (funcall side pd d))
               "cases" (flet ((k (name fill junk label heap by found answer acted idle)
                                (w:json-object "name" name "fill" (if fill 1 0) "junk" junk "label" label "heap" heap "by" by
                                               "found" (if found 1 0) "answer" (if answer 1 0)
                                               "verdict" (w:json-object "acted" acted "idle" idle))))
                         (vector (k "the entry only as a seated member's copy" t 0 "r54" 0 "idle" t t "not convicted" "convicted")
                                 (k "behind 600 of a stranger's labelled as re-sent entries" t 600 "r54" 0 "idle" t t "not convicted" "convicted")
                                 (k "behind 600 of a stranger's labelled as entries" t 600 "54" 0 "idle" t t "not convicted" "convicted")
                                 (k "no copy of the entry on the relay" nil 600 "r54" 0 "idle" nil t "convicted" "convicted")
                                 (k "the filler heaps 600 under its own key over its copy: its own heap holds off no verdict on itself" t 0 "r54" 600 "idle" nil nil "no verdict" "convicted")
                                 (k "another seated key heaps 600 under its own" t 0 "r54" 600 "discloser" nil nil "no verdict" "no verdict")))))))))))

(defun mfr-verdict (v) (cond ((first v) "convicted") ((eq (third v) :unknown) "no verdict") (t "not convicted")))

(defun mfr-run (v case)
  "(values found answer verdict-on-acted verdict-on-idle parties verdict-on-acted-with-no-replica): CASE of the
   vector V on a real relay, as a judge with the ledger and no copy of the entry reads and rules; the last by a
   judge that holds nothing of the ledger."
  (let* ((relay (make-relay (scratch-id) 1)) (buses '()) (id (gethash "ledger" v))
         (dec (lambda (h) (up:decode-update (u:hex->bytes h))))
         (at (make-hash-table :test #'equal))
         (hob (lambda (hash) (gethash (u:bytes->hex hash) at)))
         (fill (cl-nostr.event:json->event (gethash "fill_event" v)))
         (later (+ 5 (max (cl-nostr.event:event-created-at fill) (- (get-universal-time) 2208988800))))
         (carrier (w:nostr-keypair (tk 8))) (stranger (w:nostr-keypair (tk 848484))))
    (maphash (lambda (k h) (setf (gethash k at) h)) (gethash "blocks" v))
    (unwind-protect
         (let ((held '()))
           (flet ((to-relay () (let ((b (cl-deposits.nostr-bus:make-nostr-bus (list (relay-url relay)) :timeout 5)))
                                 (push b buses) (cl-deposits.nostr-bus:wait-for-bus b) b))
                  (noise (keypair n label what)
                    (dotimes (i n)
                      (push (cl-nostr.event:build-event keypair w:+kind-update+ (format nil "~a ~a" what i)
                                                        :tags (list (list "d" (subseq id 0 16)) (list "n" "4") (list "t" label))
                                                        :created-at later)
                            held))))
             ;; (CARRIER publishes the updates as their signers did, the plain label and all: :RESENT NIL)
             (dolist (h (append (coerce (gethash "defrauded_updates" v) 'list)
                                (coerce (w:jget v "proofs" "acted" "member_ledger") 'list) (coerce (w:jget v "proofs" "idle" "member_ledger") 'list)))
               (push (w:update-event carrier (funcall dec h) :resent nil) held))
             (when (= 1 (gethash "fill" case)) (push fill held))
             (when (plusp (gethash "heap" case))
               (noise (w:nostr-keypair (u:hex->bytes (w:jget v "secrets" (gethash "by" case)))) (gethash "heap" case) (gethash "label" case) "heap"))
             (when (plusp (gethash "junk" case)) (noise stranger (gethash "junk" case) (gethash "label" case) "junk"))
             ;; what the relay holds, put into its store: nothing here is about how it got there
             (relay-down relay)
             (with-open-file (out (format nil "~astore.jsonl" (dir relay)) :direction :output :if-exists :append :if-does-not-exist :create)
               (dolist (e (reverse held)) (write-line (cl-nostr.event:event->json e) out)))
             (relay-up relay)
             (flet ((judge (priv) (nd:make-node :priv (tk priv) :bus (to-relay) :height-fn (lambda () (gethash "height" v)) :height-of-block hob))
                    (ruled (j side)
                      (let* ((proof (fr:json->proof (w:jget v "proofs" side "proof")))
                             (rec (progn (until 10 (lambda () (ignore-errors (nd::follow-ledger j (getf proof :ledger-id))))) (nd:find-record j (getf proof :ledger-id)))))
                        (mfr-verdict (multiple-value-list (nd::dereliction-verdict j proof rec hob))))))
               (let ((j (judge 868686)) (bare (judge 858585)) (entry (funcall dec (gethash "entry" v))))
                 (unwind-protect
                      (progn
                        (unless (until 10 (lambda () (ignore-errors (nd::follow-ledger j id)))) (error "the judge did not get the ledger off the relay"))
                        (remhash (nd::fork-key id (up:update-operator-id entry)) (nd::node-ledgers j))
                        (when (nd:find-fork j id (up:update-operator-id entry)) (error "the judge holds a copy of the entry"))
                        (multiple-value-bind (acts whole) (nd::dispute-acts-on-relays j id (list (gethash "acted" v)))
                          (values (and whole (find (up:chain-hash entry) acts :key #'up:chain-hash :test #'equalp) t) (and whole t)
                                  (ruled j "acted") (ruled j "idle") (sort (copy-list (nd::ledger-parties j id)) #'string<)
                                  (ruled bare "acted"))))
                   (nd:stop-node j) (nd:stop-node bare))))))
      (dolist (b buses) (ignore-errors (cl-deposits.nostr-bus:close-nostr-bus b)))
      (ignore-errors (relay-down relay)) (uiop:delete-directory-tree (pathname (dir relay)) :validate t))))

(when (uiop:getenv "CL_DEPOSITS_WRITE_VECTORS")
  (with-open-file (out (vector-path "member_fill_read.json") :direction :output :if-exists :supersede)
    (write-string (w:json (mfr-generate)) out)))

(with-gate ("a member-filled entry is read by its filler's name, through to the verdict (member_fill_read.json)")
  (let ((v (w:parse-json (uiop:read-file-string (vector-path "member_fill_read.json")))))
    (check-equal "the labels a filler is read by" (coerce (gethash "filler_labels" v) 'list) (list (w:resent-label 54) (w:resent-label 57)))
    (check "the fill is the entry, under the idle member's key, labelled re-sent"
           (let ((e (cl-nostr.event:json->event (gethash "fill_event" v))))
             (and (cl-nostr.event:valid-event-p e) (string= (cl-nostr.event:event-pubkey e) (gethash "idle" v))
                  (find '("t" "r54") (cl-nostr.event:event-tags e) :test #'equal)
                  (string= (u:bytes->hex (up:encode-update (w:event->update e))) (gethash "entry" v)))))
    (map nil (lambda (case)
               (multiple-value-bind (found answer acted idle parties bare)
                   (handler-bind ((sb-ext:timeout (lambda (e) (declare (ignore e)) (sb-debug:print-backtrace :count 40))))
                     (sb-ext:with-timeout 600 (mfr-run v case)))
                 (let ((name (gethash "name" case)))
                   (format t "~&CASE ~a: found ~a answer ~a acted ~s idle ~s; no replica, acted ~s~%" name found answer acted idle bare)
                   (check-equal (format nil "~a: the parties read by name" name) parties (coerce (gethash "parties" v) 'list))
                   (check-equal (format nil "~a: found" name) found (= 1 (gethash "found" case)))
                   (check-equal (format nil "~a: an answer" name) answer (= 1 (gethash "answer" case)))
                   (check-equal (format nil "~a: the member that acted" name) acted (w:jget case "verdict" "acted"))
                   (check-equal (format nil "~a: the member that sat idle" name) idle (w:jget case "verdict" "idle")))))
         (gethash "cases" v))))

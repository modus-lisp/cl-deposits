;;;; inspect/fork-point-test.lisp: where a dispute starts (DEP-03 §"Where a dispute starts"), by whole
;;;; nodes: what an uncosigned sibling, a low entry and an update kept back do to the deposits the
;;;; quorum cosigned, and to a member's place in the draw.  The rule itself is judged on chains alone
;;;; in fork_support.json (inspect/lottery-test.lisp); deposits-rust's are named_dispute_tests.rs.
(in-package #:cl-deposits.test)

(load (merge-pathnames "fork-point-world.lisp" (or *load-truename* *default-pathname-defaults*)))

(with-gate ("DEP-06 where it forks: an operator's uncosigned sibling takes no deposit out of the ledger")
  (multiple-value-bind (ms id a low tip) (fp-world "genesis:fp1" :expiry 4000)
    (let* ((history (reverse (nd:record-history (fp-base (first ms) id)))) (at (nth low history)) (ours (nth (1+ low) history))
           (sib (up:make-signed-update :operator-id (nd:node-pubkey a) :ledger-id (u:hex->bytes id) :seq (1+ low) :prev-hash (up:chain-hash at)
                                       :block-height (up:update-block-height ours) :block-hash (up:update-block-hash ours)
                                       :message (op:encode-operation (list :type :deposit-close :deposit-id (subseq (u:sha256 (hx "01")) 0 16))))))
      (up:sign-operator sib (nd::node-priv a))
      (nd:broadcast-fraud (first ms) (fr:make-equivocation-proof (nd:node-pubkey a) (u:hex->bytes id) ours sib))
      (dolist (m ms)
        (check "the member disputes" (fp-fork m id))
        (when (fp-fork m id)
          (check-equal "from its tip, owing all that was cosigned" (fp-would-win m id) (list tip 8000)))))))

(with-gate ("DEP-03 where a dispute starts: one low entry moves nothing, and its author enters again")
  (multiple-value-bind (ms id a low tip) (fp-world "genesis:fp2")
    (declare (ignore a))
    (destructuring-bind (b c d) ms
      (let ((*height* (+ *height* 104)))
        (fp-enter d id low) (fp-enter b id tip) (fp-enter c id tip)
        (dolist (m ms)
          (check-equal "the dispute forks from the tip" (nd::dispute-last-valid-seq m id) tip)
          (multiple-value-bind (view r) (nd::dispute-in-force m id)
            (check "which the quorum stands behind" (nd::reading-supported-p r))
            (check-equal "the two that entered there may win"
                         (sort (mapcar (lambda (x) (u:bytes->hex (first x))) (nd::armers-of view id)) #'string<)
                         (sort (mapcar #'nd:node-pubkey-hex (list b c)) #'string<))))
        (let ((old (fp-fork d id)))
          (check "the others are not left behind" (notany (lambda (m) (nd::entry-outrun m id)) (list b c)))
          (check "d is" (nd::entry-outrun d id))
          (check "d enters again" (nd::enter-again d (fp-base d id) old))
          (check-equal "and the others wait for it from now on, not from the first proposal, after the arm window"
                       (loop for v being the hash-values of (nd::node-outrun d) collect (cdr (first v))) (list *height*))
          (fp-arm d id))
        (check-equal "at the tip, owing all that was cosigned" (fp-would-win d id) (list tip 8000))
        (dolist (m ms)
          (check-equal "and all three may win" (length (nd::armers-of (nd::dispute-in-force m id) id)) 3))))))

(with-gate ("DEP-03 where a dispute starts: one that entered again by appending to its fork, as we did, enters again from the tip")
  (multiple-value-bind (ms id a low tip) (fp-world "genesis:fp2b")
    (declare (ignore a))
    (destructuring-bind (b c d) ms
      (let ((*height* (+ *height* 104)))
        ;; D had not armed yet.  With an arm its appended entry is at the sequence its new one gets, where the
        ;; lower hash counts (DEP-03 "The dispute"), and with more arms past it, where the old one always does.
        (nd::enter-dispute d (fp-base d id) low :reason "quorum_expired") (fp-enter b id tip) (fp-enter c id tip)
        (let ((old (fp-fork d id)))
          (nd::commit-update d old (nd::new-update d old (nd::punitive-enter-op tip "quorum_expired" nil nil nil nil)))
          (check-equal "its entry names the tip, its fork starts low" (list (nd::dispute-fork-point-of old) (nd::fork-starts-at old)) (list tip low))
          (nd::enter-again d (fp-base d id) old)
          (check "a fork of its own from there" (not (eq (fp-fork d id) old)))
          (check-equal "which starts at the tip" (nd::fork-starts-at (fp-fork d id)) tip)
          (check-equal "it noted once that it was left behind, when it saw it"
                       (loop for v being the hash-values of (nd::node-outrun d) collect (mapcar #'cdr v)) (list (list *height*)))
          (check "and, entered again, it waits for nothing" (null (nd::outrun-hold d id (nth-value 1 (nd::dispute-in-force d id))))))
        (fp-arm d id)
        (dolist (m ms)
          (check-equal "and all three may win" (length (nd::armers-of (nd::dispute-in-force m id) id)) 3))))))

(with-gate ("DEP-03 where a dispute starts: an outrun member is given time to enter again, twice at most")
  (let ((dir (uiop:ensure-directory-pathname (format nil "~afp-~a-~a/" (uiop:temporary-directory) (sb-posix:getpid) (random (expt 2 60))))))
   (ensure-directories-exist dir)
   (unwind-protect
    (multiple-value-bind (ms id a low tip) (fp-world "genesis:fp3" :data-dir dir)
      (declare (ignore a))
      (destructuring-bind (b c d) ms
        (let* ((*height* (+ *height* 104)) (since nil))
          (fp-enter d id low) (fp-enter b id tip)
          ;; before the arm window ends a voter says only that
          (setf since (setf *height* (nd:dispute-arm-closes b (fp-base b id))))
          (let* ((r (nth-value 1 (nd::dispute-in-force d id)))
                 (b-arm (find (nd:node-pubkey b) (nd::%all-arms d id) :key #'first :test #'equalp))
                 (alone (list (list (first b-arm) (sixth b-arm) (eighth b-arm))))
                 (refusal (lambda (m) (handler-case (progn (nd::dispute-proposed m id alone) "") (error (e) (princ-to-string e))))))
            (nd::enter-dispute c (fp-base c id) tip :reason "quorum_expired")
            (check "c entered there too, not armed yet, has nothing to wait for" (not (search "enter again" (funcall refusal c))))
            (check "d does not sign b's proposal of its own arm alone" (search "enter again" (funcall refusal d)))
            (incf *height* 5)
            (check "nor five blocks on" (nd::outrun-hold d id r))
            ;; a restart: the wait is the one on disk
            (clrhash (nd::node-outrun d))
            (nd::load-outrun d)
            (incf *height* 1)
            (check "then it does, also after a restart" (null (nd::outrun-hold d id r)))
            (check-equal "which had kept the height it first saw it at"
                         (loop for v being the hash-values of (nd::node-outrun d) collect (cdr (first v))) (list since))
            (check "b, whose entry counts, never waits" (null (nd::outrun-hold b id r)))))))
     (uiop:delete-directory-tree dir :validate t)))
  (let ((seen '()) (until nil))
    (flet ((see (fork h) (multiple-value-setq (until seen) (nd::outrun-until seen fork h 6)) until))
      (check-equal "one" (see "a" 100) 106)
      (check-equal "no new wait for the same" (see "a" 104) 106)
      (check-equal "two" (see "b" 105) 111)
      (check-equal "updates released one by one stall nobody" (see "c" 110) nil)
      (check-equal "the second still runs" (see "b" 110) 111))))

(with-gate ("DEP-03 where a dispute starts: a voter signs from nowhere but the highest entry it holds")
  (multiple-value-bind (ms id a low tip) (fp-world "genesis:fp5")
    (declare (ignore a))
    (destructuring-bind (b c d) ms
      (let ((*height* (+ *height* 104)))
        (fp-enter d id low) (fp-enter b id tip) (fp-enter c id tip)
        (setf *height* (nd:dispute-arm-closes b (fp-base b id)))
        (let* ((d-arm (find (nd:node-pubkey d) (nd::%all-arms b id) :key #'first :test #'equalp))
               (low-alone (list (list (first d-arm) (sixth d-arm) (eighth d-arm)))))
          (dolist (m (list b c))
            (check "a proposal built from the low entry is refused for where it forks"
                   (handler-case (progn (nd::dispute-proposed m id low-alone) nil)
                     (error (e) (search "the proposal forks from" (princ-to-string e)))))))))))

(with-gate ("DEP-03 where a dispute starts: nobody builds from below a deposit that who named it cosigned")
  (multiple-value-bind (ms id a low tip) (fp-world "genesis:fp4")
    (declare (ignore a tip))
    (let ((*height* (+ *height* 104)) (d (third ms)))
      (fp-enter d id low)
      (check-equal "d alone has entered, below a credit" (reading-of d id) low)
      (check "it would not build" (handler-case (progn (nd::dispute-to-confiscate d id) nil)
                                    (error (e) (search "cosigned the update" (princ-to-string e)))))
      (check "for it cosigned that credit" (nd::named-below-own-promise (nd::dispute-updates-held d id) (nth-value 1 (nd::dispute-in-force d id)))))))

(report)

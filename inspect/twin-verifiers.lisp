;;;; inspect/twin-verifiers.lisp — every verifier, every call, again with parity copies (review 2026-12-23,
;;;; condition 92).  Loaded by inspect/harness.lisp when CLD_TEST_TWINS is set.
;;;;
;;;; DEP-02 "Keys are compared by x": a copy of an update with a header key's parity byte flipped is that update.
;;;; So a verifier handed copies in place of updates gives the verdict it gives of the updates; and so it does of a
;;;; proof whose maker flipped the keys of the updates it carries.  The recorded-verdicts driver showed that of one
;;;; verifier (a vault spend); this shows it of all of them, on every call any gate makes: each verifier below is
;;;; wrapped, and each outermost call is made again with
;;;;   :handed   every update in a list argument replaced by its copy,
;;;;   :carried  every update the proof carries (a hex or byte field that decodes to an authentic update),
;;;;   :both,
;;;; in each mode of copying: the operator's key (:op), the first cosigner's whose copy verifies (:cos), about half
;;;; by a seed (:mix1, :mix2), and every key that still verifies (:all).  A verdict that differs is a failed check
;;;; of the gate that made the call, and REPORT prints the table.  A new vector gets this for nothing; a new
;;;; verifier is one more name in *TWIN-VERIFIERS*.
(in-package #:cl-deposits.test)

(defvar *twin-verifiers*
  '(fr:verify-proof fr:verify-equivocation fr:verify-quorum-expired fr:verify-non-conforming-update
    fr:verify-non-conforming-cosignature fr:verify-dispute-dereliction fr:verify-unauthorized-vault-spend
    fr::verify-uncredited-migration fr::verify-uncredited-onchain fr:verify-uncredited-lightning
    fr:verify-unhonoured-obligation fr:verify-censorship fr:rotation-answer fr:equivocation-pair-p
    fr::acted-on-p fr::acquired-ledger-p fr::operator-chain fr::members-updates
    nd:verified-ledger)
  "Functions of updates whose answer must not turn on a parity byte.")
(defvar *twin-modes* '(:op :cos :mix1 :mix2 :all))
(defvar *twin-inside* nil)
(defvar *twin-calls* (make-hash-table :test #'eq))          ; fn -> outermost calls
(defvar *twin-diffs* (make-hash-table :test #'equal))       ; (fn what mode direction) -> (count . first gate)
(defvar *twin-lock* (sb-thread:make-mutex :name "twins"))

(defun %tw-flip (k) (let ((c (copy-seq k))) (setf (aref c 0) (logxor 1 (aref c 0))) c))
(defun %tw-ok (c) (let ((c (ignore-errors (up:decode-update (up:encode-update c))))) (and c (ignore-errors (up:authentic-p c)) c)))
(defun %tw-op (u) (let ((c (up:decode-update (up:encode-update u)))) (setf (up:update-operator-id c) (%tw-flip (up:update-operator-id c))) (%tw-ok c)))
(defun %tw-cos (u &optional every)
  "U with the first cosigner key flipped whose copy verifies (EVERY: each that does, one after another)."
  (let ((cur u) (hit nil))
    (loop for i from 0 below (length (up:update-cosignatures u))
          do (let ((c (up:decode-update (up:encode-update cur))))
               (let ((x (nth i (up:update-cosignatures c)))) (setf (up:cosig-pubkey x) (%tw-flip (up:cosig-pubkey x))))
               (let ((c (%tw-ok c)))
                 (when (and c (equalp (up:chain-hash c) (up:chain-hash u)))
                   (setf cur c hit t)
                   (unless every (return))))))
    (and hit cur)))
(defun twin-update (u mode)
  "U's copy under MODE, or U where it has none (never an update that does not verify)."
  (or (ignore-errors
       (when (ignore-errors (up:authentic-p u))
         (ecase mode
           (:op (%tw-op u))
           (:cos (%tw-cos u))
           ((:mix1 :mix2) (when (oddp (aref (u:sha256 (u:cat (u:ascii->bytes (string mode)) (up:chain-hash u))) 0)) (%tw-op u)))
           (:all (let ((c (or (%tw-op u) u))) (or (%tw-cos c t) c))))))
      u))

(defun %tw-update-list-p (x) (and (consp x) (up:signed-update-p (car x)) (every #'up:signed-update-p x)))
(defun %tw-hex-update (s mode)
  "S, the hex of an update, as the hex of its copy; else NIL."
  (and (stringp s) (> (length s) 200) (evenp (length s)) (every (lambda (ch) (digit-char-p ch 16)) s)
       (let ((u (ignore-errors (up:decode-update (u:hex->bytes s)))))
         (and u (ignore-errors (up:authentic-p u))
              (let ((c (twin-update u mode))) (and (not (eq c u)) (string-downcase (u:bytes->hex (up:encode-update c)))))))))
(defun %tw-carried (x mode)
  "The proof X (a plist tree) with every update it carries replaced by its copy."
  (cond ((stringp x) (let ((c (%tw-hex-update x mode)))
                       (if (and c (prog1 (or (null *tw-only*) (eql *tw-only* *tw-count*)) (incf *tw-count*))) c x)))
        ((up:signed-update-p x) (twin-update x mode))
        ((consp x) (cons (%tw-carried (car x) mode) (%tw-carried (cdr x) mode)))
        (t x)))
(defun %tw-proof-p (x) (and (consp x) (keywordp (car x)) (ignore-errors (getf x :evidence))))

(defvar *tw-only* nil "NIL, or the one carried update (counted from 0 in walk order) to copy.")
(defvar *tw-count* 0)
(defun %tw-args (args what mode &optional only)
  "ARGS with copies: WHAT :handed (every list of updates and every update among them; ONLY: the argument at that
   place alone), :carried (every update the proofs carry; ONLY: the one at that place in walk order alone), :both."
  (let ((*tw-count* 0) (*tw-only* (and (eq what :carried) only)))
    (loop for a in args for i from 0
          collect (cond ((and (member what '(:handed :both)) (or (null only) (eql only i)) (%tw-update-list-p a)) (mapcar (lambda (u) (twin-update u mode)) a))
                        ((and (member what '(:handed :both)) (or (null only) (eql only i)) (up:signed-update-p a)) (twin-update a mode))
                        ((and (member what '(:carried :both)) (%tw-proof-p a)) (%tw-carried a mode))
                        (t a)))))

(defun %tw-verdict (v)
  (cond ((null (first v)) :refuses)
        ;; a function that returns updates: which, by what they are (hashes), not by their header bytes
        ((up:signed-update-p (first v)) (list :update (up:content-hash (first v))))
        ((%tw-update-list-p (first v)) (list :updates (mapcar #'up:content-hash (first v))))
        (t :accepts)))

(defun %tw-note (name what mode base got gate why)
  (sb-thread:with-mutex (*twin-lock*)
    (let* ((k (list name what mode (list (if (consp base) (car base) base) '-> (if (consp got) (car got) got))))
           (e (or (gethash k *twin-diffs*)
                  (setf (gethash k *twin-diffs*) (cons 0 (format nil "~a~@[ [~a]~]" gate (and why (let ((w (princ-to-string why))) (subseq w 0 (min 120 (length w)))))))))))
      (incf (car e)))))

(defun %tw-again (name fn args base gate plain-why)
  (flet ((try (what mode only)
           (let ((targs (%tw-args args what mode only)))
             (unless (every #'equalp targs args)        ; nothing to copy: the same call
               (let* ((vals (handler-case (multiple-value-list (apply fn targs)) (error (e) (list :signalled e))))
                      (got (if (eq (first vals) :signalled) :signals (%tw-verdict vals))))
                 (unless (equalp got base)
                   (%tw-note name what mode base got gate (if (eq got :accepts) plain-why (second vals)))))
               t))))
    (dolist (what '(:handed :carried :both))
      (dolist (mode *twin-modes*) (try what mode nil)))
    ;; one at a time: a copy that turns a refusal on can hide, behind it, one that turns an excuse off
    ;; (reported under the same :handed / :carried: who hands what is the same)
    (dolist (mode '(:op :all))
      (loop for a in args for i from 0 when (or (%tw-update-list-p a) (up:signed-update-p a)) do (try :handed mode i))
      (loop for i from 0 below 12 while (try :carried mode i)))
    ;; and one signer at a time: in each handed list, every update of one party's as its copy, the rest as they are
    ;; (a member's entry held only as a copy, beside a chain that is whole)
    (loop for a in args for i from 0
          when (%tw-update-list-p a)
            do (let ((signers (remove-duplicates (mapcar (lambda (u) (up:x-only (up:update-operator-id u))) a) :test #'equalp)))
                 (dolist (x (subseq signers 0 (min 8 (length signers))))
                   (let* ((targs (loop for b in args for j from 0
                                       collect (if (= i j)
                                                   (mapcar (lambda (u) (if (equalp (up:x-only (up:update-operator-id u)) x) (twin-update u :op) u)) b)
                                                   b)))
                          (vals (handler-case (multiple-value-list (apply fn targs)) (error (e) (list :signalled e))))
                          (got (if (eq (first vals) :signalled) :signals (%tw-verdict vals))))
                     (unless (equalp got base)
                       (%tw-note name :handed :signer base got gate (if (eq got :accepts) plain-why (second vals))))))))))

(defun %tw-around (name fn args)
  (if *twin-inside*
      (apply fn args)
      (let ((plain (multiple-value-list (let ((*twin-inside* t)) (apply fn args)))))
        (sb-thread:with-mutex (*twin-lock*) (incf (gethash name *twin-calls* 0)))
        (ignore-errors (let ((*twin-inside* t)) (%tw-again name fn args (%tw-verdict plain) *gate* (second plain))))
        (values-list plain))))

(dolist (name *twin-verifiers*)
  (when (fboundp name)
    (let ((name name))
      (sb-int:encapsulate name 'twins (lambda (fn &rest args) (%tw-around name fn args))))))

(defun twin-report ()
  "The table, and a failed check per verifier whose verdict a copy changed.  Called by REPORT, once."
  (let ((*gate* "every verifier again with parity copies (CLD_TEST_TWINS)"))
    (format t "~&== ~a ==~%" *gate*)
    (dolist (name *twin-verifiers*)
      (let ((n (gethash name *twin-calls* 0)))
        (when (plusp n)
          (let ((diffs (loop for k being the hash-keys of *twin-diffs* using (hash-value e) when (eq (first k) name) collect (cons k e))))
            (format t "~&TWINS ~(~a~) calls ~a differing ~a~%" name n (length diffs))
            (dolist (d (sort diffs #'string< :key (lambda (d) (format nil "~s" (car d)))))
              (format t "~&TWINDIFF ~(~a ~a ~a ~{~a~^ ~}~) x~a first in: ~a~%" name (second (car d)) (third (car d)) (fourth (car d)) (cadr d) (cddr d)))
            ;; A proof whose MAKER copies what it carries and is refused for it has only refused its own proof (the
            ;; proof hash covers the carried bytes; a fault at sequence 0 must open the ledger as it stands): printed,
            ;; not failed.  Everything else fails: any difference on a handed set (a relay's doing, either way), and
            ;; any refusal a copy turns into an acceptance.
            (let ((bad (remove-if (lambda (d) (and (member (second (car d)) '(:carried :both))
                                                   (equal (fourth (car d)) '(:accepts -> :refuses))
                                                   (notany (lambda (o) (and (eq (second (car o)) :handed) (eq (third (car o)) (third (car d))))) diffs)))
                                  diffs)))
              (check (format nil "~(~a~): ~a calls, the same verdict with copies handed; no refusal turned by a copy carried~@[ (~a kinds of a maker refusing its own proof)~]"
                             name n (and (> (length diffs) (length bad)) (- (length diffs) (length bad))))
                     (null bad) (format nil "~a kinds of difference (TWINDIFF lines above)" (length bad))))))))
    (clrhash *twin-calls*) (clrhash *twin-diffs*)))

;;;; src/siblings.lisp — two updates signed on one parent of a member's fork (DEP-03 §"Siblings on a
;;;; fork", confirmed-vault-v10): which armers two conflicting arms exclude, which updates count, and
;;;; the pair that proves the author's Equivocation.
;;;;
;;;; Everything here is a function of a SET of updates: no order of arrival, no clock, no node.  The
;;;; node keeps what it finds (NOTE-SIBLINGS, node.lisp) and leaves the excluded armers out where it
;;;; builds and votes.  Judges of a spend that exists never ask this: they read its manifest.
;;;; Mirrors deposits-rust's deposits-core/src/siblings.rs; vector inspect/vectors/fork_siblings.json.

(in-package #:cl-deposits.node)

(defun one-statement-p (a b)
  "A and B are one statement of their signer: what the signature covers is the same.  Never their
   content or chain hashes, which cover each cosignature's member_ledger_hash (unsigned, so anyone can
   alter it in a copy) and, for the chain hash, the signature's own randomness."
  (equalp (up:operator-digest a) (up:operator-digest b)))

(defun branched-p (updates)
  "Two different statements in UPDATES (one author's) carry one previous_hash."
  (let ((by (make-hash-table :test #'equalp)))
    (dolist (u updates nil)
      (let ((v (gethash (up:update-prev-hash u) by)))
        (if v
            (unless (one-statement-p u v) (return t))
            (setf (gethash (up:update-prev-hash u) by) u))))))

(defun shared-parent-p (updates)
  "Two of UPDATES carry one previous_hash, as two statements or two copies of one."
  (let ((by (make-hash-table :test #'equalp)))
    (dolist (u updates nil)
      (when (gethash (up:update-prev-hash u) by) (return t))
      (setf (gethash (up:update-prev-hash u) by) t))))

(defstruct (ftree (:conc-name ftree-))
  "One fork: ROOT the DisputeEnter that forked from the ledger, UPDATES everything its author chained
   from it, ascending, NODES chain hash -> update."
  root (updates '()) (nodes (make-hash-table :test #'equalp)))

(defun fork-trees (updates)
  "The forks among UPDATES, one author's: an FTREE for each DisputeEnter that chains from no other
   update of the author's."
  (let ((hashes (make-hash-table :test #'equalp)) (sorted (sort (copy-list updates) #'< :key #'up:update-seq)) (trees '()))
    (dolist (u updates) (setf (gethash (up:chain-hash u) hashes) t))
    (dolist (r sorted (nreverse trees))
      (when (and (eq (%op-type r) :dispute-enter) (not (gethash (up:update-prev-hash r) hashes)))
        (let ((tr (make-ftree :root r)))
          (dolist (u (chain-from sorted r))
            (setf (gethash (up:chain-hash u) (ftree-nodes tr)) u)
            (push u (ftree-updates tr)))
          (setf (ftree-updates tr) (nreverse (ftree-updates tr)))
          (push tr trees))))))

(defun ftree-path (tree u)
  "TREE's updates from its root through U."
  (let ((out (list u)))
    (loop for p = (gethash (up:update-prev-hash (first out)) (ftree-nodes tree)) while p do (push p out))
    out))

(defun %arm-order< (a b)
  "By sequence, then operator digest: an order nobody but the signer can influence.  Never the content
   hash: anyone can grind a copy of a cosigned update to a lower one (ONE-STATEMENT-P).  The chain hash
   only orders copies of one statement."
  (or (< (up:update-seq a) (up:update-seq b))
      (and (= (up:update-seq a) (up:update-seq b))
           (let ((da (up:operator-digest a)) (db (up:operator-digest b)))
             (or (bytes< da db) (and (equalp da db) (bytes< (up:chain-hash a) (up:chain-hash b))))))))

(defun ftree-conflict (tree)
  "Two arms of TREE, neither on the other's chain, as (values arm arm), or NIL.  The arms lie on one
   chain exactly when each, in sequence order, is on the next one's, so the first pair that fails is
   reported, whatever the order the updates came in."
  (let ((arms '()))
    (dolist (u (sort (remove-if-not (lambda (u) (eq (%op-type u) :dispute-armed)) (copy-list (ftree-updates tree))) #'%arm-order<))
      (unless (and arms (find-if (lambda (a) (one-statement-p a u)) arms)) (push u arms)))
    (loop for (b a) on arms
          with found = nil
          while a
          do (unless (find-if (lambda (u) (one-statement-p u a)) (butlast (ftree-path tree b))) (setf found (list a b)))
          finally (return (values-list found)))))

(defun parting (tree a b)
  "Where the chains of A and B in TREE part: (values CHAIN LOW HIGH), CHAIN the updates from the root
   through the last they share, LOW and HIGH the first that differ, the lower operator digest first.
   NIL when one is on the other's chain, or they part at two copies of one statement."
  (let ((pa (ftree-path tree a)) (pb (ftree-path tree b)) (chain '()))
    (loop while (and pa pb (equalp (up:chain-hash (first pa)) (up:chain-hash (first pb))))
          do (push (pop pa) chain) (pop pb))
    (when (and pa pb chain (not (one-statement-p (first pa) (first pb))))
      (let ((x (first pa)) (y (first pb)))
        (when (bytes< (up:operator-digest y) (up:operator-digest x)) (rotatef x y))
        (values (nreverse chain) x y)))))

(defun ftree-siblings (tree)
  "The first two siblings of any kind in TREE, as PARTING gives them, or NIL."
  (let ((by (make-hash-table :test #'equalp)))
    ;; in %ARM-ORDER<, so that of the copies of one statement every reader shows the same
    (dolist (u (sort (copy-list (rest (ftree-updates tree))) #'%arm-order<))
      (pushnew u (gethash (up:update-prev-hash u) by) :test #'one-statement-p))
    (let ((pair (loop for u in (ftree-updates tree)
                      for children = (gethash (up:chain-hash u) by)
                      when (rest children)
                        return (reverse children))))
      (when pair (parting tree (first pair) (second pair))))))

(defun signed-updates (updates)
  "UPDATES whose signature verifies: one that does not is nobody's."
  (remove-if-not (lambda (u) (ignore-errors (up:verify-operator-signature u))) updates))

(defun author-siblings (updates min-lvs)
  "What UPDATES, one author's of one ledger, prove of it: ((:lvs N :chain (..) :low u :high u :arms (a b)) ...),
   one per fork entered at or above MIN-LVS that carries siblings.  :ARMS two conflicting arms, which exclude the
   author from the dispute's lottery; NIL when its siblings leave its arms on one chain.  :CHAIN,
   :LOW, :HIGH the evidence of its Equivocation; :PATHS the chains of the two arms.  Signatures are verified here."
  (when (branched-p updates)
    (loop for tree in (fork-trees (signed-updates updates))
          for lvs = (op:field (op:update-op (ftree-root tree)) :last-valid-sequence)
          when (and (integerp lvs) (>= lvs min-lvs))
            append (multiple-value-bind (a b) (ftree-conflict tree)
                     (multiple-value-bind (chain low high) (if a (parting tree a b) (ftree-siblings tree))
                       (when (or a chain)
                         (list (list :lvs lvs :chain chain :low low :high high :arms (and a (list a b))
                                     :paths (and a (append (ftree-path tree a) (ftree-path tree b)))))))))))

(defun counted-chain (updates root)
  "ROOT and the updates of UPDATES (its author's) that count after it: at each parent the sibling with
   the lowest operator digest, among those whose chain carries their author's
   DisputeAcquire if any does.  Copies of one statement are one sibling, and what follows any of them
   follows it; the copy returned is the one the next update follows."
  (let ((chain (chain-from updates root)) (by (make-hash-table :test #'equalp)) (acquired (make-hash-table :test #'eq)))
    (dolist (u (rest chain)) (push u (gethash (up:update-prev-hash u) by)))
    (if (loop for v being the hash-values of by never (rest v))
        chain
        (flet ((lowest (us) (reduce (lambda (a b) (if (%arm-order< b a) b a)) us)))
          (dolist (u (reverse chain))      ; descending: a chain only climbs
            (when (or (eq (%op-type u) :dispute-acquire)
                      (some (lambda (c) (gethash c acquired)) (gethash (up:chain-hash u) by)))
              (setf (gethash u acquired) t)))
          (let ((steps (loop for copies = (list root)
                               then (let* ((next (loop for u in copies append (gethash (up:chain-hash u) by)))
                                           (among (or (remove-if-not (lambda (c) (gethash c acquired)) next) next)))
                                      (and among (let ((one (lowest among))) (remove-if-not (lambda (u) (one-statement-p u one)) next))))
                             while copies collect copies))
                (out '()))
            (dolist (copies (reverse steps) out)
              (push (or (and out (find (up:update-prev-hash (first out)) copies :key #'up:chain-hash :test #'equalp)) (lowest copies)) out)))))))

(defun arm-position (tree arm)
  "How many arms ARM's own chain holds, up to and including it (the four-arm bound of a named arm)."
  (count :dispute-armed (ftree-path tree arm) :key #'%op-type))

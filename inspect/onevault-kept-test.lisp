;;;; inspect/onevault-kept-test.lisp — what a vault key holds beside its ledgers outlives the
;;;; process: the splice-in named for its first rotation, the splice-in named for a removal it may
;;;; record, the winner's staging it cosigned complete, and the record of an unsent move it stepped
;;;; back past (DEP-23 §4, §5, §6, §8.4, §8.5).
(in-package #:cl-deposits.test)
(defvar *height* 1000)

(defvar *kept-run* (random 1000000000 (make-random-state t)))

(defun kept-dir (priv) (scratch "cl-deposits-onevault-kept-~a/~a/" *kept-run* priv))

(defun kept-boot (priv bus hf)
  "A fresh node (process) for PRIV, reloading whatever its data dir holds."
  (let ((n (nd:make-node :priv (tk priv) :bus bus :height-fn hf :data-dir (kept-dir priv))))
    (nd:load-data-dir n)
    n))

(defun kept-new-process ()
  "What a restart leaves of the tables a process holds: nothing."
  (clrhash nd::*seat-splices*) (clrhash nd::*removal-splices*) (clrhash nd::*cosigned-staging*)
  (clrhash nd::*set-aside*))

(with-gate ("a restart keeps the splice-ins a vault key was named and the staging it cosigned complete")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*)) (p 88888888888888888801)
         (n (kept-boot p bus hf))
         (rec (nd:open-ledger n :reserves-id "genesis:kept-splices")) (id (nd:record-id-hex rec))
         (key (nd::seat-table-key n rec))
         (seat-txid (u:sha256 (hx "5ea7"))) (removal-txid (u:sha256 (hx "4e40")))
         (winner (nd:node-pubkey n)))
    ;; (the staging is noted where a cosignature is given; here it is put beside the other two)
    (setf (gethash key nd::*cosigned-staging*) (list winner 1234)
          (gethash key nd::*set-aside*) (list 7 (u:sha256 (hx "5e7a")) 940 t))
    (nd::set-seat-splice n rec seat-txid 1 :collateral-msats 2000000000)
    (nd::set-removal-splice n rec removal-txid 3)
    (nd:stop-node n)
    (kept-new-process)
    (let* ((n2 (kept-boot p bus hf)) (rec2 (nd:find-record n2 id)))
      (check "the ledger reloads" (and rec2 t))
      (check-equal "the splice-in named for the first rotation is held again: outpoint and collateral"
                   (let ((sp (gethash key nd::*seat-splices*))) (and sp (list (u:bytes->hex (first sp)) (second sp) (third sp))))
                   (list (u:bytes->hex seat-txid) 1 2000000000))
      (check-equal "the splice-in named for a removal is held again"
                   (let ((sp (gethash key nd::*removal-splices*))) (and sp (list (u:bytes->hex (first sp)) (second sp))))
                   (list (u:bytes->hex removal-txid) 3))
      (check "the staging we cosigned complete is held again, as ROUND-PROGRESS compares it"
             (equalp (gethash key nd::*cosigned-staging*) (list winner 1234)))
      (check "the record set aside is held again, and that we signed a removal that passes over it"
             (equalp (gethash key nd::*set-aside*) (list 7 (u:sha256 (hx "5e7a")) 940 t)))
      ;; what is dropped stays dropped
      (remhash key nd::*seat-splices*)
      (nd::set-removal-splice n2 rec2 removal-txid 4)
      (nd:stop-node n2)
      (kept-new-process)
      (let ((n3 (kept-boot p bus hf)))
        (check "a splice-in dropped before the restart is not read back" (null (gethash key nd::*seat-splices*)))
        (check-equal "and one named again is read back as it was last named"
                     (second (gethash key nd::*removal-splices*)) 4)
        (nd:stop-node n3)))))

(with-gate ("a restart mixes no other key's entries into ours")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*)) (p 88888888888888888802) (q 88888888888888888803)
         (a (kept-boot p bus hf)) (b (kept-boot q bus hf))
         (ra (nd:open-ledger a :reserves-id "genesis:kept-a")) (rb (nd:open-ledger b :reserves-id "genesis:kept-b")))
    (nd::set-removal-splice a ra (u:sha256 (hx "0a")) 0)
    (nd::set-removal-splice b rb (u:sha256 (hx "0b")) 0)
    (nd:stop-node a) (nd:stop-node b)
    (kept-new-process)
    (let ((a2 (kept-boot p bus hf)))
      (check-equal "only the restarted key's entry is read from its own file"
                   (loop for k being the hash-keys of nd::*removal-splices* collect k)
                   (list (nd::seat-table-key a2 (nd:find-record a2 (nd:record-id-hex ra)))))
      (nd:stop-node a2))))
(report)

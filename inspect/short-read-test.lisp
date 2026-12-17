;;;; inspect/short-read-test.lisp — a relay that does not finish answering is not an empty one.
;;;; Seen on regtest 2026-12-17: a wallet refused a ledger made a minute before ("no LedgerOpen
;;;; among the 0 authentic updates read") on a loaded host, because a fetch whose time runs out
;;;; returns what it has and did not say so.
(in-package #:cl-deposits.test)

(defclass cut-bus (bus:mock-bus)
  ((cuts :initarg :cuts :accessor cuts)          ; how many update reads to cut
   (keep :initarg :keep :reader keep)))          ; newest events such a read still returns
(defmethod bus:bus-fetch ((b cut-bus) filter)
  (let ((all (call-next-method)))
    (if (and (plusp (cuts b)) (member w:+kind-update+ (cl-nostr.filter::filter-kinds filter)))
        (progn (decf (cuts b)) (values (last all (keep b)) :cut))
        all)))

(defun short-read-world (cuts keep)
  (let* ((bus (make-instance 'cut-bus :cuts 0 :keep keep))
         (n (nd:make-node :priv (tk 515151515151) :bus bus :network "regtest"))
         (id (nd:record-id-hex (nd:open-ledger n :reserves-id "genesis:short")))
         (first-wallet (nd:make-wallet :priv (tk 616161616161) :bus bus)))
    (nd:wallet-open-deposit first-wallet id)
    (setf (cuts bus) cuts)
    (values bus id (nd:make-wallet :priv (tk 717171717171) :bus bus))))

(with-gate ("a read the relay did not finish is not an empty ledger")
  (multiple-value-bind (bus id wal) (short-read-world 1 0)
    (check "nothing read, then all of it: the ledger verifies" (nd::wallet-ledger wal id))
    (check-equal "the cut read happened" 0 (cuts bus)))
  (multiple-value-bind (bus id wal) (short-read-world 1 1)
    (declare (ignore bus))
    (check "the newest update only, then the rest: the ledger verifies" (nd::wallet-ledger wal id)))
  (multiple-value-bind (bus id wal) (short-read-world 99 1)
    (multiple-value-bind (ledger chain responders why) (nd::wallet-ledger wal id)
      (declare (ignore chain responders))
      (check "a relay that never finishes: not verified" (null ledger))
      (check "and the reason says so" (search "did not finish" (or why ""))))
    (setf (cuts bus) 0)
    (check "once it does finish, the wallet recovers" (nd::wallet-ledger wal id :refresh t))))

(with-gate ("what a cut read missed is asked for again, however old")
  (multiple-value-bind (bus id wal) (short-read-world 99 1)
    ;; the ledger's events an hour apart: newest first in the bus's list
    (loop for e in (remove w:+kind-update+ (bus:mock-bus-events bus) :key #'cl-nostr.event:event-kind :test-not #'eql)
          for age from 0 by 3600 do (setf (cl-nostr.event:event-created-at e) (- (cl-nostr.event:event-created-at e) age)))
    (check "cut: not verified" (null (nd::wallet-ledger wal id)))
    (setf (cuts bus) 0)
    (check "then the whole of it" (nd::wallet-ledger wal id :refresh t))))

(with-gate ("an event dated in the future does not stop a wallet reading")
  (multiple-value-bind (bus id wal) (short-read-world 0 0)
    (let ((kp (w:nostr-keypair (tk 818181818181))))
      (bus:bus-publish bus (cl-nostr.event:sign-event
                            (cl-nostr.event:make-event :kind w:+kind-update+ :content "00" :created-at 4102444800
                                                       :tags (list (list "d" (subseq id 0 16))))
                            kp)))
    (let ((before (length (nth-value 1 (nd::wallet-ledger wal id)))))
      (check "the ledger verifies beside it" (plusp before))
      (nd:wallet-open-deposit (nd:make-wallet :priv (tk 919191919191) :bus bus) id)
      (check "an update made afterwards is read" (> (length (nth-value 1 (nd::wallet-ledger wal id :refresh t))) before)))))
(report)

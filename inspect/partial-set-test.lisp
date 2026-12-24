;;; A part of a ledger is not restored as a whole one is (review 2026-12-23, from recorded regtest ledger 2fea4c6b).
;;;
;;; ONE-PER-UPDATE gives every header key its party's one form, and a key no record names the even one: right for a
;;; set that holds its LedgerOpen, where such a key is nobody the ledger knows.  A window by number, a page, one
;;; update at a door hold no LedgerOpen: there the opener itself is "unnamed", and evened, a 03 opener's updates
;;; came back under 02, on no custodian's chain.  Another line's judge, reading windows by number, gave no verdict
;;; on 18 recorded spends that way.  The rule: in a set without its LedgerOpen a key no form is known for stays as
;;; it is written; a reading that holds the LedgerOpen restores it.
(in-package #:cl-deposits.test)

;; keys as their points are, an odd y kept (as CLD_TEST_ODD_Y=1 does for a whole run): the gate needs a 03 key
(defvar *ps-odd-before* w::*odd-y-keys*)
(setf w::*odd-y-keys* t)

(defun ps-odd-node (bus hf from)
  "A node whose key is written 03, the first from FROM on."
  (loop for k from from
        for n = (nd:make-node :priv (tk k) :bus bus :height-fn hf)
        when (= 3 (aref (nd:node-pubkey n) 0)) return n
        do (nd:stop-node n)
        when (> k (+ from 200)) do (error "no key written 03 in 200 tries")))

(defun ps-heads (updates) (mapcar (lambda (u) (aref (up:update-operator-id u) 0)) updates))

(with-gate ("a part of a ledger whose opener signs as 03 is read as it is written")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (a (ps-odd-node bus hf 51515151515151515100))
         (ms (loop for i from 1 to 3 collect (nd:make-node :priv (tk (+ 61616161616161616100 (* i 77))) :bus bus :height-fn hf)))
         (rec (nd:open-ledger a :reserves-id "genesis:partial" :reserves 15600000 :collateral 15600000))
         (id (nd:record-id-hex rec)))
    (dolist (m ms) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (nd:add-member a rec (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (nd:begin-quorum a rec :funding-txid (u:sha256 (hx "e1")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 15600000)
    (let* ((w (nd:make-wallet :priv (tk 66666666666666666996) :bus bus)) (d (nd:wallet-open-deposit w id)))
      (dotimes (i 3) (nd:credit-onchain a rec d (+ 1000 i) :txid (u:sha256 (u:cat (hx "e2") (list i))))))
    (let* ((all (reverse (nd:record-history rec))) (n (length all))
           (enc (lambda (us) (mapcar #'up:encode-update us)))
           (windows (loop for from from 0 below n by 3 collect (subseq all from (min n (+ from 3)))))
           (flip (lambda (u) (let ((c (up:decode-update (up:encode-update u))))
                               (setf (aref (up:update-operator-id c) 0) (logxor 1 (aref (up:update-operator-id c) 0)))
                               c))))
      (check-equal "the opener signs as 03, every update of its ledger" (remove-duplicates (ps-heads all)) '(3))
      (check "there are windows past the first" (> (length windows) 2) n)
      (check "the whole reading is as written" (equalp (funcall enc (nd::one-per-update all)) (funcall enc all)))
      ;; each window on its own, as a reader of windows restores them
      (loop for win in (rest windows) for i from 1
            do (check (format nil "window ~a, without the LedgerOpen, is as written" i)
                      (equalp (funcall enc (nd::one-per-update win)) (funcall enc win))
                      (format nil "headers ~a" (ps-heads (nd::one-per-update win)))))
      (let ((together (loop for win in (reverse windows) append (nd::one-per-update win))))
        (check-equal "the windows put together are the ledger's chain, all of it"
                     (length (nth-value 1 (nd:verified-ledger together id))) n)
        (check "and restored whole they are the whole reading" (equalp (funcall enc (sort (nd::one-per-update together) #'< :key #'up:update-seq)) (funcall enc all))))
      ;; a reader that holds no replica asks a relay for sequences by number
      (let ((j (nd:make-node :priv (tk 71717171717171717101) :bus bus :height-fn hf)))
        ;; as the relay holds them: 03, or on a relay of copies (CLD_TEST_TWIN_BUS) whatever it holds of each
        (let ((held (ps-heads (sort (loop for e in (bus:mock-bus-events bus)
                                          for u = (and (= (cl-nostr.event:event-kind e) w:+kind-update+) (ignore-errors (w:event->update e)))
                                          when (and u (equalp (up:update-ledger-id u) (u:hex->bytes id)) (<= 1 (up:update-seq u) 3)) collect u)
                                    #'< :key #'up:update-seq))))
          (unless *twin-bus-mode* (check-equal "the relay holds sequences 1 to 3 as written" held '(3 3 3)))
          (check-equal "a node with no replica reads sequences 1 to 3 off the relay as the relay holds them"
                       (ps-heads (nd::ledger-updates-from-relays j id :from 1 :to 3)) held))
        (check-equal "and the whole ledger as its LedgerOpen names its opener" (remove-duplicates (ps-heads (nd::ledger-updates-from-relays j id))) '(3))
        (nd:stop-node j))
      ;; a parity copy in a part of the ledger: with the replica's seats to name the signer it is the update it copies
      (let* ((m (first ms)) (win (second windows)) (copies (mapcar flip win)))
        (check "a member's replica seats the opener" (member (nd:node-pubkey a) (nd::held-seats m id) :test #'equalp))
        (check "a window of copies, read by one who holds the ledger, is the window"
               (equalp (funcall enc (nd::one-per-update copies :seed (nd::held-seats m id))) (funcall enc win)))
        (check "a whole reading of copies is the whole reading"
               (equalp (funcall enc (nd::one-per-update (mapcar flip all))) (funcall enc all)))
        (check "a window of copies read with no name in hand stays as it came, until the LedgerOpen is read with it"
               (and (equalp (funcall enc (nd::one-per-update copies)) (funcall enc copies))
                    (equalp (funcall enc (nd::one-per-update (append (first windows) (nd::one-per-update copies))))
                            (funcall enc (append (first windows) win))))))
      ;; one update at a door: a signer the replica does not seat keeps the form it is written in
      (let* ((m (first ms)) (x (ps-odd-node bus hf 81818181818181818100))
             (u (let ((u (up:make-signed-update :operator-id (nd:node-pubkey x) :ledger-id (u:hex->bytes id) :seq 2 :prev-hash (u:sha256 (hx "e9"))
                                                :message (op:encode-operation '(:type :ledger-close)) :block-height *height* :block-hash (u:sha256 (hx "ea")))))
                  (up:sign-operator u (nd::node-priv x)) u)))
        (check "the outsider signs as 03, and the member's record does not seat it"
               (and (= 3 (aref (nd:node-pubkey x) 0)) (not (member (nd:node-pubkey x) (nd::held-seats m id) :test #'nd::same-party-p))))
        (check-equal "its update, come to the member's door, is as written" (ps-heads (list (nd::restored-in m id u))) '(3))
        (check-equal "and the operator's copy at that door is the operator's update"
                     (ps-heads (list (nd::restored-in m id (funcall flip (second all))))) '(3))
        (nd:stop-node x)))))
(setf w::*odd-y-keys* *ps-odd-before*)

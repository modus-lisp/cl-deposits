;;;; inspect/recorded-watch.lisp: the vault watch over a recorded confiscation: regtest's bb272714, for which
;;;; cl node cld364 accused an honest member on 2026-11-25 (docs/ADVERSARIAL.md, "A false conviction on
;;;; regtest").  Three questions: does a node that holds the ledger challenge the spend when it confirms; does
;;;; one that owes a challenge accuse when it lapses; does one that holds nothing believe the accusation.
;;;; Run after harness.lisp and recorded-spends.lisp with its RELAY, TXS and ONLY=none, and
;;;; ACCUSATION, the proof cld364 published (a Kind 9101 event).  Not a gate: it needs the recording.
(in-package #:cl-deposits.test)

(let* ((relay (uiop:ensure-directory-pathname (uiop:getenv "RELAY"))) (tip (loop for h being the hash-keys of *block-at* maximize h))
       (line (find-if (lambda (l) (uiop:string-prefix-p "b19e890e" l)) (uiop:read-file-lines (merge-pathnames "needs.txt" relay))))
       (events (loop for id in (uiop:split-string line :separator " ") append (recorded-events (merge-pathnames (format nil "~a.jsonl" id) relay))))
       (proof (fr:json->proof (gethash "proof" (w:parse-json (cl-nostr.event:event-content (first (recorded-events (uiop:getenv "ACCUSATION"))))))))
       (ev (getf proof :evidence)) (id (getf ev :spent-ledger-id))
       (tx (btx:parse-tx (cl-consensus.wire:make-reader (u:hex->bytes (getf ev :spend-tx-hex)))))
       (height (cdr (gethash (btx:tx-txid tx) *txs*)))
       (spend (list :tx (getf ev :spend-tx-hex) :height height :block-hash (gethash height *block-at*)
                    :prevouts (coerce (fr::parse-prevouts (getf ev :prevouts)) 'list)))
       (accused '()) (said '()))
  (sb-int:encapsulate 'nd::broadcast-fraud 'recorded (lambda (f node p &rest r) (declare (ignore f node r)) (push (subseq (getf p :accused) 0 10) accused) t))
  (sb-int:encapsulate 'nd::ledgers-operated-by 'recorded (lambda (f node key &rest r) (declare (ignore f node r))
                                                           (values (and (string= (u:bytes->hex key) (getf proof :accused)) (list (getf proof :ledger-id))) t)))
  (sb-int:encapsulate 'nd::log! 'recorded (lambda (f node fmt &rest args) (declare (ignore f node)) (push (apply #'format nil fmt args) said) nil))
  (setf nd::*require-chain-view* t)
  (flet ((holding ()
           (let* ((node (recorded-node tip events)) (chain (nd::relay-chain node id)))
             (setf (gethash id (nd::node-ledgers node)) (nd::index-record (nd::make-record :id-hex id :ledger (lg:replay chain) :history (reverse chain))))
             (values node (nd::find-record node id))))
         (spoke () (prog1 (remove-if-not (lambda (l) (or (search "CHALLENGED" l) (search "answered" l) (search "signed it" l))) (reverse said)) (setf said '()))))
    (format t "WATCH the spend ~a at ~a of ~a~%" (subseq (u:bytes->hex (reverse (btx:tx-txid tx))) 0 8) height (subseq id 0 8))
    (multiple-value-bind (node rec) (holding)
      (format t "WATCH 1 it confirms, the ledger held: ~:[not challenged~;CHALLENGED~]~%~{WATCH     ~a~%~}" (nd::note-vault-spend node rec spend 12) (spoke)))
    ;; a challenge already owed and lapsed, as cld364 opened it
    (multiple-value-bind (node rec) (holding)
      (declare (ignorable rec))
      (setf (gethash (nd::vault-spend-key id (btx:tx-txid tx)) (nd::node-reported-vault-spend node))
            (list :id id :qb 12 :tx (getf ev :spend-tx-hex) :height height :block-hash (u:bytes->hex (gethash height *block-at*)) :prevouts (getf ev :prevouts)
                  :form :challenge :tier (nth-value 2 (multiple-value-bind (res rungs vout) (fr:spent-vault (nd::relay-chain node id) 12)
                                                        (fr:vault-spend-signers tx (fr::parse-prevouts (getf ev :prevouts)) res rungs vout)))
                  :signers (list (subseq (getf proof :accused) 2)) :published '() :challenge (getf ev :challenge-update)))
      (handler-case (nd::publish-owed-vault-spends node) (error (e) (format t "WATCH error ~a~%" e)))
      (format t "WATCH 2 a challenge of it lapsed: ~:[nobody accused~;ACCUSED ~:*~{~a~^ ~}~]~%~{WATCH     ~a~%~}" accused (spoke)))
    (multiple-value-bind (ok why unknown) (nd::verify-received-proof (recorded-node tip events) proof)
      (format t "WATCH 3 the accusation, no ledger held: ~:[refused~;BELIEVED~] ~@[(~a)~] ~@[~a~]~%" ok why unknown))))

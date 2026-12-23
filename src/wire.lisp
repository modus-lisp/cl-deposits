;;;; src/wire.lisp — DEP-04 events: how ledger data rides on Nostr.
;;;;
;;;; Kind 9100  ledger update    content = base64(SignedLedgerUpdate TLV)
;;;;                             tags d=<ledger_id hex[0..16]> n=<seq> t=<disc> i=<deposit id>...
;;;; Kind 20101 request          content = JSON params; tags l=<ledger_id hex> action=<name>
;;;; Kind 20102 response         content = JSON {success,result,error}; tags e=<request id> l=<ledger_id>
;;;; Kind 39100 advertisement    content = JSON; tags d=<ledger_id hex> n=<network> o=<operator pubkey>
;;;;
;;;; Only construction and parsing live here; nothing touches a socket.

(defpackage #:cl-deposits.wire
  (:use #:cl #:cl-deposits.util)
  (:local-nicknames (#:up #:cl-deposits.update) (#:op #:cl-deposits.operation)
                    (#:ev #:cl-nostr.event) (#:k #:cl-nostr.keys) (#:js #:json-simple))
  (:export #:+kind-update+ #:+kind-request+ #:+kind-response+ #:+kind-advertisement+
           #:+kind-fraud-proof+ #:+kind-lottery-reveal+ #:+kind-rotation-tx+ #:rotation-tx-event #:fraud-event #:reveal-event #:reveal-message
           #:+kind-spend-challenge+ #:+kind-challenge-answer+ #:spend-challenge-event #:challenge-answer-event #:manifest-json #:manifest-arms-of
           #:event-member #:event-d-tag
           #:nostr-keypair #:even-y-privkey #:read-key-file #:write-new-key-file #:update-event #:resent-under #:event->update #:ledger-tag #:+resent+ #:resent-label #:labels-with-resent
           #:request-event #:response-event #:advertisement-event
           #:event-action #:event-ledger-id #:event-request-id #:parse-json #:json
           #:jget #:json-object #:affected-deposit-ids #:hex-of #:even-y-privkey))
(in-package #:cl-deposits.wire)

(defconstant +kind-update+ 9100)
(defconstant +kind-request+ 20101)
(defconstant +kind-response+ 20102)
(defconstant +kind-advertisement+ 39100)
(defconstant +kind-fraud-proof+ 9101)
(defconstant +kind-lottery-reveal+ 9106)
(defconstant +kind-rotation-tx+ 9107 "DEP-03 Rotation ordering: a signed rung of the rotation a QuorumBegin names.")
(defconstant +kind-spend-challenge+ 9111 "DEP-06 §Spend challenge: a QuorumChallenge update, tagged with the spent ledger.")
(defconstant +kind-challenge-answer+ 9112 "DEP-06 §Spend challenge: the updates that answer a challenge.")

;;; ---------------------------------------------------------------------------
;;; Keys.  A node's protocol key is also its Nostr key.  Nostr sees only the
;;; x coordinate, and the reference rebuilds a compressed key from it with an
;;; 02 prefix — so protocol keys must have even Y to be one identity on both
;;; layers.  EVEN-Y-PRIVKEY negates a private key whose public Y is odd.

;;;
;;; Private keys are FIXED 32-byte buffers (secp256k1-fast refuses integers and
;;; heap vectors); EVEN-Y-PRIVKEY returns a fresh POOLED buffer the caller owns.

(defun even-y-privkey (priv)
  (secp256k1-fast:secp-init)
  (let ((pt (secp256k1-fast:secp-pubkey priv)) (out (gossamer:acquire :octets 32)))
    (secp256k1-fast:seckey-negate-into priv out :negate (oddp (secp256k1-fast:secp-y pt)))
    out))

(defun read-key-file (path)
  "The private key stored as hex in PATH, as a pooled fixed buffer (the caller FREEs
it or hands it to an owner).  The decoded heap copy is wiped at once."
  (let ((b (hex->bytes (string-trim '(#\Newline #\Space #\Return) (uiop:read-file-string path)))))
    (unless (= (length b) 32) (fill b 0) (error "~a: expected a 32-byte hex key" path))
    (prog1 (gossamer:pooled-copy b) (fill b 0))))

(defun write-new-key-file (path)
  "Create PATH holding a fresh random private key as hex (an explicit export: the hex
string is the key file's content)."
  (gossamer:with-fixed-scratch ((k :octets 32))
    (loop (natrium:random-bytes-into k) (when (secp256k1-fast:seckey-valid-p k) (return)))
    (with-open-file (s path :direction :output :if-exists :error)
      (format s "~a~%" (bytes->hex k)))))

(defun nostr-keypair (priv) (k:keypair-from-secret priv))

(defun hex-of (bytes) (bytes->hex bytes))

;;; ---------------------------------------------------------------------------
;;; JSON helpers (json-simple, jzon-compatible: objects are hash tables with string keys).

(defun json-object (&rest kvs)
  "(json-object \"a\" 1 \"b\" \"x\") -> hash table.  NIL values are omitted."
  (let ((ht (make-hash-table :test #'equal)))
    (loop for (key value) on kvs by #'cddr
          when value do (setf (gethash key ht) value))
    ht))

(defun json (object) (js:stringify object))
(defun parse-json (string) (js:parse string))
(defun jget (object &rest keys)
  "The value at KEYS, NIL when absent.  JSON null (CL:NULL from the parser) also reads
   as NIL: the reference sends optional fields as null (splice_in_outpoint), and a
   handler that tested only for absence took the symbol for a value."
  (let ((o object))
    (dolist (key keys (if (eq o 'null) nil o))
      (setf o (and (hash-table-p o) (gethash key o))))))

;;; ---------------------------------------------------------------------------
;;; Kind 9100

(defun ledger-tag (ledger-id) (subseq (bytes->hex ledger-id) 0 16))

(defun affected-deposit-ids (o)
  (if (eq (op:operation-type o) :batch)
      (remove-duplicates (mapcan #'affected-deposit-ids (op:field o :ops)) :test #'equalp :from-end t)
      (remove nil (list (op:field o :deposit-id) (op:field o :source-deposit-id) (op:field o :destination-deposit-id)))))

(defparameter +resent+ "r"
  "DEP-03 \"When builder and voter hold different arms\": the t tag of an update published under a key that is
   not its signer's (another member's arm, re-sent so that a judge finds it) is its operation's number after
   this, r57 for a re-sent DisputeArmed.  A read by author is then of that author's own acts, and the re-sent
   are read on their own.  An older build asks for the numbers alone, and sees no re-sent update there.")

(defun resent-label (discriminant) (format nil "~a~d" +resent+ discriminant))

(defun labels-with-resent (discriminants)
  "The t values of DISCRIMINANTS (integers or their strings), published by their signers and re-sent."
  (let ((own (mapcar (lambda (d) (if (stringp d) d (princ-to-string d))) discriminants)))
    (append own (mapcar (lambda (d) (concatenate 'string +resent+ d)) own))))

(defun resent-under (author signer)
  "Whether an update SIGNER signed (its operator key) is re-sent when it goes out under AUTHOR (an x-only key, 32
   bytes): unless they are one key.  By the x-only key: a copy whose operator key has the other parity (02 or 03)
   is still the signer's own, and it verifies.  Vector resent_update_tags.json (paths)."
  (not (equalp (if (= (length signer) 33) (subseq signer 1) signer) author)))

(defun update-event (keypair update &key created-at (resent (resent-under (hex->bytes (cl-nostr.keys:public-hex keypair))
                                                                          (up:update-operator-id update))))
  "The Kind 9100 event of UPDATE signed by KEYPAIR; RESENT: it is another's update, re-sent under ours, labelled
   apart (DEP-03).  By who signed it, on every path (RESENT-UNDER): the relay repair and a member's filling in
   send others' updates too."
  (let* ((o (op:decode-operation (up:update-message update)))
         (d (op:discriminant (op:operation-type o)))
         (tags (append (list (list "d" (ledger-tag (up:update-ledger-id update)))
                             (list "n" (princ-to-string (up:update-seq update)))
                             (list "t" (if resent (resent-label d) (princ-to-string d))))
                       (mapcar (lambda (id) (list "i" (bytes->hex id))) (affected-deposit-ids o))
                       ;; (a Batch: one tag per credit it carries)
                       (loop for leaf in (op:leaves o)
                             when (eq (op:operation-type leaf) :invoice-credit)
                               collect (list "payment_hash" (bytes->hex (op:field leaf :payment-hash)))))))
    (ev:build-event keypair +kind-update+ (base64-encode (up:encode-update update))
                    :tags tags :created-at (or created-at (ev::now)))))

(defun event->update (event)
  "Decode a Kind 9100 event's content; the caller verifies signatures."
  (up:decode-update (base64-decode (ev:event-content event))))

;;; ---------------------------------------------------------------------------
;;; Kinds 20101 / 20102

(defun request-event (keypair ledger-id-hex action params &key (extra-tags '()))
  ;; A random "r" tag keeps two identical requests in one second from sharing an
  ;; event id (relays and nodes dedupe by id).
  (ev:build-event keypair +kind-request+ (json params)
                  :tags (append (list (list "l" ledger-id-hex) (list "action" action)
                                      (list "r" (bytes->hex (subseq (%random16) 0 8))))
                                extra-tags)))

(defun %random16 ()
  (with-open-file (in "/dev/urandom" :element-type '(unsigned-byte 8))
    (let ((a (make-array 16 :element-type '(unsigned-byte 8)))) (read-sequence a in) a)))

(defun response-event (keypair request-id ledger-id-hex success &key result error)
  (let ((body (json-object "result" result "error" error)))
    (setf (gethash "success" body) (and success t))   ; T -> true, NIL -> false
    (ev:build-event keypair +kind-response+ (json body)
                    :tags (list (list "e" request-id) (list "l" ledger-id-hex)))))

(defun event-action (event) (ev:first-tag-value event "action"))
(defun event-ledger-id (event) (ev:first-tag-value event "l"))
(defun event-request-id (event) (ev:first-tag-value event "e"))

;;; ---------------------------------------------------------------------------
;;; Kind 39100

(defun advertisement-event (keypair ad &key (network "signet"))
  "AD is a hash table (json-object) with at least ledger_id and operator_pubkey."
  (ev:build-event keypair +kind-advertisement+ (json ad)
                  :tags (list (list "d" (gethash "ledger_id" ad)) (list "n" network)
                              (list "o" (gethash "operator_pubkey" ad)))))

;;; ---------------------------------------------------------------------------
;;; Kind 9101 (fraud broadcast, JSON) and Kind 9106 (custody lottery reveal)

(defun fraud-event (keypair ledger-id-hex accused-hex broadcast-json)
  (ev:build-event keypair +kind-fraud-proof+ (json broadcast-json)
                  :tags (list (list "d" (subseq ledger-id-hex 0 16)) (list "p" (subseq accused-hex 2)))))

(defun reveal-message (ledger-id-hex preimage)
  "sha256(\"CustodyLotteryReveal:\" || ledger_id_hex || 0x00 || preimage)"
  (sha256 (cat (ascii->bytes "CustodyLotteryReveal:") (ascii->bytes ledger-id-hex) (octets 0) preimage)))

(defun reveal-event (keypair member-pubkey-hex ledger-id-hex preimage signature64)
  (ev:build-event keypair +kind-lottery-reveal+
                  (json (json-object "member_pubkey" member-pubkey-hex "ledger_id" ledger-id-hex
                                     "preimage_hex" (bytes->hex preimage) "signature" (bytes->hex signature64)))
                  :tags (list (list "l" ledger-id-hex) (list "member" member-pubkey-hex))))

(defun rotation-tx-event (keypair ledger-id-hex sequence tx-hex &optional (rung 0))
  (ev:build-event keypair +kind-rotation-tx+
                  (json (json-object "ledger_id" ledger-id-hex "sequence" sequence "rung" rung "tx" tx-hex))
                  :tags (list (list "l" ledger-id-hex) (list "d" (subseq ledger-id-hex 0 16)))))

(defun spend-challenge-event (keypair spent-ledger-id-hex txid-hex anchor-hex update-b64)
  "Kind 9111: the challenger's signed QuorumChallenge update (base64 TLV), tagged l = the spent ledger."
  (ev:build-event keypair +kind-spend-challenge+
                  (json (json-object "challenged_ledger_id" spent-ledger-id-hex "txid" txid-hex "anchor" anchor-hex
                                     "update" update-b64))
                  :tags (list (list "l" spent-ledger-id-hex) (list "d" (subseq spent-ledger-id-hex 0 16)))))

(defun manifest-json (arms)
  "An arm manifest, ((armer-pubkey33 seq &optional operator-digest) ...), as its JSON `arms`."
  (coerce (loop for (k q h) in arms
                collect (apply #'json-object "armer" (bytes->hex k) "seq" q (and h (list "digest" (bytes->hex h)))))
          'vector))

(defun manifest-arms-of (v)
  "The arm manifest a JSON `arms` holds; NIL when it is empty or any entry is malformed.  Manifests
   from before the digest have none."
  (ignore-errors
   (loop for a in (coerce v 'list)
         for k = (hex->bytes (jget a "armer")) for q = (jget a "seq") for d = (jget a "digest")
         for h = (and d (hex->bytes d))
         unless (and (= (length k) 33) (integerp q) (>= q 0) (or (null h) (= (length h) 32))) do (return nil)
         collect (if h (list k q h) (list k q)))))

(defun challenge-answer-event (keypair spent-ledger-id-hex txid-hex anchor-hex updates-b64 &key arms (round 1))
  "Kind 9112: the signed updates (base64 TLV) answering a challenge of the spent ledger's vault.
   ARMS, a list of (armer-pubkey33 seq &optional operator-digest): DEP-03 §Arm manifests, the arm set
   the spend TXID-HEX (a confiscation, ROUND 1, or the re-arm spend into round ROUND) was built from.
   Tagged `x` = TXID-HEX, so that a judge of one spend can ask for its answers alone."
  (ev:build-event keypair +kind-challenge-answer+
                  (json (apply #'json-object "challenged_ledger_id" spent-ledger-id-hex "txid" txid-hex "anchor" anchor-hex
                               "updates" (coerce updates-b64 'vector)
                               (and arms (list "round" round
                                               "arms" (manifest-json arms)))))
                  :tags (list (list "l" spent-ledger-id-hex) (list "d" (subseq spent-ledger-id-hex 0 16)) (list "x" txid-hex))))

(defun event-member (event) (ev:first-tag-value event "member"))
(defun event-d-tag (event) (ev:first-tag-value event "d"))

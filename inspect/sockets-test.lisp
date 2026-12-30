;;;; inspect/sockets-test.lisp — the daemon's three socket paths, over real loopback TCP.
;;;;
;;;; 1. bitcoind JSON-RPC (RPC-CALL-TEXT / RPC-EXCHANGE): against a fake bitcoind that is
;;;;    NOT ours -- Python's http.server, HTTP/1.1 keep-alive -- so the pooled connection
;;;;    is reused for real, and a server that closes after one answer forces the retry.
;;;; 2. the control socket (START-CONTROL-SERVER): one s-expression a line, a character
;;;;    stream each way.
;;;; 3. cl-payments' control socket (CLP-CALL): against a stand-in speaking its protocol.
;;;; 4. one pump: cl-consensus's net layer and our lanes and timers, in one process.
;;;;
;;;; 127.0.0.1 and ephemeral ports only.  The fake bitcoind exits by itself.

(in-package #:cl-deposits.test)

(defun %byte-line (s)
  "One line of a byte stream, without its CRLF."
  (let ((out (make-string-output-stream)))
    (loop for b = (read-byte s nil) until (or (null b) (= b 10))
          unless (= b 13) do (write-char (code-char b) out))
    (get-output-stream-string out)))

(defun %free-port ()
  (let ((l (cl-transport.sockets:tcp-listen :port 0))) (prog1 (cl-transport.sockets:tcp-listener-port l) (cl-transport.sockets:tcp-listener-close l))))

(defparameter +fake-bitcoind+ "
import http.server, json, sys, base64, signal
signal.alarm(60)   # exits by itself whatever happens to the test
port = int(sys.argv[1]); served = 0
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def log_message(self, *a): pass
    def do_POST(self):
        global served
        n = int(self.headers['Content-Length']); req = json.loads(self.rfile.read(n))
        auth = self.headers.get('Authorization', '')
        ok_auth = auth == 'Basic ' + base64.b64encode(b'u:p').decode()
        served += 1
        if not ok_auth: res = {'result': None, 'error': {'code': -1, 'message': 'auth'}, 'id': req['id']}
        elif req['method'] == 'getblockcount': res = {'result': 812345, 'error': None, 'id': req['id']}
        elif req['method'] == 'echo': res = {'result': req['params'], 'error': None, 'id': req['id']}
        elif req['method'] == 'conn': res = {'result': '%s:%d' % self.client_address, 'error': None, 'id': req['id']}
        else: res = {'result': None, 'error': {'code': -32601, 'message': 'no'}, 'id': req['id']}
        body = json.dumps(res, separators=(',', ':')).encode()   # bitcoind's compact form
        if served >= 6: self.close_connection = True
        self.send_response(200); self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)
s = http.server.HTTPServer(('127.0.0.1', port), H)
s.timeout = 20
print('ready', flush=True)
while served < 7: s.handle_request()
s.server_close()
")

(defvar *held-conn* nil "The server side of the composition test's connection (owner-side).")

(defun %net-composition ()
  "A lane waiting in OWN:WAIT-UNTIL gets network input delivered; a net wait (CONN-READ) runs our
   timers.  Loopback, an ephemeral port, everything closed at the end."
  (cl-consensus.netloop:start-net)
  (multiple-value-bind (port lid)
      (cl-consensus.netloop:net-listen
       "127.0.0.1" 0
       (lambda (c)
         (setf *held-conn* c)
         (setf (cl-consensus.netloop:netconn-on-data c)
               (lambda (c)
                 (when (>= (cl-consensus.netloop:conn-available c) 4)
                   (let ((req (cl-consensus.netloop:conn-read c 4)))
                     (if (= (aref req 0) 1)
                         (cl-consensus.netloop:conn-write c req)            ; echo now
                         ;; answer later, from one of OUR timers
                         (own:after-seconds 0.3 (lambda () (cl-consensus.netloop:conn-write *held-conn* req))
                                            :name "late answer"))))))))
    (let ((c (cl-consensus.netloop:net-connect "127.0.0.1" port)) (lane-got nil))
      (unwind-protect
           (progn
             (let ((lane (own:make-lane :name "net waiter")))
               (own:lane-push lane (lambda ()
                                     (cl-consensus.netloop:conn-write c (coerce #(1 2 3 4) '(vector (unsigned-byte 8))))
                                     (own:wait-until (lambda () (>= (cl-consensus.netloop:conn-available c) 4)) :timeout 10)
                                     (setf lane-got (coerce (cl-consensus.netloop:conn-read c 4) 'list))))
               (own:wait-until (lambda () lane-got) :timeout 15)
               (own:lane-close lane))
             (check-equal "a lane waiting in WAIT-UNTIL gets the net layer's input" lane-got '(1 2 3 4))
             (cl-consensus.netloop:conn-write c (coerce #(2 5 6 7) '(vector (unsigned-byte 8))))
             (let* ((t0 (get-internal-real-time))
                    (got (let ((cl-consensus.netloop:*conn-deadline*
                                 (+ t0 (* 10 internal-time-units-per-second))))
                           (handler-case (coerce (cl-consensus.netloop:conn-read c 4) 'list)
                             (error (e) (list :error (princ-to-string e))))))
                    (dt (/ (- (get-internal-real-time) t0) internal-time-units-per-second)))
               (check-equal "a net wait (CONN-READ) runs our timers: the answer they send arrives" got '(2 5 6 7))
               (check "...after the timer's delay" (>= dt 0.25))))
        (cl-consensus.netloop:net-close c)
        (when *held-conn* (cl-consensus.netloop:net-close *held-conn*))
        (cl-consensus.netloop:net-unlisten lid)
        (cl-consensus.netloop:stop-net)))))


(with-gate ("sockets")
  ;; --- 1. JSON-RPC to an independent HTTP/1.1 server ---
  (let* ((port (%free-port))
         (proc (sb-ext:run-program "python3" (list "-I" "-c" +fake-bitcoind+ (princ-to-string port))
                                   :search t :wait nil :output :stream :error nil)))
    (unwind-protect
         (progn
           (check "the fake bitcoind came up" (equal (read-line (sb-ext:process-output proc) nil) "ready"))
           (let ((e (cl-deposits.daemon::make-rpc-endpoint :host "127.0.0.1" :port port :user "u" :password "p")))
             (check-equal "getblockcount over JSON-RPC" (cl-deposits.daemon::rpc-call-text e "getblockcount" nil) "812345")
             (check-equal "a structured result as bitcoind's text"
                          (cl-deposits.daemon::rpc-call-text e "echo" (list "1" "abc")) "[1,\"abc\"]")
             (let ((a (cl-deposits.daemon::rpc-call-text e "conn" nil))
                   (b (cl-deposits.daemon::rpc-call-text e "conn" nil)))
               (check-equal "the pooled keep-alive connection is reused (same client port)" a b))
             (check-equal "an RPC error is \"\", as bitcoin-cli's stdout"
                          (cl-deposits.daemon::rpc-call-text e "nosuch" nil) "")
             ;; the same endpoint (this one-connection fake serves the pooled socket only)
             (setf (cl-deposits.daemon::rpc-endpoint-password e) "x")
             (check-equal "the credentials are what decide" (cl-deposits.daemon::rpc-call-text e "getblockcount" nil) ""))
           ;; RUN-CLI on the owner thread runs the call on a work thread (OWN:RUN-WORK), with its
           ;; own endpoint and connection, while the owner pumps.
           (let ((ticks 0))
             (let ((tm (own:every-seconds 0 (lambda () (incf ticks)))))
               (check-equal "run-cli: bitcoind's answer through a work thread"
                            (cl-deposits.daemon:run-cli (format nil "bitcoin-cli -regtest -rpcconnect=127.0.0.1 -rpcport=~d -rpcuser=u -rpcpassword=p" port)
                                                        "getblockcount")
                            "812345")
               (own:cancel-timer tm))
             (check "and the owner pumped while it waited" (plusp ticks))))
      (sb-ext:process-wait proc)
      (sb-ext:process-close proc)))
  ;; a server that closes after each answer: the pooled connection is dead, the retry dials
  (let* ((listener (cl-transport.sockets:tcp-listen :port 0)) (port (cl-transport.sockets:tcp-listener-port listener))
         (server (sb-thread:make-thread
                  (lambda ()
                    (dotimes (i 2)
                      (let* ((c (cl-transport.sockets:tcp-accept listener :timeout-ms 10000)) (s (cl-transport.sockets:tcp-socket-stream c)))
                        (loop for line = (%byte-line s) until (zerop (length line)))
                        (let ((body (sb-ext:string-to-octets (format nil "{\"result\":~d,\"error\":null,\"id\":\"cl\"}" i))))
                          (write-sequence (sb-ext:string-to-octets
                                           (format nil "HTTP/1.1 200 OK~c~cContent-Length: ~d~c~c~c~c" #\Return #\Newline
                                                   (length body) #\Return #\Newline #\Return #\Newline)) s)
                          (write-sequence body s))
                        (cl-transport.sockets:tcp-close c)))
                    (cl-transport.sockets:tcp-listener-close listener)))))
    (let ((e (cl-deposits.daemon::make-rpc-endpoint :host "127.0.0.1" :port port :user "u" :password "p")))
      (check-equal "first call" (cl-deposits.daemon::rpc-call-text e "x" nil) "0")
      (check-equal "a closed pooled connection is redialled" (cl-deposits.daemon::rpc-call-text e "x" nil) "1"))
    (sb-thread:join-thread server :default nil))
  ;; --- 2. the control socket ---
  (let* ((port (%free-port)))
    (cl-deposits.daemon:start-control-server nil port)
    (let* ((c (cl-transport.sockets:tcp-connect "127.0.0.1" port)) (s (cl-transport.sockets:tcp-socket-stream c :element-type 'character)))
      (unwind-protect
           (progn (write-line "((( not a form" s) (finish-output s)
                  (check-equal "the control socket answers a line with a line" (read-line s nil)
                               "(:status :error :message \"unreadable\")"))
        (cl-transport.sockets:tcp-close c))))
  ;; a command: the client's thread sends it to the owner (OWN:OWNER-CALL), which runs it on the
  ;; node when it pumps; the reply travels back as a string
  (let* ((port (%free-port))
         (n (nd:make-node :priv (tk 31415926535897932384) :bus (bus:make-mock-bus) :height-fn (lambda () 7)))
         (replies (bobbin:make-channel :name "control replies")))
    (cl-deposits.daemon:start-control-server n port)
    (sb-thread:make-thread
     (lambda ()
       (let* ((c (cl-transport.sockets:tcp-connect "127.0.0.1" port))
              (s (cl-transport.sockets:tcp-socket-stream c :element-type 'character)))
         (unwind-protect
              (dolist (line (list "(:info)" "(:no-such-command)"))
                (write-line line s) (finish-output s)
                (bobbin:channel-send replies (or (read-line s nil) "")))
           (cl-transport.sockets:tcp-close c))))
     :name "control client")
    (let ((got '()))
      (own:wait-until (lambda () (loop (multiple-value-bind (r ok) (bobbin:channel-try-receive replies)
                                         (unless ok (return (= (length got) 2)))
                                         (push r got))))
                      :timeout 30)
      (setf got (reverse got))
      (check "a command runs on the owner: (:info) answers with the node's key"
             (and (first got) (search (format nil ":PUBKEY ~s" (nd:node-pubkey-hex n)) (first got)) t))
      (check "and an error comes back as one" (and (second got) (search ":STATUS :ERROR" (second got)) t))))
  ;; --- 3. cl-payments' control socket ---
  (let* ((listener (cl-transport.sockets:tcp-listen :port 0)) (port (cl-transport.sockets:tcp-listener-port listener))
         (server (sb-thread:make-thread
                  (lambda ()
                    (let* ((c (cl-transport.sockets:tcp-accept listener :timeout-ms 10000))
                           (s (cl-transport.sockets:tcp-socket-stream c :element-type 'character))
                           (form (let ((*read-eval* nil)) (read-from-string (read-line s)))))
                      (format s "(:status :ok :echo ~s)~%" (getf (rest form) :amount-msat)) (finish-output s)
                      (cl-transport.sockets:tcp-close c)
                      (cl-transport.sockets:tcp-listener-close listener))))))
    (check-equal "clp-call: one form out, one form back"
                 (cl-deposits.lightning::clp-call (ln:make-clp-backend "127.0.0.1" port) "(:invoice :amount-msat 2100 :description \"x\")")
                 '(:status :ok :echo 2100))
    (sb-thread:join-thread server :default nil))
  ;; --- 4. one pump for cl-consensus's net layer and our lanes and timers ---
  (let ((nl-pause (find-symbol "PAUSE-FOR" "CL-CONSENSUS.NETLOOP")))
    (check "the net layer waits in the loop ours does (bobbin's owner loop)" (eq nl-pause 'bobbin.owner:pause-for)))
  (%net-composition)
  (check "usocket is not loaded" (not (find-package "USOCKET"))))

(report)

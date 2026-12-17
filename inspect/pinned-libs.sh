#!/usr/bin/env bash
# inspect/pinned-libs.sh — exit 0 when cl-deposits loads from this tree and its libraries from deps/, at their
# pins.  With empty submodules ASDF falls back, without a word, to whatever other checkout it can find (found
# 2026-12-17: 46 worktrees had tested against libraries up to 82 commits past their pins).  Run by run-all.sh
# and mutate.sh before anything else.
set -u
cd "$(dirname "$0")/.."
ROOT="$(pwd -P)"; SBCL="${SBCL:-sbcl}"
QLDIR="${CLD_QL_SOFTWARE:-$HOME/quicklisp/dists/quicklisp/software}"; [ -d "$QLDIR" ] && QL=" (:tree \"$QLDIR\")" || QL=""
export CL_SOURCE_REGISTRY="(:source-registry (:tree \"$ROOT\")$QL :inherit-configuration)"
refuse () { echo "$ROOT: $1" >&2; echo "  git submodule update --init, then run this again" >&2; exit 2; }
status=$(git submodule status) && [ -n "$status" ] || refuse "git submodule status says nothing"
off=$(grep '^[-+U]' <<<"$status") && refuse "libraries not at their pins:
$off"
for d in $(awk '{print $2}' <<<"$status"); do
  [ -z "$(git -C "$d" status --porcelain --untracked-files=no)" ] || refuse "$d has changes that are not committed"
done
libs=$(awk '{sub("deps/", "", $2); printf "\"%s\" ", $2}' <<<"$status")
PINNED_ROOT="$ROOT" PINNED_QL="$QLDIR" "$SBCL" --non-interactive --eval '(require :asdf)' \
  --eval '(handler-bind ((warning (function muffle-warning))) (let* ((quiet (make-broadcast-stream)) (e *error-output*) (*standard-output* quiet) (*error-output* quiet))
            (handler-case (asdf:load-system "cl-deposits")
              (error (c) (format e "~&cl-deposits does not load: ~a~%" c) (uiop:quit 2)))))' \
  --eval "(defparameter *libs* '($libs))" --eval '
(let* ((bad 0) (root (namestring (truename (concatenate (quote string) (uiop:getenv "PINNED_ROOT") "/"))))
       (ql (let ((d (probe-file (concatenate (quote string) (uiop:getenv "PINNED_QL") "/")))) (and d (namestring d))))
       (sbcl (namestring (truename (sb-int:sbcl-homedir-pathname)))))
  (flet ((under (dir top) (and top (uiop:string-prefix-p top dir))))
    (dolist (s (union *libs* (asdf:already-loaded-systems) :test (function string=)))
      (let* ((at (ignore-errors (asdf:system-source-directory s))) (dir (and at (namestring (truename at))))
             (want (and (member s *libs* :test (function string=)) (concatenate (quote string) root "deps/" s "/"))))
        (unless (cond (want (equal dir want))
                      (t (or (null dir) (string= s "quicklisp") (under dir root) (under dir ql) (under dir sbcl))))
          (incf bad) (format *error-output* "~&~a comes from ~a~@[, not ~a~]~%" s (or dir "nowhere") want)))))
  (uiop:quit (if (zerop bad) 0 2)))' || refuse "a library from outside this tree, or cl-deposits did not load (above)"

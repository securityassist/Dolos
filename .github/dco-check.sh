#!/usr/bin/env bash
# Usage: dco-check.sh BASE HEAD
# Fails when a commit in BASE..HEAD (merges excluded) has no Signed-off-by line with its
# author's email.
set -euo pipefail
base="$1"; head="$2"; bad=0
for c in $(git rev-list --no-merges "$base..$head"); do
  email="$(git log -1 --format=%ae "$c")"
  if git log -1 --format=%B "$c" | grep -qiE "^Signed-off-by: .+ <${email//./\\.}>\s*$"; then
    continue
  fi
  echo "commit $(git log -1 --format='%h %s' "$c"): no 'Signed-off-by: ... <$email>'" >&2
  bad=1
done
if [ "$bad" -ne 0 ]; then
  echo "Sign off with: git rebase --signoff $base, then force-push (see CONTRIBUTING.md)." >&2
  exit 1
fi
echo "every commit is signed off"

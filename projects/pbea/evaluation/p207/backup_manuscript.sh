#!/usr/bin/env bash
# D2 (Task 207): back up the local manuscript and author-record repositories as git bundles.
# usage: backup_manuscript.sh [DEST]   (default /mnt/d/_Work/goat_bank/backups/pbea_manuscript)
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
DEST=${1:-/mnt/d/_Work/goat_bank/backups/pbea_manuscript}
mkdir -p "$DEST"
stamp=$(date +%Y%m%d-%H%M%S)
for repo in papers submission; do
  git -C "$ROOT/$repo" bundle create "$DEST/${repo}-$stamp.bundle" --all >/dev/null 2>&1
  git bundle verify "$DEST/${repo}-$stamp.bundle" >/dev/null 2>&1 && echo "ok $DEST/${repo}-$stamp.bundle ($(git -C "$ROOT/$repo" rev-parse --short HEAD))"
done

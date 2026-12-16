#!/bin/sh
# Container start for hosted demos (Render and similar).
# Start the server first so the platform sees the open port, then seed one demo scan in the background.
set -e
if [ "${MG_SEED_DEMO:-1}" = "1" ]; then
  (sleep 5; microguard scan demo-app --fail-on never >/dev/null 2>&1 || echo "demo scan failed; continuing") &
fi
exec microguard serve --host 0.0.0.0 --port "${PORT:-8000}"

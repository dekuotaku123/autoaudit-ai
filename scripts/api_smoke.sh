#!/usr/bin/env sh
# End-to-end API smoke test: upload the sample repo, audit it, poll progress, fetch report/exports.
# Usage: scripts/api_smoke.sh [base_url]   (requires: curl, python)
set -e
B=${1:-http://127.0.0.1:8000}/api
OUT=${OUT:-.cli-out}
mkdir -p "$OUT"
python scripts/make_sample_zip.py sample_repositories/vulnerable-clinic-app "$OUT/clinic.zip" >/dev/null
EMAIL="smoke-$(date +%s)@example.com"
TOK=$(curl -sf -X POST $B/auth/register -H 'Content-Type: application/json' \
  -d "{\"email\":\"$EMAIL\",\"password\":\"Str0ng!Passw0rd\",\"full_name\":\"Smoke Test\",\"organization\":\"Smoke Org\"}" | python -c "import sys,json;sys.stdout.write(json.load(sys.stdin)['access_token'])")
H="Authorization: Bearer $TOK"
REPO=$(curl -sf -X POST $B/repositories/upload -H "$H" -F name=vulnerable-clinic-app -F file=@$OUT/clinic.zip | python -c "import sys,json;sys.stdout.write(json.load(sys.stdin)['id'])")
AUD=$(curl -sf -X POST $B/audits -H "$H" -H 'Content-Type: application/json' -d "{\"repository_id\":\"$REPO\",\"frameworks\":[\"soc2\",\"hipaa\",\"iso27001\"]}" | python -c "import sys,json;sys.stdout.write(json.load(sys.stdin)['id'])")
echo "repo=$REPO audit=$AUD"
echo "$TOK" > $OUT/tok; echo "$AUD" > $OUT/aud; echo "$REPO" > $OUT/repo
for i in $(seq 1 60); do
  sleep 2
  S=$(curl -sf $B/audits/$AUD/progress -H "$H" | python -c "import sys,json;d=json.load(sys.stdin);print(d['status'],d['progress'])")
  echo "  $S"
  case "$S" in completed*|failed*|cancelled*) break;; esac
done
curl -sf "$B/audits/$AUD/findings?page_size=200" -H "$H" | python -c "import sys,json;d=json.load(sys.stdin);print('findings',d['total']);[print(' ',f['display_id'],f['severity'],f['rule_id'],f['file_path'],f['start_line'],'|',f['title'][:50]) for f in d['items'][:8]]"
curl -sf $B/audits/$AUD/report/pdf -H "$H" -o $OUT/report.pdf && echo "pdf bytes: $(wc -c < $OUT/report.pdf)"
curl -sf $B/audits/$AUD/report/json -H "$H" -o $OUT/report.json && echo "json bytes: $(wc -c < $OUT/report.json)"
curl -sf $B/audits/$AUD/report/html -H "$H" -o $OUT/report.html && echo "html bytes: $(wc -c < $OUT/report.html)"
curl -sf $B/dashboard -H "$H" | python -c "import sys,json;d=json.load(sys.stdin);print('dashboard',{k:d[k] for k in ['repositories','audits','active_audits','critical_findings','high_findings']})"
echo "$TOK" > $OUT/tok; echo "$AUD" > $OUT/aud; echo "$REPO" > $OUT/repo

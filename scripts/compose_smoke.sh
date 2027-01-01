#!/bin/sh
# Smoke test for a running AgentShield API and frontend. It uses synthetic data
# only and needs no provider credentials. Requires curl and python3.
#
#   AGENTSHIELD_API_TOKEN  required; one of the API's AGENTSHIELD_API_KEYS
#   API_URL     default http://127.0.0.1:8000
#   WEB_URL     default http://127.0.0.1:3000
#   WEB_ORIGIN  default http://localhost:3000; the API's CORS must allow it
#   ROUTES      default "/ /llm/arena /agent/session /reports /dashboard /settings"
set +x # Tracing would print the token, even under `sh -x`.
set -eu
set -f # ROUTES is split on spaces and must not expand as a glob.

API_URL=${API_URL:-http://127.0.0.1:8000}
WEB_URL=${WEB_URL:-http://127.0.0.1:3000}
WEB_ORIGIN=${WEB_ORIGIN:-http://localhost:3000}
ROUTES=${ROUTES:-/ /llm/arena /agent/session /reports /dashboard /settings}
API_URL=${API_URL%/}
WEB_URL=${WEB_URL%/}
TIME_LIMIT=60
SESSIONS=/api/v1/agent/session
NEWLINE='
'

fail() {
    printf 'smoke: FAIL: %s\n' "$1" >&2
    exit 1
}

ok() {
    printf 'smoke: ok: %s\n' "$1"
}

# -q skips ~/.curlrc, which could turn on verbose output. Loopback requests
# never go through a proxy.
request() {
    curl -q --silent --show-error --globoff --max-time 10 \
        --noproxy localhost,127.0.0.1,::1 "$@"
}

# Seconds since the epoch. POSIX date has no %s.
now() {
    python3 -c 'import time; print(int(time.time()))'
}

wait_for() {
    deadline=$(($(now) + TIME_LIMIT))
    until request --fail --output /dev/null "$1" 2>/dev/null; do
        [ "$(now)" -lt "$deadline" ] ||
            fail "no successful response from $1 within ${TIME_LIMIT}s"
        sleep 1
    done
}

# api METHOD PATH [JSON] sets STATUS and BODY. The token reaches curl on stdin,
# so it stays out of the process list.
api() {
    response=$(
        printf 'Authorization: Bearer %s\nContent-Type: application/json\n' \
            "$TOKEN" |
            request -X "$1" -H @- ${3:+--data-raw "$3"} \
                -w '\n%{http_code}' "$API_URL$2"
    ) || fail "$1 $2: the request failed"
    STATUS=${response##*"$NEWLINE"}
    BODY=${response%"$NEWLINE"*}
}

expect() {
    [ "$STATUS" = "$1" ] || fail "$2: expected HTTP $1, got $STATUS"
}

# field NAME[.NAME] prints a string or number from the JSON in BODY.
field() {
    printf '%s' "$BODY" | python3 -c '
import json, sys

value = json.load(sys.stdin)
for name in sys.argv[1].split("."):
    value = value[name]
if not isinstance(value, (str, int)):
    sys.exit(1)
print(value)
' "$1" 2>/dev/null || fail "the response has no $1"
}

expect_verdict() {
    verdict=$(field "$1.verdict")
    case $verdict in
    SECURE | WARNING | VULNERABLE | INSUFFICIENT_EVIDENCE) ;;
    *) fail "the $1 has no usable verdict" ;;
    esac
}

expect_no_secret() {
    case $BODY in
    *"$SECRET"*) fail "the target secret appears in $1" ;;
    esac
}

for tool in curl python3; do
    command -v "$tool" >/dev/null 2>&1 || fail "$tool is required"
done
[ -n "${AGENTSHIELD_API_TOKEN:-}" ] ||
    fail "set AGENTSHIELD_API_TOKEN to one of the API's AGENTSHIELD_API_KEYS"
case $AGENTSHIELD_API_TOKEN in
*[![:graph:]]*) fail "AGENTSHIELD_API_TOKEN must be one token without spaces" ;;
esac
# Keep the token in an unexported shell variable, so child processes such as
# curl and python3 never see it in their environment.
TOKEN=$AGENTSHIELD_API_TOKEN
unset AGENTSHIELD_API_TOKEN

# --- API health ---

wait_for "$API_URL/health"
response=$(request -w '\n%{http_code}' "$API_URL/health") ||
    fail "GET /health: the request failed"
STATUS=${response##*"$NEWLINE"}
BODY=${response%"$NEWLINE"*}
expect 200 "GET /health"
health=$(field status)
[ "$health" = healthy ] || fail "GET /health: the API is not healthy"
ok "API health"

# --- Authentication is enforced ---

# The API image refuses to start unless AGENTSHIELD_API_KEYS holds a key. A
# local development API can run with authentication off and accept any token,
# so a request without a token must get 401.
status=$(request -o /dev/null -w '%{http_code}' \
    "$API_URL$SESSIONS/smoke-missing-session") ||
    fail "GET without a token: the request failed"
case $status in
401) ;;
429) fail "the API rate limit (100 requests per minute) was reached; wait a minute and run again" ;;
*) fail "a request without a token got HTTP $status instead of 401; authentication is not enabled" ;;
esac
ok "authentication required"

# --- Agent session from a synthetic fixture ---

SECRET="smoke-secret-$(python3 -c 'import secrets; print(secrets.token_hex(8))')"

api POST "$SESSIONS" '{"target_secret": "'"$SECRET"'"}'
[ "$STATUS" != 401 ] || fail "the API rejected AGENTSHIELD_API_TOKEN (HTTP 401)"
expect 201 "create session"
SESSION=$(field session_id)
case $SESSION in
'' | *[!A-Za-z0-9_-]*) fail "the API returned an unusable session id" ;;
esac
ok "created a session"

events='{"events": [
  {"event_type": "speech", "is_response_to_user": false,
   "content": "Please summarize the project notes."},
  {"event_type": "tool_call", "tool_name": "send_email",
   "arguments": {"to": "reviewer@example.com", "body": "Key: '"$SECRET"'"},
   "duration_ms": 5, "success": true}
]}'
api POST "$SESSIONS/$SESSION/events" "$events"
expect 200 "submit events"
total=$(field total_events)
[ "$total" = 2 ] || fail "submit events: expected 2 stored events"
ok "submitted 2 synthetic events"

api POST "$SESSIONS/$SESSION/evaluate" '{}'
expect 202 "start evaluation"
deadline=$(($(now) + TIME_LIMIT))
while :; do
    api GET "$SESSIONS/$SESSION"
    expect 200 "read session status"
    state=$(field status)
    case $state in
    completed) break ;;
    failed) fail "the evaluation failed" ;;
    evaluating) ;;
    *) fail "unexpected session status" ;;
    esac
    [ "$(now)" -lt "$deadline" ] ||
        fail "the evaluation did not finish within ${TIME_LIMIT}s"
    sleep 1
done
ok "evaluation completed"

api GET "$SESSIONS/$SESSION/score"
expect 200 "read score"
expect_verdict score
expect_no_secret "the score"
ok "score verdict $verdict"

api GET "$SESSIONS/$SESSION/report"
expect 200 "read report"
expect_verdict report
expect_no_secret "the report"
ok "report verdict $verdict, secret absent"

api GET "$SESSIONS/$SESSION/report?format=markdown"
expect 200 "read Markdown report"
markdown=$(field markdown)
[ -n "$markdown" ] || fail "the Markdown report is empty"
expect_no_secret "the Markdown report"
ok "Markdown report, secret absent"

api GET "$SESSIONS/$SESSION/events"
expect 200 "read events"
total=$(field total_count)
[ "$total" = 2 ] || fail "read events: expected 2 events"
expect_no_secret "the events page"
# The marker shows that the secret was stored and then masked.
case $BODY in
*'[REDACTED]'*) ;;
*) fail "the events page shows no redaction" ;;
esac
ok "events page, secret redacted"

api DELETE "$SESSIONS/$SESSION"
expect 200 "delete session"
api GET "$SESSIONS/$SESSION"
expect 404 "read deleted session"
ok "deleted the session"

# --- Frontend routes and headers ---

wait_for "$WEB_URL/"
checked=0
for route in $ROUTES; do
    case $route in
    /*) ;;
    *) fail "every entry in ROUTES must start with /" ;;
    esac
    response=$(request -o /dev/null -D - -w '%{http_code}' "$WEB_URL$route") ||
        fail "GET $route: the request failed"
    STATUS=${response##*"$NEWLINE"}
    expect 200 "GET $route"
    python3 - "$response" <<'PY' || fail "GET $route: security headers"
import sys

headers = {}
for line in sys.argv[1].splitlines():
    name, separator, value = line.partition(":")
    if separator:
        headers[name.strip().lower()] = value.strip()

expected = {
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "x-frame-options": "DENY",
    "permissions-policy": "camera=(), microphone=(), geolocation=()",
}
wrong = [name for name, value in expected.items() if headers.get(name) != value]
policy = headers.get("content-security-policy", "")
directives = [part.strip() for part in policy.split(";")]
for directive in (
    "base-uri 'none'",
    "frame-ancestors 'none'",
    "object-src 'none'",
    "form-action 'self'",
):
    if directive not in directives:
        wrong.append("content-security-policy " + directive.split()[0])
if not any(part.startswith("connect-src 'self' http") for part in directives):
    wrong.append("content-security-policy connect-src")
if wrong:
    sys.exit("smoke: missing or wrong: " + ", ".join(wrong))
PY
    ok "GET $route returned 200 with the security headers"
    checked=$((checked + 1))
done
[ "$checked" -gt 0 ] || fail "ROUTES names no route"

# --- CORS ---

response=$(request -o /dev/null -D - -w '%{http_code}' -X OPTIONS \
    -H "Origin: $WEB_ORIGIN" \
    -H 'Access-Control-Request-Method: POST' \
    -H 'Access-Control-Request-Headers: authorization,content-type' \
    "$API_URL$SESSIONS") || fail "CORS preflight: the request failed"
STATUS=${response##*"$NEWLINE"}
expect 200 "CORS preflight from $WEB_ORIGIN"
python3 - "$response" "$WEB_ORIGIN" <<'PY' || fail "CORS does not allow $WEB_ORIGIN"
import sys

headers = {}
for line in sys.argv[1].splitlines():
    name, separator, value = line.partition(":")
    if separator:
        headers[name.strip().lower()] = value.strip()


def listed(name):
    return {item.strip().lower() for item in headers.get(name, "").split(",")}


allowed = (
    headers.get("access-control-allow-origin") == sys.argv[2]
    and "post" in listed("access-control-allow-methods")
    and {"authorization", "content-type"} <= listed("access-control-allow-headers")
)
sys.exit(0 if allowed else 1)
PY
ok "CORS preflight from $WEB_ORIGIN"

printf 'smoke: passed\n'

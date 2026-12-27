#!/bin/sh
# Runs the stage 0 example for real and checks what it logs: the agent and
# HAProxy 2.8 in two containers sharing one network namespace, a few requests
# with curl, then the HAProxy log and the agent's counters.
#
#   examples/stage0/check.sh
#
# Prerequisites: docker, curl, openssl; python3 for the replay of the log.
# Everything is local.
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
PORT=18444
AGENT=botguard-stage0-agent
HAPROXY=botguard-stage0-haproxy
TMP=""

# Runs on every exit, a failed set-up included: the exit status is preserved.
cleanup() {
    docker rm -f "$HAPROXY" "$AGENT" >/dev/null 2>&1 || true
    [ -z "$TMP" ] || rm -rf "$TMP"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
TMP="$(mktemp -d)"

fail() {
    echo "FAIL: $*" >&2
    echo "--- HAProxy log ---" >&2
    docker logs "$HAPROXY" >&2 2>&1 || true
    echo "--- agent log ---" >&2
    docker logs "$AGENT" >&2 2>&1 || true
    exit 1
}

# Throwaway certificate, readable by the HAProxy container user.
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=botguard.test" \
    -keyout "$TMP/key.pem" -out "$TMP/cert.pem" 2>/dev/null
cat "$TMP/cert.pem" "$TMP/key.pem" > "$TMP/site.pem"
chmod 755 "$TMP"
chmod 644 "$TMP/site.pem"

docker build -q -t botguard-agent -f "$ROOT/bench/Dockerfile.agent" "$ROOT" >/dev/null

docker rm -f "$HAPROXY" "$AGENT" >/dev/null 2>&1 || true

# The example reaches the agent on 127.0.0.1: HAProxy joins the agent's
# network namespace, which also owns the published port.
docker run -d --name "$AGENT" --init -p "127.0.0.1:$PORT:8443" \
    botguard-agent /opt/botguard/botguard -l 127.0.0.1 -p 12345 >/dev/null
docker run -d --name "$HAPROXY" --network "container:$AGENT" \
    -v "$HERE/haproxy.cfg:/usr/local/etc/haproxy/haproxy.cfg:ro" \
    -v "$HERE/spoe-stage0.conf:/etc/haproxy/spoe-stage0.conf:ro" \
    -v "$TMP/site.pem:/etc/haproxy/site.pem:ro" \
    haproxy:2.8 >/dev/null

URL="https://127.0.0.1:$PORT"
i=0
until curl -sk -o /dev/null "$URL/"; do
    i=$((i + 1))
    [ "$i" -lt 50 ] || fail "HAProxy is not answering"
    sleep 0.1
done

# The readiness probes above are part of the log: start counting from here.
docker kill -s USR1 "$AGENT" >/dev/null
sleep 0.3
skip_lines=$(docker logs "$HAPROXY" 2>&1 | grep -c ' bg_fp=' || true)
skip_fp=$(docker logs "$AGENT" 2>&1 | sed -n 's/.* fingerprints=\([0-9]*\).*/\1/p' | tail -1)

# Connection 1: three requests on the same connection, the last one refused.
curl -sk -o /dev/null -o /dev/null -o /dev/null \
    "$URL/a" "$URL/b" "$URL/api/login?result=401"
# Connection 2: same client, new connection.
curl -sk -o /dev/null "$URL/c"
# Connection 3: another ClientHello (TLS 1.2 only), hence another fingerprint.
curl -sk --tls-max 1.2 -o /dev/null "$URL/d"

sleep 0.5
docker kill -s USR1 "$AGENT" >/dev/null
sleep 0.3
docker logs "$HAPROXY" 2>&1 | grep ' bg_fp=' | tail -n "+$((skip_lines + 1))" > "$TMP/log"
now_fp=$(docker logs "$AGENT" 2>&1 | sed -n 's/.* fingerprints=\([0-9]*\).*/\1/p' | tail -1)

echo "--- HAProxy log ---"
cat "$TMP/log"

field() { sed -n "$1p" "$TMP/log" | sed -n "s/.* $2=\([^ ]*\).*/\1/p"; }

[ "$(wc -l < "$TMP/log")" -eq 5 ] || fail "expected 5 logged requests"
fp1=$(field 1 bg_fp); fp4=$(field 4 bg_fp); fp5=$(field 5 bg_fp)
[ "${#fp1}" -eq 36 ] || fail "request 1 has no ja4ns fingerprint: '$fp1'"
[ "${#fp5}" -eq 36 ] || fail "request 5 has no ja4ns fingerprint: '$fp5'"
[ "$(field 1 bg_ja3 | wc -c)" -eq 33 ] || fail "request 1 has no JA3"
[ "$(field 2 bg_fp)" = "$fp1" ] && [ "$(field 3 bg_fp)" = "$fp1" ] \
    || fail "the fingerprint changed within one connection"
[ "$fp4" = "$fp1" ] || fail "same client, new connection: the fingerprint should be the same"
[ "$fp5" != "$fp1" ] || fail "a TLS 1.2 ClientHello should give another fingerprint"
# the counters are per fingerprint: requests 1-4 share one entry, request 5 has its own
[ "$(field 2 fp_req)" -gt "$(field 1 fp_req)" ] || fail "fp_req does not grow with the requests"
[ "$(field 4 fp_req)" -gt "$(field 3 fp_req)" ] || fail "fp_req is not shared across connections"
[ "$(field 5 fp_req)" -eq 1 ] || fail "the other fingerprint should have its own counter"
[ "$(field 2 fp_fail)" -eq 0 ] || fail "fp_fail before any failure"
[ "$(field 3 fp_fail)" -eq 1 ] || fail "the 401 was not counted for its fingerprint"
[ "$(field 5 fp_fail)" -eq 0 ] || fail "the failure leaked to another fingerprint"
# one agent call per connection, not per request
[ "$((now_fp - skip_fp))" -eq 3 ] \
    || fail "expected 3 agent calls for 3 connections and 5 requests, got $((now_fp - skip_fp))"

# Agent frozen: requests still go through, without a fingerprint.
docker exec "$AGENT" sh -c 'kill -STOP $(pidof botguard)'
code=$(curl -sk -o /dev/null -w '%{http_code}' "$URL/e")
docker exec "$AGENT" sh -c 'kill -CONT $(pidof botguard)'
[ "$code" = 200 ] || fail "agent frozen: the request should still be served, got $code"
sleep 0.3
last=$(docker logs "$HAPROXY" 2>&1 | grep ' bg_fp=' | tail -1)
echo "$last"
case "$last" in
*" bg_fp= "*|*" bg_fp=- "*) ;;
*) fail "agent frozen: a fingerprint was logged anyway" ;;
esac
case "$last" in
*" bg_err="[0-9]*) ;;
*) fail "agent frozen: bg_err is not set" ;;
esac

# The log is replayable: converted to events, it goes through the scoring
# engine of the agent, offline. Skipped without python3.
if command -v python3 >/dev/null 2>&1; then
    python3 "$ROOT/tools/haproxy2events.py" "$TMP/log" > "$TMP/events" \
        || fail "the log could not be converted to events"
    docker exec -i "$AGENT" /opt/botguard/botguard -r - < "$TMP/events" > "$TMP/replay" \
        || fail "the replay of the log failed"
    echo "--- replay of the 5 requests ---"
    head -4 "$TMP/replay"
    grep -q '^replay: 5 events, 0 line(s) skipped' "$TMP/replay" || fail "the replay did not read 5 events"
    grep -q 'seen: 2 fingerprint(s), 1 address(es)' "$TMP/replay" || fail "the replay did not see 2 fingerprints"
    grep -Eq ' alpn=(h2|http/1\.1) ua=curl/' "$TMP/events" || fail "the events carry no ALPN or User-Agent"
else
    echo "python3 not found: replay of the log not checked"
fi

echo "stage 0 example: OK (5 requests, 3 connections, 3 agent calls; served without the agent)"

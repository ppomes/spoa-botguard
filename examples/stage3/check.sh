#!/bin/sh
# Runs the stage 3 example for real: the agent and HAProxy 2.8 in two
# containers sharing one network namespace, then the same attack twice, in
# shadow mode and with BG_ENFORCE_PCT=100.
#
#   examples/stage3/check.sh
#
# The attack: one client (curl, hence one TLS fingerprint) that fails to log
# in from many addresses. The addresses are documentation addresses announced
# with the PROXY protocol, which is why this script runs the example with
# "accept-proxy" added to its bind line: do not do that on a public listener.
#
# Prerequisites: docker, curl >= 8.2 (--haproxy-clientip), openssl, and node
# or python3 to solve a challenge.
# Everything is local.
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
PORT=18446
AGENT=botguard-stage3-agent
HAPROXY=botguard-stage3-haproxy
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
    echo "--- HAProxy log (end) ---" >&2
    docker logs "$HAPROXY" 2>&1 | tail -40 >&2 || true
    echo "--- agent log ---" >&2
    docker logs "$AGENT" >&2 2>&1 || true
    exit 1
}

# Answer to a challenge: with the script the browsers run, when node is there.
if command -v node >/dev/null 2>&1; then
    solve() {
        node -e 'console.log(require(process.argv[1]).solve(process.argv[2]))' "$HERE/../stage4/challenge.js" "$1"
    }
elif command -v python3 >/dev/null 2>&1; then
    solve() {
        python3 -c '
import hashlib, sys
c = sys.argv[1]
bits = int(c.split(".")[3])
n = 0
while int.from_bytes(hashlib.sha256(f"{c}.{n}".encode()).digest()[:4], "big") >> (32 - bits) if bits else False:
    n += 1
print(n)' "$1"
    }
else
    echo "neither node nor python3: cannot solve a challenge" >&2
    exit 2
fi

curl --help all | grep -q -- --haproxy-clientip || { echo "curl >= 8.2 is needed (--haproxy-clientip)" >&2; exit 2; }

# Throwaway certificate, readable by the HAProxy container user.
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=botguard.test" \
    -keyout "$TMP/key.pem" -out "$TMP/cert.pem" 2>/dev/null
cat "$TMP/cert.pem" "$TMP/key.pem" > "$TMP/site.pem"
sed 's/^    bind :8443 ssl /    bind :8443 accept-proxy ssl /' "$HERE/haproxy.cfg" > "$TMP/haproxy.cfg"
grep -q 'accept-proxy' "$TMP/haproxy.cfg" || { echo "the bind line of haproxy.cfg was not found" >&2; exit 2; }
chmod 755 "$TMP"
chmod 644 "$TMP/site.pem" "$TMP/haproxy.cfg"

docker build -q -t botguard-agent -f "$ROOT/bench/Dockerfile.agent" "$ROOT" >/dev/null

URL="https://127.0.0.1:$PORT"

# start <BG_ENFORCE_PCT, or nothing to leave it unset>: a fresh agent (empty
# counters) and a fresh HAProxy.
start() {
    docker rm -f "$HAPROXY" "$AGENT" >/dev/null 2>&1 || true
    # The example reaches the agent on 127.0.0.1: HAProxy joins the agent's
    # network namespace, which also owns the published port.
    docker run -d --name "$AGENT" --init -p "127.0.0.1:$PORT:8443" \
        -v "$HERE/botguard.conf:/etc/botguard/botguard.conf:ro" \
        botguard-agent /opt/botguard/botguard -l 127.0.0.1 -p 12345 -c /etc/botguard/botguard.conf >/dev/null
    docker run -d --name "$HAPROXY" --network "container:$AGENT" ${1:+-e "BG_ENFORCE_PCT=$1"} \
        -v "$TMP/haproxy.cfg:/usr/local/etc/haproxy/haproxy.cfg:ro" \
        -v "$HERE/spoe-stage3.conf:/etc/haproxy/spoe-stage3.conf:ro" \
        -v "$HERE/never-block.lst:/etc/haproxy/never-block.lst:ro" \
        -v "$HERE/../stage4/challenge.js:/etc/haproxy/challenge.js:ro" \
        -v "$TMP/site.pem:/etc/haproxy/site.pem:ro" \
        haproxy:2.8 >/dev/null
    i=0
    until curl -sk --haproxy-protocol -o /dev/null "$URL/"; do
        i=$((i + 1))
        [ "$i" -lt 50 ] || fail "HAProxy is not answering"
        sleep 0.1
    done
}

# post <address> <path and query>: prints the status.
post() { curl -sk -X POST --haproxy-clientip "$1" -o /dev/null -w '%{http_code}' "$URL$2"; }

# attack <n>: n failed logins from n addresses, on rotating login names;
# prints the statuses, one per line.
attack() {
    n=1
    while [ "$n" -le "$1" ]; do
        post "198.51.100.$n" "/api/login?user=user$((n % 5))&result=401"
        echo
        n=$((n + 1))
    done
}
count() { grep -c "^$1\$" "$2" || true; }
logged() { docker logs "$HAPROXY" 2>&1 | grep -c "$1" || true; }

# ------------------------------------------------------------- shadow ----
start ""
[ "$(post 192.0.2.10 "/api/login?user=alice")" = 200 ] || fail "shadow: the legitimate login should be served"
quiet=$(curl -sk --haproxy-clientip 192.0.2.77 "$URL/.bg/challenge")
case "$quiet" in
c1.*.*.14.*.*) ;;
*) fail "in quiet times a challenge should be of 14 bits: '$quiet'" ;;
esac
attack 80 > "$TMP/shadow"
[ "$(count 401 "$TMP/shadow")" = 80 ] || fail "shadow: every request should reach the application: $(sort "$TMP/shadow" | uniq -c | tr '\n' ' ')"
sleep 0.3
flagged=$(logged ' bg_flag=login ')
[ "$flagged" -ge 20 ] || fail "shadow: the attack should be marked in the log, $flagged request(s) are"
[ "$(logged ' bg_deny=1 ')" = 0 ] || fail "shadow: nothing should be refused"
echo "shadow mode:  80 attack requests, 80 reached the application, $flagged marked bg_flag=login, 0 refused"

# ------------------------------------------------------------ enforce ----
start 100
# before the attack: an established client, and a shop that takes orders
[ "$(post 192.0.2.10 "/api/login?user=alice")" = 200 ] || fail "the legitimate login should be served"
attack 100 > "$TMP/enforce"
passed=$(count 401 "$TMP/enforce"); refused=$(count 429 "$TMP/enforce")
[ "$((passed + refused))" = 100 ] || fail "unexpected statuses: $(sort "$TMP/enforce" | uniq -c | tr '\n' ' ')"
[ "$refused" -ge 30 ] || fail "the attack should be refused once it is seen, $refused request(s) were"
# it stays refused: without the report of refused requests, they would pass
# for answered requests that did not fail, and the score would fall back
[ "$(tail -30 "$TMP/enforce" | grep -c '^429$')" = 30 ] \
    || fail "the last 30 attack requests should all be refused: $(tail -30 "$TMP/enforce" | tr '\n' ' ')"
first=$(grep -n '^429$' "$TMP/enforce" | head -1 | cut -d: -f1)

# during the attack, with the same fingerprint:
established=$(post 192.0.2.10 "/api/login?user=alice")
[ "$established" = 200 ] || fail "the client that logged in before the attack should still be served, got $established"
partner=$(post 198.51.100.250 "/api/login?user=partner&result=401")
[ "$partner" = 401 ] || fail "an address of never-block.lst should reach the application, got $partner"
newcomer=$(post 192.0.2.77 "/api/login?user=bob")
[ "$newcomer" = 429 ] || fail "a newcomer with the attacker's fingerprint and no token should be refused, got $newcomer"

# The way out for the newcomer: a token. During the attack it costs more.
challenge=$(curl -sk --haproxy-clientip 192.0.2.77 "$URL/.bg/challenge")
case "$challenge" in
c1.*.*.20.*.*) ;;
*) fail "during the attack a challenge should be of 20 bits: '$challenge'" ;;
esac
t0=$(date +%s)
solution=$(solve "$challenge")
work=$(( $(date +%s) - t0 ))
: > "$TMP/jar"
code=$(curl -sk -X POST --haproxy-clientip 192.0.2.77 -c "$TMP/jar" -o /dev/null -w '%{http_code}' \
    -H "X-BG-Challenge: $challenge" -H "X-BG-Solution: $solution" "$URL/.bg/token")
[ "$code" = 200 ] || fail "the solved challenge should give a token, got $code"
with_token=$(curl -sk -X POST --haproxy-clientip 192.0.2.77 -b "$TMP/jar" -o /dev/null -w '%{http_code}' "$URL/api/login?user=bob")
[ "$with_token" = 200 ] || fail "the newcomer with a token should be served, got $with_token"

# The same token handed around: three more addresses are tolerated, then it
# is worn and its bearers are scored like the rest of the fingerprint.
: > "$TMP/shared"
n=101
while [ "$n" -le 110 ]; do
    curl -sk -X POST --haproxy-clientip "198.51.100.$n" -b "$TMP/jar" -o /dev/null -w '%{http_code}\n' \
        "$URL/api/login?user=user1&result=401" >> "$TMP/shared"
    n=$((n + 1))
done
[ "$(head -3 "$TMP/shared" | tr '\n' ' ')" = "401 401 401 " ] \
    || fail "a token seen from 4 addresses should still exempt: $(tr '\n' ' ' < "$TMP/shared")"
# the count of addresses is an estimate: the 5th may now and then pass for a 4th
[ "$(tail -5 "$TMP/shared" | grep -c '^429$')" = 5 ] \
    || fail "a token seen from more than 4 addresses should stop exempting: $(tr '\n' ' ' < "$TMP/shared")"
other_path=$(post 192.0.2.78 "/catalog")
[ "$other_path" = 200 ] || fail "a path that is not scored should be served, got $other_path"

sleep 0.3
docker kill -s USR1 "$AGENT" >/dev/null
sleep 0.3
denied=$(docker logs "$AGENT" 2>&1 | sed -n 's/.* denied=\([0-9]*\).*/\1/p' | tail -1)
in_log=$(logged ' bg_deny=1 ')
# the refusals of the attack, of the newcomer without a token, of the shared token
shared_refused=$(grep -c '^429$' "$TMP/shared")
[ "$denied" = "$in_log" ] && [ "$denied" -ge "$((refused + 1 + shared_refused))" ] \
    || fail "the agent should have been told of the $in_log refused requests of the log, says $denied"
docker logs "$HAPROXY" 2>&1 | grep -q 'user=partner.* bg_flag=login bg_deny=- ' \
    || fail "the never-block address should be marked and not refused in the log"

echo "--- HAProxy log: last passed, first refused, the established client, the partner, the newcomer without then with a token ---"
docker logs "$HAPROXY" 2>&1 | grep ' bg_score=' | grep -B1 -m1 ' bg_deny=1 ' | cut -c1-175
docker logs "$HAPROXY" 2>&1 | grep -E 'user=(alice|partner|bob)' | tail -4 | cut -c1-175

# --- agent frozen: no score, hence nothing refused ---
docker exec "$AGENT" sh -c 'kill -STOP $(pidof botguard)'
frozen=$(post 198.51.100.200 "/api/login?user=user1&result=401")
docker exec "$AGENT" sh -c 'kill -CONT $(pidof botguard)'
[ "$frozen" = 401 ] || fail "agent frozen: the request should reach the application, got $frozen"

echo "enforce 100%: 100 attack requests, $passed reached the application, $refused refused (from request $first on, and all of the last 30)"
echo "token:        14 bits in quiet times, 20 during the attack (solved in about $work s here); newcomer served with it; refused again once seen from more than 4 addresses"
echo "stage 3 example: OK (shadow marks without refusing; enforcement holds; established client and never-block address served; newcomer refused without a token and served with one; shared token refused; nothing refused without the agent)"

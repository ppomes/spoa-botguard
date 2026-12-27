#!/bin/sh
# Runs the stage 4 example for real: the agent and HAProxy 2.8 in two
# containers sharing one network namespace, then a client that asks for a
# challenge, solves it with the script the browsers get, and uses the token.
#
#   examples/stage4/check.sh
#
# Prerequisites: docker, curl, openssl, and node to run challenge.js (python3
# does the same work if node is missing, and then the script is not exercised).
# If Chromium is installed (CHROMIUM=/path/to/it, default "chromium"), the
# page is also loaded in it, headless: the script then runs in a real browser.
# Everything is local.
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
PORT=18445
AGENT=botguard-stage4-agent
HAPROXY=botguard-stage4-haproxy
TMP=""
PROFILE=""
CHROMIUM="${CHROMIUM:-chromium}"

# Runs on every exit, a failed set-up included: the exit status is preserved.
cleanup() {
    docker rm -f "$HAPROXY" "$AGENT" >/dev/null 2>&1 || true
    [ -z "$TMP" ] || rm -rf "$TMP"
    [ -z "$PROFILE" ] || rm -rf "$PROFILE"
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

# Answer to a challenge: with the script the browsers run, when node is there.
if command -v node >/dev/null 2>&1; then
    SOLVER="challenge.js under node"
    solve() {
        node -e 'console.log(require(process.argv[1]).solve(process.argv[2]))' "$HERE/challenge.js" "$1"
    }
elif command -v python3 >/dev/null 2>&1; then
    SOLVER="python3 (challenge.js NOT exercised)"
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
    -v "$HERE/botguard.conf:/etc/botguard/botguard.conf:ro" \
    botguard-agent /opt/botguard/botguard -l 127.0.0.1 -p 12345 -c /etc/botguard/botguard.conf >/dev/null
docker run -d --name "$HAPROXY" --network "container:$AGENT" \
    -v "$HERE/haproxy.cfg:/usr/local/etc/haproxy/haproxy.cfg:ro" \
    -v "$HERE/spoe-stage4.conf:/etc/haproxy/spoe-stage4.conf:ro" \
    -v "$HERE/challenge.js:/etc/haproxy/challenge.js:ro" \
    -v "$TMP/site.pem:/etc/haproxy/site.pem:ro" \
    haproxy:2.8 >/dev/null

URL="https://127.0.0.1:$PORT"
i=0
until curl -sk -o /dev/null "$URL/"; do
    i=$((i + 1))
    [ "$i" -lt 50 ] || fail "HAProxy is not answering"
    sleep 0.1
done

# status and body of a request: "<status> <body>"
get()  { curl -sk -o "$TMP/body" -w '%{http_code}' "$@" > "$TMP/code"; echo "$(cat "$TMP/code") $(cat "$TMP/body")"; }
last_field() { docker logs "$HAPROXY" 2>&1 | grep " $1=" | tail -1 | sed -n "s/.* $1=\([^ ]*\).*/\1/p"; }
stat() { docker logs "$AGENT" 2>&1 | sed -n "s/.* $1=\([0-9]*\).*/\1/p" | tail -1; }

# --- the page and the script ---
curl -sk "$URL/" | grep -q '/.bg/challenge.js' || fail "the page does not include the script"
curl -sk -D "$TMP/hdr" -o "$TMP/js" "$URL/.bg/challenge.js"
cmp -s "$TMP/js" "$HERE/challenge.js" || fail "the script is not served as it is"
grep -qi '^content-type: text/javascript' "$TMP/hdr" || fail "the script is not served as javascript"

# --- before: a login without a token ---
[ "$(get "$URL/api/login?user=alice")" = "200 ok" ] || fail "login without a token should be served"
sleep 0.3
[ "$(last_field token_ok)" = 0 ] || fail "token_ok should be 0 without a token"

# --- a challenge ---
r=$(get "$URL/.bg/challenge")
challenge=${r#200 }
case "$challenge" in
c1.*.*.14.*.*) ;;
*) fail "not a challenge of 14 bits: '$r'" ;;
esac
r2=$(get "$URL/.bg/challenge")
[ "$r2" != "$r" ] || fail "two challenges should differ"

# --- refusals ---
# token <solution> [curl options]: presents the challenge with that solution
token() { sol=$1; shift; get -X POST -H "X-BG-Challenge: $challenge" -H "X-BG-Solution: $sol" "$@" "$URL/.bg/token"; }

[ "$(get -H "X-BG-Challenge: $challenge" -H "X-BG-Solution: 0" "$URL/.bg/token")" = "405 POST only" ] || fail "a GET should not issue a token"
solution=$(solve "$challenge")
# The solver returns the smallest solution: the number below it is not one.
# If the smallest is 0, a letter that is no decimal number will do.
if [ "$solution" -gt 0 ]; then wrong=$((solution - 1)); else wrong=x; fi
: > "$TMP/jar"
r=$(token "$wrong" -c "$TMP/jar")
[ "$r" = "403 bad_solution" ] || fail "a wrong solution should be refused: '$r'"
! grep -q bg_token "$TMP/jar" || fail "a cookie was set on a refusal"
[ "$(get -X POST "$URL/.bg/token")" = "403 bad_challenge" ] || fail "no challenge should be refused"
[ "$(get -X POST -H "X-BG-Challenge: c1.1.2.3.4.5" -H "X-BG-Solution: 1" "$URL/.bg/token")" = "403 bad_challenge" ] || fail "a forged challenge should be refused"
# in the URL, as an access log would keep them: not read
[ "$(get -X POST "$URL/.bg/token?c=$challenge&s=$solution")" = "403 bad_challenge" ] || fail "challenge and solution in the URL should not be read"
# a challenge is bound to the TLS fingerprint: solved here, presented by another ClientHello
[ "$(token "$solution" --tls-max 1.2)" = "403 other_client" ] \
    || fail "a challenge solved for another TLS stack should be refused"

# --- the token ---
curl -sk -X POST -H "X-BG-Challenge: $challenge" -H "X-BG-Solution: $solution" \
    -c "$TMP/jar" -D "$TMP/hdr" -o "$TMP/body" "$URL/.bg/token"
grep -q '^HTTP/[0-9.]* 200' "$TMP/hdr" || fail "the solved challenge was not accepted: $(head -1 "$TMP/hdr") $(cat "$TMP/body")"
[ "$(cat "$TMP/body")" = 604800 ] || fail "the body should be the lifetime of the token"
cookie=$(grep -i '^set-cookie: bg_token=v1\.' "$TMP/hdr" | tr -d '\r') || fail "no bg_token cookie"
for attr in "Path=/" "Max-Age=604800" "Secure" "HttpOnly" "SameSite=Lax"; do
    case "$cookie" in
    *"; $attr"*) ;;
    *) fail "the cookie lacks $attr: $cookie" ;;
    esac
done
grep -qi '^cache-control: no-store' "$TMP/hdr" || fail "the token reply should not be cached"

# --- after: the same login, with the cookie ---
[ "$(get -b "$TMP/jar" "$URL/api/login?user=alice")" = "200 ok" ] || fail "login with the token should be served"
sleep 0.3
[ "$(last_field token_ok)" = 1 ] || fail "token_ok should be 1 with the issued token"
# the token does not travel: another TLS stack presenting it gets nothing
[ "$(get --tls-max 1.2 -b "$TMP/jar" "$URL/api/login?user=alice")" = "200 ok" ] || fail "login should be served"
sleep 0.3
[ "$(last_field token_ok)" = 0 ] || fail "token_ok should be 0 for another TLS stack"

echo "--- HAProxy log ---"
docker logs "$HAPROXY" 2>&1 | grep ' token_ok=' | cut -c1-200

docker kill -s USR1 "$AGENT" >/dev/null
sleep 0.3
[ "$(stat tokens_issued)" = 1 ] || fail "the agent should have issued 1 token, says $(stat tokens_issued)"
[ "$(stat issue_refused)" = 5 ] || fail "the agent should have refused 5 times, says $(stat issue_refused)"
[ "$(stat challenges)" = 2 ] || fail "the agent should have made 2 challenges, says $(stat challenges)"

# --- agent frozen: no challenge, no token, and the site is still served ---
docker exec "$AGENT" sh -c 'kill -STOP $(pidof botguard)'
c1=$(get "$URL/.bg/challenge")
c2=$(token "$solution")
c3=$(get -b "$TMP/jar" "$URL/api/login?user=alice")
docker exec "$AGENT" sh -c 'kill -CONT $(pidof botguard)'
[ "$c1" = "503 no challenge" ] || fail "agent frozen: expected 503 for a challenge, got '$c1'"
[ "$c2" = "503 no token" ] || fail "agent frozen: expected 503 for a token, got '$c2'"
[ "$c3" = "200 ok" ] || fail "agent frozen: the login should still be served, got '$c3'"

# --- a real browser, if there is one ---
# Three page loads with one profile: the page (the script gets a token), the
# login (the cookie is sent and verified), the page again (no new challenge).
BROWSER="no browser found: challenge.js not run in one"
if command -v "$CHROMIUM" >/dev/null 2>&1; then
    # a snap-packaged Chromium only sees a few directories of the home
    case "$(command -v "$CHROMIUM")" in
    /snap/*) PROFILE="$HOME/snap/chromium/common/botguard-stage4-check.$$" ;;
    *)       PROFILE="$TMP/profile" ;;
    esac
    browse() {
        timeout 60 "$CHROMIUM" --headless --disable-gpu --ignore-certificate-errors \
            --user-data-dir="$PROFILE" --virtual-time-budget="$1" --dump-dom "$2" >/dev/null 2>&1 || true
    }
    before_issued=$(stat tokens_issued)
    browse 15000 "$URL/"
    browse 3000 "$URL/api/login?user=browser"
    sleep 0.3
    docker kill -s USR1 "$AGENT" >/dev/null
    sleep 0.3
    # at least one: a headless Chromium may load the first page twice
    [ "$(stat tokens_issued)" -gt "$before_issued" ] || fail "the browser did not get a token"
    line=$(docker logs "$HAPROXY" 2>&1 | grep 'user=browser' | tail -1)
    case "$line" in
    *" token_ok=1 "*) ;;
    *) fail "the token of the browser was not verified: $line" ;;
    esac
    challenges=$(stat challenges)
    browse 5000 "$URL/"
    docker kill -s USR1 "$AGENT" >/dev/null
    sleep 0.3
    [ "$(stat challenges)" = "$challenges" ] || fail "the browser asked for a challenge again although it has a fresh token"
    BROWSER="and in $("$CHROMIUM" --version 2>/dev/null | head -1 | sed 's/ *$//')"
fi

echo "stage 4 example: OK (challenge solved with $SOLVER, $BROWSER; token issued, verified, refused elsewhere; served without the agent)"

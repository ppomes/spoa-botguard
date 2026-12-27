#!/bin/sh
# spoa-botguard bench: starts HAProxy 2.8 + the agent in two containers,
# replays the scenarios, writes the results to bench/out/, then stops everything.
#
#   bench/run.sh          normal binary (latency figures are meaningful)
#   bench/run.sh asan     ASan/UBSan binary (memory checking, latency figures not meaningful)
#   KEEP=1 bench/run.sh   leaves the containers running at the end, agent included
set -eu

MODE="${1:-normal}"
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
NET=botguard-net
SUBNET=172.31.250.0/24
AGENT_IP=172.31.250.10
PORT=18443

cleanup() {
    docker rm -f botguard-haproxy botguard-agent >/dev/null 2>&1 || true
    docker network rm "$NET" >/dev/null 2>&1 || true
}

# Runs on every exit, including a failed start under "set -e": the exit status
# of the script is preserved.
on_exit() {
    if [ "${KEEP:-0}" != 1 ]; then
        cleanup
    fi
}

mkdir -p "$HERE/out" "$HERE/certs"

# One run at a time: the containers, the network and the port have fixed names,
# so a second run would remove the first one's containers and each driver would
# then signal the other's agent. The lock is released when this shell exits.
if ! command -v flock >/dev/null 2>&1; then
    echo "flock not found (it comes with util-linux)" >&2
    exit 1
fi
exec 9>"$HERE/out/.lock"
if ! flock -n 9; then
    echo "another bench run is in progress (lock: $HERE/out/.lock)" >&2
    exit 1
fi

# Self-signed bench certificate (throwaway key, readable by the HAProxy container user).
if [ ! -s "$HERE/certs/botguard.pem" ]; then
    openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=botguard.test" \
        -keyout "$HERE/certs/key.pem" -out "$HERE/certs/cert.pem" 2>/dev/null
    cat "$HERE/certs/cert.pem" "$HERE/certs/key.pem" > "$HERE/certs/botguard.pem"
    chmod 644 "$HERE/certs/botguard.pem"
fi

docker build -q -t botguard-agent -f "$HERE/Dockerfile.agent" "$ROOT" >/dev/null

cleanup
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
docker network create --subnet "$SUBNET" "$NET" >/dev/null
docker run -d --name botguard-agent --init --network "$NET" --ip "$AGENT_IP" \
    --user "$(id -u):$(id -g)" \
    -v "$HERE/botguard.conf:/etc/botguard/botguard.conf:ro" \
    -v "$HERE/botguard-no-exemption.conf:/etc/botguard/botguard-no-exemption.conf:ro" \
    -v "$HERE/botguard-token.conf:/etc/botguard/botguard-token.conf:ro" \
    -v "$HERE/out:/out" \
    botguard-agent >/dev/null
docker run -d --name botguard-haproxy --network "$NET" \
    -p "127.0.0.1:$PORT:8443" \
    -v "$HERE/haproxy.cfg:/usr/local/etc/haproxy/haproxy.cfg:ro" \
    -v "$HERE/spoe-botguard.conf:/etc/botguard/spoe-botguard.conf:ro" \
    -v "$HERE/certs/botguard.pem:/etc/botguard/botguard.pem:ro" \
    haproxy:2.8 >/dev/null

status=0
python3 "$HERE/bench.py" --mode "$MODE" --port "$PORT" --out "$HERE/out" || status=$?

docker logs botguard-haproxy > "$HERE/out/haproxy-$MODE.log" 2>&1 || true
exit "$status"

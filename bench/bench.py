#!/usr/bin/env python3
"""spoa-botguard bench: replays the scenarios against HAProxy (container
botguard-haproxy) and drives the agent (container botguard-agent).

Started by bench/run.sh. All source addresses are fake (documentation ranges
198.51.100.0/24 and 203.0.113.0/24), announced to HAProxy with a PROXY v1 line
before the TLS handshake.
"""
import argparse
import hashlib
import json
import os
import shutil
import socket
import ssl
import statistics
import subprocess
import sys
import threading
import time
import urllib.request

HOST = "127.0.0.1"
AGENT = "botguard-agent"
HAPROXY = "botguard-haproxy"
UA_SCRIPT = "python-requests/2.31.0"
UA_CHROME = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
             "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
THRESHOLDS = (50, 80)

args = None
agent_starts = 0


def sh(cmd, check=True, **kw):
    return subprocess.run(cmd, check=check, capture_output=True, text=True, **kw)


# ---------------------------------------------------------------- agent ----
def agent_log_path():
    return os.path.join(args.out, f"agent-{args.mode}.log")


def agent_log():
    try:
        with open(agent_log_path(), errors="replace") as f:
            return f.read()
    except FileNotFoundError:
        return ""


def agent_start(conf="botguard.conf"):
    """Starts the agent in its container; stderr goes to bench/out/agent-MODE.log."""
    global agent_starts
    binary = "botguard-asan" if args.mode == "asan" else "botguard"
    log = f"/out/agent-{args.mode}.log"
    script = (f"/opt/botguard/{binary} -l 0.0.0.0 -p 12345 -c /etc/botguard/{conf} 2>>{log} & "
              f"echo $! > /tmp/bg.pid; wait $!; echo \"agent exit=$?\" >> {log}")
    sh(["docker", "exec", "-d", "-e", "ASAN_OPTIONS=detect_leaks=1:abort_on_error=0",
        AGENT, "sh", "-c", script])
    agent_starts += 1
    for _ in range(100):
        if agent_log().count("botguard listening") >= agent_starts:
            return
        time.sleep(0.05)
    raise RuntimeError("the agent did not start: " + agent_log()[-500:])


def agent_signal(sig):
    sh(["docker", "exec", AGENT, "sh", "-c", f"kill -{sig} $(cat /tmp/bg.pid)"])


def agent_stop():
    before = agent_log().count("agent exit=")
    agent_signal("TERM")
    for _ in range(200):
        if agent_log().count("agent exit=") > before:
            return
        time.sleep(0.05)
    raise RuntimeError("the agent did not stop")


def agent_leave_running():
    """KEEP=1: the stack outlives this driver, so it must still score. The run
    ends with the agent stopped, and a failure may leave it frozen: resume it
    if it is there, start it otherwise."""
    alive = sh(["docker", "exec", AGENT, "sh", "-c", "kill -CONT $(cat /tmp/bg.pid)"], check=False)
    if alive.returncode != 0:
        agent_start()


def agent_restart(conf="botguard.conf"):
    agent_stop()
    agent_start(conf)


def agent_stats():
    """Asks for the internal counters (SIGUSR1) and returns the 'stats' lines of
    that dump: the counters, then the timings if the agent has any sample."""
    before = agent_log().count("stats conns=")
    agent_signal("USR1")
    dump = []
    for _ in range(100):
        lines = [l for l in agent_log().splitlines() if l.startswith("stats ")]
        starts = [i for i, l in enumerate(lines) if l.startswith("stats conns=")]
        if len(starts) > before:
            # only the lines written after the counters of this dump: an
            # earlier dump left in the log must not be mixed with it
            dump = lines[starts[before]:starts[before] + 2]
            if len(dump) == 2:
                break
        time.sleep(0.05)
    return dump


# --------------------------------------------------------------- client ----
def ctx_script():
    """'Tool' TLS stack: default Python context, no ALPN."""
    c = ssl.create_default_context()
    c.check_hostname = False
    c.verify_mode = ssl.CERT_NONE
    return c


def ctx_app():
    """A different TLS stack: TLS 1.2 at most, restricted ciphers, ALPN http/1.1."""
    c = ctx_script()
    c.maximum_version = ssl.TLSVersion.TLSv1_2
    c.set_ciphers("ECDHE+AESGCM")
    c.set_alpn_protocols(["http/1.1"])
    return c


def parse_bg(header_block):
    bg = {}
    for line in header_block.split("\r\n"):
        if line.lower().startswith("x-bg:"):
            for kv in line.split(":", 1)[1].strip().split(";"):
                k, _, v = kv.partition("=")
                bg[k] = v
    return bg


def score_of(r):
    s = r["bg"].get("score", "")
    return int(s) if s.isdigit() else None


def connect(src, ctx):
    raw = socket.create_connection((HOST, args.port), timeout=10)
    raw.sendall(f"PROXY TCP4 {src} 192.0.2.1 40000 443\r\n".encode())
    return ctx.wrap_socket(raw)


def request(src, path, ua, ctx, cookie=None, method="POST"):
    """One connection, one HTTP/1.1 request. Returns status, agent variables, duration."""
    t0 = time.perf_counter()
    s = connect(src, ctx)
    hdrs = [f"{method} {path} HTTP/1.1", "Host: botguard.test", f"User-Agent: {ua}",
            "Accept: */*", "Content-Length: 0", "Connection: close"]
    if cookie:
        hdrs.append(f"Cookie: {cookie}")
    s.sendall(("\r\n".join(hdrs) + "\r\n\r\n").encode())
    data = b""
    while True:
        try:
            chunk = s.recv(65536)
        except (ssl.SSLError, OSError):
            break
        if not chunk:
            break
        data += chunk
    s.close()
    head = data.decode(errors="replace").split("\r\n\r\n", 1)[0]
    return {"status": int(head.split(" ", 2)[1]), "bg": parse_bg(head), "head": head,
            "ms": (time.perf_counter() - t0) * 1000.0, "src": src}


def curl(port, path, http2, ua=None):
    cmd = ["curl", "-sk", "-o", "/dev/null", "-D", "-", "-X", "POST", "--max-time", "10",
           "--http2" if http2 else "--http1.1"]
    if ua:
        cmd += ["-A", ua]
    out = sh(cmd + [f"https://{HOST}:{port}{path}"]).stdout
    head = out.replace("\r\n", "\n").replace("\n", "\r\n")
    return {"status": int(head.split(" ", 2)[1]), "bg": parse_bg(head), "ms": 0.0}


def s_client(port, path):
    req = (f"POST {path} HTTP/1.1\r\nHost: botguard.test\r\nUser-Agent: openssl-s_client\r\n"
           "Content-Length: 0\r\nConnection: close\r\n\r\n")
    out = sh(["openssl", "s_client", "-quiet", "-connect", f"{HOST}:{port}"],
             input=req, check=False).stdout
    # subprocess text mode has already converted the line endings
    head = out.replace("\r\n", "\n").split("\n\n", 1)[0].replace("\n", "\r\n")
    return {"status": int(head.split(" ", 2)[1]), "bg": parse_bg(head), "ms": 0.0}


def doc_addr(i):
    """i-th fake address: 198.51.100.1-254 then 203.0.113.1-254."""
    net = "198.51.100" if i < 254 else "203.0.113"
    return f"{net}.{i % 254 + 1}"


def summarize(name, client, results, naddr):
    scores = [score_of(r) for r in results]
    known = [s for s in scores if s is not None]
    row = {"scenario": name, "client": client, "requests": len(results), "addresses": naddr,
           "score_max": max(known) if known else None,
           "score_final": scores[-1], "final_reason": results[-1]["bg"].get("reason", ""),
           "fp": results[-1]["bg"].get("fp", ""), "final": results[-1]["bg"],
           "distinct_ja3": len({r["bg"].get("ja3", "") for r in results if r["bg"].get("ja3")}),
           "distinct_fp": len({r["bg"].get("fp", "") for r in results if r["bg"].get("fp")}),
           "no_agent_reply": sum(1 for r in results if r["bg"].get("err", "")),
           "statuses": {str(c): sum(1 for r in results if r["status"] == c)
                       for c in sorted({r["status"] for r in results})},
           "scores": scores}
    for t in THRESHOLDS:
        row[f"first_ge{t}"] = next((i + 1 for i, s in enumerate(scores) if s is not None and s >= t), None)
    return row


# --------------------------------------------- independent fingerprint check ----
def hello_fingerprints(data):
    """Computes, from a raw ClientHello (TLS record), without going through HAProxy
    or the agent: JA3, exact JA4 (FoxIO specification) and the variant that the
    agent can compute with HAProxy 2.8 (without signature algorithms)."""
    def grease(v):
        return (v & 0x0f0f) == 0x0a0a and (v >> 8) == (v & 0xff)

    def u16list(b):
        return [int.from_bytes(b[i:i + 2], "big") for i in range(0, len(b) - 1, 2)]

    h = data[5:]                       # TLS record header
    assert data[0] == 22 and h[0] == 1  # handshake, ClientHello
    p = 4
    version = int.from_bytes(h[p:p + 2], "big")
    p += 2 + 32
    p += 1 + h[p]                      # session id
    n = int.from_bytes(h[p:p + 2], "big")
    ciphers = [c for c in u16list(h[p + 2:p + 2 + n]) if not grease(c)]
    p += 2 + n
    p += 1 + h[p]                      # compression
    end = p + 2 + int.from_bytes(h[p:p + 2], "big")
    p += 2
    exts, groups, fmts, sigalgs, versions, alpn = [], [], [], [], [], b""
    while p < end:
        t = int.from_bytes(h[p:p + 2], "big")
        n = int.from_bytes(h[p + 2:p + 4], "big")
        body = h[p + 4:p + 4 + n]
        p += 4 + n
        if grease(t):
            continue
        exts.append(t)
        if t == 10:
            groups = [g for g in u16list(body[2:]) if not grease(g)]
        elif t == 11:
            fmts = list(body[1:])
        elif t == 13:
            sigalgs = [x for x in u16list(body[2:]) if not grease(x)]
        elif t == 43:
            versions = [x for x in u16list(body[1:]) if not grease(x)]
        elif t == 16 and len(body) > 3:
            alpn = body[3:3 + body[2]]
    j = lambda l: "-".join(str(x) for x in l)
    ja3_text = f"{version},{j(ciphers)},{j(exts)},{j(groups)},{j(fmts)}"

    ver = max(versions) if versions else version
    vcode = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3"}.get(ver, "00")
    if not alpn:
        acode = "00"
    elif chr(alpn[0]).isalnum() and chr(alpn[-1]).isalnum() and alpn[0] < 128 and alpn[-1] < 128:
        acode = chr(alpn[0]) + chr(alpn[-1])
    else:
        acode = alpn.hex()[0] + alpn.hex()[-1]
    hx = lambda l: ",".join(f"{x:04x}" for x in l)
    h12 = lambda t: hashlib.sha256(t.encode()).hexdigest()[:12] if t else "000000000000"
    part_a = f"t{vcode}{'d' if 0 in exts else 'i'}{min(len(ciphers), 99):02d}{min(len(exts), 99):02d}{acode}"
    part_b = h12(hx(sorted(ciphers)))
    ext_sorted = hx(sorted(e for e in exts if e not in (0, 16)))
    c_exact = h12(ext_sorted + ("_" + hx(sigalgs) if sigalgs and ext_sorted else ""))
    return {"ja3": hashlib.md5(ja3_text.encode()).hexdigest(),
            "ja4": f"{part_a}_{part_b}_{c_exact}",
            "ja4ns": f"{part_a}_{part_b}_{h12(ext_sorted)}",
            "extensions": len(exts), "psk": 41 in exts}


def read_hello(conn):
    data = b""
    conn.settimeout(5)
    while len(data) < 5 or len(data) < 5 + int.from_bytes(data[3:5], "big"):
        chunk = conn.recv(65536)
        if not chunk:
            break
        data += chunk
    return data


def hello_of_ctx(ctx):
    """Raw ClientHello of a Python TLS stack, captured by a local server."""
    srv = socket.socket()
    srv.bind((HOST, 0))
    srv.listen(1)
    raw = socket.create_connection(srv.getsockname())
    conn, _ = srv.accept()
    raw.setblocking(False)
    tls = ctx.wrap_socket(raw, do_handshake_on_connect=False)
    try:
        tls.do_handshake()
    except ssl.SSLWantReadError:
        pass
    data = read_hello(conn)
    conn.close()
    raw.close()
    srv.close()
    return data


class Sniffer(threading.Thread):
    """Local server that captures the ClientHello of every connection (browsers)."""

    def __init__(self, port):
        super().__init__(daemon=True)
        self.hellos = []
        self.srv = socket.socket()
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind((HOST, port))
        self.srv.listen(16)

    def run(self):
        while True:
            try:
                conn, _ = self.srv.accept()
            except OSError:
                return
            try:
                data = read_hello(conn)
                if len(data) > 5 and data[0] == 22:
                    self.hellos.append(hello_fingerprints(data))
            except (OSError, AssertionError, IndexError):
                pass
            finally:
                conn.close()


def check_fingerprints():
    """Compares the fingerprints returned by the agent with the reference, for two TLS stacks."""
    out = {}
    for name, mk, ua in (("tool stack", ctx_script, UA_SCRIPT), ("TLS 1.2 app stack", ctx_app, "MyApp/1.0")):
        ref = hello_fingerprints(hello_of_ctx(mk()))
        bg = request("203.0.113.240", "/api/login?result=200", ua, mk())["bg"]
        out[name] = {"ja3_reference": ref["ja3"], "ja3_agent": bg.get("ja3", ""),
                     "ja4ns_reference": ref["ja4ns"], "ja4ns_agent": bg.get("fp", ""),
                     "ja4_exact_reference": ref["ja4"],
                     "identical": ref["ja3"] == bg.get("ja3") and ref["ja4ns"] == bg.get("fp")}
    return out


# ------------------------------------------------------------ scenarios ----
def scenario_spread(name, ua, label):
    """a. Distributed credential guessing: 300 addresses, 1 request each, all 401."""
    ctx = ctx_script()
    users = ["alice", "bob", "carol", "dave", "erin"]
    res = [request(doc_addr(i), f"/api/login?user={users[i % 5]}&result=401", ua, ctx)
           for i in range(300)]
    return summarize(name, label, res, 300)


def scenario_legit(shim_base):
    """b. Legitimate traffic, played right after attack a1 (same agent state)."""
    rows = []
    plan = [200, 200, 401, 200, 200, 200]  # one failure out of six

    res = [curl(shim_base, f"/api/login?user=legit-h2&result={st}", True) for st in plan]
    rows.append(summarize("b", "curl HTTP/2 (1 address)", res, 1))
    res = [curl(shim_base + 1, f"/api/login?user=legit-h1&result={st}", False) for st in plan]
    rows.append(summarize("b", "curl HTTP/1.1 (1 address)", res, 1))
    ctx = ctx_app()
    res = [request(f"203.0.113.{203 + i % 2}", f"/api/login?user=legit-app&result={st}",
                   "MyApp/1.0", ctx) for i, st in enumerate(plan)]
    rows.append(summarize("b", "Python ssl, restricted TLS 1.2 (2 addresses)", res, 2))
    res = [s_client(shim_base + 2, f"/api/login?user=legit-ossl&result={st}") for st in plan]
    rows.append(summarize("b", "openssl s_client (1 address)", res, 1))
    # control: the tool of attack a1, for its part, is still scored high
    res = [request("198.51.100.77", "/api/login?user=zoe&result=401", UA_SCRIPT, ctx_script())]
    rows.append(summarize("b", "control: TLS stack of attack a1, one more request", res, 1))
    return rows


def scenario_series():
    """c. Serial creation: 30 POSTs on the same key_b, rotating addresses, all 200."""
    ctx = ctx_script()
    res = [request(f"203.0.113.{i + 1}", "/order?shop=4242&result=200", UA_SCRIPT, ctx)
           for i in range(30)]
    return summarize("c", "Python tool, 30 addresses, shop=4242", res, 30)


def scenario_token():
    """Step 2 (verification only): no token, valid token, tampered token, another client's token."""
    ctx = ctx_script()
    path = "/api/login?user=tok&result=200"
    r0 = request("203.0.113.50", path, UA_SCRIPT, ctx)
    fp = r0["bg"].get("fp", "")
    tok = sh(["docker", "exec", AGENT, "/opt/botguard/botguard", "-c", "/etc/botguard/botguard.conf",
              "-m", fp, "3600"]).stdout.strip()
    r1 = request("203.0.113.50", path, UA_SCRIPT, ctx, cookie=f"bg_token={tok}")
    r2 = request("203.0.113.50", path, UA_SCRIPT, ctx, cookie=f"bg_token={tok[:-1]}{'0' if tok[-1] != '0' else '1'}")
    r3 = request("203.0.113.51", path, "MyApp/1.0", ctx_app(), cookie=f"bg_token={tok}")
    return {"no_token": r0["bg"].get("token_ok"), "valid_token": r1["bg"].get("token_ok"),
            "tampered_token": r2["bg"].get("token_ok"), "token_other_tls_stack": r3["bg"].get("token_ok")}


def scenario_stage2():
    """Stage 2: a token expected on the login path only, and the outcome
    announced by the application behind an unchanging redirect."""
    ctx = ctx_script()
    res = {}
    # botguard-token.conf gives a weight to the lack of a token
    r = request("203.0.113.60", "/api/login?user=s2a&result=200", UA_SCRIPT, ctx)
    res["login_without_token"] = f"score={r['bg'].get('score')} reason={r['bg'].get('reason')}"
    r = request("203.0.113.60", "/order?shop=s2&result=200", UA_SCRIPT, ctx)
    res["order_without_token_not_expected"] = f"score={r['bg'].get('score')} reason={r['bg'].get('reason')}"

    def login(user, outcome):
        return request("203.0.113.61", f"/api/login?user={user}&outcome={outcome}", UA_SCRIPT, ctx)

    seen = [login("s2b", "failed") for _ in range(3)]
    r = login("s2b", "code")
    res["status_of_every_reply"] = sorted({x["status"] for x in seen + [r]})
    res["outcome_header_reaches_client"] = any("x-auth-outcome" in x["head"].lower() for x in seen + [r])
    res["after_3_failed"] = f"ka_fails={r['bg'].get('ka_fails')} src_ok={r['bg'].get('src_ok')}"
    r = login("s2b", "ok")
    res["after_1_code"] = f"ka_fails={r['bg'].get('ka_fails')} src_ok={r['bg'].get('src_ok')}"
    r = login("s2b", "ok")
    res["after_1_ok"] = f"ka_fails={r['bg'].get('ka_fails')} src_ok={r['bg'].get('src_ok')}"
    res["as_expected"] = (res["login_without_token"] == "score=30 reason=no_token" and
                          res["order_without_token_not_expected"] == "score=0 reason=-" and
                          res["status_of_every_reply"] == [302] and
                          not res["outcome_header_reaches_client"] and
                          res["after_3_failed"] == "ka_fails=3 src_ok=0" and
                          res["after_1_code"] == "ka_fails=3 src_ok=0" and
                          res["after_1_ok"] == "ka_fails=3 src_ok=1")
    return res


# -------------------------------------------------------- real browsers ----
NAV_PORTS = {"chrome": 19004, "chromium": 19005, "resumption": 19007,
             "established": 19010, "newcomer": 19011, "token": 19012}
FF_BASE, ROT_BASE, SNIFF_PORT, GECKO_PORT = 19020, 19100, 19090, 4445
ROT_N = 60


def nav_shim_specs():
    specs = [f"{NAV_PORTS['chrome']}=203.0.113.210", f"{NAV_PORTS['chromium']}=203.0.113.211",
             f"{NAV_PORTS['resumption']}=203.0.113.213:1", f"{NAV_PORTS['established']}=203.0.113.220",
             f"{NAV_PORTS['newcomer']}=203.0.113.221", f"{NAV_PORTS['token']}=203.0.113.222"]
    specs += [f"{FF_BASE + i}=203.0.113.212" for i in range(12)]
    specs += [f"{ROT_BASE + i}=198.51.100.{101 + i}" for i in range(ROT_N)]
    return specs


def parse_kv(text):
    return dict(kv.partition("=")[::2] for kv in text.split(";") if kv)


def chromium_family(browser, passes):
    """Runs a plan of passes in a Chromium-family browser (see browser_fetch.js)."""
    here = os.path.dirname(os.path.abspath(__file__))
    out = subprocess.run(["node", os.path.join(here, "browser_fetch.js")],
                         input=json.dumps({"browser": browser, "passes": passes}),
                         capture_output=True, text=True, timeout=600)
    if out.returncode != 0:
        raise RuntimeError("browser: " + out.stderr[-400:])
    res = []
    for r in json.loads(out.stdout):
        if r.get("error"):
            raise RuntimeError("browser: " + r["error"])
        if not r.get("sniff"):
            res.append({"status": r["status"], "bg": parse_kv(r["bg"]), "ms": 0.0, "pass": r["pass"]})
    return res


def firefox(paths_by_port, sniff_port):
    """Headless Firefox, driven by geckodriver (WebDriver). A different origin
    (port) per pass: each fetch therefore goes out on a fresh connection."""
    env = dict(os.environ, TMPDIR=os.path.join(args.out, "tmp"))
    os.makedirs(env["TMPDIR"], exist_ok=True)
    gecko = subprocess.Popen(["geckodriver", "--port", str(GECKO_PORT)], env=env,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def call(method, path, body=None):
        req = urllib.request.Request(f"http://127.0.0.1:{GECKO_PORT}{path}", method=method,
                                     data=None if body is None else json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json"})
        try:
            return json.load(urllib.request.urlopen(req, timeout=90))["value"]
        except urllib.error.HTTPError as e:
            return {"error": e.read().decode(errors="replace")[:200]}

    sid = None
    try:
        time.sleep(1.5)
        sess = call("POST", "/session", {"capabilities": {"alwaysMatch": {
            "acceptInsecureCerts": True, "moz:firefoxOptions": {"args": ["-headless"]}}}})
        sid = sess["sessionId"]
        version = sess["capabilities"].get("browserVersion", "?")
        script = ("const cb=arguments[arguments.length-1]; fetch(arguments[0],{method:'POST'})"
                  ".then(r=>cb({status:r.status,bg:r.headers.get('x-bg')||''}))"
                  ".catch(e=>cb({error:String(e)}))")
        res = []
        for port, path in paths_by_port:
            call("POST", f"/session/{sid}/url", {"url": f"https://localhost:{port}/noapi/page"})
            r = call("POST", f"/session/{sid}/execute/async", {"script": script, "args": [path]})
            if not isinstance(r, dict) or r.get("error"):
                raise RuntimeError(f"firefox: {r}")
            res.append({"status": r["status"], "bg": parse_kv(r["bg"]), "ms": 0.0})
        call("POST", f"/session/{sid}/url", {"url": f"https://localhost:{sniff_port}/"})
        return res, version
    finally:
        try:
            if sid:
                call("DELETE", f"/session/{sid}")
        finally:
            # always stop and reap the driver, even if the deletion timed out
            gecko.terminate()
            try:
                gecko.wait(timeout=10)
            except subprocess.TimeoutExpired:
                gecko.kill()
                gecko.wait()


def scenario_browsers():
    """Real headless browsers. Returns None if the tooling is not available."""
    if not os.environ.get("PLAYWRIGHT_CORE") or not shutil.which("node"):
        return None
    here = os.path.dirname(os.path.abspath(__file__))
    shim = subprocess.Popen([sys.executable, os.path.join(here, "proxyshim.py"), f"{HOST}:{args.port}"]
                            + nav_shim_specs())
    sniffer = None
    out = {"browsers": [], "notes": []}
    chrome = {"channel": os.environ.get("CHROME_CHANNEL", "chrome")}
    origin = lambda port: f"https://botguard.test:{port}"
    try:
        # inside the try: if the sniffer cannot bind, the shim is still stopped
        sniffer = Sniffer(SNIFF_PORT)
        sniffer.start()
        time.sleep(0.5)
        # --- n1: 12 fresh connections per browser, each browser from its own address ---
        agent_restart()
        families = [("Google Chrome (headless)", chrome, NAV_PORTS["chrome"])]
        chromium_path = os.environ.get("CHROMIUM_PATH", "/snap/bin/chromium")
        if os.path.exists(chromium_path):
            families.append(("Chromium (headless)", {"executablePath": chromium_path}, NAV_PORTS["chromium"]))
        for label, browser, port in families:
            before = len(sniffer.hellos)
            passes = [{"origin": origin(port), "path": "/api/login?user=nav&result=200"} for _ in range(12)]
            passes.append({"origin": origin(SNIFF_PORT), "sniff": True})
            row = summarize("n1", label, chromium_family(browser, passes), 1)
            row["reference"] = sniffer.hellos[before] if len(sniffer.hellos) > before else None
            out["browsers"].append(row)
        if shutil.which("geckodriver"):
            try:
                before = len(sniffer.hellos)
                res, version = firefox([(FF_BASE + i, "/api/login?user=nav&result=200") for i in range(12)],
                                       SNIFF_PORT)
                time.sleep(0.5)
                row = summarize("n1", f"Firefox {version} (headless, geckodriver)", res, 1)
                row["reference"] = sniffer.hellos[before] if len(sniffer.hellos) > before else None
                out["browsers"].append(row)
            except Exception as e:  # Firefox is optional: record it and carry on
                out["notes"].append(f"Firefox not measured: {str(e)[:200]}")
        else:
            out["notes"].append("Firefox not measured: geckodriver not found")

        # --- TLS session resumption: same context, connection cut between requests ---
        res = chromium_family(chrome, [{"origin": origin(NAV_PORTS["resumption"]),
                                        "path": "/api/login?user=nav&result=200", "repeat": 5, "gapMs": 1500}])
        out["resumption"] = [r["bg"].get("fp", "") for r in res]

        # --- n2: serial creation with a real Chrome, rotating addresses ---
        agent_restart()
        res = chromium_family(chrome, [{"origin": origin(ROT_BASE + i), "path": "/order?shop=777&result=200"}
                                       for i in range(30)])
        out["series"] = summarize("n2", "real Chrome, 30 addresses, same key_b, all 200", res, 30)

        # --- n3: credential guessing with a real Chrome + legitimate users of the same Chrome ---
        def mixed(conf, with_token):
            agent_restart(conf)
            r = {}
            login_ok = "/api/login?user={}&result=200"
            # before the attack: an established user logs in successfully twice
            chromium_family(chrome, [{"origin": origin(NAV_PORTS["established"]), "path": login_ok.format("established"),
                                      "repeat": 2}])
            attack = chromium_family(chrome, [{"origin": origin(ROT_BASE + i),
                                               "path": f"/api/login?user=v{i}&result=401"} for i in range(ROT_N)])
            r["attack"] = summarize("n3", f"real Chrome, {ROT_N} addresses, 1 login name per request, all 401",
                                     attack, ROT_N)
            passes = [{"origin": origin(NAV_PORTS["established"]), "path": login_ok.format("established")},
                      {"origin": origin(NAV_PORTS["newcomer"]), "path": login_ok.format("newcomer"), "repeat": 2}]
            if with_token:
                fp = attack[-1]["bg"]["fp"]
                tok = sh(["docker", "exec", AGENT, "/opt/botguard/botguard", "-c", f"/etc/botguard/{conf}",
                          "-m", fp, "3600"]).stdout.strip()
                passes.append({"origin": origin(NAV_PORTS["token"]), "path": login_ok.format("token"),
                               "cookie": f"bg_token={tok}"})
            after = chromium_family(chrome, passes)
            pick = lambda i: [(score_of(x), x["bg"].get("reason"), x["bg"].get("token_ok")) for x in after if x["pass"] == i]
            r["established"] = pick(0)
            r["newcomer"] = pick(1)
            r["token"] = pick(2) if with_token else None
            r["same_fingerprint"] = len({x["bg"].get("fp") for x in after + attack}) == 1
            return r

        out["mixed_with_exemption"] = mixed("botguard.conf", True)
        out["mixed_without_exemption"] = mixed("botguard-no-exemption.conf", False)
        return out
    finally:
        shim.terminate()
        try:
            shim.wait(timeout=10)
        except subprocess.TimeoutExpired:
            shim.kill()
            shim.wait()
        if sniffer is not None:
            sniffer.srv.close()


def render_browsers(nav):
    if nav is None:
        return ["### Real browsers", "", "Not run: set PLAYWRIGHT_CORE (path to playwright-core) "
                "and have node and Google Chrome available.", ""]
    out = ["### n1. Real browsers, 12 fresh connections each (all 200, 1 address per browser)", "",
           "| Browser | Distinct JA3 | Distinct counting fingerprints | Counting fingerprint (ja4ns, agent) | Exact JA4 (raw ClientHello, outside HAProxy) | agent ja4ns == recomputed | Max score |",
           "|---|---|---|---|---|---|---|"]
    for r in nav["browsers"]:
        ref = r.get("reference") or {}
        out.append(f"| {r['client']} | {r['distinct_ja3']} / {r['requests']} | {r['distinct_fp']} / {r['requests']} | "
                   f"`{r['fp']}` | `{ref.get('ja4', '-')}` | "
                   f"{'yes' if ref.get('ja4ns') == r['fp'] else 'NO' if ref else '-'} | {fmt(r['score_max'])} |")
    out += [""] + nav["notes"] + ["", "TLS session resumption (Chrome, same context, connection cut between requests):",
            "", "```"] + nav["resumption"] + ["```", ""]
    s = nav["series"]
    out += ["### n2 / n3. Real Chrome from rotating addresses", "",
            "| Scenario | Requests | 1st request >= 50 | 1st request >= 80 | Max score | Final reason | Final fp_ips | Distinct JA3 | Distinct counting fingerprints |",
            "|---|---|---|---|---|---|---|---|---|"]
    for label, r in (("n2. " + s["client"], s),
                     ("n3. " + nav["mixed_with_exemption"]["attack"]["client"], nav["mixed_with_exemption"]["attack"]),
                     ("n3 without exemption, same attack", nav["mixed_without_exemption"]["attack"])):
        out.append(f"| {label} | {r['requests']} | {fmt(r['first_ge50'])} | {fmt(r['first_ge80'])} | "
                   f"{fmt(r['score_max'])} | {fmt(r['final_reason'])} | {fmt(r['final'].get('fp_ips'))} | "
                   f"{r['distinct_ja3']} | {r['distinct_fp']} |")
    out += ["", "### n3. Legitimate users of the same Chrome, right after the attack (score, reason, token_ok)", "",
            "| User | exemption on (default) | exemption off |", "|---|---|---|"]
    a, b = nav["mixed_with_exemption"], nav["mixed_without_exemption"]
    out.append(f"| established (2 successful logins before the attack) | {a['established']} | {b['established']} |")
    out.append(f"| newcomer: 1st request, then 2nd after a success | {a['newcomer']} | {b['newcomer']} |")
    out.append(f"| newcomer with a valid token | {a['token']} | not run |")
    out.append("")
    out.append(f"Attacker and legitimate users have the same counting fingerprint: "
               f"{'yes' if a['same_fingerprint'] and b['same_fingerprint'] else 'no'}.")
    out.append("")
    return out


def haproxy_log_tail(n):
    out = sh(["docker", "logs", "--tail", str(n), HAPROXY], check=False)
    return [l for l in (out.stdout + out.stderr).splitlines() if "bg_score=" in l]


def scenario_agent_down():
    """d. Agent stopped (process killed), then agent frozen (SIGSTOP): requests go through."""
    ctx = ctx_script()
    plan = [200, 401] * 10

    def batch(n=20):
        return [request(f"203.0.113.{100 + i}", f"/api/login?user=d{i}&result={plan[i]}", UA_SCRIPT, ctx)
                for i in range(n)]

    def digest(label, res):
        ok = all(r["status"] == plan[i] for i, r in enumerate(res))
        return {"case": label, "requests": len(res), "statuses_match_backend": ok,
                "scored": sum(1 for r in res if score_of(r) is not None),
                "bg_err_set": sum(1 for r in res if r["bg"].get("err", "")),
                "bg_err_values": sorted({r["bg"].get("err", "") for r in res}),
                "ms_median": round(statistics.median(r["ms"] for r in res), 1),
                "ms_max": round(max(r["ms"] for r in res), 1)}

    out = {"cases": []}
    out["cases"].append(digest("agent running (baseline)", batch()))
    agent_stop()
    out["cases"].append(digest("agent stopped (connection refused)", batch()))
    time.sleep(0.3)
    out["haproxy_log_agent_stopped"] = haproxy_log_tail(3)
    agent_start()
    out["cases"].append(digest("agent restarted", batch()))
    agent_signal("STOP")
    out["cases"].append(digest("agent frozen (SIGSTOP, timeout processing 20 ms)", batch()))
    time.sleep(0.3)
    out["haproxy_log_agent_frozen"] = haproxy_log_tail(3)
    agent_signal("CONT")
    time.sleep(0.5)
    out["cases"].append(digest("agent resumed (SIGCONT)", batch()))
    return out


def pct(values, p):
    v = sorted(values)
    return v[min(len(v) - 1, int(len(v) * p / 100))]


def recv_some(sock):
    """One recv(); an empty result means the peer closed the connection, which
    would otherwise make a 'read until complete' loop spin forever."""
    chunk = sock.recv(65536)
    if not chunk:
        raise ConnectionError("connection closed before the response was complete")
    return chunk


def scenario_latency(n=3000, warmup=200):
    """Added latency: one persistent TLS connection, alternating between a path
    with SPOE (/api/login: check-request + report-response) and a path without
    (/noapi/login), same dummy backend."""
    s = connect("203.0.113.250", ctx_app())

    def rq(path):
        t0 = time.perf_counter_ns()
        s.sendall((f"POST {path} HTTP/1.1\r\nHost: botguard.test\r\nUser-Agent: bench-latency/1.0\r\n"
                   "Content-Length: 0\r\n\r\n").encode())
        data = b""
        while b"\r\n\r\n" not in data:
            data += recv_some(s)
        head, _, body = data.partition(b"\r\n\r\n")
        clen = 0
        for line in head.split(b"\r\n"):
            if line.lower().startswith(b"content-length:"):
                clen = int(line.split(b":")[1])
        while len(body) < clen:
            body += recv_some(s)
        return (time.perf_counter_ns() - t0) / 1000.0, head

    with_spoe, without = [], []
    try:
        for i in range(n + warmup):
            a, head = rq("/api/login?result=200")
            b, _ = rq("/noapi/login?result=200")
            if i == warmup and b"score=0" not in head:
                raise RuntimeError("the SPOE path is not scored: " + head.decode(errors="replace"))
            if i >= warmup:
                with_spoe.append(a)
                without.append(b)
    finally:
        s.close()
    stats = agent_stats()
    return {"requests_per_path": n,
            "with_spoe_us": {"p50": round(pct(with_spoe, 50)), "p99": round(pct(with_spoe, 99))},
            "without_spoe_us": {"p50": round(pct(without, 50)), "p99": round(pct(without, 99))},
            "added_us": {"p50": round(pct(with_spoe, 50) - pct(without, 50)),
                         "p99": round(pct(with_spoe, 99) - pct(without, 99))},
            "agent": stats}


# ----------------------------------------------------------------- main ----
def wait_haproxy():
    for _ in range(100):
        try:
            r = request("203.0.113.254", "/noapi/ping", "bench", ctx_script(), method="GET")
            if r["status"] == 200:
                return
        except (OSError, ssl.SSLError, IndexError, ValueError):
            pass
        time.sleep(0.1)
    raise RuntimeError("HAProxy is not responding: " + sh(["docker", "logs", HAPROXY], check=False).stderr[-800:])


def fmt(v):
    return "-" if v is None or v == "" else str(v)


def render(rows, down, lat, token, stage2, checks, nav):
    out = [f"## Bench results ({args.mode} mode)", "",
           "| Scenario | Client | Requests | Addresses | 1st request >= 50 | 1st request >= 80 | Max score | Final reason | Final fp_ips | Distinct JA3 | Distinct counting fingerprints | Counting fingerprint (ja4ns) |",
           "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        out.append(f"| {r['scenario']} | {r['client']} | {r['requests']} | {r['addresses']} | "
                   f"{fmt(r['first_ge50'])} | {fmt(r['first_ge80'])} | {fmt(r['score_max'])} | "
                   f"{fmt(r['final_reason'])} | {fmt(r['final'].get('fp_ips'))} | {r['distinct_ja3']} | "
                   f"{r['distinct_fp']} | `{fmt(r['fp'])}` |")
    out += [""] + render_browsers(nav)
    out += ["### d. Agent unavailable", "",
            "| Case | Requests | Statuses match the backend | Requests scored | bg_err set | bg_err value | Median duration (ms) | Max duration (ms) |",
            "|---|---|---|---|---|---|---|---|"]
    for c in down["cases"]:
        out.append(f"| {c['case']} | {c['requests']} | {'yes' if c['statuses_match_backend'] else 'NO'} | "
                   f"{c['scored']} | {c['bg_err_set']} | {','.join(v for v in c['bg_err_values'] if v) or '-'} | "
                   f"{c['ms_median']} | {c['ms_max']} |")
    out += ["", "HAProxy log, agent stopped:", "", "```"] + down["haproxy_log_agent_stopped"] + ["```", ""]
    out += ["HAProxy log, agent frozen:", "", "```"] + down["haproxy_log_agent_frozen"] + ["```", ""]
    out += ["### Latency added by SPOE (persistent connection, "
            f"{lat['requests_per_path']} requests per path)", "",
            "| Path | Median (us) | 99th percentile (us) |", "|---|---|---|",
            f"| with SPOE (2 messages: request + response) | {lat['with_spoe_us']['p50']} | {lat['with_spoe_us']['p99']} |",
            f"| without SPOE | {lat['without_spoe_us']['p50']} | {lat['without_spoe_us']['p99']} |",
            f"| difference | {lat['added_us']['p50']} | {lat['added_us']['p99']} |", "",
            "Agent counters at the end of the measurement:", "", "```"] + lat["agent"] + ["```", ""]
    out += ["### Token (verification only)", "", "```", json.dumps(token, ensure_ascii=False), "```", ""]
    out += ["### Stage 2: token expected per path, outcome announced by the application", "", "```"] + \
           [f"{k}: {v}" for k, v in stage2.items()] + ["```", ""]
    out += ["### Checks", "", "```"] + [f"{k}: {v}" for k, v in checks.items()] + ["```", ""]
    return "\n".join(out)


def main():
    global args
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", default="normal", choices=["normal", "asan"])
    ap.add_argument("--port", type=int, default=18443)
    ap.add_argument("--out", required=True)
    ap.add_argument("--shim-base", type=int, default=19001)
    args = ap.parse_args()

    open(agent_log_path(), "w").close()
    here = os.path.dirname(os.path.abspath(__file__))
    shim = subprocess.Popen([sys.executable, os.path.join(here, "proxyshim.py"), f"{HOST}:{args.port}",
                             f"{args.shim_base}=203.0.113.201", f"{args.shim_base + 1}=203.0.113.202",
                             f"{args.shim_base + 2}=203.0.113.205"])
    try:
        wait_haproxy()
        rows = []
        agent_start()
        print("a1...", flush=True)
        rows.append(scenario_spread("a1", UA_SCRIPT, "Python tool, honest UA, 5 login names"))
        print("b...", flush=True)
        rows += scenario_legit(args.shim_base)
        agent_restart()
        print("a2...", flush=True)
        rows.append(scenario_spread("a2", UA_CHROME, "same tool, spoofed Chrome UA, HTTP/1.1"))
        agent_restart()
        print("c...", flush=True)
        rows.append(scenario_series())
        agent_restart()
        print("token...", flush=True)
        token = scenario_token()
        agent_restart("botguard-token.conf")
        print("stage 2...", flush=True)
        stage2 = scenario_stage2()
        agent_restart()
        print("browsers...", flush=True)
        nav = scenario_browsers()
        agent_restart()
        ja3 = check_fingerprints()
        agent_restart()
        print("d...", flush=True)
        down = scenario_agent_down()
        agent_restart()
        print("latency...", flush=True)
        lat = scenario_latency(n=3000 if args.mode == "normal" else 500)
        agent_stop()

        log = agent_log()
        exits = [l for l in log.splitlines() if l.startswith("agent exit=")]
        checks = {
            "agent starts": agent_starts,
            "agent exit codes": " ".join(e.split("=")[1] for e in exits),
            "agent JA3 and ja4ns == recomputed outside HAProxy": "; ".join(
                f"{k}: {'yes' if v['identical'] else 'NO'} ({v['ja3_agent']} / {v['ja4ns_agent']}, "
                f"exact JA4 {v['ja4_exact_reference']})" for k, v in ja3.items()),
            "AddressSanitizer reports": log.count("ERROR: AddressSanitizer"),
            "LeakSanitizer reports": log.count("ERROR: LeakSanitizer"),
            "UBSan errors (runtime error)": log.count("runtime error"),
        }
        report = render(rows, down, lat, token, stage2, checks, nav)
        print(report)
        with open(os.path.join(args.out, f"results-{args.mode}.md"), "w") as f:
            f.write(report + "\n")
        with open(os.path.join(args.out, f"results-{args.mode}.json"), "w") as f:
            json.dump({"rows": rows, "down": down, "latency": lat, "token": token, "stage2": stage2, "ja3": ja3, "browsers": nav,
                       "checks": checks},
                      f, indent=1, ensure_ascii=False)
        bad = any(e != "agent exit=0" for e in exits) or not all(v["identical"] for v in ja3.values()) or checks["AddressSanitizer reports"] or \
            checks["LeakSanitizer reports"] or checks["UBSan errors (runtime error)"] or \
            not stage2["as_expected"]
        return 1 if bad else 0
    finally:
        shim.terminate()
        if os.environ.get("KEEP") == "1":
            try:
                agent_leave_running()
            except Exception as e:
                print(f"KEEP=1: the agent of the kept stack is NOT running: {e}", file=sys.stderr)


if __name__ == "__main__":
    sys.exit(main())

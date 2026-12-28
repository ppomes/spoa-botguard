# spoa-botguard (prototype)

A SPOE agent for HAProxy, written in C11, that **scores** sensitive requests
using signals other than the IP address (TLS fingerprint, application keys,
client consistency). It blocks nothing: it returns variables, HAProxy logs and
decides.

Scope: the five stages of the requirements specification
(`SPECIFICATION.md`): the fingerprint alone as a log field (stage 0, see
"Stage 0: observe first"), then fingerprint, counters and score (stage 1), the
verification of the challenge token (stage 2), an example of HAProxy rules
that refuse path by path and gradually (stage 3, see "Stage 3: refusing"), and
the issuance of the token against a proof of work (stage 4, see "Stage 4:
issuing the token"); plus the replay of recorded requests through the scoring
engine (see "Replaying logs"). The agent itself still blocks nothing, and no
threshold here was measured on real traffic. This is a measurement prototype,
not a production-ready component.

## Building and testing

Dependencies: libc, libm, libcrypto (OpenSSL ≥ 3.0, `libssl-dev` headers), gcc, make.

```sh
make            # ./botguard binary (-Wall -Wextra -Werror, PIE, RELRO, stack protector)
make test       # unit tests, deterministic fuzz of the decoder, pipelining test, replay, under ASan/UBSan
make test-tools # the log converter (needs python3) and the browser script (with node)
./botguard -l 127.0.0.1 -p 12345 -c bench/botguard.conf
```

Add `-d` to get one log line per scored request on stderr.

Signals: `SIGHUP` reloads the configuration, `SIGUSR1` writes the internal
counters to stderr (including frame processing time, and how many scored
requests carried a valid token, one that is not valid, or none), `SIGTERM`
shuts down cleanly.

### Debian package

`debian/` builds a binary package. It was built, tested and installed in
containers of Debian 12 and 13 and of Ubuntu 22.04 and 24.04; it needs
debhelper 13.3 or later:

```sh
sudo apt install build-essential debhelper libssl-dev
dpkg-buildpackage -us -uc -b      # runs "make test"; the .deb lands in the parent directory
sudo apt install ../spoa-botguard_*.deb
```

What it installs:

- `/usr/sbin/spoa-botguard` (the `botguard` binary, under a name long enough
  for a system-wide command) and `/usr/bin/spoa-botguard-haproxy2events` (the
  log converter, which needs python3), each with a manual page;
- a systemd unit, `spoa-botguard.service`, started and enabled on
  installation. It runs as its own unprivileged `spoa-botguard` user and
  listens on 127.0.0.1:12345; the options are in `/etc/default/spoa-botguard`;
- `/etc/spoa-botguard/botguard.conf`, readable by root and by the service
  only because it holds `token_secret`. It is installed with no secret, so no
  token is issued or accepted until one is set. `systemctl reload
  spoa-botguard` rereads it;
- this guide, the specification and `examples/` under
  `/usr/share/doc/spoa-botguard/`.

The tests are built with the address sanitizer. That of gcc 12 (Debian 12)
does not stand the address randomization of recent kernels: on such a kernel
(a Debian 12 container on a newer host, for instance) the tests, or any
sanitized program, crash at random or hang. `setarch -R dpkg-buildpackage ...`
builds there; in a Docker container `setarch -R` is itself refused unless the
container is started with `--security-opt seccomp=unconfined`. A Debian 12 on
its own kernel is not concerned.

The package does not touch the HAProxy configuration. `systemctl kill -s USR1
spoa-botguard` writes the counters to the journal.

## Running the bench

Prerequisites: docker, python3, curl, openssl, flock (util-linux). Everything
is local; the only "client" addresses are documentation addresses announced
through PROXY v1.

```sh
bench/run.sh          # normal binary; results in bench/out/results-normal.md
bench/run.sh asan     # same bench with the agent built with ASan/UBSan
KEEP=1 bench/run.sh   # leaves the containers running so you can look around

# to also play the "real browsers" scenarios (optional):
PLAYWRIGHT_CORE=/path/to/node_modules/playwright-core bench/run.sh
```

The script builds the `botguard-agent` image (Debian trixie, compiles and
runs `make test`), creates the `botguard-net` network, starts `botguard-agent`
and `botguard-haproxy` (official `haproxy:2.8` image, port published on
`127.0.0.1:18443` only), replays the scenarios (~40 s, ~1 min 30 with the
browsers), then removes the containers and the network. The `botguard-agent`
image stays in the cache (`docker rmi botguard-agent` to remove it).

Browser scenarios: they need `node`, `playwright-core` (only as a driver: no
browser is downloaded), Google Chrome (`chrome` channel, or `CHROME_CHANNEL`),
and optionally Chromium (`CHROMIUM_PATH`, default `/snap/bin/chromium`) and
Firefox with `geckodriver` in the PATH. The browsers run headless, on the host,
through `bench/proxyshim.py`.

Files produced in `bench/out/`: `results-MODE.md` (tables),
`results-MODE.json` (every score, request by request), `haproxy-MODE.log`
(full HAProxy log), `agent-MODE.log` (agent stderr).

## How it works

```
client --PROXY v1 + TLS--> HAProxy 2.8 --SPOP/TCP--> botguard
                              |   <-- txn.bg.score, txn.bg.reason, txn.bg.fp, ...
                              +--> dummy application (401 or 200)
```

- `bench/haproxy.cfg` only calls the agent on `POST /api/login` (key_a =
  `?user=`) and `POST /order` (key_b = `?shop=`), through `send-spoe-group`.
- `check-request` message: the arguments from section 4 of the requirements
  specification, plus `tls_proto` (`ssl_fc_protocol`). The agent computes the
  fingerprints, increments the counters and returns the variables.
- `report-response` message: HTTP status, address, fingerprint and keys. A 401
  or a 403 increments the **failures** of the fingerprint and of key_a; a
  2xx/3xx is recorded as a **success** of the (fingerprint, address) pair.
- Two optional arguments keep the site's knowledge in the HAProxy
  configuration (see "Stage 2" below): `token_required` on `check-request`
  and `outcome` on `report-response`.
- Variables returned (transaction scope, `bg` prefix): `fp`, `ja3`, `score`,
  `reason`, `token_ok`, `fp_rate`, `fp_ips`, `key_a_rate`, `key_b_rate`, and
  three additions that are useful in the log: `fp_fails`, `key_a_fails`,
  `src_ok`. What decides (`score`, `reason`, the token, the fingerprints)
  comes first in the reply; with a very small negotiated frame size (HAProxy
  allows down to 256 bytes, its default is 16 kB) the counters that do not
  fit are left out, hence not set.

### Stage 0: observe first

Before any score, the question is whether attacks group by fingerprint at all.
`examples/stage0/` answers it with logs only:

- `fingerprint` message: the TLS fields of `check-request` and nothing else. The
  agent returns `fp` and `ja3` and touches no counter and no score. The two
  variables are set at **session** scope (`sess.bg.fp`, `sess.bg.ja3`), because
  they describe the TLS connection: HAProxy asks on the first request of each
  connection only, and again only if the agent did not answer. Nothing is set
  when no fingerprint can be computed.
- `examples/stage0/haproxy.cfg` logs both fingerprints on every request and
  keeps two counters per fingerprint in a `stick-table` (request rate, rate of
  401/403 responses). It blocks nothing, and requests go through without a
  fingerprint when the agent does not answer.
- What the logs cannot give live, they give offline: the number of distinct
  addresses per fingerprint is a `sort | uniq` away, since each line carries
  the address and the fingerprint.

```sh
examples/stage0/check.sh   # runs the example in two containers and checks its log
```

The script sends 5 requests over 3 connections and checks the fingerprints
logged, the per-fingerprint counters, that the agent was called 3 times and
not 5, and that a request is still served while the agent is frozen. It is not
part of `make test` (it needs docker).

### Replaying logs

No threshold should block anything before it has been tried on recorded
traffic. `botguard -r` reads requests from a file, one per line, and passes
them through the same engine as the agent, with **their** clock instead of the
clock of the machine: days of traffic replay in seconds, and the same file
always gives the same report.

```sh
tools/haproxy2events.py --method POST --path /api/login --path /order \
    --key-a-param user:/api/login --key-b-param shop:/order haproxy.log > events.txt
./botguard -c botguard.conf -r events.txt            # report for scores >= 50 and >= 80
./botguard -c botguard.conf -r events.txt -t 60 -d   # another threshold, one line per event
```

For each threshold the report gives the number of requests at or above it, the
dominant signal, the fingerprints, addresses and keys involved, and what
matters most before blocking anything: the **successful traffic that would have
been caught**. That is the caught requests that themselves succeeded (a
2xx/3xx, or the `ok` outcome announced by the application), and
the caught addresses and `key_a` values that have a success anywhere in the
file. These are candidates for a false positive, not proven ones: an attacker
who ends up guessing a password is listed too.

- Event format: `key=value` pairs, `ts` (Unix time) being the only required
  one; `src`, `fp`, `status`, `outcome`, `key_a`, `key_b`, `ua`, `http_ver`,
  `alpn`, `token`, `token_required` are used when present. The format is described at the top of
  `src/replay.c`. The fingerprint is taken as logged: no TLS field is needed.
- `tools/haproxy2events.py` converts HAProxy logs. It is a separate script
  because the log format belongs to the site; it reads the format of
  `examples/stage0/haproxy.cfg` and `bench/haproxy.cfg`, and takes the keys
  from a log field or from a query-string parameter, read as HAProxy's `urlp`
  reads it (first occurrence, not URL-decoded) and, with `NAME:PATH`, on one
  path only. A line holding a control character is not converted.
- Only the requests the agent would be asked about belong in the event file:
  select them with `--path` and `--method`.
- What a replay cannot reproduce: a signal whose input was not logged, and
  the exact interleaving of concurrent requests, since each response is
  reported right after its request. Without a `ua` field the inconsistency
  signal never fires. An event without a `token` field is scored as a request
  **without a valid token**: if clients did carry valid tokens that were not
  logged, the replay adds `w_no_token` to their score and withholds the
  exemption a token gives, so it overstates. The estimate of distinct addresses uses a fixed hash
  key instead of the agent's random one, so a score near a threshold can differ
  by a few points from the one the agent gave live.

Checked against the bench, on three runs: of the requests of a `bench/run.sh`
log that went to the agent (3,961, then 3,969 once the stage 2 scenario was
added), all but 40 got a score live (the agent is stopped during one
scenario). Converted and replayed, about 97 % of them get the same score
(3,809, 3,799 and 3,793). The others are explained by what the bench does and
a replay does not (the agent is restarted between scenarios, which resets its
counters, and two scenarios run with another configuration file) and by the
hash key, which the live agent draws at random. Of the requests scored 50 or
more live (578 or 579), all but at most one are also at 50 or more in the
replay; of those at 80 or more (551), all are on two runs and all but one on
the third, where a request scored 82 live gets 79. The replay catches more
(637 to 654 at 50 or more), because its counters are never reset.

### Stage 2: where a token is expected, and what the application says

Two things only the site knows, and that HAProxy passes on as optional
arguments (`bench/haproxy.cfg` and `bench/spoe-botguard.conf` show both):

- **Which requests are expected to carry a token.** A partner calling an API
  without a browser never will. `check-request` accepts `token_required`, a
  boolean: when HAProxy sends false, the lack of a valid token adds nothing
  to the score. The token is verified all the same and `token_ok` returned.
  Absent, a token is expected. The list of paths therefore lives in an ACL,
  next to the other path rules, and not in the agent:

  ```
  http-request set-var(txn.bg_token_req) bool(false) if is_order_path
  # spoe-message check-request: ... token_required=var(txn.bg_token_req)
  ```

- **How the action ended.** A login form may answer with the same redirect
  whether the password was right or wrong: the status then says nothing.
  `report-response` accepts `outcome`, a string that the application sets in
  a response header: `ok` counts as a success, `failed` as a failure, any
  other value (an intermediate step, say `code`) as neither, whatever the
  status. Absent or empty, the status decides as before. The comparison is
  exact (lower case). HAProxy removes the header before the client sees it,
  and logs `ok`, `failed` or `other`, so that a replay of the log counts as
  the agent did:

  ```
  http-response set-var(txn.bg_outcome) res.hdr(X-Auth-Outcome)
  http-response del-header X-Auth-Outcome
  http-response set-var(txn.bg_outcome_log) str(other) if { var(txn.bg_outcome) -m len ge 1 }
  http-response set-var(txn.bg_outcome_log) var(txn.bg_outcome) if { var(txn.bg_outcome) -m str ok failed }
  http-response send-spoe-group botguard grp-report if ...
  # spoe-message report-response: ... outcome=var(txn.bg_outcome)
  ```

To measure who has no token before giving the signal any weight: the three
`token_*` counters of the agent (`SIGUSR1`), the `token_ok` variable in the
log, and the `tokens:` line of a replay report.

### Stage 3: refusing, path by path and gradually

The agent scores; refusing is a matter of HAProxy rules. `examples/stage3/`
holds a HAProxy 2.8 configuration for it, and `check.sh`, which plays the same
attack against it in shadow mode and with enforcement.

- **One threshold per path.** A request at or above the threshold of its path
  is marked (`bg_flag=login` in the log).
- **Shadow first, then a share.** `BG_ENFORCE_PCT`, an environment variable of
  HAProxy, is the percentage of marked requests that get a 429. At 0, the
  default, nothing is refused and the log says what would be. Raise it step by
  step.
- **A list of addresses that are never refused** (`never-block.lst`): partners
  and integrations. They are still scored, marked and logged.
- **A refused request is reported to the agent**, with the `report-denied`
  message. It never gets a response from the application, so nothing else
  would be reported for it, and it would pass for a request that was answered
  and did not fail: the failure rate of the fingerprint would fall, and the
  attack would be let in again. Checked by removing the rule: every other
  request then goes through.
- **A refusal is neither a failure nor a success.** The agent weighs the
  failures of a fingerprint against the requests that were *answered*
  (`bg.fp_rate` minus `bg.fp_denied`). Counting refusals as failures would be
  simpler and wrong: once an attack is over, the visitors still refused would
  keep the failure rate up by being refused, and the refusals would never stop.
- **Keep a share going through.** Below 100 %, the requests let through keep
  telling the agent what is going on: failures while the attack lasts,
  successes once it is over, and the refusals stop. At 100 % nothing is
  answered any more: the points that come from failures (`fp_spread`) go when
  the last answered failures leave the window (5 minutes), and come back at
  the first new failure if the attack is still there.
- **That holds for the failures only.** A refused request is still a request:
  it counts in the rates (`key_a_rate`, `key_b_rate`, `fp_rate`), so a client
  refused for its rate stays refused for as long as it keeps that rate.
- If a `report-denied` is lost (agent restarted, timeout), the refusal stands
  and the agent misses it: one request then passes for answered.
- When the agent does not answer there is no score, hence nothing refused.

What `check.sh` shows, with one client failing to log in from 100 addresses
and `BG_ENFORCE_PCT=100`: on the run quoted here the first 36 requests reach the
application (the spread signal needs about 40 addresses to reach 80, and the
count of addresses is an estimate that varies a little from run to run), the
64 that follow are refused, the last 30 without exception. Meanwhile the client that had logged
in before the attack is served, and so is an address of the list. A newcomer
with the same fingerprint and no token is **refused**: this is the limitation
described in "What the stable fingerprint cannot tell apart", and the reason
why the specification makes the token a prerequisite for refusing on a
fingerprint. The example therefore includes the token paths of stage 4: with
a token, the same newcomer is served (see "A token is one client" below).

The thresholds of the example (80 and 60) are placeholders. Replay your own
logs (`botguard -r`) before choosing yours, and before raising
`BG_ENFORCE_PCT`.

### Stage 4: issuing the token

A browser gets its token by doing a little work, with no page in between and
nothing stored on the agent. `examples/stage4/` holds a HAProxy 2.8
configuration, the script that the pages include, and `check.sh`, which runs
the whole exchange for real.

```
GET  /.bg/challenge.js   the script (examples/stage4/challenge.js), served by HAProxy
GET  /.bg/challenge      -> c1.<expiry>.<nonce>.<bits>.<link>.<signature>
POST /.bg/token          with the headers X-BG-Challenge and X-BG-Solution
                         -> Set-Cookie: bg_token=v1...; Secure; HttpOnly; SameSite=Lax
```

Challenge and solution travel in request headers and not in the URL, which is
what access logs keep.

- Two messages: `get-challenge` returns `bg.challenge`; `issue-token` takes the
  challenge and its solution and returns `bg.token` and `bg.token_ttl`, or
  `bg.issue_err` (`bad_challenge`, `expired`, `other_client`, `bad_solution`,
  `no_fingerprint`, `no_secret`). HAProxy builds the replies and sets the
  cookie; the agent never talks to the client.
- The work: find a decimal number such that
  SHA-256(`<challenge>.<number>`) starts with `pow_bits` zero bits, 2^`pow_bits`
  digests on average. With the default of 14, `challenge.js` takes about 32 ms
  under node on the development machine; each bit doubles it. Checking a
  solution costs the agent one HMAC and one SHA-256.
- A challenge is signed with `token_secret`, lasts `challenge_ttl` seconds
  (120) and is bound to the TLS fingerprint of the client that asked for it,
  as the token is: solved by one TLS stack, it is refused from another.
- The token lasts `token_ttl` seconds (7 days). The cookie being `HttpOnly`,
  the script remembers in `localStorage` when to ask again, at half that
  lifetime, without the visitor noticing. A failure is silent: the script
  never blocks a visitor.
- A solution replayed while its challenge lasts gives a token with the **same
  nonce**: the same client identity again, not a new one.
- When the agent does not answer, `/.bg/challenge` and `/.bg/token` answer
  503 and the site is served as before.

#### A token is one client, and its price follows what it buys

A token exempts its holder from the spread signal. Left at that, an attacker
would get one and hand it to all its machines, or make a new one for every
request. Two things stand in the way:

- **Each token is counted**, by its nonce: scored requests (`bg.tok_rate`) and
  distinct addresses (`bg.tok_ips`) over the window. Beyond `token_rate_max`
  (60) or `token_ips_max` (4, to leave room for a phone that changes network;
  at most 3,000, as the count of addresses is an estimate that saturates
  near 3,200),
  the token is **worn** (`bg.token_worn`): still valid, but it no longer
  exempts, and it adds `w_token_worn` points (0 by default) with the reason
  `token_worn`. Only a valid token gets an entry in the table (8,192 tokens,
  about 3.8 MB), so each entry cost a proof of work.
- **The work asked for a token rises while it is worth something.** In quiet
  times a challenge is of `pow_bits` (14). While the spread signal points at a
  fingerprint (mostly failing, from many addresses), the challenges handed to
  that fingerprint go up to `pow_bits_max` (20), along the same ramp as the
  signal. Other fingerprints keep the plain difficulty, and so does everyone
  once the window has passed. `bg.pow_bits` gives the difficulty of a
  challenge, for the log.

`examples/stage3/check.sh` plays it against HAProxy 2.8: 14 bits before the
attack and 20 during it; the newcomer who was refused is served once they hold
a token; that same token, presented from ten more addresses, is accepted from
the first three and refused from the others (the count of addresses is an
estimate: now and then one more gets through).

What it costs, measured on the development machine (one core):

| Difficulty | `challenge.js` under node | Plain C loop with OpenSSL (0.8 million digests/s) |
|---|---|---|
| 14 bits (16,384 digests on average) | 32 ms | 20 ms |
| 20 bits (1,048,576 digests on average) | 2.1 s | 1.3 s |

So, during an attack, each token costs the attacker about a second of one
core, and is good for 4 addresses and 60 requests per window. That is a
price, not a wall: an optimised program would be several times faster than
the plain loop, and a patient attacker can pay. It turns "free" into "one
core-second per 4 addresses", and it makes the legitimate newcomer wait about
two seconds, once, only while their own fingerprint is under attack.

What this still does **not** do:

- The limits are per window. A token used slowly, under 60 requests and 4
  addresses per 5 minutes, is never worn; the rules keyed on the target
  (`key_a`, `key_b`) are what catches a slow attack.
- The price rises only while the spread signal sees the attack. An attacker
  who collects tokens beforehand, in quiet times, pays 14 bits for each; they
  are still limited to 4 addresses and 60 requests per window each.
- Nothing has been measured on real traffic: `token_rate_max`,
  `token_ips_max` and `pow_bits_max` are first guesses.
- TLS session resumption gives the same browser a second fingerprint (see the
  known limitations), hence a token that does not verify on resumed
  connections.
- The script cannot see its cookie and only knows when it last got a token.
  After a change of `token_secret`, which invalidates every token, a browser
  keeps presenting the old one until half its lifetime has passed (3.5 days
  with the defaults). Nothing tells the script to ask again sooner.
- `challenge.js` was run under node (`make test-tools`) and in one browser,
  a headless Chromium 159 (`examples/stage4/check.sh`): not in Firefox, Safari
  or a mobile browser, and the time it takes there was not measured.

### Two fingerprints: JA3 and "ja4ns" (an approximation of JA4)

| Variable | Content | Role |
|---|---|---|
| `bg.ja3` | exact JA3 (MD5 of `version,ciphers,extensions,groups,formats`, in the order received) | log, comparison |
| `bg.fp` | **ja4ns**: the JA4 computation over the fields that HAProxy 2.8 exposes; failing that, the JA3 | **key of the counters, of the score and of the token** |

Why: Chrome shuffles the order of its extensions on every connection. Measured
here: 12 distinct JA3 values over 12 connections, for Chrome as well as
Chromium. JA3 therefore cannot group a real Chrome; JA4 sorts ciphers and
extensions before hashing.

What `bg.fp` contains, compared with the JA4 specification
(`technical_details/JA4.md` in the FoxIO-LLC/ja4 repository, read at the
source):

| JA4 part | Specification | With HAProxy 2.8 | Exact? |
|---|---|---|---|
| `t` | TCP / QUIC / DTLS | always `t` (TCP bind) | exact for TLS over TCP |
| version | highest value in `supported_versions` (ext. 43), otherwise the ClientHello version | `ssl_fc_supported_versions_bin` **does not exist in 2.8**: if ext. 43 is present, the **negotiated** version (`ssl_fc_protocol`) is used | exact as long as the bind accepts TLS 1.3; wrong if the server caps at 1.2 against a 1.3 client |
| `d` / `i` | presence of the SNI extension | presence of `0` in `ssl_fc_extlist_bin` | exact |
| number of ciphers, number of extensions | GREASE excluded | `ssl_fc_cipherlist_bin(1)`, `ssl_fc_extlist_bin(1)` | exact |
| ALPN | first ALPN **offered** by the client | no fetch gives the offered list: the **negotiated** ALPN (`ssl_fc_alpn`) is used | exact if the client offers first what the server picks (the case for Chrome, Firefox and curl here); wrong otherwise |
| b: sorted ciphers | truncated SHA-256 | same | exact |
| c: sorted extensions + `_` + signature algorithms | truncated SHA-256 | `ssl_fc_sigalgs_bin` **does not exist in 2.8**: digest of the sorted extensions only | **approximated**: never equal to the JA4 of a client that advertises signature algorithms (all common clients) |

Consequences: parts a and b of `bg.fp` are equal to those of the real JA4 in
every case measured (independent check below); part c is not. `bg.fp` is
therefore **not a JA4** and cannot be compared with a database of JA4
fingerprints. Hence the name *ja4ns* ("no sigalgs"). Two clients that differ
only in their signature algorithms have the same ja4ns.

Verified on the `haproxy:2.8` image (2.8.34): `ssl_fc_sigalgs_bin` and
`ssl_fc_supported_versions_bin` are rejected ("unknown fetch method"). They
appear in the HAProxy 3.2 documentation, not in the 3.0 one. The agent already
accepts two optional arguments, `tls_sigalgs` and `tls_versions` (decimal
lists), and then computes the exact c digest and the exact version: this path
is covered by the unit tests (published vectors) but **has not been tried
against HAProxy 3.2**. Even there, the ALPN would still be the negotiated ALPN.

### Score

A sum of signals, capped at 100; `reason` is the signal that weighs the most.
Each "ramp" signal is worth 0 below its `min` threshold, its weight from `full`
upwards, and a linear share in between. Weights and thresholds:
`bench/botguard.conf` (default values are all in `bg_config_defaults()`,
`src/config.c`).

| Signal | `reason` | Weight | Condition (default values) |
|---|---|---|---|
| Spread of a fingerprint | `fp_spread` | 80 | ≥ 50 % failures for the fingerprint; ramp from 8 to 40 distinct addresses; **does not apply** if the request carries a valid token or if the address has already succeeded at an action with this fingerprint (`fp_spread_exempt = 1`) |
| Identity inconsistency | `ua_incoherent` | 30 | UA containing `Chrome/`, `Firefox/` or `Safari/` but HTTP/1.x or ALPN ≠ h2 |
| Failures on a key_a | `key_a_fail` | 40 | ramp from 5 to 20 failures over the window |
| Actions on a key_b | `key_b_rate` | 80 | ramp from 5 to 20 requests over the window |
| No valid token | `no_token` | 0 | disabled (observe only): `token_ok` is returned but carries no weight; with a weight, applies unless HAProxy sent `token_required` false |
| Worn token | `token_worn` | 0 | a valid token seen in more than 60 scored requests or from more than 4 addresses over the window; whatever the weight, it no longer exempts from the spread signal |

Sliding window of 300 s, split into 6 slots. Failures arrive through
`report-response`: the score of a request reflects the failures of the
**previous** requests.

### Memory and hostile input

- Four tables allocated once (4,096 fingerprints; 65,536 key_a, key_b and
  fingerprint-address pairs; ~16 MB in total), 4-way set-associative; when a
  set is full, an expired entry is recycled, otherwise the least recently used
  one.
- No received string is copied or stored: only a SipHash-2-4 hash with a random
  key is kept. Lengths are bounded (`src/bg.h`): TLS lists 4,096 bytes, keys
  256 bytes taken into account, UA 512 bytes examined, token 256 bytes.
- The two fingerprints validate their input separately. JA3 needs every list
  (ciphers, extensions, groups, formats) to be well formed and within 4,096
  bytes; it has no limit on the number of values. ja4ns reads the ciphers and
  the extensions, plus the optional `tls_sigalgs` and `tls_versions` lists
  when HAProxy sends them (not possible with 2.8); each of these lists must
  be well formed, within 4,096 bytes and of at most 256 values (GREASE
  excluded). `bg.fp` is the ja4ns, or the JA3 when the ja4ns cannot be
  computed: a list of 257 well-formed ciphers, or a malformed optional list
  next to valid ciphers and extensions, therefore still gets a fingerprint
  (the JA3), and malformed groups leave `bg.ja3` empty without affecting
  `bg.fp`. There is no fingerprint only when both fail.
- Distinct addresses per fingerprint: linear counting over 512 bits per slot,
  hence an **estimate** (±1 to ±3 up to 60, a few % around 300, saturation
  around 3,000).
- At most 128 HAProxy connections, fixed buffers; frames > 16,380 bytes are
  rejected.

## Measured results

Development machine (x86_64, 8 cores), HAProxy 2.8.34 in a container, agent in
a container, clients on the host. `bench/run.sh` run (normal binary).

### Scripted clients

| Scenario | Client | Requests | Addresses | 1st request ≥ 50 | 1st request ≥ 80 | Max score | Final reason |
|---|---|---|---|---|---|---|---|
| a1. distributed attempts, all 401 | Python tool, honest UA, 5 login names | 300 | 300 | 27 | 39 | 100 | fp_spread |
| a2. same, spoofed Chrome UA over HTTP/1.1 | same tool | 300 | 300 | 16 | 26 | 100 | fp_spread |
| b. legitimate | curl HTTP/2, 1 address, 1 failure out of 6 | 6 | 1 | never | never | 0 | - |
| b. legitimate | curl HTTP/1.1, 1 address, 1 failure out of 6 | 6 | 1 | never | never | 0 | - |
| b. legitimate | Python ssl (restricted TLS 1.2), 2 addresses | 6 | 2 | never | never | 0 | - |
| b. legitimate | openssl s_client, 1 address | 6 | 1 | never | never | 0 | - |
| b. control | TLS stack of attack a1, one more request | 1 | 1 | 1 | 1 | 80 | fp_spread |
| c. serial creation, all 200 | Python tool, 30 addresses, same key_b | 30 | 30 | 14 | 20 | 80 | key_b_rate |

- Scenario b is played right after a1, without restarting the agent.
- In a1, the 80 threshold is reached with the help of the key_a signal (only 5
  login names). With a different login name per request, spread alone tops out
  at 80 (see n3 below and the `test_score` unit test).
- The ranks vary by a few requests from one run to the next (≥ 80 observed
  between the 38th and the 41st request for a1): the estimate of distinct
  addresses depends on a hash key drawn at startup.
- curl HTTP/2 and curl HTTP/1.1 have the same JA3 but two different ja4ns
  values (`...h2_...` and `...h1_...`): the ALPN is part of JA4.
- Independent check: for two Python TLS stacks, the JA3 and the ja4ns returned
  by the agent are identical to those recomputed outside HAProxy from the raw
  ClientHello; the recomputed exact JA4 differs from the ja4ns only in part c.

### n1. Real headless browsers, 12 fresh connections each

Each connection starts from a fresh context (Chrome, Chromium) or from a
different origin (Firefox); the POST is a `fetch` run inside the page. "Exact
JA4" is recomputed outside HAProxy from the raw ClientHello of the same
browser.

| Browser | Distinct JA3 | Distinct ja4ns | ja4ns (agent) | Exact JA4 (raw ClientHello) | Max score |
|---|---|---|---|---|---|
| Google Chrome 158 | 12 / 12 | 1 / 12 | `t13d1517h2_8daaf6152771_22148f362b00` | `t13d1517h2_8daaf6152771_cb7bf5808d99` | 0 |
| Chromium 159 | 12 / 12 | 1 / 12 | `t13d1517h2_8daaf6152771_22148f362b00` | `t13d1517h2_8daaf6152771_cb7bf5808d99` | 0 |
| Firefox 160 (geckodriver) | 1 / 12 | 1 / 12 | `t13d1517h2_8daaf6152771_e210e3a1ad1f` | `t13d1517h2_8daaf6152771_3cbfd9057e0d` | 0 |

- The agent's ja4ns is equal to the ja4ns recomputed from the raw ClientHello,
  for all three browsers.
- **Chrome 158 and Chromium 159 have the same fingerprint**, both as ja4ns and
  as exact JA4: two major versions and two different distributions cannot be
  told apart.
- Firefox differs from Chrome only in part c (same ciphers once sorted, same
  number of extensions).
- **TLS session resumption**: within a single Chrome context, when the
  connection is cut and then reopened, every other connection carries one more
  extension (`pre_shared_key`) and therefore a different ja4ns
  (`t13d1518h2_8daaf6152771_072cf4bea939`). The same Chrome thus has **two**
  fingerprints depending on whether or not it resumes a session. This is a
  property of JA4, not of the approximation.

### n2 / n3. Real Chrome from rotating addresses

A fresh context and a different address per request.

| Scenario | Requests | 1st ≥ 50 | 1st ≥ 80 | Max score | Reason | Final fp_ips | Distinct JA3 | Distinct ja4ns |
|---|---|---|---|---|---|---|---|---|
| n2. serial creation, same key_b, all 200 | 30 | 14 | 20 | 80 | key_b_rate | 30 | 30 | 1 |
| n3. credential guessing, 1 login name per request, all 401 | 60 | 26 | 39 | 80 | fp_spread | 62 | 60 | 1 |

- n3 is the case that JA3 could not see: with 60 distinct JA3 values, each
  fingerprint would have had a single address and the score would have stayed
  at 0. With ja4ns, the 60 requests are grouped together and the 80 threshold
  is reached around the 40th request (39th to 42nd depending on the run).
- n2 reaches the same ranks as with the Python tool (scenario c): the key_b
  signal does not depend on the fingerprint. What the stable fingerprint adds
  here is `fp_ips` = 30 for a single fingerprint, visible in the log.

```
198.51.100.141 [...] 401 "POST https://botguard.test:19140/api/login?user=v40&result=401 HTTP/2.0" Ta=0 bg_score=80 bg_reason=fp_spread bg_fp=t13d1517h2_8daaf6152771_22148f362b00 bg_ja3=0ec3a70aea45f9177ddd9405cfa4011f src_ok=0 fp_rate=43 fp_fails=40 fp_ips=43 ... bg_err=-
```

### What the stable fingerprint cannot tell apart

A legitimate user on Chrome has **exactly** the same fingerprint as the
attacker driving Chrome (measured: Chrome and Chromium, versions 158 and 159,
same ja4ns and same exact JA4). A stable fingerprint identifies a browser
family, not a client. Without precautions, the spread signal therefore scores
every Chrome user as soon as a Chrome-based attack dominates the failures.

Measurement, right after attack n3 (same agent state, same fingerprint for
everyone):

| Legitimate user (real Chrome) | Exemption on (default) | Exemption off |
|---|---|---|
| established: 2 successful logins from their address before the attack | 0 | 80 (fp_spread) |
| newcomer: 1st request | 80 (fp_spread) | 80 (fp_spread) |
| newcomer: 2nd request, after a success | 0 | 80 (fp_spread) |
| newcomer, with a valid token | 0 (token_ok = 1) | not run |

Consequence adopted in the prototype: the spread signal designates a
**population**; it must only penalise requests that have nothing to set them
apart from it. Hence the exemption (`fp_spread_exempt`): a valid token, or an
address that has already succeeded at an action with this fingerprint within
the window. What remains:

- the **new user without a token** is scored like the attacker on their first
  request during an attack. Setting them apart is the job of the token (stage 4,
  issuing); as long as it is not issued, blocking on this signal alone would
  hit these users;
- an attacker can "launder" an address with a successful login on an account
  of their own; this costs them one success per address and per window, and
  the per-key signals (key_a, key_b) still apply;
- legitimate users behind the same address (NAT) benefit from the success of
  just one of them.

Not measured: browsers **with** a graphical interface (no virtual X server on
the machine, and the bench does not open windows in the user's session). That
headless mode and headed mode have the same fingerprint is an **assumption**
(same network stack), still to be verified.

### d. Agent unavailable: requests go through

`timeout processing 20ms` and `option set-on-error err`
(`bench/spoe-botguard.conf`). 20 requests per case, a fresh TLS connection per
request.

| Case | Statuses match the backend | Requests scored | `bg_err` set | Median duration | Max duration |
|---|---|---|---|---|---|
| agent running (baseline) | 20/20 | 20 | 0 | 4.5 ms | 5.4 ms |
| agent stopped (process killed, connection refused) | 20/20 | 0 | 20 (value 1) | 27.9 ms | 30.6 ms |
| agent restarted | 20/20 | 20 | 0 | 4.4 ms | 5.3 ms |
| agent frozen (SIGSTOP) | 20/20 | 0 | 20 (value 1) | 28.6 ms | 32.1 ms |
| agent resumed (SIGCONT) | 20/20 | 20 | 0 | 9.3 ms | 11.5 ms |

```
203.0.113.119 [...] 401 "POST /api/login?user=d19&result=401 HTTP/1.1" Ta=22 bg_score=- bg_reason=- bg_fp=- ... token_ok=- bg_err=1
```

No request is lost or altered, the outage is visible in the log (`bg_err=1`,
empty score), and recovery is immediate. But **every sensitive request waits
for the `timeout processing` (~+23 ms) as long as the agent is absent**, even
when the connection is refused straight away.

### Latency added by the SPOE call

One persistent TLS connection, 3,000 requests per path, alternating: one path
with SPOE (two exchanges: `check-request` then `report-response`) and one path
without, same dummy application.

| Path | Median | 99th percentile |
|---|---|---|
| with SPOE (2 messages) | 425 µs | 772 µs |
| without SPOE | 241 µs | 466 µs |
| difference | +184 µs | +306 µs |

Processing time of a NOTIFY frame inside the agent (internal clock, 6,400
frames): median 10 µs, 99th percentile 31 µs (5 µs and 13 µs before the second
fingerprint and the pair table were added). Most of the overhead is still the
HAProxy ↔ agent round trip. The "difference" is a difference of percentiles,
not the percentile of the differences.

### Token (verification only)

No token: `token_ok=0`. Valid token bound to the client's fingerprint: `1`.
Token altered by one character: `0`. Valid token presented by another TLS
stack: `0`. The token is now bound to `bg.fp` (ja4ns): bound to the JA3, it
would never have been valid twice in a row for a Chrome. The test token is
minted with `botguard -c conf -m <fingerprint> <lifetime>`. Issuance is checked
by `examples/stage4/check.sh`, not by the bench.

### ASan / UBSan

- `make test` (1,405 checks, 300,000 mutated frames, a burst of 200
  pipelined frames, then a SIGTERM under a flood of frames, and the replay of
  a fixed event file compared with its expected report, on both
  binaries): no report, on the host
  (gcc 15) and in the image (gcc 14). The image is based on Debian trixie
  because the ASan runtime of gcc 12 (bookworm) fails at start-up, at random,
  on kernels with a large address-space randomisation.
- `bench/run.sh asan`, browser scenarios included: 12 starts/stops of the
  instrumented agent, exit code 0 every time, 0 AddressSanitizer reports, 0
  leaks (LeakSanitizer enabled), 0 UBSan errors.

## Done / not done

Done: SPOP framing (HELLO, NOTIFY, ACK, DISCONNECT, health check, pipelining),
JA3, JA4 approximation, counters per fingerprint / key_a / key_b /
fingerprint-address pair, distinct addresses per fingerprint, failures and
successes through `report-response`, configurable score, HMAC token
verification, configuration reload, internal counters, reproducible bench with
real browsers, fingerprint-only message and HAProxy configuration for stage 0,
replay of recorded requests with a converter from HAProxy logs, token
expected per request and outcome announced by the application (stage 2),
token issuance against a proof of work, with its HAProxy configuration and
browser script (stage 4), report of refused requests and an example of
gradual, per-path refusal in HAProxy (stage 3), counters per token and a
proof of work that gets harder for a fingerprint under attack.

Not done (see `SPECIFICATION.md`):

- **exact** JA4 (impossible with HAProxy 2.8, see above); trying the exact path
  against HAProxy ≥ 3.2;
- browser profile table (signal 2 is limited to "claims to be a browser but no
  HTTP/2"); `hdr_names` is received but **not used**;
- signal 5 (sequences / enumeration);
- Unix socket (TCP only), syslog (stderr only), exposing the counters on a
  socket (signal only);
- coverage-guided fuzzing (AFL/libFuzzer): only a fixed-seed mutation fuzz is
  provided;
- asynchronous SPOP mode and fragmentation (not advertised to HAProxy);
- headed browsers, Safari, mobile browsers: not measured.

## Known limitations

- `bg.fp` is not a JA4 (part c is approximated); version and ALPN rely on what
  was negotiated, not on what the client offered.
- A stable fingerprint is shared by all users of a browser, across all nearby
  versions: see "What the stable fingerprint cannot tell apart".
- TLS session resumption gives the same browser a second fingerprint.
- The spread signal requires ≥ 50 % failures **for the whole fingerprint**: an
  attacker who is a minority within a very widespread browser is diluted.
  Conversely, an authentication outage that makes everyone fail triggers the
  signal for addresses with no recent success.
- The inconsistency signal assumes `alpn h2,http/1.1` on the bind, and would
  penalise a browser going through an intermediary that downgrades to
  HTTP/1.1.
- State is in memory, lost on restart, not shared between nodes.
- Changing `window_secs` at runtime resets the counters.
- `report-response` adds a second SPOE exchange on the response path.
- The agent listens in clear text, without authentication: bind it to
  127.0.0.1 (the default; only IPv4 TCP listeners are supported, not Unix
  sockets). A connection that is open but silent takes
  up one of the 128 slots (no idle timeout on the agent side).
- **In the bench, the agent is not supervised**: the `botguard-agent`
  container only runs `sleep infinity`, and it is `bench.py` that starts the
  binary through `docker exec`. If the agent stops, or after a
  `docker restart botguard-agent`, nothing restarts it (HAProxy then keeps
  letting requests through, with `bg_err=1`). A real deployment needs a
  service unit with automatic restart.
- The bench sends the variables back to the client in an `X-BG` header in
  order to measure them: do not reproduce this in production.

## Reused code and licenses

The SPOP framing comes from HAProxy's example agent. It lived in
`contrib/spoa_example` of the HAProxy sources up to the 2.3 branch; it was
moved out in 2.4 ("CONTRIB: move spoa_example out of the tree") and now lives
at <https://github.com/haproxy/spoa-example> (commit used:
`0515f733ef2299569f093e398681ebe9fd3216f7`, May 2025).

| File | Origin | License |
|---|---|---|
| `src/spop/spoe_types.h`, `src/spop/mini-clist.h` | copied from `include/` of the repository above | LGPL 2.1 (header of `spoe_types.h`; `mini-clist.h` has no license header) |
| `src/spop/spop_functions.h` | modified copy; the file has no license header in the repository, its content matches `include/haproxy/spoe.h` from HAProxy, which is LGPL 2.1 | LGPL 2.1 |
| `src/proto.c` | rewritten on the basis of `spoa.c` (HELLO / NOTIFY / ACK / DISCONNECT logic) | GPL v2 or later (license of `spoa.c`) |
| `src/ja4.c` | written from the JA4 specification, without reusing any code | GPL v2 or later (provisional); method: see below |
| everything else (`src/`, `tests/`, `bench/`) | written for this project | GPL v2 or later (provisional) |

Changes to the reused headers (marked `botguard:`): bound on the shift and
overflow check in `decode_varint`, rejection of a UINT32 that does not fit in
32 bits, length comparisons without out-of-buffer pointer arithmetic,
removal of two unused encoders, local includes. Not taken from `spoa.c`:
libevent, threads, asynchronous mode, fragmentation; added: check of the
minimum length of a frame and exact comparison of key names.

Since `proto.c` derives from a GPL v2+ file, the binary is under GPL v2+ until
that file is rewritten from the SPOP specification alone. The full text of the
license is in the `COPYING` file.

**JA4.** Read in <https://github.com/FoxIO-LLC/ja4> (commit `97a6b51`):

- `LICENSE-JA4`: "THIS LICENSE IS FOR JA4 ONLY (TLS CLIENT FINGERPRINTING) AND
  NOT FOR THE REST OF JA4+", followed by the 3-clause BSD text, Copyright
  FoxIO. The README confirms it: JA4 (TLS client fingerprint) is "open-source,
  BSD 3-Clause", and FoxIO states that it holds no patent on this method and
  is not applying for one.
- `LICENSE` ("FoxIO License 1.1") covers JA4S, JA4H, JA4L, JA4X, JA4T, JA4SSH,
  etc. ("JA4+"): use and distribution for non-commercial purposes only;
  internal use within a company without monetisation is allowed, resale in a
  product requires an OEM license; these methods are described as
  "patent-pending".

This project only implements the JA4 TLS client computation (and an
approximated one at that), from the specification; none of the JA4+ methods is
used. No code from the FoxIO repository is reused; the example values from the
specification serve as test vectors. If FoxIO code were ever reused, the BSD
notice would have to be included.

SipHash-2-4 (`src/engine.c`) is a straightforward implementation of the
algorithm published by Aumasson and Bernstein, checked against the vectors
from the paper.

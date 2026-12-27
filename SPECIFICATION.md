# Anti-bot agent for HAProxy: requirements specification (v0, draft)

Working name: `spoa-botguard`. An open-source SPOE agent written in C that scores
sensitive requests using signals the IP address does not provide, and leaves the
decision to the HAProxy configuration.

This document is the design specification: it describes the scope and the
interface. A prototype implements part of it; what is and is not implemented is
listed in the "Done / not done" section of `README.md`. The rule language of
section 11 is a proposal and has not been implemented.

## 1. The problem to solve

Three behaviours observed on an online shop, which neither a web application firewall
nor per-address rate limits stop:

1. **Distributed credential attempts**: a tool tries username/password pairs from
   hundreds of residential addresses, one request per address.
2. **Direct API calls**: the tool calls the authentication or lookup endpoints without
   ever loading the page that normally uses them.
3. **Serial actions**: creating objects (orders, accounts) one after another, or
   enumerating neighbouring numbers.

What these three cases have in common: the client keeps stable characteristics
(TLS fingerprint, HTTP version, no page cookie) while its address changes.

## 2. What the tool does, and does not do

It does:
- count events per key other than the address (TLS fingerprint, targeted identifier,
  targeted resource);
- issue and verify a signed token proving that the client loaded a page and ran a
  small computation;
- return to HAProxy a score, a reason and a few indicators, which HAProxy logs and
  on which it decides.

It does not:
- block by itself (the decision remains a readable, reversible `http-request` line);
- read request bodies or any payment data;
- detect a real browser driven by a program (out of reach without browser-side
  telemetry);
- replace a bank verification, two-factor authentication or application fixes.

## 3. Architecture

```
client --TLS--> HAProxy --SPOP (local TCP or Unix socket)--> agent
                   |  <----------- variables (score, reason) --
                   +--> backend (if the configuration lets it through)
```

- One process per HAProxy node, in-memory state, no database.
- HAProxy calls the agent only on designated paths (SPOE filter conditioned by an
  ACL), not on all traffic.
- **Agent failure = let traffic through**: short `timeout processing` (a few tens of
  ms) and `option set-on-error` so that the configuration sees the failure and logs
  it.
- Two HAProxy nodes = two independent states. Acceptable in active/passive.
  Synchronisation is not part of v1.

## 4. Inputs (sent by HAProxy)

`check-request` message, arguments:

| Argument | HAProxy source (2.8) | Use |
|---|---|---|
| `src` | `src` | secondary counter, log |
| `tls_ver` | `ssl_fc_protocol_hello_id` | fingerprint |
| `tls_ciphers` | `ssl_fc_cipherlist_bin(1),be2dec(-,2)` | fingerprint |
| `tls_exts` | `ssl_fc_extlist_bin(1),be2dec(-,2)` | fingerprint |
| `tls_groups` | `ssl_fc_eclist_bin(1),be2dec(-,2)` | fingerprint |
| `tls_ecfmt` | `ssl_fc_ecformats_bin,be2dec(-,1)` | fingerprint |
| `alpn` | `ssl_fc_alpn` | fingerprint, consistency |
| `http_ver` | `req.ver` | consistency with the claimed browser |
| `ua` | `req.hdr(User-Agent)` | consistency |
| `hdr_names` | `req.hdr_names(,)` | header order |
| `method`, `path` | `method`, `path` | applicable rule |
| `key_a` | chosen by the configuration | e.g. targeted account identifier |
| `key_b` | chosen by the configuration | e.g. targeted resource (shop, product) |
| `token` | dedicated cookie | challenge token |
| `token_required` | boolean set by an ACL (optional) | false: this request is not expected to carry a token |

HAProxy prerequisite: non-zero `tune.ssl.capture-buffer-size` (otherwise the TLS
lists are empty). The `(1)` parameter of the `*_bin` functions strips GREASE values.

The `key_a` and `key_b` keys are opaque to the agent: the configuration says what
they represent. The tool thus stays independent of the protected application.

A second message, `report-response`, sent on the response, carries the HTTP status
code and the same pair of keys: it makes it possible to count **failures** (401, 403)
and not just requests. It also accepts `outcome` (optional): what the application
itself said of the action in a response header, `ok`, `failed`, or anything else for a
step that settles nothing. When present it decides instead of the status (see 11.7).

## 5. Outputs (variables set by the agent)

| Variable | Type | Meaning |
|---|---|---|
| `bg.fp` | string | computed TLS fingerprint (JA3, and JA4 if adopted) |
| `bg.score` | integer 0-100 | the higher, the more suspicious |
| `bg.reason` | short string | dominant reason, for the log |
| `bg.token_ok` | boolean | token present, signed, not expired, bound to the client |
| `bg.fp_rate` | integer | events for this fingerprint over the window |
| `bg.key_a_rate`, `bg.key_b_rate` | integer | same, per key |
| `bg.fp_ips` | integer | number of distinct addresses seen for this fingerprint |

Example of use on the HAProxy side, in observation mode first:

```
http-request capture var(txn.bg.score) len 3
http-request capture var(txn.bg.reason) len 24
# later, once the thresholds have been measured:
# http-request deny deny_status 429 if login_post { var(txn.bg.score) -m int ge 80 }
```

## 6. Signals and score

Each signal adds points; the weights are in the configuration file.

1. **Fingerprint dispersion**: the same TLS fingerprint seen from many addresses with
   a high failure rate. This is the main signal against distributed attempts.
2. **Identity inconsistency**: the claimed browser does not match the TLS
   fingerprint, the HTTP version or the header order expected for it (e.g. "Chrome"
   over HTTP/1.1 without ALPN h2).
3. **Missing token** on a path that requires one.
4. **Per-key rate**: too many failures on the same targeted account (all addresses
   combined), too many actions on the same resource.
5. **Sequence**: consecutively numbered calls on the same key (enumeration).

Signal 2 requires a small table of known profiles (browser -> plausible
fingerprints). It is shipped in a separate file that can be edited without
recompiling. This is the part that ages fastest.

## 7. Challenge token

- Format: `version.expiry.nonce.binding.signature`, HMAC-SHA-256 signature with a
  local secret; `binding` = digest of the TLS fingerprint (not of the address, which
  changes on mobile).
- Issuance: a page or a script requests a challenge, the browser solves a light proof
  of work (a few tens of ms), the agent verifies it and HAProxy sets the cookie.
- Long lifetime (days) so as not to penalise tabs left open; silent renewal.
- v1 may be limited to **verifying** a token and measuring who does not have one.
  Issuance with proof of work comes later.
- Issuance as built: the challenge is itself signed and bound to the fingerprint
  (`c1.expiry.nonce.bits.binding.signature`), so the agent stores nothing; the work is
  a SHA-256 of the challenge and a counter starting with `bits` zero bits; the token
  takes the nonce of the challenge.
- Added after the first tests of issuance, because a token that exempts is worth
  sharing or mass-producing: each token is counted (requests and distinct addresses
  over the window) and stops exempting beyond the limits of one client; and the
  difficulty of a challenge rises, for a fingerprint that the spread signal is pointing
  at, along the ramp of that signal.

A point of attention measured in production: on a back office, between a third and
half of legitimate users had not reloaded the page for hours. Requiring the token
without an observation period would block those users.

## 8. Implementation constraints

- **Language**: C11, a single binary, dependencies limited to libc and a digest
  library (OpenSSL or an embedded implementation).
- **SPOP protocol**: start from the example agent shipped in the HAProxy sources
  rather than rewriting the framing.
- **Bounded memory**: fixed-size tables with eviction (LRU or expiry), never an
  allocation proportional to a client-supplied input.
- **Hostile inputs**: all strings come from the attacker via HAProxy. Lengths checked
  everywhere, fuzzing of the frame decoder and of the fingerprint computation from
  the first version, compilation with the usual hardening options.
- **Latency**: response in under one millisecond at the 99th percentile; single event
  loop (epoll), no locks.
- **Observability**: internal counters exposed (socket or signal), logging to syslog,
  no personal data in the logs other than address and fingerprint.
- **Configuration**: one text file (windows, weights, secret, paths requiring a
  token), reloaded on signal.
- **Licence**: to be chosen (GPLv2+ like HAProxy, or more permissive).

## 9. Stages

| Stage | Content | Blocks anything? |
|---|---|---|
| 0 | Agent asked for the fingerprint only: stable TLS fingerprint in the HAProxy logs, per-fingerprint counters in a `stick-table` | no |
| 1 | Agent: fingerprint computation, counters per fingerprint and per key, score logged | no |
| 2 | Token verification, measuring who does not have one | no |
| 3 | Blocking thresholds path by path, after measurement | yes, gradual |
| 4 | Token issuance with proof of work | yes |

Stage 3 needs one more message than planned, `report-denied`: a request that HAProxy
refuses gets no response from the application, hence no `report-response`, and would
pass for a request that was answered and did not fail. HAProxy reports it from the
request side. The agent counts it as neither a failure nor a success, and weighs the
failures of a fingerprint against the answered requests only: counted as failures,
refusals would sustain themselves after the attack is over.

Stage 0 tells, within a few days of logs, which signals are worth coding. It was first
meant to be done purely in configuration; HAProxy 2.8 can only log a fingerprint that
depends on the order of the extensions (see 11.7), so the agent computes the stable one
and does nothing else: no counter, no score.

## 10. Open questions

- JA3 alone or JA3 + JA4? Chrome shuffles the order of its extensions: JA3 is
  unstable there, JA4 sorts before computing. To be settled on real logs.
- Should the token be bound to the TLS fingerprint, given that a browser update
  changes it?
- Exemptions: partners and integrations that call the APIs without a browser. List by
  address, by API key, or by path?
- State sharing between nodes: only useful in active/active.
- Name, licence, repository hosting.

## 11. Rule language (proposal v0.2, after a real incident)

### 11.1 Why

v0 hard-codes five signals and two opaque keys (`key_a`, `key_b`). The incident
showed that each attack requires a **different grouping** of the same observations:

| Attack observed | What had to be grouped | What had to be counted |
|---|---|---|
| Password attempts from rotating residential addresses | the client fingerprint | distinct addresses, share of failures |
| Serial fake orders | the targeted resource (the shop) | creations per hour |
| Command-line tool guessing pages | fingerprint + path family | distinct paths returning 404 |
| Password replayed to trigger the sending of codes | the targeted account | "password" steps without a "code" step |
| Injection probing from VPNs | path + fingerprint | share of denials by the web application firewall |

Each countermeasure was written by hand in HAProxy, after the fact, with a false
positive measurement done on the logs. The language must make it possible to write
these groupings **in configuration**, to **replay them against logs** before enabling
them, and to leave them in **observation** for as long as desired.

### 11.2 Principles

- **Declarative, with no loops and no free variables.** A rule describes what to
  group and what to count, not how.
- **Compiled at load time** into fixed tables. Bounded, known per-request cost: each
  request updates at most one entry per `track`. No regular expression evaluated on
  the fly against headers (they are compiled once).
- **Bounded memory**: each `track` declares its maximum size; beyond it, the oldest
  entry is evicted and an eviction counter is exposed.
- **Application-independent**: everything specific to the protected site (paths,
  parameters, codes) is in the file, nothing in the code.
- **Reject at load time rather than at run time**: unknown field, missing window,
  unbounded size = error, and the previous configuration stays in service.

### 11.3 The five words of the language

| Word | Role |
|---|---|
| `field` | derives an attribute from a raw input (browser family, presence of a header, value of a parameter) |
| `class` | names a set of paths, status codes or outcomes ("login", "failure") |
| `signature` | names a tuple of attributes that identifies a *type of client*, whatever its address |
| `track` | aggregate: on which events, grouped by which key, over which window, with which counters |
| `rule` | condition on the counters, exceptions, effect (points, label), mode |

### 11.4 Example: the five attacks of the incident

```
# --- derived attributes -----------------------------------------------------
field ua_family = ua_class(ua)            # chrome firefox safari tool empty other
field ua_major  = ua_version(ua)
field has_ref   = present(hdr.referer)
field has_sess  = present(cookie.SESSION)
field account   = arg_a                   # supplied by HAProxy: targeted identifier
field resource  = arg_b                   # supplied by HAProxy: targeted shop

# --- classes ----------------------------------------------------------------
class path login   = /api/auth/login /admin/login.php
class path manager = /admin/*.php
class path create  = /shop/order/confirm
class status denied = 401 403 422
class status absent = 404
class outcome pwd_ok  = hdr.x-auth-step:password     # outcome declared by the app
class outcome code_ok = hdr.x-auth-step:code
class outcome auth_ko = hdr.x-auth-step:failed

# --- signatures -------------------------------------------------------------
signature client = ja4, http_ver, ua_family, hdr_order
signature tool   = ja4, http_ver, ua_family, has_ref, has_sess

# --- aggregates -------------------------------------------------------------
track spray {
    on       path login
    key      signature client
    window   5m
    size     50k
    count    attempts
    count    failures  if outcome auth_ko
    distinct addresses of src      max 256
    distinct accounts  of account  max 256
}

track creations {
    on       path create method POST
    key      resource
    window   1h
    size     100k
    count    submissions
    distinct addresses of src max 64
}

track probing {
    on       path manager
    key      signature tool
    window   10m
    size     20k
    count    requests
    distinct pages     of path  if status absent  max 512
    distinct addresses of src   max 256
}

track codes {
    on       path login
    key      account
    window   15m
    size     100k
    count    pwd_ok   if outcome pwd_ok
    count    code_ok  if outcome code_ok
}

track injection {
    on       any
    key      signature client, path
    window   10m
    size     50k
    count    requests
    count    denials  if status denied
    distinct addresses of src max 256
}

# --- rules ------------------------------------------------------------------
rule distributed_attempts {
    when    spray.addresses >= 8 and spray.failures * 2 >= spray.attempts
    unless  token_ok or known_good(src)
    score   +80
    label   "distributed attempts"
    mode    observe
}

rule serial_creations {
    when    creations.submissions > 16
    score   +80
    label   "serial creations"
    mode    observe
}

rule page_guessing {
    when    probing.pages >= 10 and not has_sess
    score   +90
    label   "page probing"
    mode    enforce
}

rule password_replayed {
    when    codes.pwd_ok >= 5 and codes.code_ok == 0
    score   +100
    label   "password replayed without code"
    mode    enforce
    notify  yes
}

rule injection_probing {
    when    injection.denials >= 10 and injection.addresses >= 3
    score   +60
    label   "distributed injection probing"
    mode    observe
}
```

### 11.5 What the agent guarantees

- **Available counters**: `count` (with an optional condition), `distinct ... of`
  (estimate bounded by `max`, exact below it), `sequence of` (longest run of
  consecutive values, for identifier enumeration), `age` (age of the entry). No other
  function in v1.
- **Operators**: comparisons, `and`, `or`, `not`, multiplication by a constant (to
  write a ratio without division).
- **Effects**: `score` (addition, capped at 100), `label` (logged reason, the
  strongest wins), `notify` (event sent to syslog, for alerting). The agent never
  blocks by itself: HAProxy decides based on `bg.score`, `bg.reason` and a new
  variable `bg.enforce` (true if at least one rule in `enforce` mode contributed).
- **Two modes per rule**: `observe` (counts and logs, does not feed `bg.enforce`) and
  `enforce`. Switching from one to the other is a reload, without losing the
  counters.
- **Named exceptions**: `token_ok` (valid challenge token), `known_good(src)`
  (address that has already completed a full authentication within the long window),
  `in_list(field, file)` (list of integrations, reloaded on signal).

### 11.6 Replay against logs, before any activation

A new requirement, drawn directly from the incident: **no rule goes to `enforce`
without having been replayed**.

- `botguard --replay <event file> --config <file>` reads events in the agent's input
  format (one line per request, timestamped) and outputs, per rule: number of
  triggers, keys involved, and the list of triggered keys that also have a successful
  authentication (false positive candidates).
- A converter from HAProxy logs is provided separately (it depends on the site's log
  format, hence outside the agent).
- Replay uses the event clock, not the machine clock: four days of traffic replay in
  a few minutes.

A first version exists (`botguard -r`, see "Replaying logs" in `README.md`). As there
is no rule language yet, it replays the built-in signals and reports per score
threshold instead of per rule.

### 11.7 Lessons from the incident to fold into the previous sections

- **Section 4 (inputs)**: `key_a` / `key_b` become `arg_a` ... `arg_d`, four free
  arguments named by `field` declarations. Add `hdr.referer` (presence only) and the
  presence of a session cookie designated by the configuration.
- **Section 4, `report-response` message**: the HTTP status code is not enough to
  know the outcome. The login form targeted during the incident answers with the same
  redirect whether the password is right or wrong, and the "code" step appears
  nowhere in the load balancer logs. Provide for a **response header set by the
  application** (e.g. `X-Auth-Step: password|code|failed`), removed by HAProxy before
  the response is sent to the client, and failing that an outcome class based on
  `Location`.
  A first version exists: `report-response` takes an `outcome` argument, `ok`,
  `failed`, or any other value for a step that settles nothing.
- **Section 6 (signals)**: the five hard-coded signals become the configuration
  shipped by default, written in this language. No more `w_*` weights in the file.
- **Section 7 (token)**: confirmed by the test bench (see the pass 2 results):
  without a challenge token, a legitimate newcomer is scored like the attacker during
  a distributed attack. The token is a **prerequisite** for any `enforce` on
  `signature client`.
- **Section 9 (stages)**: stage 0 logs the **stable** fingerprint (JA4-style, not
  JA3, which is unstable under Chrome). Add a stage 1a: replay of the default rules
  against one week of logs.
- **Accepted limitation**: an attacker who changes fingerprint on every request, from
  a real browser, with rotating addresses, cannot be grouped by `signature`. All that
  remains then is the aggregates per **target** (`account`, `resource`), which do not
  depend on the attacker. This is why each attack in table 11.1 has at least one rule
  whose key is the target and not the client.

### 11.8 Open questions about the language

- Should a key composed of more than two elements be allowed? (memory cost)
- `distinct`: exact bounded set up to `max` then saturation, or a probabilistic
  estimator? The former is easier to explain in a log.
- Should labels be stable and documented (a contract with monitoring) or free-form?
- Syntax: brace-delimited blocks as above, or sections in the HAProxy style (one
  keyword per line, free indentation) so as not to disorient the operator?

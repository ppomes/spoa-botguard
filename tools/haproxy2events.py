#!/usr/bin/env python3
"""Converts HAProxy log lines into the event format read by `botguard -r`.

The log format depends on the site, hence a separate script and not the agent.
This one reads the format of examples/stage0/haproxy.cfg and bench/haproxy.cfg:

    %ci [%tr] %ST %{+Q}r ... name=value name=value ... ua="..."

that is: client address, request date, status, quoted request line, then
name=value fields in any order. A quoted field (ua="...") must come last, since
HAProxy does not escape quotes inside it.

    tools/haproxy2events.py --path /api/login --key-a-param user haproxy.log > events.txt
    ./botguard -c botguard.conf -r events.txt

A key comes from a log field or, failing that, from a query-string parameter,
read the way HAProxy's urlp() reads it: first occurrence, not URL-decoded.
"--key-a-param user:/api/login" only applies to that path, as a HAProxy rule
with a path condition does.

Only the lines that the agent would be asked about belong in the event file:
select them with --path and --method. The date of the log carries no time zone
and is read as UTC; the replay only uses differences between dates, except for
tokens, whose expiry is an absolute time.
"""
import argparse
import calendar
import re
import sys
from urllib.parse import urlsplit

LINE = re.compile(r'^(?:.*? )?(?P<src>[0-9a-fA-F.:]+) \[(?P<date>[^\]]+)\] (?P<status>\d{3}|-1) '
                  r'"(?P<method>\S+) (?P<target>\S+)(?: HTTP/(?P<ver>[0-9.]+))?"(?P<rest>.*)$')
DATE = re.compile(r'^(\d{2})/(\w{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,6}))?$')
MONTHS = {m: i + 1 for i, m in enumerate(
    "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split())}
CONTROL = re.compile(r"[\x00-\x1f\x7f]")
FIELD = re.compile(r' ([A-Za-z_][A-Za-z0-9_.]*)=("|[^ "]*)')


def parse_date(text):
    """Unix time of a HAProxy %tr date, read as UTC; None if it is not one."""
    m = DATE.match(text)
    if not m or m.group(2) not in MONTHS:
        return None
    day, _, year, hour, minute, sec, frac = m.groups()
    try:
        base = calendar.timegm((int(year), MONTHS[m.group(2)], int(day),
                                int(hour), int(minute), int(sec)))
    except (ValueError, OverflowError):
        return None
    return base + (int(frac) / 10 ** len(frac) if frac else 0.0)


def parse_fields(rest):
    """name=value fields following the request line. A quoted value runs to the
    last quote of the line."""
    fields = {}
    pos = 0
    while True:
        m = FIELD.match(rest, pos)
        if not m:
            # skip a word that is not a field (e.g. "Ta=12" is one, "--" is not)
            nxt = rest.find(" ", pos + 1)
            if nxt < 0:
                return fields
            pos = nxt
            continue
        name, value = m.group(1), m.group(2)
        if value == '"':
            end = rest.rfind('"')
            if end <= m.end() - 1:
                return fields  # unterminated quote: drop the field
            fields[name] = rest[m.end():end]
            return fields
        fields[name] = value
        pos = m.end()


def url_param(query, name):
    """Value of parameter <name> as HAProxy's urlp(name) gives it: the first
    occurrence of "name=", delimited by '&', ';' or '?', case-sensitive, not
    URL-decoded. A bare name with no '=' is skipped, as HAProxy does. Empty if
    the parameter is absent or has an empty value."""
    for item in re.split(r"[&;?]", query):
        key, sep, value = item.partition("=")
        if key == name and sep:
            return value
    return ""


def key_param(spec, path, query):
    """Applies a --key-x-param option, "NAME" or "NAME:PATH", to a request."""
    if not spec:
        return ""
    name, sep, only = spec.partition(":")
    if sep and only != path:
        return ""
    return url_param(query, name)


def quote(value):
    """A value as the event format wants it: bare if possible, quoted otherwise."""
    if value and not re.search(r'[\s"\\]', value):
        return value
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def convert(line, opts):
    """One log line -> one event line, None if the line is not selected, or
    False if it is not a log line of the expected format."""
    m = LINE.match(line)
    if not m:
        return False
    ts = parse_date(m.group("date"))
    if ts is None:
        return False
    try:
        url = urlsplit(m.group("target"))
    except ValueError:
        return False
    if opts.method and m.group("method") not in opts.method:
        return None
    if opts.path and url.path not in opts.path:
        return None
    fields = parse_fields(m.group("rest"))

    def pick(field, param):
        value = fields.get(field, "") if field else ""
        if value in ("", "-"):
            value = key_param(param, url.path, url.query)
        return "" if value == "-" else value

    event = [("ts", f"{ts + opts.utc_offset * 60:.3f}"), ("src", m.group("src"))]
    fp = pick(opts.fp_field, None)
    if fp:
        event.append(("fp", fp))
    if m.group("status") != "-1":
        event.append(("status", m.group("status")))
    for name, field, param in (("key_a", opts.key_a_field, opts.key_a_param),
                               ("key_b", opts.key_b_field, opts.key_b_param)):
        value = pick(field, param)
        if value:
            event.append((name, value))
    if m.group("ver"):
        event.append(("http_ver", m.group("ver")))
    for name, field in (("outcome", opts.outcome_field), ("alpn", opts.alpn_field),
                        ("token", opts.token_field), ("ua", opts.ua_field)):
        value = pick(field, None)
        # In an event file "denied" means refused by HAProxy, which the log
        # says in a field of its own. An application that answers "denied"
        # has answered: for the agent that outcome settles nothing.
        if name == "outcome":
            if pick(opts.denied_field, None) == "1":
                value = "denied"
            elif value == "denied":
                value = "other"
        if value:
            event.append((name, value))
    # HAProxy logs a boolean variable as 0 or 1; anything else says nothing
    required = pick(opts.token_required_field, None)
    if required in ("0", "1"):
        event.append(("token_required", required))
    # One request, one line: a control character in a value would break that,
    # or disturb whoever reads the report. Such a line is not converted.
    if any(CONTROL.search(v) for _, v in event):
        return False
    return " ".join(f"{k}={quote(v)}" for k, v in event)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("logs", nargs="*", help="log files (default: standard input)")
    ap.add_argument("--path", action="append", help="keep only this path (may be repeated)")
    ap.add_argument("--method", action="append", help="keep only this method (may be repeated)")
    ap.add_argument("--fp-field", default="bg_fp", help="log field holding the fingerprint (default: bg_fp)")
    ap.add_argument("--key-a-field", default="key_a", help="log field holding key_a (default: key_a)")
    ap.add_argument("--key-b-field", default="key_b", help="log field holding key_b (default: key_b)")
    ap.add_argument("--key-a-param", metavar="NAME[:PATH]",
                    help="query-string parameter used as key_a when the field is absent, "
                         "on every selected path or on PATH only")
    ap.add_argument("--key-b-param", metavar="NAME[:PATH]",
                    help="query-string parameter used as key_b when the field is absent, "
                         "on every selected path or on PATH only")
    ap.add_argument("--alpn-field", default="alpn", help="log field holding the ALPN (default: alpn)")
    ap.add_argument("--ua-field", default="ua", help="log field holding the User-Agent (default: ua)")
    ap.add_argument("--token-field", default="token", help="log field holding the token (default: token)")
    ap.add_argument("--outcome-field", default="outcome",
                    help="log field holding the outcome announced by the application (default: outcome)")
    ap.add_argument("--denied-field", default="bg_deny",
                    help="log field telling, with 1, that HAProxy refused the request (default: bg_deny)")
    ap.add_argument("--token-required-field", default="token_req",
                    help="log field telling, with 0, that no token was expected (default: token_req)")
    ap.add_argument("--utc-offset", type=int, default=0, metavar="MINUTES",
                    help="minutes to add to the dates of the log to get UTC (default: 0)")
    opts = ap.parse_args()

    converted = ignored = bad = 0
    files = opts.logs or ["-"]
    for name in files:
        try:
            f = sys.stdin if name == "-" else open(name, errors="replace")
        except OSError as e:
            print(f"cannot open {name}: {e.strerror}", file=sys.stderr)
            return 2
        with f:
            for line in f:
                event = convert(line.rstrip("\r\n"), opts)
                if event is False:
                    bad += 1
                elif event is None:
                    ignored += 1
                else:
                    print(event)
                    converted += 1
    print(f"haproxy2events: {converted} event(s), {ignored} line(s) not selected, "
          f"{bad} line(s) not in the expected format or holding a control character", file=sys.stderr)
    return 0 if converted else 1


if __name__ == "__main__":
    sys.exit(main())

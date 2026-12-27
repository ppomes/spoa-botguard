#!/usr/bin/env python3
"""Writes the event fixture of the replay test to standard output.

Synthetic traffic of a generic online shop, documentation addresses only. The
output is kept in git as tests/replay/events.txt, so that `make test` needs no
Python; run this script again only to change the scenario:

    tests/replay/gen_events.py > tests/replay/events.txt
    ./botguard -c tests/replay/replay.conf -r tests/replay/events.txt -n 5 > tests/replay/expected.txt
"""
FP_TOOL = "t13i3012h1_1d37bd780c83_900dfd039035"
FP_BROWSER = "t13d1516h2_8daaf6152771_02713d6af862"
BROWSER = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
           "Chrome/131.0.0.0 Safari/537.36")
TOOL = "python-requests/2.31"

t = 1700000000.0


def ev(src, fp, status, key_a="", key_b="", ua=BROWSER, ver="2.0", alpn="h2", step=1.0):
    global t
    line = f"ts={t:.3f} src={src} fp={fp} status={status}"
    if key_a:
        line += f" key_a={key_a}"
    if key_b:
        line += f" key_b={key_b}"
    print(line + f' ua="{ua}" http_ver={ver} alpn={alpn}')
    t += step


print("# Synthetic events for the replay test, written by tests/replay/gen_events.py.")

print("# 1. ordinary customers: successes, and one mistyped password for two of them")
for i in range(20):
    src = f"198.51.100.{10 + i}"
    if i in (3, 7):
        ev(src, FP_BROWSER, 401, f"customer{i}", step=4)
    ev(src, FP_BROWSER, 200, f"customer{i}", step=7)

print("# 2. distributed password guessing: one tool, 60 addresses, 30 accounts, all refused")
for i in range(120):
    ev(f"203.0.113.{1 + i % 60}", FP_TOOL, 401, f"victim{i % 30}", ua=TOOL, ver="1.1",
       alpn="http/1.1", step=0.5)

print("# 3. a customer using the same tool as the attacker, hence the same fingerprint")
for _ in range(2):
    ev("198.51.100.200", FP_TOOL, 200, "integrator", ua=TOOL, ver="1.1", alpn="http/1.1", step=2)

print("# 4. one account hammered from one address, and a success in the end")
for _ in range(25):
    ev("192.0.2.77", FP_BROWSER, 401, "customer3")
ev("192.0.2.77", FP_BROWSER, 200, "customer3", step=30)

print("# 5. serial order creation on one shop")
for i in range(30):
    ev(f"192.0.2.{100 + i % 3}", FP_BROWSER, 200, key_b="shop42", step=2)

print("# 6. a browser User-Agent over HTTP/1.1")
ev("192.0.2.9", FP_TOOL, 200, "customer9", ver="1.1", alpn="http/1.1")

print("# 7. what a real file also holds: an event older than the previous one, an")
print("#    unknown field, and two lines that are not events")
t -= 4
ev("198.51.100.10", FP_BROWSER, 200, "customer0")
print(f"ts={t + 9:.3f} src=198.51.100.11 fp={FP_BROWSER} status=200 key_a=customer1 extra=ignored")
print("this line is not an event")
print(f"ts={t + 10:.3f} src=not-an-address fp={FP_BROWSER} status=200")

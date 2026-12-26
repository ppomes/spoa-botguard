#!/usr/bin/env python3
"""Minimal TCP relay for the bench: accepts a local connection, sends HAProxy a
PROXY v1 line announcing a fake source address, then copies bytes in both
directions. Lets curl or openssl s_client (which cannot choose the announced
address) appear to come from a documentation address.

Usage: proxyshim.py TARGET_HOST:PORT  LOCAL_PORT=FAKE_ADDRESS[:MAX_LIFETIME_S] [...]

MAX_LIFETIME_S (optional) cuts each connection after that delay: used to force a
browser to reopen a connection to the same origin (TLS session resumption).
"""
import socket
import sys
import threading


def pump(a, b):
    try:
        while True:
            data = a.recv(65536)
            if not data:
                break
            b.sendall(data)
    except OSError:
        pass
    finally:
        for s, how in ((b, socket.SHUT_WR), (a, socket.SHUT_RD)):
            try:
                s.shutdown(how)
            except OSError:
                pass


def handle(client, target, fake_src, ttl):
    try:
        up = socket.create_connection(target, timeout=5)
        up.settimeout(None)
        up.sendall(f"PROXY TCP4 {fake_src} 192.0.2.1 40000 443\r\n".encode())
    except OSError:
        client.close()
        return
    if ttl:
        def cut():
            for s in (client, up):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
        threading.Timer(ttl, cut).start()
    t = threading.Thread(target=pump, args=(client, up), daemon=True)
    t.start()
    pump(up, client)
    t.join()
    client.close()
    up.close()


def serve(port, target, fake_src, ttl):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(64)
    while True:
        client, _ = srv.accept()
        threading.Thread(target=handle, args=(client, target, fake_src, ttl), daemon=True).start()


def main():
    host, port = sys.argv[1].rsplit(":", 1)
    target = (host, int(port))
    threads = []
    for spec in sys.argv[2:]:
        lport, fake = spec.split("=")
        fake, _, ttl = fake.partition(":")
        t = threading.Thread(target=serve, args=(int(lport), target, fake, float(ttl or 0)), daemon=True)
        t.start()
        threads.append(t)
    for t in threads:
        t.join()


if __name__ == "__main__":
    main()

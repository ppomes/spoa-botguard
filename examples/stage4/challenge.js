/* spoa-botguard: obtains a challenge token for this browser.
 *
 * Served by HAProxy at /.bg/challenge.js (see haproxy.cfg). The page includes
 * it with <script src="/.bg/challenge.js" defer></script>, and nothing else is
 * needed: it asks for a challenge, does the work, and HAProxy sets the cookie.
 *
 *   GET  /.bg/challenge          -> "c1.<expiry>.<nonce>.<bits>.<link>.<signature>"
 *   POST /.bg/token              with the headers X-BG-Challenge and X-BG-Solution
 *                                -> 200, Set-Cookie: bg_token=..., body: lifetime in seconds
 *
 * Challenge and solution travel in headers, not in the URL: the URL is what
 * access logs keep.
 *
 * The work: find a number, written in decimal, such that
 * SHA-256("<challenge>.<number>") starts with <bits> zero bits.
 *
 * The cookie is HttpOnly, so this script cannot see it: it remembers in
 * localStorage when to ask again (half the lifetime of the token).
 *
 * GPL v2 or later.
 */
(function (root) {
    "use strict";

    var K = new Uint32Array([
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]);
    var W = new Uint32Array(64);

    /* One block of 64 bytes, at <off> in <buf>, into the state <h>. */
    function compress(h, buf, off) {
        var i, a, b, c, d, e, f, g, hh, s0, s1, t1, t2;

        for (i = 0; i < 16; i++)
            W[i] = (buf[off + 4 * i] << 24) | (buf[off + 4 * i + 1] << 16) |
                   (buf[off + 4 * i + 2] << 8) | buf[off + 4 * i + 3];
        for (i = 16; i < 64; i++) {
            s0 = W[i - 15]; s0 = ((s0 >>> 7) | (s0 << 25)) ^ ((s0 >>> 18) | (s0 << 14)) ^ (s0 >>> 3);
            s1 = W[i - 2];  s1 = ((s1 >>> 17) | (s1 << 15)) ^ ((s1 >>> 19) | (s1 << 13)) ^ (s1 >>> 10);
            W[i] = (W[i - 16] + s0 + W[i - 7] + s1) | 0;
        }
        a = h[0]; b = h[1]; c = h[2]; d = h[3]; e = h[4]; f = h[5]; g = h[6]; hh = h[7];
        for (i = 0; i < 64; i++) {
            s1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
            t1 = (hh + s1 + ((e & f) ^ (~e & g)) + K[i] + W[i]) | 0;
            s0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
            t2 = (s0 + ((a & b) ^ (a & c) ^ (b & c))) | 0;
            hh = g; g = f; f = e; e = (d + t1) | 0;
            d = c; c = b; b = a; a = (t1 + t2) | 0;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }

    var H0 = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                              0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);

    /* A SHA-256 that has already absorbed the whole blocks of <prefix>, so
     * that hashing prefix + suffix only costs the blocks that remain. The
     * texts are ASCII, and far below 2^29 bytes. */
    function Hasher(prefix) {
        var whole = prefix.length & ~63, block = new Uint8Array(64), i, off;

        this.mid = new Uint32Array(H0);
        for (off = 0; off < whole; off += 64) {
            for (i = 0; i < 64; i++)
                block[i] = prefix.charCodeAt(off + i) & 0x7f;
            compress(this.mid, block, 0);
        }
        this.rest = prefix.slice(whole);
        this.done = whole;
        this.h = new Uint32Array(8);
        this.buf = new Uint8Array(0);
    }

    /* Digest of prefix + suffix, as 8 words (overwritten by the next call). */
    Hasher.prototype.digest = function (suffix) {
        var tail = this.rest + suffix, len = tail.length, total = ((len + 9 + 63) >> 6) << 6;
        var all = this.done + len, buf = this.buf, h = this.h, i, off;

        if (buf.length < total)
            buf = this.buf = new Uint8Array(total);
        for (i = 0; i < len; i++)
            buf[i] = tail.charCodeAt(i) & 0x7f;
        buf[len] = 0x80;
        for (i = len + 1; i < total - 4; i++)
            buf[i] = 0;
        /* length in bits, big endian */
        buf[total - 4] = (all >>> 21) & 0xff;
        buf[total - 3] = (all >>> 13) & 0xff;
        buf[total - 2] = (all >>> 5) & 0xff;
        buf[total - 1] = (all << 3) & 0xff;
        h.set(this.mid);
        for (off = 0; off < total; off += 64)
            compress(h, buf, off);
        return h;
    };

    function sha256hex(text) {
        var h = new Hasher("").digest(text), out = "", i;

        for (i = 0; i < 8; i++)
            out += ("00000000" + h[i].toString(16)).slice(-8);
        return out;
    }

    /* Difficulty written in a challenge; throws if it is not one of ours. */
    function bitsOf(challenge) {
        var parts = challenge.split("."), bits = parseInt(parts[3], 10);

        if (parts.length !== 6 || parts[0] !== "c1" || !(bits >= 0 && bits <= 32))
            throw new Error("not a challenge");
        return bits;
    }

    /* Tries the numbers from <start> to <start + count - 1>; returns the
     * solution as a string, or null. */
    function search(challenge, bits, start, count) {
        var hasher = new Hasher(challenge + "."), shift = 32 - bits, n;

        for (n = start; n < start + count; n++)
            if (bits === 0 || (hasher.digest(String(n))[0] >>> shift) === 0)
                return String(n);
        return null;
    }

    /* The whole search at once (tests, or a worker). */
    function solve(challenge) {
        var bits = bitsOf(challenge), start = 0, found;

        for (;;) {
            found = search(challenge, bits, start, 4096);
            if (found !== null)
                return found;
            start += 4096;
        }
    }

    /* In a page: by slices, so that the page stays responsive. */
    function solveSlowly(challenge) {
        var bits = bitsOf(challenge);

        return new Promise(function (resolve) {
            var start = 0;

            (function slice() {
                var found = search(challenge, bits, start, 4096);

                if (found !== null)
                    return resolve(found);
                start += 4096;
                setTimeout(slice, 0);
            })();
        });
    }

    var RENEW_KEY = "bg_token_renew";

    /* Asks for a token now. Resolves to its lifetime in seconds. */
    function obtain() {
        var challenge;

        return fetch("/.bg/challenge", { cache: "no-store", credentials: "same-origin" })
            .then(function (r) {
                if (!r.ok)
                    throw new Error("no challenge (" + r.status + ")");
                return r.text();
            })
            .then(function (text) {
                challenge = text.trim();
                return solveSlowly(challenge);
            })
            .then(function (solution) {
                return fetch("/.bg/token",
                             { method: "POST", cache: "no-store", credentials: "same-origin",
                               headers: { "X-BG-Challenge": challenge, "X-BG-Solution": solution } });
            })
            .then(function (r) {
                if (!r.ok)
                    throw new Error("no token (" + r.status + ")");
                return r.text();
            })
            .then(function (text) {
                var ttl = parseInt(text, 10);

                if (!(ttl > 0))
                    throw new Error("no token lifetime");
                try {
                    root.localStorage.setItem(RENEW_KEY, String(Date.now() + ttl * 500));
                } catch (e) { /* storage refused: a token is asked for on every page */ }
                return ttl;
            });
    }

    /* Asks for a token only when none is known or when half its life is gone. */
    function ensure() {
        var renew = 0;

        try {
            renew = parseInt(root.localStorage.getItem(RENEW_KEY), 10) || 0;
        } catch (e) { /* no storage */ }
        return Date.now() < renew ? Promise.resolve(0) : obtain();
    }

    var api = { sha256hex: sha256hex, solve: solve, obtain: obtain, ensure: ensure };

    if (typeof module !== "undefined" && module.exports) {
        module.exports = api;            /* node: tests */
    } else {
        root.botguard = api;
        /* A failure is silent: the visitor is never blocked by this script. */
        ensure().catch(function () {});
    }
})(typeof window !== "undefined" ? window : this);

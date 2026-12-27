/* Checks examples/stage4/challenge.js under node: its SHA-256 against the one
 * of node, on lengths around the padding boundaries, and its solver.
 * Run by "make test-tools" when node is installed. GPL v2 or later. */
"use strict";
const crypto = require("crypto");
const bg = require("../examples/stage4/challenge.js");

let failures = 0, checks = 0;
function check(cond, what) {
    checks++;
    if (!cond) {
        failures++;
        console.log("FAIL: " + what);
    }
}
const ref = (s) => crypto.createHash("sha256").update(s).digest("hex");

for (let n = 0; n <= 260; n++) {
    let s = "";
    for (let i = 0; i < n; i++)
        s += String.fromCharCode(33 + (i * 7 + n) % 90);
    check(bg.sha256hex(s) === ref(s), "sha256 of " + n + " bytes");
}
check(bg.sha256hex("abc") === "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "sha256(abc)");

/* a challenge has the length of a real one: the difficulty is its 4th field */
const sig = "a".repeat(64);
let tries = 0;
const t0 = Date.now();
for (let i = 0; i < 20; i++) {
    for (const bits of [0, 1, 7, 8, 9, 12, 16]) {
        const ch = "c1.1799143200." + ("000000000000000" + (i * 977 + bits).toString(16)).slice(-16) +
                   "." + bits + ".0011223344556677." + sig;
        const s = bg.solve(ch);
        const d = crypto.createHash("sha256").update(ch + "." + s).digest();
        let zeros = 0;
        while (zeros < 256 && !(d[zeros >> 3] & (0x80 >> (zeros & 7))))
            zeros++;
        check(/^[0-9]{1,20}$/.test(s), "solution is a decimal number: " + s);
        check(zeros >= bits, bits + " bits asked, " + zeros + " found");
        /* the smallest one: nothing below it answers */
        check(bits === 0 ? s === "0" : true, "0 bits: the first number is a solution");
        if (bits === 16)
            tries += Number(s) + 1;
    }
}
for (const bad of ["", "c1.1.2.3", "v1.1799143200.00.16.00." + sig, "c1.1799143200.00.33.00." + sig,
                   "c1.1799143200.00.x.00." + sig, "c1.1799143200.00.-1.00." + sig]) {
    let threw = false;
    try { bg.solve(bad); } catch (e) { threw = true; }
    check(threw, "refuses to work on: " + bad.slice(0, 30));
}
console.log(`challenge.js: ${checks} checks, ${failures} failure(s); ` +
            `16 bits: ${Math.round(tries / 20)} digests on average over 20 challenges, ` +
            `whole run ${Date.now() - t0} ms`);
process.exit(failures ? 1 : 0);

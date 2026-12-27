#!/usr/bin/env node
// Prints the current six-digit TOTP code (RFC 6238: HMAC-SHA-1, 30-second
// step) for a base32 secret, the way an authenticator app would. The
// sandbox uses it to finish two-step sign-in for its synthetic accounts.
//
//   node tools/a11y/totp.mjs <base32-secret> [step-offset]
import { createHmac } from "node:crypto";

const [secret, offset = "0"] = process.argv.slice(2);
if (!secret) { console.error("usage: totp.mjs <base32-secret> [step-offset]"); process.exit(2); }
const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
let bits = "";
for (const ch of secret.toUpperCase().replace(/[\s=]/g, "")) {
  const v = alphabet.indexOf(ch);
  if (v < 0) { console.error("totp: secret is not base32"); process.exit(2); }
  bits += v.toString(2).padStart(5, "0");
}
const key = Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)));
const step = BigInt(Math.floor(Date.now() / 1000 / 30) + Number(offset));
const msg = Buffer.alloc(8);
msg.writeBigUInt64BE(step);
const mac = createHmac("sha1", key).update(msg).digest();
const off = mac[mac.length - 1] & 0x0f;
const bin = mac.readUInt32BE(off) & 0x7fffffff;
console.log(String(bin % 1000000).padStart(6, "0"));

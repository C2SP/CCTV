// Cross-check of the accumulated SLH-DSA results with @noble/post-quantum.
//
//   npm install @noble/post-quantum @noble/hashes
//   node accumulate.mjs 1,10,100 sha2_128f shake_256s
//
// The first argument is the list of iteration counts. The parameter sets
// default to all twelve, named like the slh_dsa_ exports of @noble/post-quantum/slh-dsa.js
import { shake128 } from '@noble/hashes/sha3.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import * as slh from '@noble/post-quantum/slh-dsa.js';

const NAMES = [
  'sha2_128s', 'sha2_128f', 'sha2_192s', 'sha2_192f', 'sha2_256s', 'sha2_256f',
  'shake_128s', 'shake_128f', 'shake_192s', 'shake_192f', 'shake_256s', 'shake_256f',
];
const counts = process.argv[2].split(',').map(Number);
const names = process.argv.length > 3 ? process.argv.slice(3) : NAMES;
const message = new Uint8Array(1); // the single byte 0x00, with the empty context

for (const name of names) {
  const alg = slh['slh_dsa_' + name];
  const n = Number(name.match(/_(\d+)/)[1]) / 8;
  const seeds = shake128.create({});
  const acc = shake128.create({});
  for (let i = 1; i <= Math.max(...counts); i++) {
    const { publicKey, secretKey } = alg.keygen(seeds.xof(3 * n));
    const signature = alg.sign(message, secretKey, { extraEntropy: false });
    if (!alg.verify(signature, message, publicKey)) throw new Error('verify failed');
    acc.update(publicKey);
    acc.update(signature);
    if (counts.includes(i)) console.log('SLH-DSA-' + name.toUpperCase().replace('_', '-').replace(/-(\d+)([SF])$/, (_, b, v) => '-' + b + v.toLowerCase()), i, bytesToHex(acc.clone().xof(32)));
  }
}

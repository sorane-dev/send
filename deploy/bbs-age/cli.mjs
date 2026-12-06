// SPDX-License-Identifier: MIT OR Apache-2.0
import { open, readFile, writeFile } from 'node:fs/promises';
import {
  deriveBbsAgeProof, generateBbsAgeIssuer, issueSyntheticBbsAge, newBbsAgeChallenge, verifyBbsAgeProof,
} from './age.mjs';

const [command, ...args] = process.argv.slice(2);
const arity = { keygen: 3, issue: 2, challenge: 2, derive: 5, verify: 4 };
if (!Object.hasOwn(arity, command) || args.length !== arity[command]) {
  throw new Error([
    'keygen ISSUER PRIVATE_KEY PUBLIC_KEY', 'issue PRIVATE_KEY CREDENTIAL',
    'challenge RP_ORIGIN CHALLENGE', 'derive RP_ORIGIN CREDENTIAL PUBLIC_KEY CHALLENGE PROOF',
    'verify RP_ORIGIN PROOF PUBLIC_KEY CHALLENGE',
  ].join('\n'));
}
const input = async (path) => JSON.parse(await readFile(path, 'utf8'));
const output = (path, object) => writeFile(path, JSON.stringify(object, null, 2) + '\n', { mode: 0o600, flag: 'wx' });
switch (command) {
  case 'keygen': {
    const keys = await generateBbsAgeIssuer(args[0]);
    await output(args[1], keys.privateKey);
    await output(args[2], keys.publicKey);
    break;
  }
  case 'issue':
    await output(args[1], await issueSyntheticBbsAge({ privateKey: await input(args[0]) }));
    break;
  case 'challenge':
    await output(args[1], newBbsAgeChallenge(args[0]));
    break;
  case 'derive':
    await output(args[4], await deriveBbsAgeProof({
      verifierOrigin: args[0], credential: await input(args[1]), publicKey: await input(args[2]),
      challenge: await input(args[3]),
    }));
    break;
  case 'verify': {
    await verifyBbsAgeProof({
      verifierOrigin: args[0], proof: await input(args[1]), publicKey: await input(args[2]),
      challenge: await input(args[3]),
    });
    const used = await open(`${args[3]}.used`, 'wx', 0o600);
    try { await used.sync(); } finally { await used.close(); }
    console.log('Age condition verified');
    break;
  }
}

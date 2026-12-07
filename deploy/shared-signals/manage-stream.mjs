// SPDX-License-Identifier: MIT OR Apache-2.0
import { randomBytes } from 'node:crypto';
import { parseArgs } from 'node:util';
import { connectSsfTransmitter } from './streams.mjs';

const { positionals: [command], values } = parseArgs({
  allowPositionals: true,
  options: {
    issuer: { type: 'string' }, audience: { type: 'string' }, push: { type: 'string' },
    'stream-id': { type: 'string' }, state: { type: 'string' },
  },
});
if (!['create', 'verify', 'delete'].includes(command)) throw new Error('Expected create, verify, or delete');
const { SSF_MANAGEMENT_TOKEN: token, SSF_TOKEN_ENDPOINT: tokenEndpoint,
  SSF_CLIENT_ID: clientId, SSF_CLIENT_SECRET: clientSecret } = process.env;
const credentials = tokenEndpoint !== undefined || clientId !== undefined || clientSecret !== undefined
  ? { tokenEndpoint, clientId, clientSecret } : undefined;
const stream = await connectSsfTransmitter({ issuer: values.issuer, audience: values.audience, token, credentials });
if (command === 'create') {
  const jwks = await stream.keys();
  if (!Array.isArray(jwks.keys) || !jwks.keys.length || jwks.keys.length > 16
    || jwks.keys.some((key) => !key || typeof key !== 'object' || key.d !== undefined || key.k !== undefined)) {
    throw new Error('The transmitter does not expose a supported public JWKS');
  }
  const record = await stream.create(values.push);
  console.log(JSON.stringify({ issuer: values.issuer, audience: values.audience, jwks,
    stream_id: record.stream_id, verification_state: randomBytes(24).toString('base64url') }, null, 2));
} else if (command === 'verify') {
  await stream.verify(values['stream-id'], values.state);
  console.log('Verification requested. Check the receiver for a successful push.');
} else {
  await stream.read(values['stream-id']);
  await stream.remove(values['stream-id']);
  console.log('Stream deleted.');
}

#!/usr/bin/env node
// SPDX-License-Identifier: MIT OR Apache-2.0
// CLI for compiling `.procedure.md` templates to RFC 8610 CDDL, packing form values
// into canonical RFC 8949 Section 4.2 deterministic CBOR (`sorane.application.payload.v1`)
// and compatible UTF-8 XML, and fail-closed verifying `.cbor` payloads against a template.
//
// Usage:
//   node scripts/application-payload-cli.mjs compile-cddl <template.procedure.md> [--out <schema.cddl>]
//   node scripts/application-payload-cli.mjs pack <template.procedure.md> <values.json> --out <payload.cbor> [--xml-out <payload.xml>] [--submitted-at <unix_sec>] [--submission-id <id>] [--organizer-did <did>]
//   node scripts/application-payload-cli.mjs verify <payload.cbor> --template <template.procedure.md>

import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  applicationPayloadFromSpotFormV2,
  bytesToHex,
  compileProcedureToCddl,
  decodeApplicationPayloadCbor,
  exportApplicationPayloadToXml,
} from '../protocol/application-payload.js';
import { sha256Hex } from '../protocol/cose-envelope.js';
import {
  compileProcedureTemplate,
  parseProcedureTemplateMarkdown,
} from '../protocol/procedure-template.js';

function writeFileEnsuringDir(filePath, content) {
  const abs = resolve(filePath);
  mkdirSync(dirname(abs), { recursive: true });
  writeFileSync(abs, content);
  return abs;
}

function parseFlags(args) {
  const positional = [];
  const flags = {};
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg.startsWith('--')) {
      const key = arg.slice(2);
      const next = args[i + 1];
      if (next === undefined || next.startsWith('--')) {
        flags[key] = true;
      } else {
        flags[key] = next;
        i++;
      }
    } else {
      positional.push(arg);
    }
  }
  return { positional, flags };
}

function loadCompiledTemplate(templatePath) {
  const md = readFileSync(resolve(templatePath), 'utf8');
  const parsed = parseProcedureTemplateMarkdown(md);
  return compileProcedureTemplate(parsed, {
    ownerAnchorDid: 'did:jwk:eyJrdHkiOiJPS1AiLCJjcnYiOiJFZDI1NTE5IiwieCI6IkFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUEifQ',
    relayUrl: 'https://send.sorane.dev/api/delivery/v1',
  });
}

async function runCli(argv) {
  const [command, ...rest] = argv;
  if (!command || command === '--help' || command === '-h') {
    console.log([
      'Usage:',
      '  node scripts/application-payload-cli.mjs compile-cddl <template.procedure.md> [--out <schema.cddl>]',
      '  node scripts/application-payload-cli.mjs pack <template.procedure.md> <values.json> --out <payload.cbor> [--xml-out <payload.xml>]',
      '  node scripts/application-payload-cli.mjs verify <payload.cbor> --template <template.procedure.md>',
    ].join('\n'));
    process.exit(command ? 0 : 1);
  }

  const { positional, flags } = parseFlags(rest);

  if (command === 'compile-cddl') {
    const templatePath = positional[0];
    if (!templatePath) throw new Error('compile-cddl requires <template.procedure.md>');
    const compiled = loadCompiledTemplate(templatePath);
    const cddlResult = await compileProcedureToCddl(compiled);
    if (typeof flags.out === 'string') {
      const outPath = writeFileEnsuringDir(flags.out, cddlResult.cddl);
      console.log(JSON.stringify({
        ok: true,
        command: 'compile-cddl',
        procedure_id: compiled.template.id,
        schema_uri: cddlResult.schemaUri,
        schema_version: cddlResult.schemaVersion,
        cddl_sha256: cddlResult.cddlSha256Hex,
        out: outPath,
      }, null, 2));
    } else {
      process.stdout.write(cddlResult.cddl);
    }
    return;
  }

  if (command === 'pack') {
    const [templatePath, valuesPath] = positional;
    if (!templatePath || !valuesPath) {
      throw new Error('pack requires <template.procedure.md> and <values.json>');
    }
    if (typeof flags.out !== 'string') {
      throw new Error('pack requires --out <payload.cbor>');
    }
    const compiled = loadCompiledTemplate(templatePath);
    const rawValues = JSON.parse(readFileSync(resolve(valuesPath), 'utf8'));
    if (!rawValues || typeof rawValues !== 'object' || Array.isArray(rawValues)) {
      throw new Error('values.json must be a JSON object');
    }

    const submittedAt = typeof flags['submitted-at'] === 'string'
      ? Number(flags['submitted-at'])
      : undefined;
    if (submittedAt !== undefined && (!Number.isSafeInteger(submittedAt) || submittedAt < 0)) {
      throw new Error('--submitted-at must be a non-negative integer Unix timestamp');
    }

    const built = await applicationPayloadFromSpotFormV2(
      {
        id: compiled.template.id,
        title: compiled.template.title,
        fields: compiled.template.intake_fields,
        procedure: { id: compiled.template.id, version: compiled.template.version },
      },
      rawValues,
      {
        ...(submittedAt !== undefined ? { submittedAt } : {}),
        ...(typeof flags['submission-id'] === 'string' ? { submissionId: flags['submission-id'] } : {}),
        ...(typeof flags['organizer-did'] === 'string' ? { organizerDid: flags['organizer-did'] } : {}),
      },
    );

    const outPath = writeFileEnsuringDir(flags.out, built.cborBytes);
    let xmlOutPath;
    if (typeof flags['xml-out'] === 'string') {
      const xml = exportApplicationPayloadToXml(built.payload);
      xmlOutPath = writeFileEnsuringDir(flags['xml-out'], xml);
    }

    console.log(JSON.stringify({
      ok: true,
      command: 'pack',
      procedure_id: built.payload.procedure_id,
      schema_uri: built.compiledCddl.schemaUri,
      schema_version: built.compiledCddl.schemaVersion,
      cddl_sha256: built.compiledCddl.cddlSha256Hex,
      payload_sha256: built.payloadSha256Hex,
      cbor_bytes: built.cborBytes.length,
      attachments: built.payload.attachments?.length ?? 0,
      out: outPath,
      ...(xmlOutPath ? { xml_out: xmlOutPath } : {}),
    }, null, 2));
    return;
  }

  if (command === 'verify') {
    const cborPath = positional[0];
    if (!cborPath || typeof flags.template !== 'string') {
      throw new Error('verify requires <payload.cbor> --template <template.procedure.md>');
    }
    const compiled = loadCompiledTemplate(flags.template);
    const expectedCddl = await compileProcedureToCddl(compiled);
    const cborBytes = new Uint8Array(readFileSync(resolve(cborPath)));
    const payload = await decodeApplicationPayloadCbor(cborBytes, {
      expectedSchemaUri: expectedCddl.schemaUri,
      expectedCddlSha256: expectedCddl.cddlSha256,
    });
    if (payload.procedure_id !== compiled.template.id || payload.schema_version !== expectedCddl.schemaVersion) {
      throw new Error(
        `Template mismatch: payload has (${payload.procedure_id}, v${payload.schema_version}), expected (${compiled.template.id}, v${expectedCddl.schemaVersion})`,
      );
    }
    console.log(JSON.stringify({
      ok: true,
      command: 'verify',
      procedure_id: payload.procedure_id,
      schema_uri: payload.schema_uri,
      schema_version: payload.schema_version,
      cddl_sha256: bytesToHex(payload.cddl_sha256),
      payload_sha256: await sha256Hex(cborBytes),
      field_count: Object.keys(payload.fields).length,
      attachment_count: payload.attachments?.length ?? 0,
      restricted_block_roles: Object.keys(payload.restricted_blocks ?? {}),
    }, null, 2));
    return;
  }

  throw new Error(`Unknown command: ${command}`);
}

const isMain = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  runCli(process.argv.slice(2)).catch((err) => {
    console.error(`ERROR: ${err?.message || err}`);
    process.exit(1);
  });
}

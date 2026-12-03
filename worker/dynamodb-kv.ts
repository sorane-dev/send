// SPDX-License-Identifier: MIT OR Apache-2.0
// Zero-dependency Amazon DynamoDB JSON 1.0 KvBackend using Web Crypto SigV4.
// Single-table `sdd_kv` (PK=pk (S), SK=sk (S), rev (N), val (S), expires_at_ms (N), ttl (N)).
// Byte-compatible with `crates/send-relay-bin/src/dynamodb_kv.rs` and `worker/kvs-store.ts`.

import type { KvBackend, KvItem, KvRangeOptions } from './kvs-store.js';
import { type AwsSigV4Credentials, signAwsSigV4Request } from './s3-presign.js';

export interface DynamoDbKvOptions {
  /** DynamoDB table name (default: 'sdd_kv'). */
  tableName?: string;
  /** AWS region (e.g. 'ap-northeast-1'). */
  region: string;
  /** Optional endpoint override (e.g. DynamoDB Local http://127.0.0.1:8000). */
  endpoint?: string;
  /** Static credentials or async credentials provider (ECS Task Role / EC2 IMDSv2). */
  credentials?: AwsSigV4Credentials;
  getCredentials?: () => Promise<AwsSigV4Credentials>;
  fetchImpl?: typeof fetch;
}

type DynamoAttrValue = { S?: string; N?: string };
type DynamoItem = Record<string, DynamoAttrValue>;

const DYNAMO_TARGET_PREFIX = 'DynamoDB_20120810.';
const CAS_MAX_ATTEMPTS = 8;

function isExpired(item: KvItem, nowMs: number): boolean {
  return item.expiresAtMs !== undefined && item.expiresAtMs <= nowMs;
}

function encodeItem(item: KvItem): DynamoItem {
  const out: DynamoItem = {
    pk: { S: item.pk },
    sk: { S: item.sk },
    rev: { N: String(Math.floor(item.rev)) },
    val: { S: item.value },
  };
  if (item.expiresAtMs !== undefined && Number.isFinite(item.expiresAtMs)) {
    const expMs = Math.max(0, Math.floor(item.expiresAtMs));
    out.expires_at_ms = { N: String(expMs) };
    out.ttl = { N: String(Math.ceil(expMs / 1000)) };
  }
  return out;
}

function decodeItem(raw: DynamoItem | undefined): KvItem | null {
  if (!raw) return null;
  const pk = raw.pk?.S;
  const sk = raw.sk?.S;
  const revRaw = raw.rev?.N;
  const value = raw.val?.S;
  if (typeof pk !== 'string' || typeof sk !== 'string' || typeof revRaw !== 'string' || typeof value !== 'string') {
    return null;
  }
  const rev = Number.parseInt(revRaw, 10);
  if (!Number.isFinite(rev) || rev < 1) return null;
  const expRaw = raw.expires_at_ms?.N;
  const expiresAtMs = typeof expRaw === 'string' ? Number.parseInt(expRaw, 10) : undefined;
  return {
    pk,
    sk,
    rev,
    value,
    ...(expiresAtMs !== undefined && Number.isFinite(expiresAtMs) ? { expiresAtMs } : {}),
  };
}

/**
 * Fetches temporary AWS credentials from ECS Container Credentials URI or EC2 IMDSv2.
 */
export function createAwsMetadataCredentialsProvider(
  env: Record<string, unknown> = {},
  fetchImpl: typeof fetch = fetch,
): () => Promise<AwsSigV4Credentials> {
  let cached: { creds: AwsSigV4Credentials; expiresAtMs: number } | null = null;

  return async () => {
    const now = Date.now();
    if (cached && cached.expiresAtMs - 60_000 > now) {
      return cached.creds;
    }

    const relUri = typeof env.AWS_CONTAINER_CREDENTIALS_RELATIVE_URI === 'string'
      ? env.AWS_CONTAINER_CREDENTIALS_RELATIVE_URI.trim()
      : '';
    const fullUri = typeof env.AWS_CONTAINER_CREDENTIALS_FULL_URI === 'string'
      ? env.AWS_CONTAINER_CREDENTIALS_FULL_URI.trim()
      : '';
    const authTok = typeof env.AWS_CONTAINER_AUTHORIZATION_TOKEN === 'string'
      ? env.AWS_CONTAINER_AUTHORIZATION_TOKEN.trim()
      : '';

    const containerUrl = fullUri || (relUri ? `http://169.254.170.2${relUri.startsWith('/') ? '' : '/'}${relUri}` : '');
    if (containerUrl) {
      const res = await fetchImpl(containerUrl, {
        headers: authTok ? { authorization: authTok } : undefined,
        signal: AbortSignal.timeout(5_000),
      });
      if (!res.ok) {
        throw new Error(`AWS container credentials fetch failed (${res.status})`);
      }
      const data = (await res.json()) as {
        AccessKeyId?: string;
        SecretAccessKey?: string;
        Token?: string;
        Expiration?: string;
      };
      if (!data.AccessKeyId || !data.SecretAccessKey) {
        throw new Error('AWS container credentials missing AccessKeyId/SecretAccessKey');
      }
      const expMs = data.Expiration ? Date.parse(data.Expiration) : now + 300_000;
      const creds: AwsSigV4Credentials = {
        accessKeyId: data.AccessKeyId,
        secretAccessKey: data.SecretAccessKey,
        ...(data.Token ? { sessionToken: data.Token } : {}),
      };
      cached = { creds, expiresAtMs: Number.isFinite(expMs) ? expMs : now + 300_000 };
      return creds;
    }

    // Fallback to EC2 IMDSv2
    const tokRes = await fetchImpl('http://169.254.169.254/latest/api/token', {
      method: 'PUT',
      headers: { 'x-aws-ec2-metadata-token-ttl-seconds': '21600' },
      signal: AbortSignal.timeout(3_000),
    });
    if (!tokRes.ok) {
      throw new Error(`AWS IMDSv2 token fetch failed (${tokRes.status})`);
    }
    const imdsToken = (await tokRes.text()).trim();
    const roleRes = await fetchImpl('http://169.254.169.254/latest/meta-data/iam/security-credentials/', {
      headers: { 'x-aws-ec2-metadata-token': imdsToken },
      signal: AbortSignal.timeout(3_000),
    });
    if (!roleRes.ok) {
      throw new Error(`AWS IMDSv2 role listing failed (${roleRes.status})`);
    }
    const roleName = (await roleRes.text()).split(/\r?\n/)[0]?.trim();
    if (!roleName) {
      throw new Error('AWS IMDSv2 returned no IAM role');
    }
    const credRes = await fetchImpl(
      `http://169.254.169.254/latest/meta-data/iam/security-credentials/${encodeURIComponent(roleName)}`,
      {
        headers: { 'x-aws-ec2-metadata-token': imdsToken },
        signal: AbortSignal.timeout(3_000),
      },
    );
    if (!credRes.ok) {
      throw new Error(`AWS IMDSv2 credentials fetch failed (${credRes.status})`);
    }
    const data = (await credRes.json()) as {
      AccessKeyId?: string;
      SecretAccessKey?: string;
      Token?: string;
      Expiration?: string;
    };
    if (!data.AccessKeyId || !data.SecretAccessKey) {
      throw new Error('AWS IMDSv2 credentials missing AccessKeyId/SecretAccessKey');
    }
    const expMs = data.Expiration ? Date.parse(data.Expiration) : now + 300_000;
    const creds: AwsSigV4Credentials = {
      accessKeyId: data.AccessKeyId,
      secretAccessKey: data.SecretAccessKey,
      ...(data.Token ? { sessionToken: data.Token } : {}),
    };
    cached = { creds, expiresAtMs: Number.isFinite(expMs) ? expMs : now + 300_000 };
    return creds;
  };
}

export function dynamoDbOptionsFromEnv(
  env: Record<string, unknown>,
  fetchImpl: typeof fetch = fetch,
): DynamoDbKvOptions | null {
  const tableName = typeof env.DYNAMODB_TABLE === 'string' && env.DYNAMODB_TABLE.trim()
    ? env.DYNAMODB_TABLE.trim()
    : '';
  const endpoint = typeof env.DYNAMODB_ENDPOINT === 'string' && env.DYNAMODB_ENDPOINT.trim()
    ? env.DYNAMODB_ENDPOINT.trim()
    : undefined;
  if (!tableName && !endpoint) return null;

  const region =
    (typeof env.DYNAMODB_REGION === 'string' && env.DYNAMODB_REGION.trim()) ||
    (typeof env.AWS_REGION === 'string' && env.AWS_REGION.trim()) ||
    (typeof env.AWS_DEFAULT_REGION === 'string' && env.AWS_DEFAULT_REGION.trim()) ||
    'us-east-1';

  const accessKeyId =
    (typeof env.DYNAMODB_ACCESS_KEY_ID === 'string' && env.DYNAMODB_ACCESS_KEY_ID.trim()) ||
    (typeof env.AWS_ACCESS_KEY_ID === 'string' && env.AWS_ACCESS_KEY_ID.trim()) ||
    '';
  const secretAccessKey =
    (typeof env.DYNAMODB_SECRET_ACCESS_KEY === 'string' && env.DYNAMODB_SECRET_ACCESS_KEY.trim()) ||
    (typeof env.AWS_SECRET_ACCESS_KEY === 'string' && env.AWS_SECRET_ACCESS_KEY.trim()) ||
    '';
  const sessionToken =
    (typeof env.DYNAMODB_SESSION_TOKEN === 'string' && env.DYNAMODB_SESSION_TOKEN.trim()) ||
    (typeof env.AWS_SESSION_TOKEN === 'string' && env.AWS_SESSION_TOKEN.trim()) ||
    undefined;

  return {
    tableName: tableName || 'sdd_kv',
    region,
    endpoint,
    ...(accessKeyId && secretAccessKey
      ? { credentials: { accessKeyId, secretAccessKey, ...(sessionToken ? { sessionToken } : {}) } }
      : { getCredentials: createAwsMetadataCredentialsProvider(env, fetchImpl) }),
    fetchImpl,
  };
}

function isConditionalCheckFailed(status: number, bodyText: string): boolean {
  return status === 400 && bodyText.includes('ConditionalCheckFailedException');
}

export function createDynamoDbKvBackend(options: DynamoDbKvOptions): KvBackend {
  const fetchImpl = options.fetchImpl ?? fetch;
  const tableName = options.tableName ?? 'sdd_kv';
  const region = options.region;
  const endpoint = (options.endpoint ?? `https://dynamodb.${region}.amazonaws.com`).replace(/\/+$/, '');
  const getCredentials =
    options.getCredentials ??
    (options.credentials
      ? async () => options.credentials!
      : createAwsMetadataCredentialsProvider({}, fetchImpl));

  const callDynamo = async <T>(
    action: string,
    payload: Record<string, unknown>,
  ): Promise<{ ok: true; data: T } | { ok: false; conditionalFailed: boolean; status: number; text: string }> => {
    const body = JSON.stringify(payload);
    const creds = await getCredentials();
    const signed = await signAwsSigV4Request({
      endpoint,
      region,
      service: 'dynamodb',
      credentials: creds,
      method: 'POST',
      path: '/',
      headers: {
        'content-type': 'application/x-amz-json-1.0',
        'x-amz-target': `${DYNAMO_TARGET_PREFIX}${action}`,
      },
      body,
    });
    const res = await fetchImpl(signed.url, {
      method: 'POST',
      headers: signed.headers,
      body,
      signal: AbortSignal.timeout(15_000),
    });
    if (res.ok) {
      const data = (await res.json()) as T;
      return { ok: true, data };
    }
    const text = await res.text().catch(() => '');
    return {
      ok: false,
      conditionalFailed: isConditionalCheckFailed(res.status, text),
      status: res.status,
      text,
    };
  };

  const backend: KvBackend = {
    async get(pk, sk, nowMs) {
      const res = await callDynamo<{ Item?: DynamoItem }>('GetItem', {
        TableName: tableName,
        Key: { pk: { S: pk }, sk: { S: sk } },
        ConsistentRead: true,
      });
      if (!res.ok) {
        throw new Error(`DynamoDB GetItem failed (${res.status}): ${res.text}`);
      }
      const item = decodeItem(res.data.Item);
      if (!item || isExpired(item, nowMs)) return null;
      return item;
    },

    async putIfAbsent(pk, sk, value, nowMs, expiresAtMs) {
      const item = encodeItem({ pk, sk, rev: 1, value, expiresAtMs });
      const res = await callDynamo('PutItem', {
        TableName: tableName,
        Item: item,
        ConditionExpression:
          'attribute_not_exists(pk) OR (attribute_exists(expires_at_ms) AND expires_at_ms <= :now)',
        ExpressionAttributeValues: {
          ':now': { N: String(Math.floor(nowMs)) },
        },
      });
      if (res.ok) return true;
      if (res.conditionalFailed) return false;
      throw new Error(`DynamoDB PutItem failed (${res.status}): ${res.text}`);
    },

    async compareAndSwap(pk, sk, expectedRev, value, nowMs, expiresAtMs) {
      if (expectedRev === 0) {
        return backend.putIfAbsent(pk, sk, value, nowMs, expiresAtMs);
      }
      const exprNames: Record<string, string> = { '#val': 'val', '#ttl': 'ttl' };
      const exprValues: Record<string, DynamoAttrValue> = {
        ':val': { S: value },
        ':next_rev': { N: String(Math.floor(expectedRev) + 1) },
        ':exp': { N: String(Math.floor(expectedRev)) },
        ':now': { N: String(Math.floor(nowMs)) },
      };
      let updateExpr: string;
      if (expiresAtMs !== undefined && Number.isFinite(expiresAtMs)) {
        const expMs = Math.max(0, Math.floor(expiresAtMs));
        exprValues[':exp_ms'] = { N: String(expMs) };
        exprValues[':ttl'] = { N: String(Math.ceil(expMs / 1000)) };
        updateExpr = 'SET #val = :val, rev = :next_rev, expires_at_ms = :exp_ms, #ttl = :ttl';
      } else {
        updateExpr = 'SET #val = :val, rev = :next_rev REMOVE expires_at_ms, #ttl';
      }
      const res = await callDynamo('UpdateItem', {
        TableName: tableName,
        Key: { pk: { S: pk }, sk: { S: sk } },
        UpdateExpression: updateExpr,
        ConditionExpression:
          'rev = :exp AND (attribute_not_exists(expires_at_ms) OR expires_at_ms > :now)',
        ExpressionAttributeNames: exprNames,
        ExpressionAttributeValues: exprValues,
      });
      if (res.ok) return true;
      if (res.conditionalFailed) return false;
      throw new Error(`DynamoDB UpdateItem failed (${res.status}): ${res.text}`);
    },

    async getAndDelete(pk, sk, nowMs) {
      const res = await callDynamo<{ Attributes?: DynamoItem }>('DeleteItem', {
        TableName: tableName,
        Key: { pk: { S: pk }, sk: { S: sk } },
        ReturnValues: 'ALL_OLD',
      });
      if (!res.ok) {
        throw new Error(`DynamoDB DeleteItem failed (${res.status}): ${res.text}`);
      }
      const item = decodeItem(res.data.Attributes);
      if (!item || isExpired(item, nowMs)) return null;
      return item;
    },

    async delete(pk, sk) {
      const res = await callDynamo<{ Attributes?: DynamoItem }>('DeleteItem', {
        TableName: tableName,
        Key: { pk: { S: pk }, sk: { S: sk } },
        ReturnValues: 'ALL_OLD',
      });
      if (!res.ok) {
        throw new Error(`DynamoDB DeleteItem failed (${res.status}): ${res.text}`);
      }
      return Boolean(res.data.Attributes);
    },

    async deleteIfRev(pk, sk, expectedRev) {
      const res = await callDynamo('DeleteItem', {
        TableName: tableName,
        Key: { pk: { S: pk }, sk: { S: sk } },
        ConditionExpression: 'rev = :exp',
        ExpressionAttributeValues: {
          ':exp': { N: String(Math.floor(expectedRev)) },
        },
      });
      if (res.ok) return true;
      if (res.conditionalFailed) return false;
      throw new Error(`DynamoDB DeleteItem failed (${res.status}): ${res.text}`);
    },

    async queryRange(pk, opts: KvRangeOptions, nowMs) {
      const ascending = opts.ascending !== false;
      const exprValues: Record<string, DynamoAttrValue> = { ':pk': { S: pk } };
      let keyCond = 'pk = :pk';
      let extraLteFilter: string | undefined;

      // Resolve stricter lower bound when both gteSk and gtSk are supplied (e.g. inbox since + pagination cursor).
      const useGt = opts.gtSk !== undefined && (opts.gteSk === undefined || opts.gtSk >= opts.gteSk);
      const useGte = opts.gteSk !== undefined && !useGt;

      if (useGte && opts.lteSk !== undefined) {
        keyCond = 'pk = :pk AND sk BETWEEN :gte AND :lte';
        exprValues[':gte'] = { S: opts.gteSk! };
        exprValues[':lte'] = { S: opts.lteSk };
      } else if (useGt && opts.lteSk !== undefined) {
        keyCond = 'pk = :pk AND sk > :gt';
        exprValues[':gt'] = { S: opts.gtSk! };
        extraLteFilter = opts.lteSk;
      } else if (useGte) {
        keyCond = 'pk = :pk AND sk >= :gte';
        exprValues[':gte'] = { S: opts.gteSk! };
      } else if (useGt) {
        keyCond = 'pk = :pk AND sk > :gt';
        exprValues[':gt'] = { S: opts.gtSk! };
      } else if (opts.lteSk !== undefined) {
        keyCond = 'pk = :pk AND sk <= :lte';
        exprValues[':lte'] = { S: opts.lteSk };
      }

      const out: KvItem[] = [];
      let exclusiveStartKey: Record<string, DynamoAttrValue> | undefined;
      const pageLimit = Math.min(512, Math.max(opts.limit * 2, opts.limit));

      while (out.length < opts.limit) {
        const res = await callDynamo<{
          Items?: DynamoItem[];
          LastEvaluatedKey?: Record<string, DynamoAttrValue>;
        }>('Query', {
          TableName: tableName,
          KeyConditionExpression: keyCond,
          ExpressionAttributeValues: exprValues,
          ScanIndexForward: ascending,
          ConsistentRead: true,
          Limit: pageLimit,
          ...(exclusiveStartKey ? { ExclusiveStartKey: exclusiveStartKey } : {}),
        });
        if (!res.ok) {
          throw new Error(`DynamoDB Query failed (${res.status}): ${res.text}`);
        }
        let stoppedEarly = false;
        for (const raw of res.data.Items ?? []) {
          const item = decodeItem(raw);
          if (!item) continue;
          if (extraLteFilter !== undefined && item.sk > extraLteFilter) {
            if (ascending) {
              stoppedEarly = true;
              break;
            }
            continue;
          }
          if (isExpired(item, nowMs)) continue;
          out.push(item);
          if (out.length >= opts.limit) break;
        }
        if (stoppedEarly || !res.data.LastEvaluatedKey) break;
        exclusiveStartKey = res.data.LastEvaluatedKey;
      }
      return out;
    },

    async atomicAddBounded(pk, sk, delta, min, max, nowMs, expiresAtMs) {
      for (let attempt = 0; attempt < CAS_MAX_ATTEMPTS; attempt++) {
        const existing = await backend.get(pk, sk, nowMs);
        let current = 0;
        if (existing) {
          try {
            const parsed = JSON.parse(existing.value) as { value?: number };
            if (typeof parsed.value === 'number' && Number.isFinite(parsed.value)) {
              current = parsed.value;
            }
          } catch {
            current = 0;
          }
        }
        const nextVal = current + delta;
        if (nextVal < min || nextVal > max) return { ok: false };
        const ok = await backend.compareAndSwap(
          pk,
          sk,
          existing?.rev ?? 0,
          JSON.stringify({ value: nextVal }),
          nowMs,
          expiresAtMs,
        );
        if (ok) return { ok: true, value: nextVal };
      }
      throw new Error('DynamoDB atomicAddBounded exceeded retries');
    },
  };

  return backend;
}

// Row 3-1537 (wave-3): a non-finite number is refused with a TYPED error, code
// `value_not_encodable` (the server's code for the same condition), at any depth,
// before anything is sealed or sent.
//
// THE DEFECT. KnoxEncryptor.encrypt() sealed an object or array with
// JSON.stringify, which writes NaN, Infinity and -Infinity as `null`, so
// `encrypt({amount: NaN})` returned a ciphertext of `{"amount":null}` with no
// error; a top-level one threw a bare Error a caller could only string-match.
// KnoxClient.tokenize() sent its metadata the same way. See sdk/PARITY.md.

import { describe, it, expect, vi, beforeAll } from 'vitest';
import { KnoxEncryptor, KnoxClient, KnoxValueNotEncodableError, type SealingBundle } from '../src/index.js';

const subtle = globalThis.crypto.subtle;
let bundle: SealingBundle;

beforeAll(async () => {
  const kp = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const raw = new Uint8Array(await subtle.exportKey('raw', kp.publicKey));
  bundle = {
    public_key_raw: Buffer.from(raw).toString('base64url'),
    key_ref: { tenantId: '0a1b2c3d-0000-4000-8000-0000000000a1', appKeyId: '0a1b2c3d-0000-4000-8000-0000000000b2', keyVersion: 3 },
  };
});

const NON_FINITE: Array<[string, number]> = [['NaN', Number.NaN], ['Infinity', Infinity], ['-Infinity', -Infinity]];

async function refusal(p: Promise<unknown>): Promise<unknown> {
  return p.then(() => null, (e: unknown) => e);
}

function expectValueNotEncodable(err: unknown, label: string): void {
  expect(err, `${label}: no typed error was raised`).toBeInstanceOf(KnoxValueNotEncodableError);
  expect(err, label).toBeInstanceOf(Error);
  expect((err as KnoxValueNotEncodableError).code, label).toBe('value_not_encodable');
  expect(String((err as Error).message), label).toMatch(/non-finite/);
}

describe('row 3-1537: KnoxEncryptor.encrypt refuses a non-finite number at any depth', () => {
  for (const [name, v] of NON_FINITE) {
    it(`${name}: top-level, in an object, in an array and nested: the typed error, nothing sealed`, async () => {
      const enc = new KnoxEncryptor(bundle);
      for (const value of [v, { amount: v }, [1, v], { a: { b: [0, { c: v }] } }]) {
        expectValueNotEncodable(await refusal(enc.encrypt(value)), `${name} in ${JSON.stringify(value)}`);
      }
    });
  }

  it('finite numbers, top-level and nested, still seal', async () => {
    const enc = new KnoxEncryptor(bundle);
    for (const value of [1.7976931348623157e308, { amount: -12.5, list: [0, 5e-324] }, [1, 2, 3]]) {
      expect(await enc.encrypt(value)).toMatch(/^kc:1:/);
    }
  });
});

describe('row 3-1537: KnoxClient.tokenize refuses a non-finite number in metadata before any request', () => {
  const TOKEN = 'kct_0123456789abcdef';

  function makeFetch() {
    const f = vi.fn(async () => ({
      ok: true,
      status: 200,
      json: async () => ({ data: { token: 'tok_1', id: 't1', expires_at: null }, meta: { request_id: 'r' } }),
    }));
    return f;
  }

  for (const [name, v] of NON_FINITE) {
    it(`${name} in metadata (top-level and nested), or as the value: the typed error, fetch never called`, async () => {
      const f = makeFetch();
      const knox = new KnoxClient({ fetchImpl: f });
      for (const metadata of [{ score: v }, { a: { b: [v] } }]) {
        expectValueNotEncodable(await refusal(knox.tokenize(TOKEN, '4111111111111111', { metadata })), `${name} in ${JSON.stringify(metadata)}`);
      }
      expectValueNotEncodable(await refusal(knox.tokenize(TOKEN, v as unknown as string)), `${name} as the value`);
      expect(f).not.toHaveBeenCalled();
    });
  }

  it('finite metadata is sent exactly as given', async () => {
    const f = makeFetch();
    const knox = new KnoxClient({ fetchImpl: f });
    await knox.tokenize(TOKEN, '4111111111111111', { metadata: { score: 0.25, n: [1, -1] } });
    expect(f).toHaveBeenCalledTimes(1);
    const init = (f.mock.calls[0] as unknown[])[1] as { body: string };
    expect(JSON.parse(init.body).metadata).toEqual({ score: 0.25, n: [1, -1] });
  });
});

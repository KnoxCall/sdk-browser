// Row 3-1510 (wave-3): KnoxEncryptor.encrypt() refuses an object or array nested
// more than 200 levels deep with the TYPED KnoxValueNotEncodableError (code
// `value_not_encodable`), before anything is sealed.
//
// WHY. KnoxCall opens a `j` (JSON) value only when it nests no deeper than the
// 200-level structure cap the server applies to every JSON value it handles
// (the value itself is level 0, every child one deeper). A deeper value is
// refused when it is decrypted (`400 invalid_kc_plaintext` on POST /v1/decrypt).
// This SDK used to seal with no depth check, so it could produce a ciphertext
// that can no longer be decrypted; past the engine's own JSON.stringify limit
// (several thousand levels; ~4,166 on Node 22) the seal threw a bare RangeError. Now the encoder refuses exactly what the decoder would,
// counted the same way, so nothing it seals can later be refused. See
// sdk/PARITY.md (crypto).

import { describe, it, expect, beforeAll } from 'vitest';
import { KnoxEncryptor, KnoxValueNotEncodableError, type SealingBundle } from '../src/index.js';

const CAP = 200;
const subtle = globalThis.crypto.subtle;
let enc: KnoxEncryptor;

beforeAll(async () => {
  const kp = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const raw = new Uint8Array(await subtle.exportKey('raw', kp.publicKey));
  const bundle: SealingBundle = {
    public_key_raw: Buffer.from(raw).toString('base64url'),
    key_ref: { tenantId: '0a1b2c3d-0000-4000-8000-0000000000a1', appKeyId: '0a1b2c3d-0000-4000-8000-0000000000b2', keyVersion: 3 },
  };
  enc = new KnoxEncryptor(bundle);
});

/** A value whose deepest node is at exactly `depth`, as nested arrays (the root is depth 0). */
const arraysAt = (depth: number): unknown => JSON.parse('['.repeat(depth + 1) + ']'.repeat(depth + 1));
/** The same depth as a chain of objects ending in a string leaf. */
const objectsAt = (depth: number): unknown => JSON.parse('{"k":'.repeat(depth) + '"leaf"' + '}'.repeat(depth));

/** Independent depth oracle, iterative, counted as the server counts. */
function maxDepth(root: unknown): number {
  let max = 0;
  const stack: Array<[unknown, number]> = [[root, 0]];
  while (stack.length > 0) {
    const [v, d] = stack.pop()!;
    if (d > max) max = d;
    if (v !== null && typeof v === 'object') for (const c of Object.values(v as object)) stack.push([c, d + 1]);
  }
  return max;
}

async function refusal(p: Promise<unknown>): Promise<unknown> {
  return p.then(() => null, (e: unknown) => e);
}

function expectTooDeep(err: unknown, label: string): void {
  expect(err, `${label}: no typed error was raised (got ${String((err as Error)?.name)})`).toBeInstanceOf(KnoxValueNotEncodableError);
  expect((err as KnoxValueNotEncodableError).code, label).toBe('value_not_encodable');
  expect(String((err as Error).message), `${label}: the message names the cap`).toContain(String(CAP));
  expect(String((err as Error).message)).not.toContain('[[');
}

describe('row 3-1510: KnoxEncryptor.encrypt refuses a value nested past the 200-level cap', () => {
  it('NON-VACUOUS: the fixtures are exactly the depth they claim', () => {
    for (const d of [0, 1, CAP, CAP + 1, 8000]) {
      expect(maxDepth(arraysAt(d)), `arrays ${d}`).toBe(d);
      expect(maxDepth(objectsAt(d)), `objects ${d}`).toBe(d);
    }
  });

  for (const [shape, at] of [['arrays', arraysAt], ['objects', objectsAt]] as const) {
    it(`${shape}: a value AT the cap (deepest node at ${CAP}) is sealed as j`, async () => {
      const kc = await enc.encrypt(at(CAP));
      expect(kc.startsWith('kc:1:j:'), kc.slice(0, 12)).toBe(true);
    });

    for (const depth of [CAP + 1, 8000]) {
      it(`${shape}: a value ${depth} deep is refused with KnoxValueNotEncodableError before sealing, never a RangeError`, async () => {
        expectTooDeep(await refusal(enc.encrypt(at(depth))), `${shape} ${depth}`);
      });
    }
  }

  it('every depth either side of the cap decides exactly as the server decoder does', async () => {
    for (let d = 0; d <= CAP + 2; d++) {
      const err = await refusal(enc.encrypt(arraysAt(d)));
      if (d <= CAP) expect(err, `depth ${d} must seal`).toBeNull();
      else expectTooDeep(err, `depth ${d}`);
    }
  });

  it('a deep branch beside shallow ones is still found', async () => {
    const v = { a: [1, 2, { b: 'c' }], z: { deep: arraysAt(CAP) }, y: [] };
    expect(maxDepth(v)).toBe(CAP + 2);
    expectTooDeep(await refusal(enc.encrypt(v)), 'a deep branch');
  });

  it('a cyclic value is refused with the typed error and the walk terminates', async () => {
    const a: unknown[] = [];
    a.push(a, a);
    expectTooDeep(await refusal(enc.encrypt(a)), 'cycle');
  });

  it('CONTROL: scalars, null, and wide flat values seal as before (depth only)', async () => {
    expect((await enc.encrypt('s')).startsWith('kc:1:s:')).toBe(true);
    expect((await enc.encrypt(5)).startsWith('kc:1:n:')).toBe(true);
    expect((await enc.encrypt(null)).startsWith('kc:1:j:')).toBe(true);
    expect((await enc.encrypt(Array.from({ length: 20_000 }, (_, i) => i))).startsWith('kc:1:j:')).toBe(true);
  });

  it('the non-finite refusal (row 3-1537) still answers for a shallow value', async () => {
    const err = await refusal(enc.encrypt({ amount: Number.NaN }));
    expect(err).toBeInstanceOf(KnoxValueNotEncodableError);
    expect(String((err as Error).message)).toMatch(/non-finite/);
  });
});

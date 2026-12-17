// @knoxcall/browser — client-side encryption for the browser.
//
// Seals a value into a portable `kc:` ciphertext IN THE PAGE, using the
// tenant's public key, so plaintext (a PAN, an SSN) never touches your
// servers. The resulting `kc:` string is byte-compatible with KnoxCall's
// server-side format (src/portable-crypto): KnoxCall — and only KnoxCall,
// holding the private key — can decrypt it.
//
// No API key is ever shipped to the browser. Your backend fetches the sealing
// bundle (GET /v1/encrypt/sealing-bundle) with its API key and hands the
// public bits to the page; encryption is then a pure client-side operation
// with no network round-trip.
//
// Scheme (must match src/portable-crypto/ecies.ts exactly): ephemeral
// ECDH P-256 -> HKDF-SHA256(salt=ephemeral_pubkey, info=context) -> AES-256-GCM,
// with the kc: header bound as GCM additional-authenticated-data.

import { refuseNonFiniteNumbers, refuseTooDeep } from './value-not-encodable.js';

const LABEL = 'KnoxCall-kc1-ECIES-P256-AES256GCM';
const KC_VERSION = 1;

// WebCrypto is `globalThis.crypto.subtle` in browsers and Node >= 20. Access
// via `any` so this file typechecks without a DOM lib dependency.
const g: any = globalThis as any;
const subtle: any = g.crypto.subtle;

export interface KeyRef {
  tenantId: string;
  appKeyId: string;
  keyVersion: number;
}

// `key_ref` exactly as GET /v1/encrypt/sealing-bundle returns it.
export interface SealingBundleKeyRef {
  tenant_id: string;
  app_key_id: string;
  key_version: number;
}

export interface SealingBundle {
  // Recipient (tenant app) ECDH P-256 public key as a base64url-encoded
  // 65-byte uncompressed point (0x04 || X || Y) — as returned by
  // GET /v1/encrypt/sealing-bundle (public_key_raw).
  public_key_raw: string;
  // Pass the server's `key_ref` unchanged (snake_case). The camelCase `KeyRef`
  // this type used to declare is still accepted, so code that mapped the
  // response by hand keeps working.
  key_ref: SealingBundleKeyRef | KeyRef;
}

// The version is written as a UInt32BE into the HKDF info, and the server
// accepts only a canonical positive integer (src/portable-crypto/format.ts).
const MAX_KEY_VERSION = 0xffffffff;

// A tenant id and a transit-key id, as the server's bundle always writes them:
// lowercase canonical uuids (8-4-4-4-12).
const CANONICAL_UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

const SNAKE_KEY_REF = ['tenant_id', 'app_key_id', 'key_version'] as const;
const CAMEL_KEY_REF = ['tenantId', 'appKeyId', 'keyVersion'] as const;

// Read the bundle's key_ref, or refuse. Every value is sealed under this
// key_ref, and KnoxCall opens a value only if the key_ref names one of the
// caller's own keys. Before this check the SDK read camelCase fields from the
// server's snake_case response: every value's header named the key_ref
// `undefined:undefined:undefined`, and the key it was sealed with was derived
// from an empty tenant id, an empty app key id and version 0. The server
// refuses that at decrypt, so the value was lost the moment it was stored
// (security plan X1).
//
// A key_ref not in the shape of the server's bundle is now refused here,
// before anything is sealed:
//   - tenant_id must be a lowercase canonical uuid. The server compares it
//     exactly with the caller's tenant id, so no other spelling ever opens.
//   - app_key_id must be a lowercase canonical uuid. The server reads it as a
//     transit-key id, never a key name. (Its own check admits uppercase, but
//     the bundle never carries it, and a refusal here is loud where a refusal
//     at decrypt loses the value.)
//   - key_version must be an integer from 1 to 4294967295.
//   - one spelling only: snake_case (the server's) or camelCase (the shape this
//     type used to declare), never both in one key_ref.
// What it cannot see: whether the key exists, belongs to the caller, and is an
// ECDH key. A well-formed key_ref for another tenant's key, or for no key,
// still seals and is refused at decrypt, so pass the bundle the server
// returned, unchanged.
function readKeyRef(raw: unknown): KeyRef {
  if (raw === null || typeof raw !== 'object') {
    throw new Error(
      'sealing bundle key_ref is missing: pass the JSON GET /v1/encrypt/sealing-bundle returned, unchanged',
    );
  }
  const r = raw as Record<string, unknown>;
  const snake = SNAKE_KEY_REF.some((k) => k in r);
  const camel = CAMEL_KEY_REF.some((k) => k in r);
  if (snake && camel) {
    throw new Error(
      'sealing bundle key_ref mixes snake_case and camelCase fields: pass the key_ref GET /v1/encrypt/sealing-bundle returned, unchanged',
    );
  }
  const [tenantName, appName, versionName] = snake ? SNAKE_KEY_REF : CAMEL_KEY_REF;
  const tenantId = r[tenantName];
  const appKeyId = r[appName];
  const keyVersion = r[versionName];
  for (const [name, v] of [[tenantName, tenantId], [appName, appKeyId]] as const) {
    if (typeof v !== 'string' || !CANONICAL_UUID.test(v)) {
      throw new Error(`sealing bundle key_ref.${name} must be a lowercase uuid, exactly as the server returns it`);
    }
  }
  if (
    typeof keyVersion !== 'number' ||
    !Number.isInteger(keyVersion) ||
    keyVersion < 1 ||
    keyVersion > MAX_KEY_VERSION
  ) {
    throw new Error(`sealing bundle key_ref.${versionName} must be an integer from 1 to ${MAX_KEY_VERSION}`);
  }
  return { tenantId: tenantId as string, appKeyId: appKeyId as string, keyVersion };
}

export interface KnoxEncryptorOptions {
  // Optional data-role bound into every ciphertext (e.g. "pci", "eu"). The
  // same role must be supplied to decrypt.
  purpose?: string;
}

type DataType = 's' | 'n' | 'b' | 'j';

// ─── byte helpers (browser + Node safe; no Buffer, no DOM types) ─────────────

const te = new TextEncoder();

function utf8(s: string): Uint8Array {
  return te.encode(s);
}

function b64u(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  const b64: string = g.btoa(bin);
  return b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function unb64u(s: string): Uint8Array {
  const b64 = s.replace(/-/g, '+').replace(/_/g, '/');
  const bin: string = g.atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function concat(...parts: Uint8Array[]): Uint8Array {
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

function u16be(n: number): Uint8Array {
  return new Uint8Array([(n >> 8) & 0xff, n & 0xff]);
}

function u32be(n: number): Uint8Array {
  return new Uint8Array([(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]);
}

// Length-prefixed canonical HKDF info — MUST byte-match server buildInfo().
function buildInfo(keyRef: KeyRef, datatype: DataType, purpose: string): Uint8Array {
  const fields: Uint8Array[] = [
    utf8(LABEL),
    utf8(keyRef.tenantId),
    utf8(keyRef.appKeyId),
    u32be(keyRef.keyVersion >>> 0),
    utf8(datatype),
    utf8(purpose),
  ];
  const parts: Uint8Array[] = [];
  for (const f of fields) { parts.push(u16be(f.length)); parts.push(f); }
  return concat(...parts);
}

function valueToPlaintext(v: unknown): { bytes: Uint8Array; datatype: DataType } {
  // Past the server's 200-level structure cap first (wave-3 row 3-1510): such a
  // value could never be decrypted, and the non-finite check below recurses
  // through JSON.stringify, which overflows at the engine's own limit (several
  // thousand levels).
  refuseTooDeep(v, 'cannot encrypt this value');
  // A non-finite number at ANY depth is the typed refusal (wave-3 row 3-1537):
  // a container is sealed as JSON text, and JSON.stringify writes NaN and
  // ±Infinity as `null`, so it used to be sealed with null in its place.
  refuseNonFiniteNumbers(v, 'cannot encrypt this value');
  switch (typeof v) {
    case 'string': return { bytes: utf8(v), datatype: 's' };
    case 'number':
      // `String(-0)` is "0": the one number `String()` writes as a DIFFERENT
      // number, so -0 was sealed as 0 (wave-3 row 3-1572; the server's
      // `valueToPlaintext` writes "-0" too).
      return { bytes: utf8(Object.is(v, -0) ? '-0' : String(v)), datatype: 'n' };
    case 'boolean': return { bytes: utf8(v ? 'true' : 'false'), datatype: 'b' };
    case 'object':
      if (v === null) return { bytes: utf8('null'), datatype: 'j' };
      return { bytes: utf8(JSON.stringify(v)), datatype: 'j' };
    default:
      throw new Error(`cannot encrypt value of type ${typeof v}`);
  }
}

export class KnoxEncryptor {
  private readonly keyRef: KeyRef;
  private readonly publicKeyRaw: Uint8Array;
  private readonly purpose: string;

  constructor(bundle: SealingBundle, opts: KnoxEncryptorOptions = {}) {
    this.keyRef = readKeyRef(bundle?.key_ref);
    this.publicKeyRaw = unb64u(bundle.public_key_raw);
    if (this.publicKeyRaw.length !== 65 || this.publicKeyRaw[0] !== 0x04) {
      throw new Error('public_key_raw must be a base64url 65-byte uncompressed P-256 point');
    }
    this.purpose = opts.purpose ?? '';
  }

  // Seal a value into a kc: ciphertext string. Pure client-side; no network.
  async encrypt(value: unknown): Promise<string> {
    const { bytes, datatype } = valueToPlaintext(value);

    const recipient = await subtle.importKey(
      'raw', this.publicKeyRaw, { name: 'ECDH', namedCurve: 'P-256' }, false, [],
    );
    const eph = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
    const ephPubRaw = new Uint8Array(await subtle.exportKey('raw', eph.publicKey));

    // Z = ECDH shared secret (P-256 X coordinate, 32 bytes).
    const z = new Uint8Array(await subtle.deriveBits({ name: 'ECDH', public: recipient }, eph.privateKey, 256));

    const hkdfKey = await subtle.importKey('raw', z, 'HKDF', false, ['deriveBits']);
    const info = buildInfo(this.keyRef, datatype, this.purpose);
    const cekBits = await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: ephPubRaw, info }, hkdfKey, 256);
    const cekKey = await subtle.importKey('raw', cekBits, { name: 'AES-GCM' }, false, ['encrypt']);

    const iv = g.crypto.getRandomValues(new Uint8Array(12));
    const keyRefStr = `${this.keyRef.tenantId}:${this.keyRef.appKeyId}:${this.keyRef.keyVersion}`;
    const header = ['kc', String(KC_VERSION), datatype, b64u(utf8(keyRefStr)), b64u(ephPubRaw), b64u(iv)].join(':');
    const aad = utf8(header);

    const ctTag = new Uint8Array(await subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 }, cekKey, bytes,
    ));

    return `kc:${KC_VERSION}:${datatype}:${b64u(utf8(keyRefStr))}:${b64u(ephPubRaw)}:${b64u(iv)}:${b64u(ctTag)}:$`;
  }
}

// Convenience: build an encryptor from a fetched sealing bundle.
export function createEncryptor(bundle: SealingBundle, opts?: KnoxEncryptorOptions): KnoxEncryptor {
  return new KnoxEncryptor(bundle, opts);
}

export { KnoxClient, type KnoxClientOptions } from './client.js';
export { KnoxValueNotEncodableError, VALUE_NOT_ENCODABLE, MAX_STRUCTURE_DEPTH } from './value-not-encodable.js';
export * from './elements.js';
export * from './secure-field.js';

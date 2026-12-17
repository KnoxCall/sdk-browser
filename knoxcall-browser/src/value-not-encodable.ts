// A number JSON cannot carry (wave-3 row 3-1537).
//
// NaN, Infinity and -Infinity have no JSON form: JSON.stringify writes each as
// `null`. So an object sealed whole, or a request body, that held one used to be
// sealed or sent with `null` in its place, silently. Every value this SDK seals
// or sends is checked first, at any depth, and refused with this error, whose
// `code` is the server's own code for the same condition (`value_not_encodable`),
// so one branch handles both. See sdk/PARITY.md (crypto).

/** The code KnoxCall's server answers for the same condition. */
export const VALUE_NOT_ENCODABLE = 'value_not_encodable' as const;

/**
 * A value this SDK cannot seal or send, and nothing was: it held a non-finite
 * number (NaN, Infinity or -Infinity; row 3-1537), or it nests deeper than
 * {@link MAX_STRUCTURE_DEPTH} (row 3-1510).
 */
export class KnoxValueNotEncodableError extends Error {
  readonly code = VALUE_NOT_ENCODABLE;
  constructor(message: string) {
    super(message);
    this.name = 'KnoxValueNotEncodableError';
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

/**
 * Throw {@link KnoxValueNotEncodableError} when `value`, serialised as
 * JSON.stringify would serialise it (after `toJSON`), holds a non-finite number
 * anywhere. `what` names the value in the message ("cannot encrypt", "cannot send
 * tokenize metadata"); the message never carries the value itself.
 */
export function refuseNonFiniteNumbers(value: unknown, what: string): void {
  const refuse = (key: string): never => {
    throw new KnoxValueNotEncodableError(
      `${what}: it holds a non-finite number (NaN, Infinity or -Infinity)` +
        `${key === '' ? '' : ` at key ${JSON.stringify(key)}`}, which JSON cannot carry ` +
        '(it would become null). Send a finite number, or the value as a string.',
    );
  };
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) refuse('');
    return;
  }
  // Only a container can hide one; any other type keeps the answer it had.
  if (value === null || typeof value !== 'object') return;
  JSON.stringify(value, (key: string, v: unknown) => {
    if (typeof v === 'number' && !Number.isFinite(v)) refuse(key);
    return v;
  });
}

// ─── The structure cap (wave-3 row 3-1510) ──────────────────────────────────
//
// KnoxCall opens a sealed JSON (`j`) value only when it nests no deeper than
// the 200-level structure cap the server applies to every JSON value it
// handles: the value itself is level 0 and every child one deeper, so a value
// whose deepest node is at 200 opens and one at 201 is refused (POST
// /v1/decrypt answers `400 invalid_kc_plaintext`). This SDK used to seal with
// no depth check, so it could produce a ciphertext that can no longer be
// decrypted, and past the engine's own JSON.stringify limit (several thousand
// levels; ~4,166 on Node 22) the seal threw a bare RangeError out of
// JSON.stringify (and out of refuseNonFiniteNumbers' own replacer). The encoder now refuses
// exactly what the decoder would, counted the same way, so nothing this SDK
// seals can later be refused. Depth only: width is linear and never overflows.

/** The deepest a sealed JSON value may nest: the server's structure cap. */
export const MAX_STRUCTURE_DEPTH = 200;

/** The value JSON.stringify writes in place of `v`: its `toJSON()` result when it has one. */
function serialisedForm(v: unknown): unknown {
  if (v === null || typeof v !== 'object') return v;
  const toJSON = (v as { toJSON?: unknown }).toJSON;
  return typeof toJSON === 'function' ? (toJSON as () => unknown).call(v) : v;
}

/**
 * Throw {@link KnoxValueNotEncodableError} when `value`, as JSON would write it,
 * nests deeper than {@link MAX_STRUCTURE_DEPTH}. ITERATIVE and depth-first, so it
 * cannot overflow on the input it exists to refuse, and a cyclic value reaches
 * the cap and stops. `what` names the value in the message, which never carries
 * the value itself. Run it BEFORE anything that recurses over the value.
 */
export function refuseTooDeep(value: unknown, what: string): void {
  const nodes: object[] = [];
  const depths: number[] = [];
  const root = serialisedForm(value);
  if (root !== null && typeof root === 'object') {
    nodes.push(root);
    depths.push(0);
  }
  while (nodes.length > 0) {
    const node = nodes.pop()!;
    const depth = depths.pop()!;
    const children: unknown[] = Array.isArray(node) ? node : Object.values(node);
    if (children.length === 0) continue;
    // Every child of a node at `depth` sits at `depth + 1`, scalar or not.
    if (depth + 1 > MAX_STRUCTURE_DEPTH) {
      throw new KnoxValueNotEncodableError(
        `${what}: it nests deeper than the ${MAX_STRUCTURE_DEPTH}-level structure cap, so KnoxCall ` +
          'could never decrypt it. Flatten it, or encrypt its parts separately.',
      );
    }
    for (const raw of children) {
      const child = serialisedForm(raw);
      if (child !== null && typeof child === 'object') {
        nodes.push(child);
        depths.push(depth + 1);
      }
    }
  }
}

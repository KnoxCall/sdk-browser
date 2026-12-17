# Changelog

This project adheres to [Semantic Versioning](https://semver.org/) and
[Keep a Changelog](https://keepachangelog.com/).

**First release: 0.1.0, 2026-09-27** — published to npm as `@knoxcall/browser` (monorepo tag `knoxcall-browser-v0.1.0`).

## [Unreleased]

Everything below ships as **0.2.0**, the version in `package.json`. This heading becomes `[0.2.0]` with its date once the release publishes and tags it: `tests/coverage/sdk-changelog-honesty.test.ts` refuses a release heading that no tag stands behind.

### Added
- **`KnoxValueNotEncodableError` (and the `VALUE_NOT_ENCODABLE` constant), `code` `value_not_encodable` (wave-3 row 3-1537).** The typed error below; its `code` is the server's code for the same condition.
- **`MAX_STRUCTURE_DEPTH` (200) (wave-3 row 3-1510).** The deepest an object or array `KnoxEncryptor.encrypt()` will seal; the server's structure cap.

### Changed
- **`KnoxEncryptor.encrypt()` seals `-0` as `-0` (wave-3 row 3-1572).** Before, `-0` was sealed as `0`. `String(-0)` is `"0"`, which makes `-0` the one number that `String()` writes as a different number. Every other number is sealed exactly as before. The server's encoder makes the same change in this release: `POST /v1/encrypt` and a Route `encrypt` action now seal every number as it was sent. Not changed: a `-0` inside an object or array. Those are sealed as JSON text, and the browser's `JSON.stringify` writes `-0` as `0`.
- **`KnoxEncryptor.encrypt()` refuses an object or array nested more than 200 levels deep (wave-3 row 3-1510).** Such a value now throws `KnoxValueNotEncodableError` (`code` `value_not_encodable`, a message naming the cap, never the value) before anything is sealed. The value itself is level 0 and every child one deeper, the way the server counts. **Values more than 200 levels deep can no longer be sealed:** from this release KnoxCall refuses to open a JSON value nested deeper than that (`POST /v1/decrypt` answers `400 invalid_kc_plaintext`, and `reveal()` gets `400 decrypt_failed`), so a ciphertext of one could no longer be decrypted. Before, it was sealed without error, and past the browser's own `JSON.stringify` limit (several thousand levels) `encrypt()` threw a bare `RangeError`. **A value this SDK sealed before this release at more than 200 levels deep is refused the same way when it is decrypted.** Depth only: a wide array or object of any size seals as before, and so does every value at 200 levels or fewer.
- **`KnoxEncryptor.encrypt()` and `KnoxClient.tokenize()` refuse a non-finite number at any depth (wave-3 row 3-1537).** `NaN`, `Infinity` or `-Infinity` anywhere in the value, or in tokenize `metadata`, now throws `KnoxValueNotEncodableError` before anything is sealed or sent. Before, `encrypt()` sealed an object or array holding one with `null` in its place (JSON cannot carry it), and `tokenize()` sent metadata the same way, with no error; a top-level one threw a bare `Error`, which now becomes the typed error (its message still says "non-finite"). Finite numbers are unchanged.
- **`reveal()` rejects a value whose decrypted content is not its declared datatype (server change, wave-3 row 3-1444).** `POST /v1/client/decrypt` answers such a value with its existing `400 decrypt_failed` and a fixed sentence. Before, a `j` value's error text could quote the start of the decrypted content, and an `n`, `b` or `s` value resolved to a value that was not the one sealed (`NaN` as `null`, anything but `true` as `false`, invalid UTF-8 as U+FFFD). `KnoxEncryptor.encrypt()` only ever writes values that decode, so nothing it sealed is affected. No code change.

### Fixed
- **`KnoxEncryptor` and `createEncryptor` read the sealing bundle the server actually sends (security plan X1).** `GET /v1/encrypt/sealing-bundle` returns `key_ref` as `{ tenant_id, app_key_id, key_version }`. This SDK read `tenantId`, `appKeyId` and `keyVersion`, so a bundle passed through unchanged, as this README and the docs show, sealed every value under the key reference `undefined:undefined:undefined` (that is what its header named; the key it was sealed with was derived from an empty tenant id, an empty key id and version 0). KnoxCall refuses that key reference when decrypting (`POST /v1/decrypt` and `reveal()` answer `400`), so **no value sealed that way can be decrypted through any API.** The server's `key_ref` is now read as sent. A camelCase `key_ref` (the shape `SealingBundle` used to declare) is still accepted, and `SealingBundle.key_ref` is now typed as either shape (`SealingBundleKeyRef` is the server's).
- **A bundle whose `key_ref` is not in the shape of the server's bundle is refused before anything is sealed (rows 3-2122, 3-2134).** The constructor throws when `key_ref` is missing; when `tenant_id` or `app_key_id` is not a lowercase canonical uuid (a key name such as `payments`, an uppercase id, or one with spaces or a line break around it); when `key_version` is not an integer from 1 to 4294967295; or when snake_case and camelCase fields are mixed in one `key_ref`. A camelCase `key_ref` is held to the same checks. What 0.1.x did with these (measured on 0.1.1, opening each sealed value through the server's decrypt): an absent or `null` `key_ref` was accepted, and `encrypt()` then threw a `TypeError`, so nothing was sealed. A `key_ref` that is a string, a number or a boolean, which this release also reports as missing, threw nothing on 0.1.x: it sealed values under `undefined:undefined:undefined`, which could not be decrypted. A camelCase `keyVersion` that is a BigInt made `encrypt()` throw a `TypeError`, so nothing was sealed, and so did a camelCase field holding a value JavaScript cannot convert, such as a Symbol. Every other one sealed values that could not be decrypted, except four shapes, which sealed values KnoxCall can decrypt and are refused now because the server's bundle never has that shape: an app key id with uppercase letters; a camelCase field holding the right value as another type, such as `keyVersion: "3"`; a `key_ref` with the right camelCase fields beside snake_case ones, such as the server's fields plus camelCase copies of them (0.1.x read only the camelCase fields); and a `key_ref` that is a function, not an object, carrying the right camelCase fields (0.1.x read the fields off it; this release reports it as missing). Neither a function, a BigInt nor a Symbol can come from JSON, so no bundle the server sends carries one. What this cannot catch: a well-formed `key_ref` for a key that does not exist or belongs to another tenant still seals, and is refused at decrypt as before. **Upgrading from 0.1.x:** a `key_ref` not in the server's shape now throws at construction. Most of those never worked on 0.1.x (a key name, a tenant id in another spelling, a malformed version): no value sealed under one could ever be decrypted. Four did work and now throw too: an app key id with uppercase letters, a field holding the right value as another type (such as the version written as a string), camelCase copies added beside the server's fields, and the right camelCase fields on a function instead of an object. If your code builds any of these, pass the server's `key_ref` unchanged instead. Every refusal comes before anything is sealed, so no value is lost, and values already sealed decrypt or fail exactly as before.

## [0.1.1] — 2026-10-02

### Changed
- **Docs: registry install instructions; no code change.** A registry renders the README that was inside the version it published and never lets it be edited, so the README inside the previous release still showed pre-release install instructions (build from a source checkout) after the package was live; the corrected README reaches a registry only as a new version. The README's links to `@knoxcall/react` pointed at a sibling folder that no registry carries and now point at its npm page. `package.json` gains `homepage` (docs.knoxcall.com/sdks/elements), `repository` (the public mirror KnoxCall/sdk-browser, which holds this package in `knoxcall-browser/` beside its sibling) and `bugs` (that mirror's issue tracker), and its `description` now names what the package ships — hosted fields, single-use-token reveal and client-side `kc:` encryption — instead of encryption alone.

## [0.1.0] — 2026-09-27

> **This section was headed `## [0.1.0] — 2026-08-04` and described it as a
> Initial release until 2026-08-23. That release never happened**: `git tag --list` is
> empty, the package name was still unclaimed at the last check (2026-08-11,
> `docs/internal/runbooks/sdk-publish.md`), and no artifact was ever pushed to a
> registry. The same fabricated-release shape was removed from the Terraform
> provider's changelog on 2026-08-06; this is that correction applied to the
> remaining packages. The content below is accurate — it is the work that will
> ship in the first release — only the heading was a claim.
>
> `tests/coverage/sdk-changelog-honesty.test.ts` now refuses any release heading
> with no matching git tag, so this cannot recur silently.

### Added
- `KnoxEncryptor` — client-side `kc:` sealing of PANs/PII in the page using
  ECDH P-256 + HKDF-SHA256 + AES-256-GCM, with only the tenant public key in
  the browser (the decrypting key stays server-side).
- One-shot capability-token redemption helpers and the `BrowserDpopKeyPair`
  helper for sender-constrained tokens.
- `mountSecureField(container, opts)` — hosted fields. Mounts a KnoxCall-served
  iframe from `https://elements.knoxcall.com` that captures one sensitive value
  and exchanges it for a vault token, so the value never enters the host page's
  JavaScript. Returns `{ tokenize(), setStyle(), destroy(), on(), iframe }`.
  Formats: `ssn`, `bank_account`, `email`, `generic`; `pan` renders but is
  refused server-side with `card_program_unavailable` (Card-Grade Vaults Gate 3).
- `KnoxClient.tokenize()` — the consume half of the `tokenize` capability action.

### Changed
- **The Elements postMessage protocol is the hosted-fields protocol now.**
  `knox:token` carries `{token, id, expires_at, last4?, brand?, exp_month?,
  exp_year?}` — a VAULT TOKEN — where it used to carry a `kc:` ciphertext;
  `knox:ready` names the format; `knox:change` carries display-safe card
  metadata; `knox:error` carries a code from a closed set; and `knox:tokenize` /
  `knox:style` are the two messages a parent may send. `parseKnoxMessage` refuses
  the parent→iframe types outright, so a page echoing the protocol back reaches
  nothing.
- `DEFAULT_ELEMENT_ORIGINS` is `['https://elements.knoxcall.com']` (was the API
  and sandbox hosts, which never served an element). `DEFAULT_ELEMENT_BASE` is
  exported beside it.

### Removed
- `knox:init` and the in-page sealing handshake it carried. Handing the iframe a
  sealing bundle chosen by the host page is what let script on that page
  substitute its own key — and in-page sealing puts the plaintext in the host
  page's JavaScript, which the hosted fields exist to avoid. `KnoxEncryptor` is
  unchanged and still available for the cases where that trade is the right one.

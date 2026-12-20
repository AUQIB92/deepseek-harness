---
description: "PQC credential vault provider for ctx.credentials: ML-KEM-1024 hybrid wrapping, ML-DSA-65 signed header, AES-256-GCM records, locked by default."
kind: "package-reference"
---

# @deepseek-ai/dsh-credentials-vault

English | [中文](README.zh.md)

## Summary

`dsh-credentials-vault` is a post-quantum credential store implementing the `ctx.credentials` seam in place of the plaintext local file. The vault is created with a passphrase, starts locked, auto-locks when idle, and zeroizes its master secret on lock. The master secret is wrapped under a scrypt passphrase KEK and, independently, under a hybrid ML-KEM-1024 + X25519 encapsulation (HKDF-SHA384 combiner); unlock verifies both wraps plus an ML-DSA-65 signature over the header before any secret is readable. Credential values and records are AES-256-GCM envelopes under per-entry DEKs in the `vault_pqc` storage domain, and every operation appends to a SHA-256 hash-chained audit log (`verifyAudit`).

## Table of Contents

- [Use this package](#use-this-package)
- [Understand the implementation](#understand-the-implementation)
- [Model Experience](#model-experience)
- [Known Limitations and Deferred Work](#known-limitations-and-deferred-work)
- [Dev Note](#dev-note)

-----

<a id="use-this-package"></a>
## Use this package

Mount this provider instead of `@deepseek-ai/dsh-credentials-local` (one `credentials` service per composition), in a composition with a storage backend:

```yaml
- name: '@deepseek-ai/dsh-credentials-vault'
  config:
    autoLockMinutes: 15
    scryptN: 32768
```

| Field | Default | Meaning |
|---|---|---|
| `autoLockMinutes` | `15` | Idle minutes before an unlocked vault locks itself; `0` disables auto-lock |
| `scryptN` | `32768` | scrypt CPU/memory cost parameter for new vaults (power of two, minimum 1024) |
| `bootstrapKeyPath` | _(unset)_ | Absolute path of the bootstrap machine-key file (created `0600` on first use); unset disables the bootstrap tier |
| `bootstrapScopes` | host-internal scopes | Record scopes served by the bootstrap tier while the vault is locked |

### Lifecycle

```ts
await ctx.credentials.create('correct horse battery')   // once per profile; leaves the vault unlocked
await ctx.credentials.set(credentialRef('MY_API_KEY'), 'sk-…')
await ctx.credentials.lock()
await ctx.credentials.unlock('correct horse battery')
const status = ctx.credentials.status()                  // no secret material, safe for UIs
const audit = ctx.credentials.verifyAudit()              // hash-chain verdict
await ctx.credentials.changePassphrase(oldPass, newPass) // re-wraps master + identity keys
```

Creation requires a runtime with ML-KEM encapsulation (Node built on OpenSSL 3.5 or newer); otherwise it fails loudly with `VAULT_PQC_UNAVAILABLE` — there is no silent symmetric-only fallback. While locked, `resolve` and `readRecord` throw `VAULT_LOCKED` for entries the vault holds, while `describe`, `describeRecord`, and `listRecords` still answer from envelope metadata (record kind is stored in the clear; values never are). References the vault does not hold fall back to the launch environment layers, exactly as the local store layers them. Wrong passphrases fail with `VAULT_WRONG_PASSPHRASE`; a tampered header fails the ML-DSA check with `VAULT_HEADER_TAMPERED`; tampered ciphertext fails GCM authentication with `VAULT_INTEGRITY`.

### Security notes

- Passphrases are never stored, logged, audited, or placed in model context. There are deliberately no model tools in this package.
- The ML-DSA header signature is tamper-evidence under the vault's own identity key, not an external trust anchor: an attacker who can rewrite the whole header and re-sign with a fresh key still needs the passphrase to unwrap identity private keys consistently, and the audit chain records the attempt sequence.
- AES-256-GCM at 256-bit keys retains about 128-bit security against Grover's algorithm; ML-KEM-1024 is the NIST category-5 KEM parameter set.
- Host bootstrap tier: records for `bootstrapScopes` (by default the host's own auth-token and remote-login scopes) are sealed under a local machine key file instead of the passphrase, so host infrastructure boots while the user vault is locked or uninitialized. This tier protects those records from synced-profile exposure with the same OS user as the trust boundary; user credentials and all other records never use it. Bootstrap operations are audit-logged as `bootstrap-modify` / `bootstrap-delete`.
- Inspired by MausBot (per-bot credentials on OS-backed encrypted storage in its desktop app, bounded control plane with no secret access) and Orca (bot credentials treated as data-not-instructions, import never touches key files): the vault enforces at the provider boundary what those products enforce partly by convention.

<a id="understand-the-implementation"></a>
## Understand the implementation

<details>
<summary>Implementation internals — click to expand</summary>

One vault owns a random master secret. At creation it generates long-term ML-KEM-1024, X25519, and ML-DSA-65 keypairs; private halves are passphrase-wrapped into the signed header. The master secret is wrapped twice — by the scrypt KEK, and by the HKDF-SHA384 combiner over the ML-KEM shared secret, an ephemeral X25519 exchange, and the KEM ciphertext — so unlocking must decapsulate successfully to proceed. Each credential entry uses a fresh random DEK, wrapped under an HKDF-derived record key from the master secret, with the vault id and entry key as GCM AAD. All mutations serialize on one operation chain; audit entries append after each committed operation under the same lock.

### Source map

| File | Role |
|---|---|
| [`src/index.ts`](src/index.ts) | `VaultCredentialProvider`: credential seam, lifecycle, audit chain |
| [`src/crypto.ts`](src/crypto.ts) | Hybrid ML-KEM+X25519 encapsulation, ML-DSA signing, scrypt/HKDF/AES-GCM helpers |
| [`src/storage.ts`](src/storage.ts) | `vaultDomainSpec` and stored record schemas |
| [`src/types.ts`](src/types.ts) | Client-safe vault types only |
| [`src/error.ts`](src/error.ts) | `VaultError` and its closed code union |

</details>

## Model Experience

### Credential values resolved per operation

#### What the model sees

Nothing directly: this package registers no tools and no prompt sections. Transitively, consumers that resolve credentials per operation (for example LLM adapters authenticating requests) spend the values on the user's behalf; full secret values never enter model context, tool results, or session logs. The `ctx.credentials` seam carries references and records, and `describe`-family calls return presence facts only.

#### Token effect

Zero: no text from this package enters any model request.

#### KV Cache effect

Independent: vault reads and writes never touch request prefixes, so nothing here can invalidate provider cache reuse.

## Known Limitations and Deferred Work

- Unlock needs a passphrase entry surface that never transits the session log; the secure UI prompt (and OS-keychain unlock option) is deferred work. Until then, unlock is a host-side service call.
- The hybrid wrap is exercised on every unlock as a self-test, but exporting the ML-KEM identity for cross-device recovery is not yet exposed.
- Auto-lock is idle-time based on vault operations, not on host activity.
- One vault per profile; per-Bot credential scoping (a Bot resolves only its own grants) arrives with the bot lifecycle slice.

### Dev Note

None.

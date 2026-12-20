/**
 * Post-quantum hybrid key establishment and authenticated encryption for
 * the credential vault.
 *
 * Primitives (all from Node's built-in crypto over its bundled OpenSSL):
 * ML-KEM-1024 (FIPS 203) combined with X25519 via HKDF-SHA384 for the
 * master-secret wrap, ML-DSA-65 (FIPS 204) signatures over the vault
 * header, scrypt for the passphrase KEK, and AES-256-GCM for every blob
 * (256-bit symmetric keys retain ~128-bit security against Grover).
 *
 * The repository's `@types/node` predates these APIs, so the two KEM
 * functions and the PQC key types are declared here by augmentation; at
 * runtime they exist whenever the bundled OpenSSL is 3.5 or newer.
 * @module @deepseek-ai/dsh-credentials-vault
 */

import { createDecipheriv, createCipheriv, createHash, createPrivateKey, createPublicKey, decapsulate, diffieHellman, encapsulate, generateKeyPairSync, hkdfSync, randomBytes, scryptSync, sign, verify } from 'node:crypto'
import * as cryptoNs from 'node:crypto'
import type { KeyObject } from 'node:crypto'
import type { VaultBlob } from './types.ts'

declare module 'node:crypto' {
  /** ML-KEM key generation and ML-DSA key generation (runtime: OpenSSL 3.5+). */
  export function generateKeyPairSync(type: 'ml-kem-1024' | 'ml-dsa-65'): { publicKey: KeyObject; privateKey: KeyObject }
  /** Encapsulate a shared secret to an ML-KEM public key. */
  export function encapsulate(key: KeyObject): { sharedKey: Buffer; ciphertext: Buffer }
  /** Decapsulate a shared secret with an ML-KEM private key. */
  export function decapsulate(key: KeyObject, ciphertext: Buffer): Buffer
}

/**
 * KEM algorithm label for status surfaces.
 * @returns `ml-kem-1024` when this runtime can encapsulate, else `unavailable`.
 */
export function kemLabel(): 'ml-kem-1024' | 'unavailable' {
  /* v8 ignore next -- the unavailable arm needs a runtime without OpenSSL 3.5+ ML-KEM */
  return kemAvailable() ? 'ml-kem-1024' : 'unavailable'
}

/**
 * Whether this runtime exposes ML-KEM encapsulation (OpenSSL 3.5+).
 * @returns true when `crypto.encapsulate` exists on this runtime.
 */
export function kemAvailable(): boolean {
  return typeof Reflect.get(cryptoNs, 'encapsulate') === 'function'
}

/**
 * Export one key as DER (SPKI for public, PKCS8 for private).
 * @param key - key to export.
 * @param kind - which half to export.
 * @returns DER Buffer.
 */
function exportDer(key: KeyObject, kind: 'public' | 'private'): Buffer {
  return kind === 'public'
    ? key.export({ type: 'spki', format: 'der' })
    : key.export({ type: 'pkcs8', format: 'der' })
}

/**
 * Import one public key from DER/SPKI.
 * @param der - DER bytes.
 * @returns the public KeyObject.
 */
function importPublic(der: Buffer): KeyObject {
  return createPublicKey({ key: der, format: 'der', type: 'spki' })
}

/**
 * Import one private key from DER/PKCS8.
 * @param der - DER bytes.
 * @returns the private KeyObject.
 */
function importPrivate(der: Buffer): KeyObject {
  return createPrivateKey({ key: der, format: 'der', type: 'pkcs8' })
}

/** Long-term identity keys of one vault, DER-encoded. */
export interface VaultIdentityKeys {
  /** ML-KEM-1024 public key DER. */
  mlkemPublicDer: Buffer
  /** ML-KEM-1024 private key DER. */
  mlkemPrivateDer: Buffer
  /** X25519 public key DER. */
  x25519PublicDer: Buffer
  /** X25519 private key DER. */
  x25519PrivateDer: Buffer
  /** ML-DSA-65 public key DER. */
  mldsaPublicDer: Buffer
  /** ML-DSA-65 private key DER. */
  mldsaPrivateDer: Buffer
}

/**
 * Generate the long-term ML-KEM, X25519, and ML-DSA keypairs of one vault.
 * @returns DER-encoded public and private halves.
 * @throws when this runtime lacks ML-KEM (callers map to `VAULT_PQC_UNAVAILABLE`).
 */
export function generateIdentityKeys(): VaultIdentityKeys {
  const mlkem = generateKeyPairSync('ml-kem-1024')
  const x25519 = generateKeyPairSync('x25519')
  const mldsa = generateKeyPairSync('ml-dsa-65')
  return {
    mlkemPublicDer: exportDer(mlkem.publicKey, 'public'),
    mlkemPrivateDer: exportDer(mlkem.privateKey, 'private'),
    x25519PublicDer: exportDer(x25519.publicKey, 'public'),
    x25519PrivateDer: exportDer(x25519.privateKey, 'private'),
    mldsaPublicDer: exportDer(mldsa.publicKey, 'public'),
    mldsaPrivateDer: exportDer(mldsa.privateKey, 'private'),
  }
}

/**
 * Derive a 32-byte key with HKDF-SHA384.
 * @param ikm - input key material parts, concatenated in order.
 * @param salt - HKDF salt.
 * @param info - domain-separation label.
 * @returns 32 derived bytes.
 */
function hkdf(parts: readonly Buffer[], salt: Buffer, info: string): Buffer {
  return Buffer.from(hkdfSync('sha384', parts.length === 1 ? parts[0] as Buffer : Buffer.concat([...parts]), salt, info, 32))
}

/**
 * Hybrid-encapsulate a wrapping key to the vault identity keys: ML-KEM-1024
 * encapsulation combined with an ephemeral X25519 exchange, mixed through
 * HKDF-SHA384. Either half alone must fail to recover the wrapping key.
 * @param identity - vault identity public keys (DER).
 * @param vaultId - vault identity used as the HKDF salt.
 * @returns the KEM ciphertext, ephemeral public key, and combined shared secret.
 */
export function hybridEncapsulate(
  identity: { mlkemPublicDer: Buffer; x25519PublicDer: Buffer },
  vaultId: string,
): { ciphertext: Buffer; ephemeralX25519PublicDer: Buffer; sharedSecret: Buffer } {
  const kem = encapsulate(importPublic(identity.mlkemPublicDer))
  const ephemeral = generateKeyPairSync('x25519')
  const xShared = diffieHellman({ privateKey: ephemeral.privateKey, publicKey: importPublic(identity.x25519PublicDer) })
  const sharedSecret = hkdf(
    [kem.sharedKey, xShared, kem.ciphertext],
    Buffer.from(vaultId, 'utf8'),
    'vault-pqc-wrap-v1',
  )
  return {
    ciphertext: kem.ciphertext,
    ephemeralX25519PublicDer: exportDer(ephemeral.publicKey, 'public'),
    sharedSecret,
  }
}

/**
 * Recover the hybrid shared secret from the long-term private keys.
 * @param identity - vault identity private keys (DER).
 * @param vaultId - vault identity used as the HKDF salt.
 * @param ciphertext - ML-KEM encapsulation ciphertext.
 * @param ephemeralX25519PublicDer - ephemeral public key from encapsulation.
 * @returns the combined shared secret.
 */
export function hybridDecapsulate(
  identity: { mlkemPrivateDer: Buffer; x25519PrivateDer: Buffer },
  vaultId: string,
  ciphertext: Buffer,
  ephemeralX25519PublicDer: Buffer,
): Buffer {
  const kemShared = decapsulate(importPrivate(identity.mlkemPrivateDer), ciphertext)
  const xShared = diffieHellman({
    privateKey: importPrivate(identity.x25519PrivateDer),
    publicKey: importPublic(ephemeralX25519PublicDer),
  })
  return hkdf([kemShared, xShared, ciphertext], Buffer.from(vaultId, 'utf8'), 'vault-pqc-wrap-v1')
}

/**
 * Derive the passphrase KEK with scrypt.
 * @param passphrase - user passphrase.
 * @param salt - random salt bytes.
 * @param n - scrypt CPU/memory cost parameter (power of two).
 * @returns 32-byte KEK.
 */
export function deriveKek(passphrase: string, salt: Buffer, n: number): Buffer {
  return scryptSync(passphrase, salt, 32, { N: n, r: 8, p: 1, maxmem: 256 * 1024 * 1024 })
}

/**
 * Encrypt bytes with AES-256-GCM under one key and AAD.
 * @param key - 32-byte key.
 * @param plaintext - bytes to encrypt.
 * @param aad - additional authenticated data binding this blob to its context.
 * @returns the blob with base64 fields.
 */
export function aesGcmEncrypt(key: Buffer, plaintext: Buffer, aad: string): VaultBlob {
  const iv = randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', key, iv)
  cipher.setAAD(Buffer.from(aad, 'utf8'))
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()])
  return {
    iv: iv.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'),
    ct: ct.toString('base64'),
  }
}

/**
 * Decrypt one AES-256-GCM blob.
 * @param key - 32-byte key.
 * @param blob - encrypted blob.
 * @param aad - additional authenticated data the blob was sealed with.
 * @returns the plaintext bytes.
 * @throws when authentication fails (wrong key or tampered ciphertext).
 */
export function aesGcmDecrypt(key: Buffer, blob: VaultBlob, aad: string): Buffer {
  const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(blob.iv, 'base64'))
  decipher.setAAD(Buffer.from(aad, 'utf8'))
  decipher.setAuthTag(Buffer.from(blob.tag, 'base64'))
  return Buffer.concat([decipher.update(Buffer.from(blob.ct, 'base64')), decipher.final()])
}

/**
 * Derive the record-table wrapping key from the master secret.
 * @param masterSecret - vault master secret.
 * @returns 32-byte record wrapping key.
 */
export function recordWrappingKey(masterSecret: Buffer): Buffer {
  return hkdf([masterSecret], Buffer.alloc(0), 'vault-pqc-records-v1')
}

/**
 * Sign canonical header JSON with the ML-DSA-65 identity key.
 * @param mldsaPrivateDer - ML-DSA private key DER.
 * @param canonicalJson - header JSON without its signature field.
 * @returns signature bytes.
 */
export function signHeader(mldsaPrivateDer: Buffer, canonicalJson: string): Buffer {
  return sign(null, Buffer.from(canonicalJson, 'utf8'), importPrivate(mldsaPrivateDer))
}

/**
 * Verify an ML-DSA-65 header signature.
 * @param mldsaPublicDer - ML-DSA public key DER.
 * @param canonicalJson - header JSON without its signature field.
 * @param signature - signature bytes.
 * @returns whether the signature verifies.
 */
export function verifyHeader(mldsaPublicDer: Buffer, canonicalJson: string, signature: Buffer): boolean {
  try {
    return verify(null, Buffer.from(canonicalJson, 'utf8'), importPublic(mldsaPublicDer), signature)
  } catch {
    return false
  }
}

/**
 * Hash one audit record body with SHA-256.
 * @param body - `prevHash|seq|ts|op|subject` text.
 * @returns lowercase hex digest.
 */
export function auditHash(body: string): string {
  return createHash('sha256').update(body, 'utf8').digest('hex')
}

/**
 * Derive the bootstrap-tier wrapping key for one record scope.
 * @param machineKey - local machine key from the bootstrap key file.
 * @param scope - record scope the bootstrap tier serves.
 * @returns 32-byte wrapping key for that scope.
 */
export function bootstrapKey(machineKey: Buffer, scope: string): Buffer {
  return hkdf([machineKey], Buffer.from(scope, 'utf8'), 'vault-pqc-bootstrap-v1')
}

/** Random bytes helper re-exported for the service. */
export { randomBytes }

/**
 * Base64-decode one stored field.
 * @param value - base64 text.
 * @returns the decoded bytes.
 */
export function fromB64(value: string): Buffer {
  return Buffer.from(value, 'base64')
}

/**
 * Base64-encode bytes for storage.
 * @param value - bytes to encode.
 * @returns base64 text.
 */
export function toB64(value: Buffer): string {
  return value.toString('base64')
}

/**
 * Client-safe types for the PQC credential vault.
 *
 * This module contains types only; no field here ever carries a plaintext
 * secret, a passphrase, or a decrypted key.
 * @module @deepseek-ai/dsh-credentials-vault
 */

/** Locked-state machine of one vault. */
export type VaultState = 'uninitialized' | 'locked' | 'unlocked'

/** One AES-256-GCM wrapped or encrypted blob, base64 fields. */
export interface VaultBlob {
  /** Random 96-bit IV, base64. */
  iv: string
  /** GCM authentication tag, base64. */
  tag: string
  /** Ciphertext (or wrapped key bytes), base64. */
  ct: string
}

/** Passphrase wrapping parameters and the passphrase-wrapped master secret. */
export interface VaultPassphraseWrap {
  /** scrypt cost parameters (salt excluded). */
  kdf: { algo: 'scrypt'; n: number; r: number; p: number }
  /** scrypt salt, base64. */
  salt: string
  /** Master secret wrapped under the passphrase KEK. */
  wrappedMaster: VaultBlob
}

/** Hybrid ML-KEM-1024 + X25519 encapsulation of the master secret. */
export interface VaultKemWrap {
  /** KEM algorithm identifier. */
  algo: 'ml-kem-1024'
  /** ML-KEM encapsulation ciphertext, base64 (1568 bytes for ML-KEM-1024). */
  ciphertext: string
  /** Ephemeral X25519 public key (DER/SPKI, base64). */
  ephemeralX25519PublicKeyDer: string
  /** Master secret wrapped under the HKDF-combined shared secret. */
  wrappedMaster: VaultBlob
}

/** Long-term vault identity keys, private halves passphrase-wrapped. */
export interface VaultIdentity {
  /** ML-KEM-1024 public key (DER/SPKI, base64). */
  mlkemPublicKeyDer: string
  /** ML-KEM-1024 private key (DER/PKCS8 seed form, base64), passphrase-wrapped. */
  mlkemPrivateWrapped: VaultBlob
  /** X25519 public key (DER/SPKI, base64). */
  x25519PublicKeyDer: string
  /** X25519 private key (DER/PKCS8, base64), passphrase-wrapped. */
  x25519PrivateWrapped: VaultBlob
  /** ML-DSA-65 public key (DER/SPKI, base64). */
  mldsaPublicKeyDer: string
  /** ML-DSA-65 private key (DER/PKCS8, base64), passphrase-wrapped. */
  mldsaPrivateWrapped: VaultBlob
}

/**
 * Stored vault header. This object (minus `signature`) is the exact JSON
 * signed with ML-DSA-65 at create and at every header rewrite.
 */
export interface VaultHeader {
  /** Header format version. */
  version: 1
  /** Random vault identity binding every AAD and the KEM salt. */
  vaultId: string
  /** Creation time in milliseconds since the epoch. */
  createdAt: number
  /** Passphrase wrap of the master secret. */
  passphrase: VaultPassphraseWrap
  /** Hybrid PQC wrap of the master secret. */
  kem: VaultKemWrap
  /** Long-term identity keys for this vault. */
  identity: VaultIdentity
  /** ML-DSA-65 signature over this header without this field, base64. */
  signature: string
}

/** One encrypted credential entry. `kind` is plaintext record metadata only. */
export interface VaultEnvelope {
  /** Credential record kind for unlocked-free enumeration, when this entry is a record. */
  kind?: string
  /** Record ciphertext under a per-entry DEK. */
  blob: VaultBlob
  /** Per-entry DEK wrapped under the master-derived record key. */
  wrappedDek: VaultBlob
}

/** One hash-chained audit entry. Never carries secret material. */
export interface VaultAuditEntry {
  /** Monotone sequence number, starting at 1. */
  seq: number
  /** Append time in milliseconds since the epoch. */
  ts: number
  /** Operation name, for example `set`, `unlock`, `modify`. */
  op: string
  /** Subject the operation acted on (a reference or record key), or empty. */
  subject: string
  /** Hash of the previous audit entry, hex; the genesis value is 64 zeroes. */
  prevHash: string
  /** SHA-256 over `prevHash|seq|ts|op|subject`, hex. */
  hash: string
}

/**
 * Public vault status; safe for configuration UIs. Carries no secret material.
 * @returns lifecycle state, counts, and the PQC algorithm in use.
 */
export interface VaultStatus {
  /** Lifecycle state. */
  state: VaultState
  /** Vault identity when initialized. */
  vaultId?: string
  /** Creation time when initialized. */
  createdAt?: number
  /** Number of stored credential entries (references plus records). */
  recordCount: number
  /** Highest audit sequence number, 0 when no audit entry exists. */
  auditHeadSeq: number
  /** Key-establishment algorithm protecting the master secret. */
  kem: 'ml-kem-1024' | 'unavailable'
}

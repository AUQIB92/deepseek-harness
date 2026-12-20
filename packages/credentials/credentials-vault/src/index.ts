/**
 * PQC credential vault: the `ctx.credentials` provider with post-quantum
 * key establishment and authenticated encryption at rest.
 *
 * Mounting this provider replaces the plaintext file store. A vault is
 * created with a passphrase, stays locked until unlocked, and auto-locks
 * after idle minutes. The master secret is wrapped three ways under the
 * passphrase KEK (scrypt): directly, and through a hybrid ML-KEM-1024 +
 * X25519 encapsulation; unlock verifies both paths plus the ML-DSA-65
 * header signature before any secret is readable. Credential values and
 * records are AES-256-GCM envelopes under per-entry DEKs, and every
 * operation appends to a SHA-256 hash-chained audit log. Nothing secret
 * ever enters a model request, a tool result, or the audit log.
 * @module @deepseek-ai/dsh-credentials-vault
 */

import { randomUUID } from 'node:crypto'
import { mkdir, readFile, writeFile } from 'node:fs/promises'
import { dirname } from 'node:path'
import { Context, Service } from '@deepseek-ai/cordis'
import type { KvTable } from '@deepseek-ai/dsh-storage-domain'
import type {} from '@deepseek-ai/dsh-storage-domain'
import { CredentialProvider, credentialKeyScope } from '@deepseek-ai/dsh-credentials'
import type {
  CredentialInfo,
  CredentialKey,
  CredentialRecord,
  CredentialRecordEntry,
  CredentialRef,
  ResolvedCredential,
} from '@deepseek-ai/dsh-credentials'
import { launchEnvironmentOf } from '@deepseek-ai/dsh-launch-environment'
import z from '@deepseek-ai/schemastery'
import { z as zod } from 'zod'
import {
  aesGcmDecrypt,
  bootstrapKey,
  aesGcmEncrypt,
  auditHash,
  deriveKek,
  fromB64,
  generateIdentityKeys,
  hybridDecapsulate,
  hybridEncapsulate,
  kemAvailable,
  kemLabel,
  randomBytes,
  recordWrappingKey,
  signHeader,
  toB64,
  verifyHeader,
} from './crypto.ts'
import { VaultError } from './error.ts'
import { vaultAuditEntrySchema, vaultDomainSpec, vaultEnvelopeSchema, vaultHeaderSchema } from './storage.ts'
import type { VaultState, VaultStatus } from './types.ts'

export type * from './types.ts'
export { VaultError } from './error.ts'
export type { VaultErrorCode } from './error.ts'

type HeaderRecord = zod.infer<typeof vaultHeaderSchema>
type EnvelopeRecord = zod.infer<typeof vaultEnvelopeSchema>
type AuditRecord = zod.infer<typeof vaultAuditEntrySchema>

/** Plugin config for the vault provider. */
export interface Config {
  /** Idle minutes before an unlocked vault locks itself; 0 disables auto-lock. */
  autoLockMinutes?: number
  /** scrypt cost parameter N for new vaults (power of two). */
  scryptN?: number
  /**
   * Absolute path of the bootstrap machine-key file (created `0600` on first
   * use). When set, records whose scope is in `bootstrapScopes` are sealed
   * under this machine key so host infrastructure (auth tokens, remote
   * login) works while the user vault is locked. User credentials and all
   * other records always require the passphrase.
   */
  bootstrapKeyPath?: string
  /** Record scopes served by the bootstrap tier. Defaults to the host-internal scopes. */
  bootstrapScopes?: string[]
}

/** Default host-internal record scopes served by the bootstrap tier. */
const DEFAULT_BOOTSTRAP_SCOPES: readonly string[] = [
  'client-connection',
  'host-authentication-token',
  'client-remote-connection',
]

/** Result of an audit-chain verification. */
export interface VaultAuditVerification {
  /** Whether every entry hashes to its predecessor. */
  ok: boolean
  /** Number of audit entries checked. */
  entries: number
  /** Highest sequence number present. */
  headSeq: number
  /** Hash of the head entry (genesis zeroes when empty). */
  headHash: string
  /** First sequence number that failed verification, when `ok` is false. */
  firstBadSeq?: number
}

const DEFAULT_AUTO_LOCK_MINUTES = 15
const DEFAULT_SCRYPT_N = 32768
const GENESIS_HASH = '0'.repeat(64)
const ENV_LAYERS = ['process', 'project-env', 'user-env'] as const
const MIN_PASSPHRASE_LENGTH = 8

/**
 * Validate one passphrase.
 * @param passphrase - candidate passphrase.
 * @throws `VAULT_INVALID_PASSPHRASE` when shorter than the minimum length.
 */
function requirePassphrase(passphrase: string): void {
  if (passphrase.length < MIN_PASSPHRASE_LENGTH) {
    throw new VaultError(
      `passphrase must be at least ${MIN_PASSPHRASE_LENGTH} characters`,
      'VAULT_INVALID_PASSPHRASE',
    )
  }
}

/**
 * Canonical header JSON for signing: the header without its signature field.
 * @param header - stored header.
 * @returns deterministic JSON text (schema key order).
 */
function canonicalHeaderJson(header: HeaderRecord): string {
  const { signature: _signature, ...rest } = header
  return JSON.stringify(rest)
}

/**
 * PQC credential vault provider. Mounts as `ctx.credentials`; do not mount
 * it beside the plaintext local provider (one `credentials` service).
 */
export class VaultCredentialProvider extends CredentialProvider {
  static inject = ['storageDomain']

  /** Runtime schema for the vault row. */
  static Config: z<Config> = z.object({
    autoLockMinutes: z.number().min(0).default(DEFAULT_AUTO_LOCK_MINUTES),
    scryptN: z.number().step(1).min(1024).default(DEFAULT_SCRYPT_N),
    bootstrapKeyPath: z.string().default(''),
    bootstrapScopes: z.array(z.string()).default([...DEFAULT_BOOTSTRAP_SCOPES]),
  })

  private meta!: KvTable<string, HeaderRecord>
  private secrets!: KvTable<string, EnvelopeRecord>
  private auditTable!: KvTable<string, AuditRecord>
  private readonly autoLockMs: number
  private readonly scryptN: number
  private readonly bootstrapKeyPath: string | undefined
  private readonly bootstrapScopes: ReadonlySet<string>
  private bootstrapKey: Buffer | undefined
  private state: VaultState = 'uninitialized'
  private header: HeaderRecord | undefined
  private masterSecret: Buffer | undefined
  private kek: Buffer | undefined
  private lockTimer: ReturnType<typeof setTimeout> | undefined
  private auditHeadSeq = 0
  private auditHeadHash = GENESIS_HASH
  /** Serial operation chain: one vault mutation at a time, in call order. */
  private ops: Promise<unknown> = Promise.resolve()

  /**
   * @param ctx - Cordis context owning this service registration.
   * @param config - Auto-lock and KDF deployment choices.
   */
  constructor(ctx: Context, config: Config = {}) {
    super(ctx)
    const autoLockMinutes = config.autoLockMinutes ?? DEFAULT_AUTO_LOCK_MINUTES
    if (!Number.isFinite(autoLockMinutes) || autoLockMinutes < 0) {
      throw new VaultError('autoLockMinutes must be a finite non-negative number', 'VAULT_INVALID_CONFIG')
    }
    const scryptN = config.scryptN ?? DEFAULT_SCRYPT_N
    if (!Number.isSafeInteger(scryptN) || scryptN < 1024 || (scryptN & (scryptN - 1)) !== 0) {
      throw new VaultError('scryptN must be a power of two of at least 1024', 'VAULT_INVALID_CONFIG')
    }
    this.autoLockMs = autoLockMinutes * 60_000
    this.scryptN = scryptN
    this.bootstrapKeyPath = config.bootstrapKeyPath === undefined || config.bootstrapKeyPath === ''
      ? undefined
      : config.bootstrapKeyPath
    this.bootstrapScopes = new Set(config.bootstrapScopes ?? DEFAULT_BOOTSTRAP_SCOPES)
  }

  /** Open the vault domain; an existing header starts locked, none starts uninitialized. */
  protected async [Service.init](): Promise<void> {
    const domain = await this.ctx.storageDomain.open(vaultDomainSpec)
    this.ctx.effect(() => () => {
      this.disarmAutoLock()
      this.zeroize()
      void domain.close()
    }, 'vault.domainClose')
    this.meta = domain.table('meta')
    this.secrets = domain.table('secrets')
    this.auditTable = domain.table('audit')
    this.header = this.meta.get('header')
    this.state = this.header === undefined ? 'uninitialized' : 'locked'
    const auditEntries = [...this.auditTable.entries()].map(([, entry]) => entry)
    const head = auditEntries.sort((a, b) => a.seq - b.seq).at(-1)
    if (head !== undefined) {
      this.auditHeadSeq = head.seq
      this.auditHeadHash = head.hash
    }
  }

  // ---------------------------------------------------------------- lifecycle

  /**
   * Public status without secret material.
   * @returns lifecycle state, counts, and KEM algorithm.
   */
  status(): VaultStatus {
    const status: VaultStatus = {
      state: this.state,
      recordCount: this.secrets.size,
      auditHeadSeq: this.auditHeadSeq,
      kem: kemLabel(),
    }
    if (this.header !== undefined) {
      status.vaultId = this.header.vaultId
      status.createdAt = this.header.createdAt
    }
    return status
  }

  /**
   * Create and initialize a new vault, leaving it unlocked.
   * @param passphrase - Unlock passphrase (minimum 8 characters); never stored.
   * @returns status after creation.
   * @throws `VAULT_ALREADY_INITIALIZED`, `VAULT_INVALID_PASSPHRASE`, or `VAULT_PQC_UNAVAILABLE`.
   */
  async create(passphrase: string): Promise<VaultStatus> {
    return this.enqueue(() => this.createUnlocked(passphrase))
  }

  /**
   * Unlock an initialized vault. Verifies the passphrase wrap, the ML-DSA
   * header signature, and the hybrid ML-KEM+X25519 wrap before opening.
   * @param passphrase - Unlock passphrase.
   * @returns status after unlocking.
   * @throws `VAULT_NOT_INITIALIZED`, `VAULT_WRONG_PASSPHRASE`, `VAULT_HEADER_TAMPERED`, or `VAULT_INTEGRITY`.
   */
  async unlock(passphrase: string): Promise<VaultStatus> {
    return this.enqueue(() => this.unlockInternal(passphrase))
  }

  /**
   * Lock the vault, zeroizing the master secret and KEK in memory.
   * @returns status after locking.
   */
  async lock(): Promise<VaultStatus> {
    return this.enqueue(async () => {
      if (this.state === 'unlocked') await this.appendAudit('lock', '')
      this.zeroize()
      this.state = this.header === undefined ? 'uninitialized' : 'locked'
      return this.status()
    })
  }

  /**
   * Change the vault passphrase, re-wrapping the master secret and identity
   * keys under the new passphrase KEK. The hybrid KEM wrap is unchanged.
   * @param currentPassphrase - Current passphrase.
   * @param newPassphrase - Replacement passphrase (minimum 8 characters).
   * @returns status after the change.
   * @throws `VAULT_LOCKED`, `VAULT_WRONG_PASSPHRASE`, or `VAULT_INVALID_PASSPHRASE`.
   */
  async changePassphrase(currentPassphrase: string, newPassphrase: string): Promise<VaultStatus> {
    requirePassphrase(newPassphrase)
    return this.enqueue(async () => {
      this.requireUnlocked()
      const header = this.header as HeaderRecord
      const oldKek = deriveKek(currentPassphrase, fromB64(header.passphrase.salt), header.passphrase.kdf.n)
      let master: Buffer
      try {
        master = aesGcmDecrypt(oldKek, header.passphrase.wrappedMaster, this.aad('passphrase'))
      } catch {
        oldKek.fill(0)
        throw new VaultError('current passphrase does not unlock this vault', 'VAULT_WRONG_PASSPHRASE')
      }
      const identityPlain = {
        mlkemPrivateDer: aesGcmDecrypt(oldKek, header.identity.mlkemPrivateWrapped, this.aad('identity-mlkem')),
        x25519PrivateDer: aesGcmDecrypt(oldKek, header.identity.x25519PrivateWrapped, this.aad('identity-x25519')),
        mldsaPrivateDer: aesGcmDecrypt(oldKek, header.identity.mldsaPrivateWrapped, this.aad('identity-mldsa')),
      }
      oldKek.fill(0)
      const salt = randomBytes(16)
      const newKek = deriveKek(newPassphrase, salt, this.scryptN)
      const fields: Omit<HeaderRecord, 'signature'> = {
        version: 1,
        vaultId: header.vaultId,
        createdAt: header.createdAt,
        passphrase: {
          kdf: { algo: 'scrypt', n: this.scryptN, r: 8, p: 1 },
          salt: toB64(salt),
          wrappedMaster: aesGcmEncrypt(newKek, master, this.aad('passphrase')),
        },
        kem: header.kem,
        identity: {
          mlkemPublicKeyDer: header.identity.mlkemPublicKeyDer,
          mlkemPrivateWrapped: aesGcmEncrypt(newKek, identityPlain.mlkemPrivateDer, this.aad('identity-mlkem')),
          x25519PublicKeyDer: header.identity.x25519PublicKeyDer,
          x25519PrivateWrapped: aesGcmEncrypt(newKek, identityPlain.x25519PrivateDer, this.aad('identity-x25519')),
          mldsaPublicKeyDer: header.identity.mldsaPublicKeyDer,
          mldsaPrivateWrapped: aesGcmEncrypt(newKek, identityPlain.mldsaPrivateDer, this.aad('identity-mldsa')),
        },
      }
      const signature = signHeader(identityPlain.mldsaPrivateDer, JSON.stringify(fields))
      const next: HeaderRecord = { ...fields, signature: toB64(signature) }
      await this.meta.put('header', next)
      this.header = next
      this.kek?.fill(0)
      this.kek = newKek
      for (const buf of [identityPlain.mlkemPrivateDer, identityPlain.x25519PrivateDer, identityPlain.mldsaPrivateDer]) buf.fill(0)
      await this.appendAudit('change-passphrase', '')
      this.armAutoLock()
      return this.status()
    })
  }

  /**
   * Verify the hash-chained audit log end to end.
   * @returns chain verdict with head position and first bad sequence when broken.
   */
  verifyAudit(): VaultAuditVerification {
    const entries = [...this.auditTable.entries()].map(([, entry]) => entry).sort((a, b) => a.seq - b.seq)
    let prevHash = GENESIS_HASH
    for (const entry of entries) {
      const expected = auditHash(`${entry.prevHash}|${entry.seq}|${entry.ts}|${entry.op}|${entry.subject}`)
      if (entry.prevHash !== prevHash || entry.hash !== expected) {
        return { ok: false, entries: entries.length, headSeq: this.auditHeadSeq, headHash: this.auditHeadHash, firstBadSeq: entry.seq }
      }
      prevHash = entry.hash
    }
    return { ok: true, entries: entries.length, headSeq: this.auditHeadSeq, headHash: this.auditHeadHash }
  }

  // ------------------------------------------------------------ credential seam

  /**
   * Resolve one reference: vault value when stored (locked vaults throw for
   * stored references), otherwise the environment fallback layers.
   * @param ref - credential reference.
   * @returns the value and its source layer, or `undefined` while unconfigured.
   */
  async resolve(ref: CredentialRef): Promise<ResolvedCredential | undefined> {
    return this.enqueue(() => {
      const envelope = this.secrets.get(this.refKey(ref))
      if (envelope !== undefined) {
        this.requireUnlocked()
        const value = this.decryptEnvelope(this.refKey(ref), envelope)
        /* v8 ignore next -- set() rejects empty values, so a stored entry is never empty */
        if (value.length === 0) return undefined
        return { value, source: 'vault' }
      }
      return this.envFallback(ref)
    })
  }

  /**
   * Describe one reference without exposing its value; works while locked.
   * @param ref - credential reference.
   * @returns configured state, source, and writability.
   */
  describe(ref: CredentialRef): Promise<CredentialInfo> {
    const envelope = this.secrets.get(this.refKey(ref))
    if (envelope !== undefined) {
      return Promise.resolve({ configured: true, source: this.state === 'unlocked' ? 'vault' : 'vault-locked', writable: this.state === 'unlocked' })
    }
    const fallback = this.envFallback(ref)
    if (fallback === undefined) return Promise.resolve({ configured: false, writable: this.state === 'unlocked' })
    return Promise.resolve({ configured: true, source: fallback.source, writable: this.state === 'unlocked' })
  }

  /**
   * Store one reference value encrypted in the vault.
   * @param ref - credential reference.
   * @param value - non-empty secret value.
   * @throws `VAULT_LOCKED`, `VAULT_NOT_INITIALIZED`, or `VAULT_INVALID_REQUEST` for an empty value.
   */
  async set(ref: CredentialRef, value: string): Promise<void> {
    if (value.length === 0) {
      throw new VaultError('an empty value cannot be stored; use unset to remove a reference', 'VAULT_INVALID_REQUEST')
    }
    await this.enqueue(async () => {
      this.requireUnlocked()
      const key = this.refKey(ref)
      await this.secrets.put(key, this.encryptEnvelope(key, value))
      await this.appendAudit('set', ref)
      this.notifyUpdated(ref)
    })
  }

  /**
   * Remove one reference from the vault; absent references are a no-op.
   * @param ref - credential reference.
   */
  async unset(ref: CredentialRef): Promise<void> {
    await this.enqueue(async () => {
      this.requireUnlockedForWrite(this.refKey(ref))
      const key = this.refKey(ref)
      if (await this.secrets.delete(key)) {
        await this.appendAudit('unset', ref)
        this.notifyUpdated(ref)
      }
    })
  }

  /**
   * Read one credential record (decrypted). Locked vaults throw for stored records.
   * @param key - record key `<scope>/<id>`.
   * @returns the record as its owner wrote it, or `undefined` while none is stored.
   */
  async readRecord(key: CredentialKey): Promise<CredentialRecord | undefined> {
    return this.enqueue(async () => {
      const envelope = this.secrets.get(this.recKey(key))
      if (envelope === undefined) return undefined
      if (this.isBootstrap(key)) {
        return JSON.parse(await this.decryptBootstrap(this.recKey(key), credentialKeyScope(key), envelope)) as CredentialRecord
      }
      this.requireUnlocked()
      return JSON.parse(this.decryptEnvelope(this.recKey(key), envelope)) as CredentialRecord
    })
  }

  /**
   * Describe one record without its value; works while locked.
   * @param key - record key.
   * @returns configured state, kind, and writability.
   */
  describeRecord(key: CredentialKey): Promise<{ configured: boolean; kind?: CredentialRecord['kind']; writable: boolean }> {
    const envelope = this.secrets.get(this.recKey(key))
    if (envelope === undefined) return Promise.resolve({ configured: false, writable: this.state === 'unlocked' })
    return Promise.resolve({
      configured: true,
      kind: envelope.kind as CredentialRecord['kind'],
      writable: this.state === 'unlocked',
    })
  }

  /**
   * List stored records (address and kind only); works while locked.
   * @returns every record entry, never values.
   */
  listRecords(): Promise<readonly CredentialRecordEntry[]> {
    const entries: CredentialRecordEntry[] = []
    for (const [tableKey, envelope] of this.secrets.entries()) {
      if (!tableKey.startsWith('rec:')) continue
      entries.push({
        key: tableKey.slice('rec:'.length) as CredentialKey,
        kind: envelope.kind as CredentialRecord['kind'],
      })
    }
    return Promise.resolve(entries)
  }

  /**
   * Modify one record under the vault operation lock. Returning `undefined`
   * from the mutation leaves the record untouched.
   * @param key - record key.
   * @param mutate - read-decide-replace callback.
   * @returns the record after modification, or the untouched current record.
   */
  async modifyRecord(
    key: CredentialKey,
    mutate: (current: CredentialRecord | undefined) => Promise<CredentialRecord | undefined>,
  ): Promise<CredentialRecord | undefined> {
    return this.enqueue(async () => {
      const tableKey = this.recKey(key)
      const scope = credentialKeyScope(key)
      if (this.isBootstrap(key)) {
        const envelope = this.secrets.get(tableKey)
        const current = envelope === undefined
          ? undefined
          : JSON.parse(await this.decryptBootstrap(tableKey, scope, envelope)) as CredentialRecord
        const next = await mutate(current)
        if (next === undefined) return current
        await this.secrets.put(tableKey, await this.encryptBootstrap(tableKey, scope, JSON.stringify(next), next.kind))
        await this.appendAudit('bootstrap-modify', key)
        this.notifyRecordUpdated(key)
        return next
      }
      this.requireUnlocked()
      const envelope = this.secrets.get(tableKey)
      const current = envelope === undefined
        ? undefined
        : JSON.parse(this.decryptEnvelope(tableKey, envelope)) as CredentialRecord
      const next = await mutate(current)
      if (next === undefined) return current
      await this.secrets.put(tableKey, this.encryptEnvelope(tableKey, JSON.stringify(next), next.kind))
      await this.appendAudit('modify', key)
      this.notifyRecordUpdated(key)
      return next
    })
  }

  /**
   * Remove one record; removing an absent record is a no-op.
   * @param key - record key.
   */
  async deleteRecord(key: CredentialKey): Promise<void> {
    await this.enqueue(async () => {
      if (this.isBootstrap(key)) {
        if (await this.secrets.delete(this.recKey(key))) {
          await this.appendAudit('bootstrap-delete', key)
          this.notifyRecordUpdated(key)
        }
        return
      }
      this.requireUnlockedForWrite(this.recKey(key))
      if (await this.secrets.delete(this.recKey(key))) {
        await this.appendAudit('delete', key)
        this.notifyRecordUpdated(key)
      }
    })
  }

  // ------------------------------------------------------------------- internals

  /**
   * Serialize one vault operation on the internal chain.
   * @param run - operation to queue.
   * @returns the operation result.
   */
  private enqueue<T>(run: () => Promise<T> | T): Promise<T> {
    const result = this.ops.then(run, run)
    this.ops = result.catch(() => undefined)
    return result
  }

  /**
   * AAD binding every blob to this vault and one purpose or entry.
   * @param purpose - purpose or table-key suffix.
   * @returns AAD text.
   */
  private aad(purpose: string): string {
    // Every caller runs after create/unlock, where the header is loaded; the
    // create path binds AADs through its local vaultId instead of this helper.
    return `vault-pqc:v1:${(this.header as HeaderRecord).vaultId}:${purpose}`
  }

  /** Table key for one reference entry. */
  private refKey(ref: CredentialRef): string {
    return `ref:${ref}`
  }

  /** Table key for one record entry. */
  private recKey(key: CredentialKey): string {
    return `rec:${key}`
  }

  /**
   * Require the unlocked state for a read of vault material.
   * @throws `VAULT_NOT_INITIALIZED` or `VAULT_LOCKED`.
   */
  private requireUnlocked(): void {
    if (this.state === 'uninitialized') {
      throw new VaultError('no vault has been created in this profile', 'VAULT_NOT_INITIALIZED')
    }
    if (this.state !== 'unlocked' || this.masterSecret === undefined) {
      throw new VaultError('the credential vault is locked; unlock it before accessing stored secrets', 'VAULT_LOCKED')
    }
  }

  /**
   * Require write access when an entry exists, tolerating absent entries
   * (deleting an absent entry is a no-op even while locked).
   * @param tableKey - table key whose existence decides.
   */
  private requireUnlockedForWrite(tableKey: string): void {
    if (this.secrets.get(tableKey) === undefined && this.state !== 'uninitialized') return
    this.requireUnlocked()
  }

  /**
   * Environment fallback for references the vault does not hold.
   * @param ref - credential reference.
   * @returns the environment value and layer, or `undefined`.
   */
  private envFallback(ref: CredentialRef): ResolvedCredential | undefined {
    const entry = launchEnvironmentOf(this.ctx).getFrom(ref, [...ENV_LAYERS])
    if (entry === undefined || entry.value.length === 0) return undefined
    return { value: entry.value, source: entry.source }
  }

  /**
   * Whether one record key belongs to the bootstrap tier.
   * @param key - record key.
   * @returns whether the bootstrap machine key serves this record.
   */
  private isBootstrap(key: CredentialKey): boolean {
    return this.bootstrapKeyPath !== undefined && this.bootstrapScopes.has(credentialKeyScope(key))
  }

  /**
   * Load (or create, mode `0600`) the bootstrap machine key.
   * @returns the machine key.
   * @throws `VAULT_INVALID_CONFIG` when the key file cannot be read or created.
   */
  private async machineKey(): Promise<Buffer> {
    if (this.bootstrapKey !== undefined) return this.bootstrapKey
    const path = this.bootstrapKeyPath as string
    try {
      const existing = await readFile(path)
      if (existing.length !== 32) {
        throw new VaultError(`bootstrap key file ${path} must hold exactly 32 bytes`, 'VAULT_INVALID_CONFIG')
      }
      this.bootstrapKey = existing
      return existing
    } catch (error) {
      if (error instanceof VaultError) throw error
      if ((error as { code?: string }).code !== 'ENOENT') {
        throw new VaultError(`cannot read bootstrap key file ${path}: ${String(error)}`, 'VAULT_INVALID_CONFIG')
      }
    }
    const generated = randomBytes(32)
    try {
      await mkdir(dirname(path), { recursive: true })
      await writeFile(path, generated, { mode: 0o600 })
    } catch (error) {
      generated.fill(0)
      throw new VaultError(`cannot create bootstrap key file ${path}: ${String(error)}`, 'VAULT_INVALID_CONFIG')
    }
    this.bootstrapKey = generated
    return generated
  }

  /**
   * Encrypt one bootstrap-tier record under the machine key.
   * @param tableKey - entry table key (AAD binding).
   * @param scope - record scope selecting the derived wrapping key.
   * @param plaintext - record JSON text.
   * @param kind - record kind stored in the clear.
   * @returns the envelope record.
   */
  private async encryptBootstrap(tableKey: string, scope: string, plaintext: string, kind: string): Promise<EnvelopeRecord> {
    const dek = randomBytes(32)
    const blob = aesGcmEncrypt(dek, Buffer.from(plaintext, 'utf8'), `vault-pqc-bootstrap-v1:${tableKey}`)
    const wrappedDek = aesGcmEncrypt(bootstrapKey(await this.machineKey(), scope), dek, `vault-pqc-bootstrap-v1:${tableKey}:dek`)
    dek.fill(0)
    return { kind, blob, wrappedDek }
  }

  /**
   * Decrypt one bootstrap-tier envelope under the machine key.
   * @param tableKey - entry table key (AAD binding).
   * @param scope - record scope selecting the derived wrapping key.
   * @param envelope - stored envelope.
   * @returns the record JSON text.
   * @throws `VAULT_INTEGRITY` when authentication fails.
   */
  private async decryptBootstrap(tableKey: string, scope: string, envelope: EnvelopeRecord): Promise<string> {
    let dek: Buffer
    try {
      dek = aesGcmDecrypt(bootstrapKey(await this.machineKey(), scope), envelope.wrappedDek, `vault-pqc-bootstrap-v1:${tableKey}:dek`)
    } catch {
      throw new VaultError(`vault entry "${tableKey}" failed its integrity check`, 'VAULT_INTEGRITY')
    }
    try {
      return aesGcmDecrypt(dek, envelope.blob, `vault-pqc-bootstrap-v1:${tableKey}`).toString('utf8')
    } catch {
      throw new VaultError(`vault entry "${tableKey}" failed its integrity check`, 'VAULT_INTEGRITY')
    } finally {
      dek.fill(0)
    }
  }

  /**
   * Encrypt one plaintext value into a stored envelope.
   * @param tableKey - entry table key (AAD binding).
   * @param plaintext - secret text to encrypt.
   * @param kind - record kind stored in the clear, for records only.
   * @returns the envelope record.
   */
  private encryptEnvelope(tableKey: string, plaintext: string, kind?: string): EnvelopeRecord {
    const master = this.masterSecret as Buffer
    const dek = randomBytes(32)
    const blob = aesGcmEncrypt(dek, Buffer.from(plaintext, 'utf8'), this.aad(`record:${tableKey}`))
    const wrappedDek = aesGcmEncrypt(recordWrappingKey(master), dek, this.aad(`record:${tableKey}:dek`))
    dek.fill(0)
    return { kind, blob, wrappedDek }
  }

  /**
   * Decrypt one stored envelope.
   * @param tableKey - entry table key (AAD binding).
   * @param envelope - stored envelope.
   * @returns the plaintext secret text.
   * @throws `VAULT_INTEGRITY` when authentication fails.
   */
  private decryptEnvelope(tableKey: string, envelope: EnvelopeRecord): string {
    const master = this.masterSecret as Buffer
    let dek: Buffer
    try {
      dek = aesGcmDecrypt(recordWrappingKey(master), envelope.wrappedDek, this.aad(`record:${tableKey}:dek`))
    } catch {
      throw new VaultError(`vault entry "${tableKey}" failed its integrity check`, 'VAULT_INTEGRITY')
    }
    try {
      return aesGcmDecrypt(dek, envelope.blob, this.aad(`record:${tableKey}`)).toString('utf8')
    } catch {
      throw new VaultError(`vault entry "${tableKey}" failed its integrity check`, 'VAULT_INTEGRITY')
    } finally {
      dek.fill(0)
    }
  }

  /**
   * Append one hash-chained audit entry.
   * @param op - operation name.
   * @param subject - reference or record key acted on, or empty.
   */
  private async appendAudit(op: string, subject: string): Promise<void> {
    const seq = this.auditHeadSeq + 1
    const entry: AuditRecord = {
      seq,
      ts: Date.now(),
      op,
      subject,
      prevHash: this.auditHeadHash,
      hash: '',
    }
    entry.hash = auditHash(`${entry.prevHash}|${entry.seq}|${entry.ts}|${entry.op}|${entry.subject}`)
    await this.auditTable.put(String(seq).padStart(6, '0'), entry)
    this.auditHeadSeq = seq
    this.auditHeadHash = entry.hash
    this.armAutoLock()
  }

  /**
   * Arm (or re-arm) the idle auto-lock timer.
   */
  private armAutoLock(): void {
    this.disarmAutoLock()
    if (this.autoLockMs <= 0 || this.state !== 'unlocked') return
    this.lockTimer = setTimeout(() => {
      void this.lock()
    }, this.autoLockMs)
    this.lockTimer.unref()
  }

  /** Disarm the auto-lock timer. */
  private disarmAutoLock(): void {
    if (this.lockTimer !== undefined) {
      clearTimeout(this.lockTimer)
      this.lockTimer = undefined
    }
  }

  /** Zeroize in-memory key material and disarm the timer. */
  private zeroize(): void {
    this.disarmAutoLock()
    this.masterSecret?.fill(0)
    this.kek?.fill(0)
    this.bootstrapKey?.fill(0)
    this.bootstrapKey = undefined
    this.masterSecret = undefined
    this.kek = undefined
  }

  /** Create-initialize the vault inside the operation chain. */
  private async createUnlocked(passphrase: string): Promise<VaultStatus> {
    requirePassphrase(passphrase)
    if (this.header !== undefined) {
      throw new VaultError('this profile already has a credential vault', 'VAULT_ALREADY_INITIALIZED')
    }
    /* v8 ignore next -- ML-KEM availability is a runtime property; the gate is covered on runtimes without OpenSSL 3.5+ */
    if (!kemAvailable()) {
      throw new VaultError(
        'this Node/OpenSSL runtime does not expose ML-KEM encapsulation; the PQC vault cannot be created here',
        'VAULT_PQC_UNAVAILABLE',
      )
    }
    const vaultId = randomUUID()
    const identity = generateIdentityKeys()
    const master = randomBytes(32)
    const salt = randomBytes(16)
    const kek = deriveKek(passphrase, salt, this.scryptN)
    const identityOf = (kind: string): string => `vault-pqc:v1:${vaultId}:${kind}`
    const enc = hybridEncapsulate(
      { mlkemPublicDer: identity.mlkemPublicDer, x25519PublicDer: identity.x25519PublicDer },
      vaultId,
    )
    const fields: Omit<HeaderRecord, 'signature'> = {
      version: 1,
      vaultId,
      createdAt: Date.now(),
      passphrase: {
        kdf: { algo: 'scrypt', n: this.scryptN, r: 8, p: 1 },
        salt: toB64(salt),
        wrappedMaster: aesGcmEncrypt(kek, master, identityOf('passphrase')),
      },
      kem: {
        algo: 'ml-kem-1024',
        ciphertext: toB64(enc.ciphertext),
        ephemeralX25519PublicKeyDer: toB64(enc.ephemeralX25519PublicDer),
        wrappedMaster: aesGcmEncrypt(enc.sharedSecret, master, identityOf('kem')),
      },
      identity: {
        mlkemPublicKeyDer: toB64(identity.mlkemPublicDer),
        mlkemPrivateWrapped: aesGcmEncrypt(kek, identity.mlkemPrivateDer, identityOf('identity-mlkem')),
        x25519PublicKeyDer: toB64(identity.x25519PublicDer),
        x25519PrivateWrapped: aesGcmEncrypt(kek, identity.x25519PrivateDer, identityOf('identity-x25519')),
        mldsaPublicKeyDer: toB64(identity.mldsaPublicDer),
        mldsaPrivateWrapped: aesGcmEncrypt(kek, identity.mldsaPrivateDer, identityOf('identity-mldsa')),
      },
    }
    const signature = signHeader(identity.mldsaPrivateDer, JSON.stringify(fields))
    const header: HeaderRecord = { ...fields, signature: toB64(signature) }
    await this.meta.put('header', header)
    this.header = header
    this.masterSecret = master
    this.kek = kek
    this.state = 'unlocked'
    await this.appendAudit('create', '')
    return this.status()
  }

  /** Unlock inside the operation chain, verifying every wrap path. */
  private async unlockInternal(passphrase: string): Promise<VaultStatus> {
    if (this.state === 'unlocked') return this.status()
    const header = this.header
    if (header === undefined) {
      throw new VaultError('no vault has been created in this profile', 'VAULT_NOT_INITIALIZED')
    }
    const kek = deriveKek(passphrase, fromB64(header.passphrase.salt), header.passphrase.kdf.n)
    let master: Buffer
    try {
      master = aesGcmDecrypt(kek, header.passphrase.wrappedMaster, this.aad('passphrase'))
    } catch {
      kek.fill(0)
      throw new VaultError('passphrase does not unlock this vault', 'VAULT_WRONG_PASSPHRASE')
    }
    try {
      const mldsaPrivateDer = aesGcmDecrypt(kek, header.identity.mldsaPrivateWrapped, this.aad('identity-mldsa'))
      const signatureOk = verifyHeader(
        fromB64(header.identity.mldsaPublicKeyDer),
        canonicalHeaderJson(header),
        fromB64(header.signature),
      )
      mldsaPrivateDer.fill(0)
      if (!signatureOk) {
        throw new VaultError('vault header signature does not verify; the header was tampered with', 'VAULT_HEADER_TAMPERED')
      }
      const mlkemPrivateDer = aesGcmDecrypt(kek, header.identity.mlkemPrivateWrapped, this.aad('identity-mlkem'))
      const x25519PrivateDer = aesGcmDecrypt(kek, header.identity.x25519PrivateWrapped, this.aad('identity-x25519'))
      const shared = hybridDecapsulate(
        { mlkemPrivateDer, x25519PrivateDer },
        header.vaultId,
        fromB64(header.kem.ciphertext),
        fromB64(header.kem.ephemeralX25519PublicKeyDer),
      )
      mlkemPrivateDer.fill(0)
      x25519PrivateDer.fill(0)
      let viaKem: Buffer
      try {
        viaKem = aesGcmDecrypt(shared, header.kem.wrappedMaster, this.aad('kem'))
      } catch {
        /* v8 ignore next -- defense in depth: needs a header re-signed with the vault signing key */
        throw new VaultError('hybrid PQC wrap failed its integrity check', 'VAULT_INTEGRITY')
      }
      const matches = viaKem.length === master.length && viaKem.every((byte, i) => byte === master[i])
      viaKem.fill(0)
      /* v8 ignore next -- defensive: GCM authentication makes unequal-but-valid wraps unreachable without the master secret */
      if (!matches) {
        throw new VaultError('passphrase and PQC wraps disagree on the master secret', 'VAULT_INTEGRITY')
      }
    } catch (error) {
      master.fill(0)
      kek.fill(0)
      throw error
    }
    this.masterSecret = master
    this.kek = kek
    this.state = 'unlocked'
    await this.appendAudit('unlock', '')
    this.armAutoLock()
    return this.status()
  }
}

export default VaultCredentialProvider

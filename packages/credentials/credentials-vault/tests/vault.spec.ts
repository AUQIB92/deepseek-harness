import { chmodSync, mkdtempSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Context } from '@deepseek-ai/cordis'
import { credentialKey, credentialRef } from '@deepseek-ai/dsh-credentials'
import Storage from '@deepseek-ai/dsh-storage'
import { DomainFacility } from '@deepseek-ai/dsh-storage-domain'
import { afterEach, describe, expect, it } from 'vitest'
import VaultCredentialProvider, { VaultError } from '../src/index.ts'

/** The mounted `ctx.credentials` service narrowed to the vault provider. */
function vaultOf(ctx: Context): VaultCredentialProvider {
  return ctx.credentials as VaultCredentialProvider
}
import { MemoryMediaPool, MemoryStorageBackend } from '../../../storage/storage-domain/tests/helpers/memory-backend.ts'

const contexts: Context[] = []
afterEach(async () => {
  for (const ctx of contexts.splice(0)) await ctx.fiber.dispose()
  delete process.env.VAULT_TEST_REF
})

interface HarnessConfig {
  autoLockMinutes?: number
  bootstrapKeyPath?: string
}

/** Boot storage plus the vault provider over a shared memory medium. */
async function harness(pool = new MemoryMediaPool(), config?: HarnessConfig): Promise<Context> {
  const ctx = new Context()
  contexts.push(ctx)
  await ctx.plugin(Storage)
  ctx.storage.backend.register('memory', new MemoryStorageBackend(pool))
  const facility = new DomainFacility(ctx, { backend: 'memory', routes: {} })
  ctx.storage.mount('domain', facility)
  ctx.provide('storageDomain', facility)
  await ctx.plugin(VaultCredentialProvider, config)
  return ctx
}

/** The VaultError code thrown (or rejected) by one call. */
async function codeOf(call: () => unknown): Promise<string> {
  try {
    await call()
  } catch (error) {
    if (error instanceof VaultError) return error.code
    throw error
  }
  throw new Error('expected the call to throw')
}

/** Dispose one boot context and forget it for the shared afterEach. */
async function stop(ctx: Context): Promise<void> {
  await ctx.fiber.dispose()
  contexts.splice(contexts.indexOf(ctx), 1)
}

/** Tamper one stored field in the shared medium (simulates at-rest corruption). */
function tamper(pool: MemoryMediaPool, table: string, key: string, field: string): void {
  const medium = pool.media.get('vault_pqc')
  const records = medium?.tables.get(table)
  const record = records?.get(key) as Record<string, Record<string, string>> | undefined
  const entry = record?.[field]
  if (record === undefined || entry === undefined) throw new Error(`no such stored field ${table}/${key}.${field}`)
  const ct = entry.ct
  if (ct === undefined) throw new Error(`no such stored field ${table}/${key}.${field}.ct`)
  entry.ct = (ct.charAt(0) === 'A' ? 'B' : 'A') + ct.slice(1)
}

describe('the PQC credential vault', () => {
  it('creates, stores, resolves, and audits credentials', async () => {
    const ctx = await harness()
    expect(vaultOf(ctx).status().state).toBe('uninitialized')
    const created = await vaultOf(ctx).create('correct horse battery')
    expect(created.state).toBe('unlocked')
    expect(created.kem).toBe('ml-kem-1024')
    expect(typeof created.vaultId).toBe('string')

    const ref = credentialRef('MY_API_KEY')
    await vaultOf(ctx).set(ref, 'sk-test-123')
    expect(await vaultOf(ctx).resolve(ref)).toEqual({ value: 'sk-test-123', source: 'vault' })
    expect(await vaultOf(ctx).describe(ref)).toEqual({ configured: true, source: 'vault', writable: true })

    const key = credentialKey('llm-pi-ai', 'openai-codex')
    const stored = await vaultOf(ctx).modifyRecord(key, async () => ({ kind: 'grant', payload: { token: 'abc' } }))
    expect(stored).toEqual({ kind: 'grant', payload: { token: 'abc' } })
    expect(await vaultOf(ctx).readRecord(key)).toEqual({ kind: 'grant', payload: { token: 'abc' } })
    expect(await vaultOf(ctx).listRecords()).toEqual([{ key, kind: 'grant' }])
    expect((await vaultOf(ctx).describeRecord(key)).kind).toBe('grant')

    const audit = vaultOf(ctx).verifyAudit()
    expect(audit.ok).toBe(true)
    expect(audit.entries).toBeGreaterThanOrEqual(3)
    expect(vaultOf(ctx).status().recordCount).toBe(2)
  })

  it('stays locked across restart and refuses stored secrets until unlocked', async () => {
    const pool = new MemoryMediaPool()
    const first = await harness(pool)
    await vaultOf(first).create('correct horse battery')
    const ref = credentialRef('MY_API_KEY')
    await vaultOf(first).set(ref, 'sk-test-123')
    await stop(first)

    const ctx = await harness(pool)
    expect(vaultOf(ctx).status().state).toBe('locked')
    expect(vaultOf(ctx).status().kem).toBe('ml-kem-1024')
    expect(await codeOf(() => vaultOf(ctx).resolve(ref))).toBe('VAULT_LOCKED')
    expect(await vaultOf(ctx).describe(ref)).toEqual({ configured: true, source: 'vault-locked', writable: false })
    expect(await vaultOf(ctx).listRecords()).toEqual([])

    expect(await codeOf(() => vaultOf(ctx).unlock('wrong passphrase'))).toBe('VAULT_WRONG_PASSPHRASE')
    expect(vaultOf(ctx).status().state).toBe('locked')

    await vaultOf(ctx).unlock('correct horse battery')
    expect(await vaultOf(ctx).resolve(ref)).toEqual({ value: 'sk-test-123', source: 'vault' })
  })

  it('detects ciphertext tampering at rest', async () => {
    const pool = new MemoryMediaPool()
    const first = await harness(pool)
    await vaultOf(first).create('correct horse battery')
    const ref = credentialRef('MY_API_KEY')
    await vaultOf(first).set(ref, 'sk-test-123')
    await stop(first)
    tamper(pool, 'secrets', 'ref:MY_API_KEY', 'blob')

    const ctx = await harness(pool)
    await vaultOf(ctx).unlock('correct horse battery')
    expect(await codeOf(() => vaultOf(ctx).resolve(ref))).toBe('VAULT_INTEGRITY')
  })

  it('detects header tampering through the ML-DSA signature', async () => {
    const pool = new MemoryMediaPool()
    const first = await harness(pool)
    await vaultOf(first).create('correct horse battery')
    await stop(first)
    const medium = pool.media.get('vault_pqc')
    const header = medium?.tables.get('meta')?.get('header') as { createdAt: number } | undefined
    if (header === undefined) throw new Error('no stored header')
    header.createdAt += 1

    const ctx = await harness(pool)
    expect(await codeOf(() => vaultOf(ctx).unlock('correct horse battery'))).toBe('VAULT_HEADER_TAMPERED')
  })

  it('locks on demand and rotates the passphrase', async () => {
    const ctx = await harness()
    await vaultOf(ctx).create('correct horse battery')
    const ref = credentialRef('MY_API_KEY')
    await vaultOf(ctx).set(ref, 'sk-test-123')

    await vaultOf(ctx).lock()
    expect(vaultOf(ctx).status().state).toBe('locked')
    expect(await codeOf(() => vaultOf(ctx).resolve(ref))).toBe('VAULT_LOCKED')

    await vaultOf(ctx).unlock('correct horse battery')
    expect(await codeOf(() => vaultOf(ctx).changePassphrase('not the passphrase', 'new passphrase 456')))
      .toBe('VAULT_WRONG_PASSPHRASE')
    await vaultOf(ctx).changePassphrase('correct horse battery', 'new passphrase 456')
    await vaultOf(ctx).lock()
    expect(await codeOf(() => vaultOf(ctx).unlock('correct horse battery'))).toBe('VAULT_WRONG_PASSPHRASE')
    await vaultOf(ctx).unlock('new passphrase 456')
    expect((await vaultOf(ctx).resolve(ref))?.value).toBe('sk-test-123')
  })

  it('auto-locks after the idle timeout', async () => {
    const ctx = await harness(undefined, { autoLockMinutes: 1 / 60_000 })
    await vaultOf(ctx).create('correct horse battery')
    expect(vaultOf(ctx).status().state).toBe('unlocked')
    await new Promise(resolve => setTimeout(resolve, 60))
    expect(vaultOf(ctx).status().state).toBe('locked')
  })

  it('falls back to the environment for references the vault does not hold', async () => {
    process.env.VAULT_TEST_REF = 'ambient-value'
    const ctx = await harness()
    expect(await vaultOf(ctx).resolve(credentialRef('VAULT_TEST_REF')))
      .toEqual({ value: 'ambient-value', source: 'process' })
    expect(await vaultOf(ctx).resolve(credentialRef('VAULT_MISSING_REF'))).toBeUndefined()
  })

  it('serves host-internal bootstrap records while locked, under a machine key', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'vault-bootstrap-'))
    const keyPath = join(dir, 'bootstrap.key')
    try {
      const pool = new MemoryMediaPool()
      const first = await harness(pool, { bootstrapKeyPath: keyPath })
      // Works before any vault exists: host boot must not depend on the passphrase.
      const hostKey = credentialKey('client-connection', 'browser-session')
      const written = await vaultOf(first).modifyRecord(hostKey, async () => ({ kind: 'grant', payload: { token: 'host-token' } }))
      expect(written).toEqual({ kind: 'grant', payload: { token: 'host-token' } })
      expect(statSync(keyPath).mode & 0o777).toBe(0o600)

      await vaultOf(first).create('correct horse battery')
      const userKey = credentialKey('my-plugin', 'grant')
      await vaultOf(first).modifyRecord(userKey, async () => ({ kind: 'grant', payload: { token: 'user-token' } }))
      await vaultOf(first).lock()
      await stop(first)

      const ctx = await harness(pool, { bootstrapKeyPath: keyPath })
      expect(vaultOf(ctx).status().state).toBe('locked')
      // Bootstrap tier: readable while locked, from the same machine key file.
      expect(await vaultOf(ctx).readRecord(hostKey)).toEqual({ kind: 'grant', payload: { token: 'host-token' } })
      // User tier: still refused.
      expect(await codeOf(() => vaultOf(ctx).readRecord(userKey))).toBe('VAULT_LOCKED')
      expect(await codeOf(() => vaultOf(ctx).modifyRecord(userKey, async () => undefined))).toBe('VAULT_LOCKED')
      // The whole restart + bootstrap traffic is auditable.
      expect(vaultOf(ctx).verifyAudit().ok).toBe(true)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('enforces passphrase and lifecycle rules', async () => {
    const ctx = await harness()
    expect(await codeOf(() => vaultOf(ctx).create('short'))).toBe('VAULT_INVALID_PASSPHRASE')
    expect(await codeOf(() => vaultOf(ctx).unlock('correct horse battery'))).toBe('VAULT_NOT_INITIALIZED')
    await vaultOf(ctx).create('correct horse battery')
    expect(await codeOf(() => vaultOf(ctx).create('correct horse battery'))).toBe('VAULT_ALREADY_INITIALIZED')
    expect(await codeOf(() => vaultOf(ctx).set(credentialRef('MY_API_KEY'), ''))).toBe('VAULT_INVALID_REQUEST')
  })
  it('rejects invalid deployment config at construction', async () => {
    for (const config of [{ autoLockMinutes: -1 }, { scryptN: 1500 }]) {
      const bare = new Context()
      contexts.push(bare)
      expect(await codeOf(() => new VaultCredentialProvider(bare, config))).toBe('VAULT_INVALID_CONFIG')
      await bare.fiber.dispose()
      contexts.splice(contexts.indexOf(bare), 1)
    }
  })

  it('describes environment fallbacks and absent entries without unlocking', async () => {
    process.env.VAULT_TEST_REF = 'ambient-value'
    const ctx = await harness()
    expect(await vaultOf(ctx).describe(credentialRef('VAULT_TEST_REF')))
      .toEqual({ configured: true, source: 'process', writable: false })
    expect(await vaultOf(ctx).describe(credentialRef('VAULT_MISSING_REF'))).toEqual({ configured: false, writable: false })
    expect(await vaultOf(ctx).describeRecord(credentialKey('missing-scope', 'missing-id')))
      .toEqual({ configured: false, writable: false })
    expect(await vaultOf(ctx).readRecord(credentialKey('missing-scope', 'missing-id'))).toBeUndefined()
  })

  it('unsets references and deletes records, honoring lock rules', async () => {
    const ctx = await harness()
    const early = credentialRef('MY_API_KEY')
    expect(await codeOf(() => vaultOf(ctx).set(early, 'sk-1'))).toBe('VAULT_NOT_INITIALIZED')
    await vaultOf(ctx).create('correct horse battery')
    await vaultOf(ctx).set(early, 'sk-1')
    const key = credentialKey('my-plugin', 'grant')
    await vaultOf(ctx).modifyRecord(key, async () => ({ kind: 'grant', payload: { token: 't' } }))
    // A mutation returning undefined leaves the record untouched.
    expect(await vaultOf(ctx).modifyRecord(key, async () => undefined)).toEqual({ kind: 'grant', payload: { token: 't' } })

    await vaultOf(ctx).lock()
    // Unsetting an absent reference while locked is a no-op; a stored one refuses.
    await vaultOf(ctx).unset(credentialRef('ABSENT_REF'))
    expect(await codeOf(() => vaultOf(ctx).unset(early))).toBe('VAULT_LOCKED')

    await vaultOf(ctx).unlock('correct horse battery')
    await vaultOf(ctx).unset(early)
    expect(await vaultOf(ctx).resolve(early)).toBeUndefined()
    await vaultOf(ctx).deleteRecord(key)
    expect(await vaultOf(ctx).readRecord(key)).toBeUndefined()
    // Unlocking an already-unlocked vault returns status without re-verifying.
    expect((await vaultOf(ctx).unlock('correct horse battery')).state).toBe('unlocked')
  })

  it('detects DEK tampering and hybrid-wrap tampering', async () => {
    const pool = new MemoryMediaPool()
    const first = await harness(pool)
    await vaultOf(first).create('correct horse battery')
    await vaultOf(first).set(credentialRef('MY_API_KEY'), 'sk-1')
    await stop(first)
    tamper(pool, 'secrets', 'ref:MY_API_KEY', 'wrappedDek')
    const tamperedDek = await harness(pool)
    await vaultOf(tamperedDek).unlock('correct horse battery')
    expect(await codeOf(() => vaultOf(tamperedDek).resolve(credentialRef('MY_API_KEY')))).toBe('VAULT_INTEGRITY')

    const pool2 = new MemoryMediaPool()
    const first2 = await harness(pool2)
    await vaultOf(first2).create('correct horse battery')
    await stop(first2)
    const header = pool2.media.get('vault_pqc')?.tables.get('meta')?.get('header') as { kem: { wrappedMaster: { ct: string } } } | undefined
    if (header === undefined) throw new Error('no header to tamper')
    header.kem.wrappedMaster.ct = (header.kem.wrappedMaster.ct.charAt(0) === 'A' ? 'B' : 'A') + header.kem.wrappedMaster.ct.slice(1)
    const tamperedKem = await harness(pool2)
    // The ML-DSA signature covers the KEM wrap too, so tampering surfaces there first.
    expect(await codeOf(() => vaultOf(tamperedKem).unlock('correct horse battery'))).toBe('VAULT_HEADER_TAMPERED')
  })

  it('detects audit tampering and header key tampering', async () => {
    const pool = new MemoryMediaPool()
    const first = await harness(pool)
    await vaultOf(first).create('correct horse battery')
    await vaultOf(first).set(credentialRef('MY_API_KEY'), 'sk-1')
    await stop(first)
    const audit = pool.media.get('vault_pqc')?.tables.get('audit')
    const entry = audit?.get('000002') as { op: string } | undefined
    if (entry === undefined) throw new Error('no audit entry to tamper')
    entry.op = 'forged'
    const ctx = await harness(pool)
    const verdict = vaultOf(ctx).verifyAudit()
    expect(verdict.ok).toBe(false)
    expect(verdict.firstBadSeq).toBe(2)

    const pool2 = new MemoryMediaPool()
    const first2 = await harness(pool2)
    await vaultOf(first2).create('correct horse battery')
    await stop(first2)
    const header = pool2.media.get('vault_pqc')?.tables.get('meta')?.get('header') as { identity: { mldsaPublicKeyDer: string } } | undefined
    if (header === undefined) throw new Error('no header to tamper')
    header.identity.mldsaPublicKeyDer = 'AAAA'
    const ctx2 = await harness(pool2)
    expect(await codeOf(() => vaultOf(ctx2).unlock('correct horse battery'))).toBe('VAULT_HEADER_TAMPERED')
  })

  it('fails loudly on unusable bootstrap key files', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'vault-bootstrap-bad-'))
    try {
      const shortPath = join(dir, 'short.key')
      writeFileSync(shortPath, Buffer.alloc(10))
      const short = await harness(new MemoryMediaPool(), { bootstrapKeyPath: shortPath })
      const hostKey = credentialKey('client-connection', 'browser-session')
      expect(await codeOf(() => vaultOf(short).modifyRecord(hostKey, async () => ({ kind: 'grant', payload: {} }))))
        .toBe('VAULT_INVALID_CONFIG')

      const dirAsKey = await harness(new MemoryMediaPool(), { bootstrapKeyPath: dir })
      expect(await codeOf(() => vaultOf(dirAsKey).modifyRecord(hostKey, async () => ({ kind: 'grant', payload: {} }))))
        .toBe('VAULT_INVALID_CONFIG')

      const blocker = join(dir, 'blocker')
      writeFileSync(blocker, 'not a directory')
      const blocked = await harness(new MemoryMediaPool(), { bootstrapKeyPath: join(blocker, 'key') })
      expect(await codeOf(() => vaultOf(blocked).modifyRecord(hostKey, async () => ({ kind: 'grant', payload: {} }))))
        .toBe('VAULT_INVALID_CONFIG')
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('detects bootstrap envelope tampering and serves the cached machine key', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'vault-bootstrap-tamper-'))
    const keyPath = join(dir, 'bootstrap.key')
    try {
      const pool = new MemoryMediaPool()
      const first = await harness(pool, { bootstrapKeyPath: keyPath })
      const hostKey = credentialKey('client-connection', 'browser-session')
      await vaultOf(first).modifyRecord(hostKey, async () => ({ kind: 'grant', payload: { token: 'host-token' } }))
      // Second same-instance read hits the cached machine key.
      expect(await vaultOf(first).readRecord(hostKey)).toEqual({ kind: 'grant', payload: { token: 'host-token' } })
      // Mutate-declined bootstrap modify returns the current record.
      expect(await vaultOf(first).modifyRecord(hostKey, async () => undefined))
        .toEqual({ kind: 'grant', payload: { token: 'host-token' } })
      await stop(first)
      tamper(pool, 'secrets', 'rec:client-connection/browser-session', 'wrappedDek')

      const ctx = await harness(pool, { bootstrapKeyPath: keyPath })
      expect(await codeOf(() => vaultOf(ctx).readRecord(hostKey))).toBe('VAULT_INTEGRITY')
      // Bootstrap delete works while locked (even for a tampered entry: delete needs no decrypt).
      await vaultOf(ctx).deleteRecord(hostKey)
      expect(await vaultOf(ctx).readRecord(hostKey)).toBeUndefined()
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('defaults constructor config and locks idempotently', async () => {
    const bare = new Context()
    contexts.push(bare)
    // Construction alone exercises the config defaults; init needs a mounted domain.
    new VaultCredentialProvider(bare, {})
    await bare.fiber.dispose()
    contexts.splice(contexts.indexOf(bare), 1)

    const ctx = await harness()
    // Locking before creation is a no-op that reports uninitialized.
    expect((await vaultOf(ctx).lock()).state).toBe('uninitialized')
    await vaultOf(ctx).create('correct horse battery')
    await vaultOf(ctx).lock()
    const again = await vaultOf(ctx).lock()
    expect(again.state).toBe('locked')
    // Deleting absent records is a no-op in both tiers.
    await vaultOf(ctx).deleteRecord(credentialKey('my-plugin', 'absent'))
    await vaultOf(ctx).unlock('correct horse battery')
    await vaultOf(ctx).deleteRecord(credentialKey('my-plugin', 'absent'))
  })

  it('detects bootstrap blob tampering and machine-key write failures', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'vault-bootstrap-blob-'))
    const keyPath = join(dir, 'bootstrap.key')
    try {
      const pool = new MemoryMediaPool()
      const first = await harness(pool, { bootstrapKeyPath: keyPath })
      const hostKey = credentialKey('client-connection', 'browser-session')
      await vaultOf(first).modifyRecord(hostKey, async () => ({ kind: 'grant', payload: { token: 'host-token' } }))
      await stop(first)
      tamper(pool, 'secrets', 'rec:client-connection/browser-session', 'blob')
      const ctx = await harness(pool, { bootstrapKeyPath: keyPath })
      expect(await codeOf(() => vaultOf(ctx).readRecord(hostKey))).toBe('VAULT_INTEGRITY')
      await vaultOf(ctx).deleteRecord(credentialKey('client-connection', 'absent'))

      const sealedDir = join(dir, 'sealed')
      const { mkdirSync } = await import('node:fs')
      mkdirSync(sealedDir)
      chmodSync(sealedDir, 0o500)
      try {
        const blocked = await harness(new MemoryMediaPool(), { bootstrapKeyPath: join(sealedDir, 'key') })
        expect(await codeOf(() => vaultOf(blocked).modifyRecord(hostKey, async () => ({ kind: 'grant', payload: {} }))))
          .toBe('VAULT_INVALID_CONFIG')
      } finally {
        chmodSync(sealedDir, 0o700)
      }
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

})

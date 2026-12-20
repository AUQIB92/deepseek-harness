/**
 * Durable vault state in the `vault_pqc` storage domain.
 *
 * Three tables: `meta` (one signed header under key `header`), `secrets`
 * (encrypted credential envelopes), and `audit` (hash-chained entries).
 * Every stored value is ciphertext or public metadata; no plaintext
 * secret, passphrase, or unwrapped key ever reaches the medium.
 * @module @deepseek-ai/dsh-credentials-vault
 */

import { defineDomain, domainTable } from '@deepseek-ai/dsh-storage-domain'
import { z } from 'zod'

/** One base64 AES-256-GCM blob as stored. */
const blobSchema = z.object({
  iv: z.string().min(1),
  tag: z.string().min(1),
  ct: z.string().min(1),
}).strict()

/** Stored vault header (signature included; it signs everything else). */
export const vaultHeaderSchema = z.object({
  version: z.literal(1),
  vaultId: z.string().min(1),
  createdAt: z.number().nonnegative(),
  passphrase: z.object({
    kdf: z.object({
      algo: z.literal('scrypt'),
      n: z.number().int().positive(),
      r: z.number().int().positive(),
      p: z.number().int().positive(),
    }).strict(),
    salt: z.string().min(1),
    wrappedMaster: blobSchema,
  }).strict(),
  kem: z.object({
    algo: z.literal('ml-kem-1024'),
    ciphertext: z.string().min(1),
    ephemeralX25519PublicKeyDer: z.string().min(1),
    wrappedMaster: blobSchema,
  }).strict(),
  identity: z.object({
    mlkemPublicKeyDer: z.string().min(1),
    mlkemPrivateWrapped: blobSchema,
    x25519PublicKeyDer: z.string().min(1),
    x25519PrivateWrapped: blobSchema,
    mldsaPublicKeyDer: z.string().min(1),
    mldsaPrivateWrapped: blobSchema,
  }).strict(),
  signature: z.string().min(1),
}).strict()

/** Stored encrypted credential envelope. */
export const vaultEnvelopeSchema = z.object({
  kind: z.string().min(1).optional(),
  blob: blobSchema,
  wrappedDek: blobSchema,
}).strict()

/** Stored audit entry. */
export const vaultAuditEntrySchema = z.object({
  seq: z.number().int().positive(),
  ts: z.number().nonnegative(),
  op: z.string().min(1),
  subject: z.string(),
  prevHash: z.string().min(64),
  hash: z.string().min(64),
}).strict()

/** Domain declaration for the PQC credential vault. */
export const vaultDomainSpec = defineDomain({
  name: 'vault_pqc',
  version: 1,
  tables: {
    meta: domainTable<string, z.infer<typeof vaultHeaderSchema>>(vaultHeaderSchema),
    secrets: domainTable<string, z.infer<typeof vaultEnvelopeSchema>>(vaultEnvelopeSchema),
    audit: domainTable<string, z.infer<typeof vaultAuditEntrySchema>>(vaultAuditEntrySchema),
  },
})

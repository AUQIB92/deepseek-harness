/**
 * Coded failures of the PQC credential vault.
 * @module @deepseek-ai/dsh-credentials-vault
 */

import { HarnessError } from '@deepseek-ai/dsh-llm'

/** Closed set of vault failure codes. */
export type VaultErrorCode =
  | 'VAULT_INVALID_CONFIG'
  | 'VAULT_INVALID_REQUEST'
  | 'VAULT_NOT_INITIALIZED'
  | 'VAULT_ALREADY_INITIALIZED'
  | 'VAULT_LOCKED'
  | 'VAULT_WRONG_PASSPHRASE'
  | 'VAULT_INVALID_PASSPHRASE'
  | 'VAULT_INTEGRITY'
  | 'VAULT_HEADER_TAMPERED'
  | 'VAULT_PQC_UNAVAILABLE'

/** A vault failure with a stable machine code. */
export class VaultError extends HarnessError {
  /**
   * @param message - Human-readable description of the failure.
   * @param code - Stable machine code from the closed union.
   */
  constructor(message: string, code: VaultErrorCode) {
    super(message, code)
    this.name = 'VaultError'
  }
}

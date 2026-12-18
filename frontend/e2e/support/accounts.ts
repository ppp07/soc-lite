import { readFileSync } from 'node:fs'

export type AccountKey =
  'viewer' | 'analyst' | 'analyst2' | 'admin' | 'expiry_analyst' | 'expiry_admin' | 'lockme'

export interface Account {
  username: string
  role: 'viewer' | 'analyst' | 'admin'
  password: string
}

/**
 * Disposable accounts created by scripts/e2e-backend.py with random passwords, handed over in a
 * 0600 temp file named by E2E_CREDENTIALS_FILE. Nothing is hardcoded here, and nothing read from
 * the file is ever logged or attached to a report. Returns null when there is no real backend.
 */
export function loadAccounts(): Record<AccountKey, Account> | null {
  const path = process.env.E2E_CREDENTIALS_FILE
  if (!path) return null
  return JSON.parse(readFileSync(path, 'utf8')) as Record<AccountKey, Account>
}

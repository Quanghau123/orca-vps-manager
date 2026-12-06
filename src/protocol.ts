export {}

export type AuthMethod = 'key_file' | 'key_text' | 'password' | 'none'

export type AuthStatusLabel =
  | 'Sẵn sàng'
  | 'Chưa có thông tin đăng nhập'
  | 'Thiếu tệp khóa'

export type StoredVpsHost = {
  id: string
  name: string
  group: string
  tags: string[]
  host: string
  port: number
  username: string
  authMethod: AuthMethod
  keyPath: string | null
  notes: string
  pinned: boolean
  createdAt: number
  updatedAt: number
}

export type VpsHostSummary = StoredVpsHost & {
  hasPassword: boolean
  hasPassphrase: boolean
  hasKeyText: boolean
  keyFileExists: boolean
  authReady: boolean
  authStatusLabel: AuthStatusLabel
  activeTerminalIds: string[]
}

export type SaveVpsInput = {
  id?: string
  name: string
  group?: string
  tags?: string[] | string
  host: string
  port?: number | string
  username: string
  authMethod: AuthMethod
  keyPath?: string | null
  keyText?: string
  password?: string
  passphrase?: string
  notes?: string
  pinned?: boolean
}

export type StoredSnippet = {
  id: string
  name: string
  command: string
  group: string
  tags: string[]
  description: string
  createdAt: number
  updatedAt: number
}

export type SnippetSummary = StoredSnippet & {
  isDangerous: boolean
}

export type SaveSnippetInput = {
  id?: string
  name: string
  command: string
  group?: string
  tags?: string[] | string
  description?: string
}

export type ExportHostItem = {
  name: string
  group: string
  tags: string[]
  host: string
  port: number
  username: string
  notes: string
}

export type ExportSnippetItem = {
  name: string
  command: string
  group: string
  tags: string[]
  description: string
}

export type ExportBundleV1 = {
  version: 1
  exportedAt: number
  hosts: ExportHostItem[]
  snippets: ExportSnippetItem[]
}

export type ImportMergeMode = 'skip' | 'update_keep_secrets' | 'duplicate'

export type ImportHostPreviewItem = {
  index: number
  host: ExportHostItem
  isDuplicate: boolean
  duplicateReason: string | null
  matchedHostId: string | null
  matchedHostName: string | null
}

export type ImportSnippetPreviewItem = {
  index: number
  snippet: ExportSnippetItem
  isDuplicate: boolean
  matchedSnippetId: string | null
  matchedSnippetName: string | null
}

export type ImportPreviewResult = {
  valid: boolean
  error: string | null
  totalHosts: number
  newHostsCount: number
  duplicateHostsCount: number
  totalSnippets: number
  newSnippetsCount: number
  duplicateSnippetsCount: number
  hosts: ImportHostPreviewItem[]
  snippets: ImportSnippetPreviewItem[]
}

export type ApplyImportResult = {
  snapshot: VpsSnapshot
  addedHosts: number
  updatedHosts: number
  skippedHosts: number
  addedSnippets: number
  updatedSnippets: number
  skippedSnippets: number
}

export type WorkspaceOption = {
  id: string
  name: string
  kind: 'worktree' | 'folder'
  path: string
  hostId: string | null
  focused: boolean
}

export type TerminalOption = {
  id: string
  title: string
  workspaceId: string
  hostId: string | null
  hostName: string | null
  hostAddress: string | null
}

export type InstallCommandHint = {
  os: string
  command: string
}

export type SshBinaryStatus = {
  available: boolean
  path: string | null
  installHints: {
    primary: InstallCommandHint
    others: InstallCommandHint[]
  }
}

export type VpsSnapshot = {
  ssh: SshBinaryStatus
  secretsProtection: 'os-keyring' | 'unavailable' | 'unknown'
  focusedWorkspaceId: string | null
  selectedWorkspaceId: string | null
  effectiveWorkspaceId: string | null
  workspaces: WorkspaceOption[]
  terminals: TerminalOption[]
  hosts: VpsHostSummary[]
  snippets: SnippetSummary[]
  lastNotice: string | null
}

export type VpsValidationResult = {
  valid: boolean
  errors: Record<string, string>
  normalized: {
    name: string
    group: string
    tags: string[]
    host: string
    port: number
    username: string
    authMethod: AuthMethod
    keyPath: string | null
    notes: string
    pinned: boolean
  }
}

const SHELL_METACHAR_PATTERN = /[\s"'`$&|;<>()\\*?[\]{}!~]/

/**
 * Strips matching single or double quotes wrapping a copied file path.
 * Formula: Trim outer whitespace, then unwrap matching outer quote pairs once.
 * Warning: Preserve inner quotes or backslashes inside Windows paths.
 */
export function stripWrappingQuotes(raw: string): string {
  const trimmed = raw.trim()
  if (trimmed.length < 2) return trimmed
  const first = trimmed[0]
  const last = trimmed[trimmed.length - 1]
  if ((first === '"' && last === '"') || (first === "'" && last === "'")) {
    return trimmed.slice(1, -1).trim()
  }
  return trimmed
}

/**
 * Normalizes tags from array or comma-separated string into unique trimmed labels.
 * Formula: Split commas, trim each token, deduplicate case-insensitively keeping first casing.
 * Warning: Never drops valid Unicode characters inside tag labels.
 */
export function normalizeTags(raw: string[] | string | undefined): string[] {
  const items = Array.isArray(raw) ? raw : typeof raw === 'string' ? raw.split(',') : []
  const seen = new Set<string>()
  const result: string[] = []
  for (const item of items) {
    if (typeof item !== 'string') continue
    const clean = item.trim()
    if (!clean) continue
    const key = clean.toLowerCase()
    if (seen.has(key)) continue
    seen.add(key)
    result.push(clean)
  }
  return result
}

/**
 * Builds deterministic keyring key for a VPS secret field.
 * Formula: `vps:<vpsId>:<field>` matching 1-1/1-0 cascade deletion contract.
 * Warning: Changing key format breaks backward compatibility with stored OS keyring entries.
 */
export function secretKey(
  vpsId: string,
  field: 'password' | 'passphrase' | 'keyText'
): string {
  return `vps:${vpsId}:${field}`
}

/**
 * Sorts VPS list with pinned hosts first, then case-insensitive name, then creation time.
 * Formula: (pinned DESC, name.toLowerCase() ASC, createdAt ASC) without mutating input array.
 * Warning: Returns a new shallow-copied array to keep callers pure.
 */
export function sortVpsList<T extends { pinned: boolean; name: string; createdAt: number }>(
  list: readonly T[]
): T[] {
  return [...list].sort((a, b) => {
    if (a.pinned !== b.pinned) return a.pinned ? -1 : 1
    const nameCmp = a.name.toLowerCase().localeCompare(b.name.toLowerCase(), 'vi')
    if (nameCmp !== 0) return nameCmp
    return a.createdAt - b.createdAt
  })
}

/**
 * Validates and normalizes VPS host input according to BR-05 boundaries.
 * Formula: Trim fields, enforce non-empty/length/shell-safe host & user, integer port in [1, 65535].
 * Warning: Rejects whitespace or shell metacharacters in host/username to prevent command injection.
 */
export function validateVpsInput(input: SaveVpsInput): VpsValidationResult {
  const errors: Record<string, string> = {}
  const name = (input.name ?? '').trim()
  const group = (input.group ?? '').trim()
  const tags = normalizeTags(input.tags)
  const host = (input.host ?? '').trim()
  const username = (input.username ?? '').trim()
  const notes = (input.notes ?? '').trim()
  const authMethod: AuthMethod =
    input.authMethod === 'key_file' ||
    input.authMethod === 'key_text' ||
    input.authMethod === 'password' ||
    input.authMethod === 'none'
      ? input.authMethod
      : 'none'
  const rawKeyPath = typeof input.keyPath === 'string' ? stripWrappingQuotes(input.keyPath) : ''
  const keyPath = authMethod === 'key_file' && rawKeyPath ? rawKeyPath : null

  if (!name) {
    errors.name = 'Tên hiển thị không được để trống.'
  } else if (name.length > 100) {
    errors.name = 'Tên hiển thị tối đa 100 ký tự.'
  }

  if (!host) {
    errors.host = 'Địa chỉ IP hoặc Hostname không được để trống.'
  } else if (SHELL_METACHAR_PATTERN.test(host)) {
    errors.host = 'IP/Hostname không được chứa khoảng trắng hoặc ký tự đặc biệt.'
  }

  const rawPort = input.port === undefined || input.port === '' ? 22 : Number(input.port)
  const port = Number.isInteger(rawPort) ? rawPort : NaN
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    errors.port = 'Cổng (Port) phải là số nguyên từ 1 đến 65535.'
  }

  if (!username) {
    errors.username = 'Tên đăng nhập (Username) không được để trống.'
  } else if (SHELL_METACHAR_PATTERN.test(username)) {
    errors.username = 'Tên đăng nhập không được chứa khoảng trắng hoặc ký tự đặc biệt.'
  }

  if (notes.length > 500) {
    errors.notes = 'Ghi chú tối đa 500 ký tự.'
  }

  if (authMethod === 'key_file' && !keyPath) {
    errors.keyPath = 'Vui lòng chọn đường dẫn tệp SSH Key.'
  }

  return {
    valid: Object.keys(errors).length === 0,
    errors,
    normalized: {
      name,
      group,
      tags,
      host,
      port: Number.isInteger(port) && port >= 1 && port <= 65535 ? port : 22,
      username,
      authMethod,
      keyPath,
      notes,
      pinned: Boolean(input.pinned)
    }
  }
}

declare module 'orca' {
  interface PluginRequests {
    'vps.getSnapshot': { output: VpsSnapshot }
    'vps.saveHost': { input: SaveVpsInput; output: VpsSnapshot }
    'vps.duplicateHost': { input: { id: string }; output: VpsSnapshot }
    'vps.deleteHost': { input: { id: string }; output: VpsSnapshot }
    'vps.togglePin': { input: { id: string }; output: VpsSnapshot }
    'vps.connect': { input: { id: string }; output: { snapshot: VpsSnapshot; terminalId: string; warning?: string } }
    'vps.connectBatch': {
      input: { ids: string[] }
      output: {
        snapshot: VpsSnapshot
        connectedIds: string[]
        failed: { id: string; name: string; error: string }[]
      }
    }
    'vps.disconnect': { input: { id: string }; output: { snapshot: VpsSnapshot; closedCount: number } }
    'vps.disconnectBatch': {
      input: { ids: string[] }
      output: { snapshot: VpsSnapshot; disconnectedIds: string[]; closedCount: number }
    }
    'vps.focusHostTerminal': { input: { id: string }; output: { focused: boolean } }
    'vps.pickFile': { input: { kind: 'key' | 'json' }; output: { path: string | null } }
    'vps.saveSnippet': { input: SaveSnippetInput; output: VpsSnapshot }
    'vps.deleteSnippet': { input: { id: string }; output: VpsSnapshot }
    'vps.copySnippet': { input: { id: string }; output: { copied: true } }
    'vps.sendSnippet': {
      input: { id: string; terminalId?: string; terminalIds?: string[]; enter: boolean }
      output: { sent: boolean; sentCount: number; totalCount: number; failedTerminalIds: string[] }
    }
    'vps.refreshTerminals': { output: VpsSnapshot }
    'vps.selectWorkspace': { input: { workspaceId: string | null }; output: VpsSnapshot }
    'vps.pickAndPreviewImportFile': {
      output: {
        cancelled: boolean
        path: string | null
        rawJson: string | null
        preview: ImportPreviewResult | null
      }
    }
    'vps.previewImport': { input: { rawJson: string }; output: ImportPreviewResult }
    'vps.applyImport': {
      input: {
        rawJson: string
        mode: ImportMergeMode
        selectedHostIndexes?: number[]
        selectedSnippetIndexes?: number[]
      }
      output: ApplyImportResult
    }
  }
  interface PluginPanelEvents {
    'vps.snapshot': VpsSnapshot
  }
}

import { execFile } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import type { JsonValue, OrcaWorkerApi } from 'orca/worker'
import {
  secretKey,
  sortVpsList,
  validateVpsInput,
  type ApplyImportResult,
  type AuthMethod,
  type ImportMergeMode,
  type ImportPreviewResult,
  type SaveSnippetInput,
  type SaveVpsInput,
  type SnippetSummary,
  type SshBinaryStatus,
  type StoredSnippet,
  type StoredVpsHost,
  type TerminalOption,
  type VpsHostSummary,
  type VpsSnapshot,
  type WorkspaceOption
} from './protocol'
import { writeOsClipboard } from './clipboard'
import { hasDangerousCommand, validateSnippetInput } from './snippets'
import {
  buildSshLaunchCommand,
  createAskpassScript,
  createOneTimeAskpassServer,
  createTempPrivateKeyFile,
  detectSshBinary,
  runSshReadOnlyCommand,
  sanitizeSensitiveOutput,
  type AskpassServerHandle,
  type SshExecParams,
  type SshExecResult,
  type TempFileHandle
} from './ssh'
import {
  DEFAULT_MCP_HOST,
  DEFAULT_MCP_PATH,
  DEFAULT_MCP_PORT,
  startVpsMcpServer,
  type VpsMcpServerHandle
} from './mcp-server'
import { applyImportMerge, parseAndPreviewImport } from './transfer'

const STORAGE_HOSTS_KEY = 'vps.hosts.v1'
const STORAGE_SNIPPETS_KEY = 'vps.snippets.v1'
const STORAGE_WORKSPACE_ID_KEY = 'vps.selectedWorkspaceId.v1'
const STORAGE_SESSIONS_KEY = 'vps.terminalSessions.v1'

export type WorkerDeps = {
  detectSshBinary?: () => SshBinaryStatus
  pickFile?: (kind: 'key' | 'json') => Promise<string | null>
  readFileText?: (filePath: string) => string
  writeClipboard?: (text: string) => void
  askpassFactory?: (secretValue: string, ttlMs?: number) => Promise<AskpassServerHandle>
  askpassScriptFactory?: (
    port: number,
    token: string,
    platform?: NodeJS.Platform,
    ttlMs?: number
  ) => TempFileHandle
  tempKeyFactory?: (
    rawKeyText: string,
    platform?: NodeJS.Platform,
    ttlMs?: number
  ) => TempFileHandle
  existsSync?: (path: string) => boolean
  now?: () => number
  platform?: NodeJS.Platform
  runSshCommand?: (params: SshExecParams) => Promise<SshExecResult>
  mcpServer?:
    | false
    | {
        enabled?: boolean
        host?: string
        port?: number
        path?: string
      }
  onMcpServerReady?: (handle: VpsMcpServerHandle) => void
}

type DisposableHandle = { dispose: () => void | Promise<void> }

function hostError(code: string, message: string): Error & { code: string } {
  return Object.assign(new Error(message), { code })
}

function createId(prefix: 'vps' | 'snp'): string {
  return `${prefix}_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 7)}`
}

function pickSystemFile(
  kind: 'key' | 'json',
  platform: NodeJS.Platform = process.platform
): Promise<string | null> {
  if (platform === 'win32') {
    const title =
      kind === 'key' ? 'Chọn tệp SSH Private Key' : 'Chọn tệp cấu hình VPS Manager (.json)'
    const filter =
      kind === 'key'
        ? 'SSH Key files (*.pem;*.key;*.ppk;id_*)|*.pem;*.key;*.ppk;id_*|All files (*.*)|*.*'
        : 'JSON files (*.json)|*.json|All files (*.*)|*.*'
    const script = [
      '[Console]::OutputEncoding = [System.Text.Encoding]::UTF8',
      'Add-Type -AssemblyName System.Windows.Forms',
      'Add-Type -AssemblyName System.Drawing',
      '$owner = New-Object System.Windows.Forms.Form',
      '$owner.TopMost = $true',
      '$owner.StartPosition = [System.Windows.Forms.FormStartPosition]::Manual',
      '$owner.Location = New-Object System.Drawing.Point(-32000, -32000)',
      '$owner.Size = New-Object System.Drawing.Size(1, 1)',
      '$owner.Show()',
      '$owner.Hide()',
      '$dlg = New-Object System.Windows.Forms.OpenFileDialog',
      `$dlg.Title = '${title}'`,
      `$dlg.Filter = '${filter}'`,
      'if ($dlg.ShowDialog($owner) -eq [System.Windows.Forms.DialogResult]::OK) { [Console]::Out.Write($dlg.FileName) }',
      '$dlg.Dispose()',
      '$owner.Dispose()'
    ].join('\n')
    const encoded = Buffer.from(script, 'utf16le').toString('base64')
    return new Promise((resolve, reject) => {
      execFile(
        'powershell.exe',
        ['-NoProfile', '-NonInteractive', '-STA', '-EncodedCommand', encoded],
        { timeout: 120_000, windowsHide: true, encoding: 'utf8' },
        (err, stdout) => {
          if (err) {
            reject(new Error(`Không mở được hộp thoại chọn tệp: ${err.message}`))
            return
          }
          const picked = stdout.trim()
          resolve(picked.length > 0 ? picked : null)
        }
      )
    })
  }

  if (platform === 'darwin') {
    const prompt =
      kind === 'key' ? 'Chọn tệp SSH Private Key' : 'Chọn tệp cấu hình JSON'
    const script = `POSIX path of (choose file with prompt "${prompt}")`
    return new Promise((resolve) => {
      execFile('osascript', ['-e', script], { timeout: 120_000, encoding: 'utf8' }, (err, stdout) => {
        if (err) {
          resolve(null)
          return
        }
        const picked = stdout.trim()
        resolve(picked.length > 0 ? picked : null)
      })
    })
  }

  const filterArg =
    kind === 'key'
      ? '--file-filter=SSH Keys | *.pem *.key *.ppk id_* *'
      : '--file-filter=JSON (*.json) | *.json'
  return new Promise((resolve) => {
    execFile(
      'zenity',
      ['--file-selection', filterArg],
      { timeout: 120_000, encoding: 'utf8' },
      (err, stdout) => {
        if (err) {
          resolve(null)
          return
        }
        const picked = stdout.trim()
        resolve(picked.length > 0 ? picked : null)
      }
    )
  })
}

function normalizeStoredHost(raw: unknown): StoredVpsHost | null {
  if (typeof raw !== 'object' || raw === null) return null
  const r = raw as Partial<StoredVpsHost>
  if (typeof r.id !== 'string' || typeof r.name !== 'string' || typeof r.host !== 'string') {
    return null
  }
  const authMethod: AuthMethod =
    r.authMethod === 'key_file' ||
    r.authMethod === 'key_text' ||
    r.authMethod === 'password' ||
    r.authMethod === 'none'
      ? r.authMethod
      : 'none'
  const port = typeof r.port === 'number' && Number.isInteger(r.port) ? r.port : 22
  return {
    id: r.id,
    name: r.name,
    group: typeof r.group === 'string' ? r.group : '',
    tags: Array.isArray(r.tags) ? r.tags.filter((t): t is string => typeof t === 'string') : [],
    host: r.host,
    port,
    username: typeof r.username === 'string' ? r.username : 'root',
    authMethod,
    keyPath: typeof r.keyPath === 'string' && r.keyPath.length > 0 ? r.keyPath : null,
    notes: typeof r.notes === 'string' ? r.notes : '',
    pinned: Boolean(r.pinned),
    createdAt: typeof r.createdAt === 'number' ? r.createdAt : 0,
    updatedAt: typeof r.updatedAt === 'number' ? r.updatedAt : 0
  }
}

function normalizeStoredSnippet(raw: unknown): StoredSnippet | null {
  if (typeof raw !== 'object' || raw === null) return null
  const r = raw as Partial<StoredSnippet>
  if (typeof r.id !== 'string' || typeof r.name !== 'string' || typeof r.command !== 'string') {
    return null
  }
  return {
    id: r.id,
    name: r.name,
    command: r.command,
    group: typeof r.group === 'string' ? r.group : '',
    tags: Array.isArray(r.tags) ? r.tags.filter((t): t is string => typeof t === 'string') : [],
    description: typeof r.description === 'string' ? r.description : '',
    createdAt: typeof r.createdAt === 'number' ? r.createdAt : 0,
    updatedAt: typeof r.updatedAt === 'number' ? r.updatedAt : 0
  }
}

async function readStoredHosts(orca: OrcaWorkerApi): Promise<StoredVpsHost[]> {
  const raw = await orca.storage.get(STORAGE_HOSTS_KEY)
  if (!Array.isArray(raw)) return []
  return raw.map(normalizeStoredHost).filter((item): item is StoredVpsHost => item !== null)
}

async function readStoredSnippets(orca: OrcaWorkerApi): Promise<StoredSnippet[]> {
  const raw = await orca.storage.get(STORAGE_SNIPPETS_KEY)
  if (!Array.isArray(raw)) return []
  return raw.map(normalizeStoredSnippet).filter((item): item is StoredSnippet => item !== null)
}

async function readSelectedWorkspaceId(orca: OrcaWorkerApi): Promise<string | null> {
  const raw = await orca.storage.get(STORAGE_WORKSPACE_ID_KEY)
  return typeof raw === 'string' && raw.length > 0 ? raw : null
}

/**
 * Creates the Orca worker entrypoint with injectable dependencies for deterministic tests.
 * Formula: Wires storage/secrets CRUD, workspace/terminal resolution, askpass/temp-key lifecycle.
 * Warning: Always invokes cleanup on deactivate() so ephemeral HTTP/key handles never linger.
 */
export function createWorker(deps: WorkerDeps = {}) {
  const platform = deps.platform ?? process.platform
  const detectSsh = deps.detectSshBinary ?? (() => detectSshBinary(platform))
  const pickFile = deps.pickFile ?? ((kind: 'key' | 'json') => pickSystemFile(kind, platform))
  const readFileText = deps.readFileText ?? ((p: string) => readFileSync(p, 'utf8'))
  const writeClipboard =
    deps.writeClipboard ?? ((text: string) => writeOsClipboard(text, platform))
  const askpassFactory = deps.askpassFactory ?? createOneTimeAskpassServer
  const askpassScriptFactory = deps.askpassScriptFactory ?? createAskpassScript
  const tempKeyFactory = deps.tempKeyFactory ?? createTempPrivateKeyFile
  const checkExists = deps.existsSync ?? existsSync
  const now = deps.now ?? (() => Date.now())
  const execSsh = deps.runSshCommand ?? ((params: SshExecParams) => runSshReadOnlyCommand(params))

  const activeHandles = new Set<DisposableHandle>()

  const cleanup = async (): Promise<void> => {
    const handles = Array.from(activeHandles)
    activeHandles.clear()
    await Promise.all(
      handles.map(async (handle) => {
        try {
          await handle.dispose()
        } catch {
          // Ignore cleanup failures during teardown.
        }
      })
    )
  }

  return Object.assign(
    async function activate(orca: OrcaWorkerApi): Promise<void> {
      let lastNotice: string | null = null
      let sessionsHydrated = false
      const activeSessionsByHostId = new Map<string, { terminalId: string; workspaceId: string }[]>()

      const ensureSessionsHydrated = async (): Promise<void> => {
        if (sessionsHydrated) return
        sessionsHydrated = true
        const raw = await orca.storage.get(STORAGE_SESSIONS_KEY)
        if (!Array.isArray(raw)) return
        for (const item of raw) {
          if (!item || typeof item !== 'object') continue
          const rec = item as { hostId?: unknown; terminalId?: unknown; workspaceId?: unknown }
          if (
            typeof rec.hostId !== 'string' ||
            typeof rec.terminalId !== 'string' ||
            typeof rec.workspaceId !== 'string'
          ) {
            continue
          }
          const list = activeSessionsByHostId.get(rec.hostId) ?? []
          if (!list.some((s) => s.terminalId === rec.terminalId)) {
            list.push({ terminalId: rec.terminalId, workspaceId: rec.workspaceId })
            activeSessionsByHostId.set(rec.hostId, list)
          }
        }
      }

      const persistActiveSessions = async (): Promise<void> => {
        const serialized: { hostId: string; terminalId: string; workspaceId: string }[] = []
        for (const [hostId, entries] of activeSessionsByHostId.entries()) {
          for (const entry of entries) {
            serialized.push({
              hostId,
              terminalId: entry.terminalId,
              workspaceId: entry.workspaceId
            })
          }
        }
        await orca.storage.set(STORAGE_SESSIONS_KEY, serialized as unknown as JsonValue)
      }

      const trackHandle = <T extends DisposableHandle>(handle: T): T => {
        activeHandles.add(handle)
        return handle
      }

      const resolveWorkspacesAndTerminals = async (
        selectedWorkspaceId: string | null,
        storedHosts: readonly StoredVpsHost[]
      ): Promise<{
        focusedWorkspaceId: string | null
        effectiveWorkspaceId: string | null
        workspaces: WorkspaceOption[]
        terminals: TerminalOption[]
      }> => {
        await ensureSessionsHydrated()

        let focusedCtx: {
          workspaceId?: string
          terminals: { id: string; title?: string }[]
        } | null = null
        try {
          focusedCtx = await orca.host.call('workspace.readContext', undefined)
        } catch {
          focusedCtx = null
        }

        const focusedWorkspaceId = focusedCtx?.workspaceId ?? null
        let rawWorkspaces: {
          id: string
          name: string
          kind: 'worktree' | 'folder'
          path: string
          hostId: string | null
        }[] = []
        try {
          const listRes = await orca.host.call('workspace.list', undefined)
          rawWorkspaces = listRes.workspaces
        } catch {
          rawWorkspaces = []
        }

        const workspaces: WorkspaceOption[] = rawWorkspaces.map((w) => ({
          id: w.id,
          name: w.name,
          kind: w.kind,
          path: w.path,
          hostId: w.hostId,
          focused: focusedWorkspaceId === w.id
        }))

        const selectedValid =
          selectedWorkspaceId && workspaces.some((w) => w.id === selectedWorkspaceId)
            ? selectedWorkspaceId
            : null
        const firstLocal =
          workspaces.find((w) => w.hostId === 'local' || w.hostId === null)?.id ?? null
        const effectiveWorkspaceId =
          selectedValid ?? focusedWorkspaceId ?? firstLocal ?? workspaces[0]?.id ?? null

        type RawWorkspaceTerminal = { id: string; title: string; workspaceId: string }
        const checkedWorkspaceTerminals = new Map<string, RawWorkspaceTerminal[]>()
        const liveSetByWorkspace = new Map<string, Set<string>>()

        const listWorkspaceTerminals = async (
          workspaceId: string
        ): Promise<RawWorkspaceTerminal[] | null> => {
          if (orca.host.has('terminal.list')) {
            try {
              const termRes = await orca.host.call('terminal.list', { workspaceId })
              return termRes.terminals.map((t) => ({
                id: t.id,
                title: t.title?.trim() || 'Terminal',
                workspaceId
              }))
            } catch {
              return null
            }
          }
          return null
        }

        const recordListed = (wsId: string, list: RawWorkspaceTerminal[]): void => {
          checkedWorkspaceTerminals.set(wsId, list)
          liveSetByWorkspace.set(wsId, new Set(list.map((t) => t.id)))
        }

        if (effectiveWorkspaceId) {
          const listed = await listWorkspaceTerminals(effectiveWorkspaceId)
          if (listed) {
            recordListed(effectiveWorkspaceId, listed)
          } else if (focusedWorkspaceId === effectiveWorkspaceId && focusedCtx) {
            recordListed(
              effectiveWorkspaceId,
              focusedCtx.terminals.map((t) => ({
                id: t.id,
                title: t.title?.trim() || 'Terminal',
                workspaceId: effectiveWorkspaceId
              }))
            )
          }
        }

        // Prune closed terminals across any workspaces where this plugin opened SSH sessions.
        const extraWorkspaceIds = new Set<string>()
        for (const entries of activeSessionsByHostId.values()) {
          for (const entry of entries) {
            if (!liveSetByWorkspace.has(entry.workspaceId)) {
              extraWorkspaceIds.add(entry.workspaceId)
            }
          }
        }
        for (const wsId of extraWorkspaceIds) {
          const listed = await listWorkspaceTerminals(wsId)
          if (listed) {
            recordListed(wsId, listed)
          } else if (focusedWorkspaceId === wsId && focusedCtx) {
            recordListed(
              wsId,
              focusedCtx.terminals.map((t) => ({
                id: t.id,
                title: t.title?.trim() || 'Terminal',
                workspaceId: wsId
              }))
            )
          }
        }

        const hostById = new Map(storedHosts.map((h) => [h.id, h]))
        let sessionsMutated = false
        for (const [hostId, entries] of activeSessionsByHostId.entries()) {
          const remaining = hostById.has(hostId)
            ? entries.filter((entry) => {
                const liveSet = liveSetByWorkspace.get(entry.workspaceId)
                return !liveSet || liveSet.has(entry.terminalId)
              })
            : []
          if (remaining.length !== entries.length) sessionsMutated = true
          if (remaining.length > 0) {
            activeSessionsByHostId.set(hostId, remaining)
          } else {
            activeSessionsByHostId.delete(hostId)
          }
        }
        if (sessionsMutated) {
          await persistActiveSessions()
        }

        const hostIdByTerminalId = new Map<string, string>()
        for (const [hostId, entries] of activeSessionsByHostId.entries()) {
          for (const entry of entries) {
            hostIdByTerminalId.set(entry.terminalId, hostId)
          }
        }

        const seenIds = new Set<string>()
        const collected: RawWorkspaceTerminal[] = []
        if (effectiveWorkspaceId) {
          for (const term of checkedWorkspaceTerminals.get(effectiveWorkspaceId) ?? []) {
            if (!seenIds.has(term.id)) {
              seenIds.add(term.id)
              collected.push(term)
            }
          }
        }
        for (const wsId of extraWorkspaceIds) {
          for (const term of checkedWorkspaceTerminals.get(wsId) ?? []) {
            if (!seenIds.has(term.id) && hostIdByTerminalId.has(term.id)) {
              seenIds.add(term.id)
              collected.push(term)
            }
          }
        }

        const terminals: TerminalOption[] = collected.map((term) => {
          const mappedHostId = hostIdByTerminalId.get(term.id) ?? null
          const host = mappedHostId ? hostById.get(mappedHostId) ?? null : null
          return {
            id: term.id,
            title: term.title,
            workspaceId: term.workspaceId,
            hostId: host?.id ?? null,
            hostName: host?.name ?? null,
            hostAddress: host ? `${host.username}@${host.host}:${host.port}` : null
          }
        })

        // Show VPS-linked SSH sessions before generic local workspace terminals.
        terminals.sort((a, b) => {
          if (Boolean(a.hostId) !== Boolean(b.hostId)) return a.hostId ? -1 : 1
          return 0
        })

        return { focusedWorkspaceId, effectiveWorkspaceId, workspaces, terminals }
      }

      const buildHostSummaries = async (
        storedHosts: readonly StoredVpsHost[]
      ): Promise<VpsHostSummary[]> => {
        return Promise.all(
          sortVpsList(storedHosts).map(async (h) => {
            const [pw, pp, kt] = await Promise.all([
              orca.secrets.get(secretKey(h.id, 'password')),
              orca.secrets.get(secretKey(h.id, 'passphrase')),
              orca.secrets.get(secretKey(h.id, 'keyText'))
            ])
            const hasPassword = Boolean(pw)
            const hasPassphrase = Boolean(pp)
            const hasKeyText = Boolean(kt)
            const keyFileExists =
              h.authMethod === 'key_file' && Boolean(h.keyPath) && checkExists(h.keyPath!)

            let authReady = false
            let authStatusLabel: VpsHostSummary['authStatusLabel'] = 'Chưa có thông tin đăng nhập'
            if (h.authMethod === 'key_file') {
              authReady = keyFileExists
              authStatusLabel = keyFileExists ? 'Sẵn sàng' : 'Thiếu tệp khóa'
            } else if (h.authMethod === 'key_text') {
              authReady = hasKeyText
              authStatusLabel = hasKeyText ? 'Sẵn sàng' : 'Chưa có thông tin đăng nhập'
            } else if (h.authMethod === 'password') {
              authReady = hasPassword
              authStatusLabel = hasPassword ? 'Sẵn sàng' : 'Chưa có thông tin đăng nhập'
            }

            return {
              ...h,
              hasPassword,
              hasPassphrase,
              hasKeyText,
              keyFileExists,
              authReady,
              authStatusLabel,
              activeTerminalIds: (activeSessionsByHostId.get(h.id) ?? []).map((s) => s.terminalId)
            }
          })
        )
      }

      const buildSnapshot = async (): Promise<VpsSnapshot> => {
        const ssh = detectSsh()
        const [storedHosts, storedSnippets, selectedWorkspaceId] = await Promise.all([
          readStoredHosts(orca),
          readStoredSnippets(orca),
          readSelectedWorkspaceId(orca)
        ])

        let secretsProtection: VpsSnapshot['secretsProtection'] = 'unknown'
        try {
          const prot = await orca.host.call('secrets.protection', undefined)
          secretsProtection = prot.status
        } catch {
          secretsProtection = 'unknown'
        }

        const [wsData, hosts] = await Promise.all([
          resolveWorkspacesAndTerminals(selectedWorkspaceId, storedHosts),
          buildHostSummaries(storedHosts)
        ])

        const snippets: SnippetSummary[] = storedSnippets.map((s) => ({
          ...s,
          isDangerous: hasDangerousCommand(s.command)
        }))

        return {
          ssh,
          secretsProtection,
          focusedWorkspaceId: wsData.focusedWorkspaceId,
          selectedWorkspaceId,
          effectiveWorkspaceId: wsData.effectiveWorkspaceId,
          workspaces: wsData.workspaces,
          terminals: wsData.terminals,
          hosts,
          snippets,
          lastNotice
        }
      }

      const updateStatusBar = async (snapshot: VpsSnapshot): Promise<void> => {
        const total = snapshot.hosts.length
        const ready = snapshot.hosts.filter((h) => h.authReady).length
        const connectedCount = snapshot.hosts.filter((h) => h.activeTerminalIds.length > 0).length
        const tone = !snapshot.ssh.available
          ? 'warning'
          : connectedCount > 0
            ? 'success'
            : total === 0
              ? 'neutral'
              : ready === total
                ? 'accent'
                : 'neutral'
        const text = !snapshot.ssh.available
          ? 'VPS: Thiếu SSH CLI'
          : connectedCount > 0
            ? `VPS: ${connectedCount} đang mở`
            : `VPS: ${total} máy chủ`
        try {
          await orca.host.call('statusBar.update', {
            id: 'vps-status',
            text,
            tone,
            tooltip: `VPS Manager — ${connectedCount} đang mở · ${ready}/${total} VPS sẵn sàng`
          })
        } catch {
          // Status bar may be absent in non-desktop test hosts.
        }
      }

      const syncUi = async (): Promise<VpsSnapshot> => {
        const snapshot = await buildSnapshot()
        orca.panels.post('vps.snapshot', snapshot)
        await updateStatusBar(snapshot)
        return snapshot
      }

      const deleteAllHostSecrets = async (id: string): Promise<void> => {
        await Promise.all([
          orca.secrets.delete(secretKey(id, 'password')),
          orca.secrets.delete(secretKey(id, 'passphrase')),
          orca.secrets.delete(secretKey(id, 'keyText'))
        ])
      }

      const closeHostTerminals = async (hostId: string): Promise<number> => {
        await ensureSessionsHydrated()
        const entries = activeSessionsByHostId.get(hostId) ?? []
        activeSessionsByHostId.delete(hostId)
        if (entries.length > 0) {
          await persistActiveSessions()
        }
        let closedCount = 0
        for (const entry of entries) {
          if (!orca.host.has('terminal.close')) continue
          try {
            const res = await orca.host.call('terminal.close', { terminalId: entry.terminalId })
            if (res.closed) closedCount += 1
          } catch {
            // Terminal may already be closed manually by user.
          }
        }
        return closedCount
      }

      orca.panels.handle('vps.getSnapshot', async () => syncUi())

      orca.panels.handle('vps.saveHost', async (input: SaveVpsInput) => {
        const validation = validateVpsInput(input)
        if (!validation.valid) {
          const firstMsg = Object.values(validation.errors)[0] ?? 'Thông tin VPS không hợp lệ.'
          throw hostError('invalid_params', firstMsg)
        }

        const stored = await readStoredHosts(orca)
        const existing = input.id ? stored.find((h) => h.id === input.id) ?? null : null
        const id = existing?.id ?? createId('vps')
        const timestamp = now()
        const norm = validation.normalized

        if (norm.authMethod === 'key_file' && norm.keyPath && !checkExists(norm.keyPath)) {
          throw hostError(
            'invalid_params',
            `Không tìm thấy tệp SSH Key tại: ${norm.keyPath}. Vui lòng chọn lại tệp.`
          )
        }

        const [existingPw, existingKt] = await Promise.all([
          existing ? orca.secrets.get(secretKey(id, 'password')) : Promise.resolve(null),
          existing ? orca.secrets.get(secretKey(id, 'keyText')) : Promise.resolve(null)
        ])

        const nextPassword = input.password?.length ? input.password : undefined
        const nextKeyText = input.keyText?.trim() ? input.keyText : undefined
        const nextPassphrase = input.passphrase?.length ? input.passphrase : undefined

        if (norm.authMethod === 'password' && !nextPassword && !existingPw) {
          throw hostError('invalid_params', 'Vui lòng nhập mật khẩu cho phương thức Password.')
        }
        if (norm.authMethod === 'key_text' && !nextKeyText && !existingKt) {
          throw hostError('invalid_params', 'Vui lòng dán nội dung SSH Private Key.')
        }

        const nextItem: StoredVpsHost = {
          id,
          name: norm.name,
          group: norm.group,
          tags: norm.tags,
          host: norm.host,
          port: norm.port,
          username: norm.username,
          authMethod: norm.authMethod,
          keyPath: norm.authMethod === 'key_file' ? norm.keyPath : null,
          notes: norm.notes,
          pinned: norm.pinned,
          createdAt: existing?.createdAt ?? timestamp,
          updatedAt: timestamp
        }

        const updated = existing
          ? stored.map((h) => (h.id === id ? nextItem : h))
          : [...stored, nextItem]

        // Persist metadata before mutating keyring secrets; roll back metadata if keyring fails.
        await orca.storage.set(STORAGE_HOSTS_KEY, updated as unknown as JsonValue)

        try {
          if (norm.authMethod === 'password' && nextPassword) {
            await orca.secrets.set(secretKey(id, 'password'), nextPassword)
          }
          if (norm.authMethod === 'key_text' && nextKeyText) {
            await orca.secrets.set(secretKey(id, 'keyText'), nextKeyText)
          }
          if (
            (norm.authMethod === 'key_file' || norm.authMethod === 'key_text') &&
            nextPassphrase
          ) {
            await orca.secrets.set(secretKey(id, 'passphrase'), nextPassphrase)
          }
        } catch {
          await orca.storage.set(STORAGE_HOSTS_KEY, stored as unknown as JsonValue)
          throw hostError(
            'action_failed',
            'Kho bí mật hệ thống (OS Keyring) không khả dụng. Hãy chuyển sang dùng "SSH Key (chọn tệp)" hoặc kiểm tra keyring.'
          )
        }

        // Cascade delete obsolete secrets only after storage & new secret writes succeed.
        if (norm.authMethod === 'none') {
          await deleteAllHostSecrets(id)
        } else if (norm.authMethod === 'password') {
          await Promise.all([
            orca.secrets.delete(secretKey(id, 'passphrase')),
            orca.secrets.delete(secretKey(id, 'keyText'))
          ])
        } else if (norm.authMethod === 'key_file') {
          await Promise.all([
            orca.secrets.delete(secretKey(id, 'password')),
            orca.secrets.delete(secretKey(id, 'keyText'))
          ])
        } else if (norm.authMethod === 'key_text') {
          await orca.secrets.delete(secretKey(id, 'password'))
        }

        lastNotice = `Đã lưu cấu hình VPS "${nextItem.name}".`
        return syncUi()
      })

      orca.panels.handle('vps.duplicateHost', async ({ id }) => {
        const stored = await readStoredHosts(orca)
        const source = stored.find((h) => h.id === id)
        if (!source) {
          throw hostError('invalid_params', 'Không tìm thấy VPS cần nhân bản.')
        }
        const timestamp = now()
        const clone: StoredVpsHost = {
          ...source,
          id: createId('vps'),
          name: `${source.name} (Bản sao)`,
          authMethod: 'none',
          keyPath: null,
          pinned: false,
          tags: [...source.tags],
          createdAt: timestamp,
          updatedAt: timestamp
        }
        await orca.storage.set(STORAGE_HOSTS_KEY, [...stored, clone] as unknown as JsonValue)
        lastNotice = `Đã nhân bản VPS "${clone.name}" (chưa gắn bí mật đăng nhập).`
        return syncUi()
      })

      orca.panels.handle('vps.deleteHost', async ({ id }) => {
        await closeHostTerminals(id)
        const stored = await readStoredHosts(orca)
        const target = stored.find((h) => h.id === id)
        const remaining = stored.filter((h) => h.id !== id)
        await orca.storage.set(STORAGE_HOSTS_KEY, remaining as unknown as JsonValue)
        await deleteAllHostSecrets(id)
        lastNotice = target ? `Đã xóa VPS "${target.name}".` : 'Đã xóa VPS.'
        return syncUi()
      })

      orca.panels.handle('vps.togglePin', async ({ id }) => {
        const stored = await readStoredHosts(orca)
        const updated = stored.map((h) =>
          h.id === id ? { ...h, pinned: !h.pinned, updatedAt: now() } : h
        )
        await orca.storage.set(STORAGE_HOSTS_KEY, updated as unknown as JsonValue)
        return syncUi()
      })

      async function resolveHostCredentials(host: StoredVpsHost): Promise<{
        effectiveKeyPath: string | null
        secretForAskpass: string | null
        tempKeyTextToWrite: string | null
      }> {
        if (host.authMethod === 'none') {
          throw hostError(
            'invalid_params',
            `VPS "${host.name}" chưa có thông tin đăng nhập. Hãy bấm Sửa để chọn SSH Key hoặc Password.`
          )
        }

        let effectiveKeyPath: string | null = host.keyPath
        let secretForAskpass: string | null = null
        let tempKeyTextToWrite: string | null = null

        if (host.authMethod === 'key_file') {
          if (!host.keyPath || !checkExists(host.keyPath)) {
            throw hostError(
              'invalid_params',
              `Không tìm thấy tệp SSH Key tại: ${host.keyPath ?? '(chưa chọn)'}. Hãy bấm Sửa để chọn lại tệp.`
            )
          }
          secretForAskpass = await orca.secrets.get(secretKey(host.id, 'passphrase'))
        } else if (host.authMethod === 'key_text') {
          const keyText = await orca.secrets.get(secretKey(host.id, 'keyText'))
          if (!keyText || !keyText.trim()) {
            throw hostError(
              'invalid_params',
              `VPS "${host.name}" chưa có nội dung SSH Key. Hãy bấm Sửa để dán lại khóa.`
            )
          }
          tempKeyTextToWrite = keyText
          secretForAskpass = await orca.secrets.get(secretKey(host.id, 'passphrase'))
        } else if (host.authMethod === 'password') {
          const password = await orca.secrets.get(secretKey(host.id, 'password'))
          if (!password) {
            throw hostError(
              'invalid_params',
              `VPS "${host.name}" chưa có mật khẩu. Hãy bấm Sửa để nhập mật khẩu.`
            )
          }
          secretForAskpass = password
        }

        return { effectiveKeyPath, secretForAskpass, tempKeyTextToWrite }
      }

      async function connectSingleHost(
        host: StoredVpsHost,
        sshPath: string,
        effectiveWorkspaceId: string,
        focusTerminal: boolean,
        preResolvedCreds?: {
          effectiveKeyPath: string | null
          secretForAskpass: string | null
          tempKeyTextToWrite: string | null
        }
      ): Promise<string> {
        const { effectiveKeyPath: baseKeyPath, secretForAskpass, tempKeyTextToWrite } =
          preResolvedCreds ?? (await resolveHostCredentials(host))
        let effectiveKeyPath = baseKeyPath

        const localHandles: DisposableHandle[] = []
        let askpassScriptPath: string | null = null

        try {
          if (tempKeyTextToWrite) {
            const tempKey = trackHandle(tempKeyFactory(tempKeyTextToWrite, platform, 20_000))
            localHandles.push(tempKey)
            effectiveKeyPath = tempKey.path
          }
          if (secretForAskpass && secretForAskpass.length > 0) {
            const srv = trackHandle(await askpassFactory(secretForAskpass, 30_000))
            localHandles.push(srv)
            const script = trackHandle(
              askpassScriptFactory(srv.port, srv.token, platform, 35_000)
            )
            localHandles.push(script)
            askpassScriptPath = script.path
          }

          const command = buildSshLaunchCommand({
            sshBinaryPath: sshPath,
            host: host.host,
            port: host.port,
            username: host.username,
            authMethod: host.authMethod,
            keyPath: effectiveKeyPath,
            askpassScriptPath,
            platform
          })

          const created = await orca.host.call('terminal.create', {
            workspaceId: effectiveWorkspaceId,
            title: `SSH: ${host.name}`,
            command
          })

          const existingSessions = activeSessionsByHostId.get(host.id) ?? []
          activeSessionsByHostId.set(host.id, [
            ...existingSessions,
            { terminalId: created.terminalId, workspaceId: effectiveWorkspaceId }
          ])
          await persistActiveSessions()

          if (focusTerminal && orca.host.has('terminal.focus')) {
            try {
              await orca.host.call('terminal.focus', { terminalId: created.terminalId })
            } catch {
              // Focus is best-effort; terminal tab is already created.
            }
          }

          return created.terminalId
        } catch (err) {
          for (const h of localHandles) {
            activeHandles.delete(h)
            try {
              void h.dispose()
            } catch {
              // Ignore disposal failures.
            }
          }
          throw err
        }
      }

      async function resolveConnectEnv(stored: StoredVpsHost[]): Promise<{ sshPath: string; workspaceId: string }> {
        const ssh = detectSsh()
        if (!ssh.available || !ssh.path) {
          throw hostError(
            'unavailable',
            `Chưa tìm thấy SSH CLI trên máy. Hãy cài đặt: ${ssh.installHints.primary.command}`
          )
        }
        const selectedWorkspaceId = await readSelectedWorkspaceId(orca)
        const wsData = await resolveWorkspacesAndTerminals(selectedWorkspaceId, stored)
        if (!wsData.effectiveWorkspaceId) {
          throw hostError(
            'unavailable',
            'Chưa có Workspace nào đang mở trong Orca. Hãy mở một thư mục hoặc dự án trên Orca rồi thử lại.'
          )
        }
        return { sshPath: ssh.path, workspaceId: wsData.effectiveWorkspaceId }
      }

      orca.panels.handle('vps.connect', async ({ id }) => {
        const ssh = detectSsh()
        if (!ssh.available || !ssh.path) {
          throw hostError(
            'unavailable',
            `Chưa tìm thấy SSH CLI trên máy. Hãy cài đặt: ${ssh.installHints.primary.command}`
          )
        }
        const stored = await readStoredHosts(orca)
        const host = stored.find((h) => h.id === id)
        if (!host) {
          throw hostError('invalid_params', 'Không tìm thấy VPS được chọn.')
        }
        const creds = await resolveHostCredentials(host)
        const { sshPath, workspaceId } = await resolveConnectEnv(stored)
        const terminalId = await connectSingleHost(host, sshPath, workspaceId, true, creds)
        lastNotice = `Đã mở kết nối SSH tới "${host.name}" (${host.username}@${host.host}:${host.port}).`
        const snapshot = await syncUi()
        return { snapshot, terminalId }
      })

      orca.panels.handle('vps.connectBatch', async ({ ids }) => {
        const uniqueIds = Array.from(new Set(ids)).filter((id) => typeof id === 'string' && id.length > 0)
        if (uniqueIds.length === 0) {
          throw hostError('invalid_params', 'Hãy chọn ít nhất một VPS để kết nối.')
        }
        const stored = await readStoredHosts(orca)
        const { sshPath, workspaceId } = await resolveConnectEnv(stored)
        const hostMap = new Map(stored.map((h) => [h.id, h]))

        const connectedIds: string[] = []
        const failed: { id: string; name: string; error: string }[] = []

        for (let i = 0; i < uniqueIds.length; i += 1) {
          const id = uniqueIds[i]
          const host = hostMap.get(id)
          if (!host) {
            failed.push({ id, name: id, error: 'Không tìm thấy VPS.' })
            continue
          }
          try {
            await connectSingleHost(host, sshPath, workspaceId, i === 0)
            connectedIds.push(id)
          } catch (err) {
            failed.push({
              id,
              name: host.name,
              error: err instanceof Error ? err.message : String(err)
            })
          }
        }

        lastNotice =
          failed.length === 0
            ? `Đã mở kết nối SSH tới ${connectedIds.length} VPS đã chọn.`
            : `Đã mở ${connectedIds.length}/${uniqueIds.length} VPS; ${failed.length} VPS lỗi (${failed[0].name}: ${failed[0].error}).`
        const snapshot = await syncUi()
        return { snapshot, connectedIds, failed }
      })

      orca.panels.handle('vps.disconnect', async ({ id }) => {
        const stored = await readStoredHosts(orca)
        const host = stored.find((h) => h.id === id)
        if (!host) {
          throw hostError('invalid_params', 'Không tìm thấy VPS được chọn.')
        }
        const closedCount = await closeHostTerminals(id)
        lastNotice =
          closedCount > 0
            ? `Đã ngắt kết nối VPS "${host.name}" (đã đóng ${closedCount} phiên Terminal).`
            : `VPS "${host.name}" hiện không có phiên SSH nào đang mở.`
        const snapshot = await syncUi()
        return { snapshot, closedCount }
      })

      orca.panels.handle('vps.disconnectBatch', async ({ ids }) => {
        const uniqueIds = Array.from(new Set(ids)).filter((id) => typeof id === 'string' && id.length > 0)
        if (uniqueIds.length === 0) {
          throw hostError('invalid_params', 'Hãy chọn ít nhất một VPS để ngắt kết nối.')
        }
        const stored = await readStoredHosts(orca)
        const hostSet = new Set(stored.map((h) => h.id))
        let totalClosed = 0
        const disconnectedIds: string[] = []

        for (const id of uniqueIds) {
          if (!hostSet.has(id)) continue
          const closed = await closeHostTerminals(id)
          if (closed > 0) {
            totalClosed += closed
            disconnectedIds.push(id)
          }
        }

        lastNotice =
          totalClosed > 0
            ? `Đã ngắt kết nối ${disconnectedIds.length} VPS (đã đóng ${totalClosed} phiên Terminal).`
            : 'Các VPS đã chọn hiện không có phiên SSH nào đang mở.'
        const snapshot = await syncUi()
        return { snapshot, disconnectedIds, closedCount: totalClosed }
      })

      orca.panels.handle('vps.focusHostTerminal', async ({ id }) => {
        await ensureSessionsHydrated()
        const entries = activeSessionsByHostId.get(id) ?? []
        const latest = entries[entries.length - 1]
        if (!latest || !orca.host.has('terminal.focus')) {
          return { focused: false }
        }
        try {
          const res = await orca.host.call('terminal.focus', { terminalId: latest.terminalId })
          return { focused: res.focused }
        } catch {
          return { focused: false }
        }
      })

      orca.panels.handle('vps.pickFile', async ({ kind }) => {
        try {
          const picked = await pickFile(kind)
          return { path: picked }
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err)
          throw hostError('action_failed', msg)
        }
      })

      orca.panels.handle('vps.saveSnippet', async (input: SaveSnippetInput) => {
        const validation = validateSnippetInput(input)
        if (!validation.valid) {
          const firstMsg = Object.values(validation.errors)[0] ?? 'Dữ liệu Snippet không hợp lệ.'
          throw hostError('invalid_params', firstMsg)
        }
        const stored = await readStoredSnippets(orca)
        const existing = input.id ? stored.find((s) => s.id === input.id) ?? null : null
        const id = existing?.id ?? createId('snp')
        const timestamp = now()
        const norm = validation.normalized

        const nextItem: StoredSnippet = {
          id,
          name: norm.name,
          command: norm.command,
          group: norm.group,
          tags: norm.tags,
          description: norm.description,
          createdAt: existing?.createdAt ?? timestamp,
          updatedAt: timestamp
        }

        const updated = existing
          ? stored.map((s) => (s.id === id ? nextItem : s))
          : [...stored, nextItem]

        await orca.storage.set(STORAGE_SNIPPETS_KEY, updated as unknown as JsonValue)
        lastNotice = `Đã lưu Snippet "${nextItem.name}".`
        return syncUi()
      })

      orca.panels.handle('vps.deleteSnippet', async ({ id }) => {
        const stored = await readStoredSnippets(orca)
        const target = stored.find((s) => s.id === id)
        const remaining = stored.filter((s) => s.id !== id)
        await orca.storage.set(STORAGE_SNIPPETS_KEY, remaining as unknown as JsonValue)
        lastNotice = target ? `Đã xóa Snippet "${target.name}".` : 'Đã xóa Snippet.'
        return syncUi()
      })

      orca.panels.handle('vps.copySnippet', async ({ id }) => {
        const stored = await readStoredSnippets(orca)
        const snippet = stored.find((s) => s.id === id)
        if (!snippet) {
          throw hostError('invalid_params', 'Không tìm thấy Snippet cần sao chép.')
        }
        try {
          writeClipboard(snippet.command)
          return { copied: true as const }
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err)
          throw hostError('action_failed', `Không sao chép được vào clipboard: ${msg}`)
        }
      })

      orca.panels.handle('vps.sendSnippet', async ({ id, terminalId, terminalIds, enter }) => {
        const stored = await readStoredSnippets(orca)
        const snippet = stored.find((s) => s.id === id)
        if (!snippet) {
          throw hostError('invalid_params', 'Không tìm thấy Snippet cần gửi.')
        }
        const rawIds =
          Array.isArray(terminalIds) && terminalIds.length > 0
            ? terminalIds
            : terminalId
              ? [terminalId]
              : []
        const targets = Array.from(new Set(rawIds.map((item) => item.trim()).filter(Boolean)))
        if (targets.length === 0) {
          throw hostError(
            'invalid_params',
            'Chưa chọn phiên Terminal nào đang mở. Hãy kết nối một VPS và chọn Terminal đích.'
          )
        }

        let sentCount = 0
        let firstSentId: string | null = null
        const failedTerminalIds: string[] = []
        for (const targetId of targets) {
          try {
            const res = await orca.host.call('terminal.sendText', {
              terminalId: targetId,
              text: snippet.command,
              enter
            })
            if (res.accepted) {
              sentCount += 1
              if (!firstSentId) firstSentId = targetId
            } else {
              failedTerminalIds.push(targetId)
            }
          } catch {
            failedTerminalIds.push(targetId)
          }
        }

        if (sentCount === 0) {
          throw hostError(
            'unavailable',
            'Không gửi được lệnh tới Terminal đã chọn (phiên có thể đã đóng). Hãy bấm Làm mới.'
          )
        }

        if (targets.length === 1 && firstSentId && orca.host.has('terminal.focus')) {
          try {
            await orca.host.call('terminal.focus', { terminalId: firstSentId })
          } catch {
            // Best-effort focus when sending to a single terminal.
          }
        }

        return {
          sent: sentCount > 0,
          sentCount,
          totalCount: targets.length,
          failedTerminalIds
        }
      })

      orca.panels.handle('vps.refreshTerminals', async () => syncUi())

      orca.panels.handle('vps.selectWorkspace', async ({ workspaceId }) => {
        if (workspaceId && workspaceId.trim().length > 0) {
          await orca.storage.set(STORAGE_WORKSPACE_ID_KEY, workspaceId.trim())
        } else {
          await orca.storage.delete(STORAGE_WORKSPACE_ID_KEY)
        }
        return syncUi()
      })

      orca.panels.handle('vps.pickAndPreviewImportFile', async () => {
        const picked = await pickFile('json')
        if (!picked) {
          return { cancelled: true, path: null, rawJson: null, preview: null }
        }
        let rawJson = ''
        try {
          rawJson = readFileText(picked)
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err)
          throw hostError('action_failed', `Không đọc được tệp JSON: ${msg}`)
        }
        const [hosts, snippets] = await Promise.all([
          readStoredHosts(orca),
          readStoredSnippets(orca)
        ])
        const preview: ImportPreviewResult = parseAndPreviewImport(rawJson, hosts, snippets)
        return { cancelled: false, path: picked, rawJson, preview }
      })

      orca.panels.handle('vps.previewImport', async ({ rawJson }) => {
        const [hosts, snippets] = await Promise.all([
          readStoredHosts(orca),
          readStoredSnippets(orca)
        ])
        return parseAndPreviewImport(rawJson, hosts, snippets)
      })

      orca.panels.handle(
        'vps.applyImport',
        async ({
          rawJson,
          mode,
          selectedHostIndexes,
          selectedSnippetIndexes
        }): Promise<ApplyImportResult> => {
          const [hosts, snippets] = await Promise.all([
            readStoredHosts(orca),
            readStoredSnippets(orca)
          ])
          const preview = parseAndPreviewImport(rawJson, hosts, snippets)
          if (!preview.valid) {
            throw hostError('invalid_params', preview.error ?? 'Tệp nhập không hợp lệ.')
          }
          const merged = applyImportMerge(preview, hosts, snippets, mode, {
            now,
            selectedHostIndexes,
            selectedSnippetIndexes
          })
          await Promise.all([
            orca.storage.set(STORAGE_HOSTS_KEY, merged.hosts as unknown as JsonValue),
            orca.storage.set(STORAGE_SNIPPETS_KEY, merged.snippets as unknown as JsonValue)
          ])
          lastNotice = `Đã nhập ${merged.addedHosts} VPS mới, cập nhật ${merged.updatedHosts} VPS và ${merged.addedSnippets + merged.updatedSnippets} Snippets.`
          const snapshot = await syncUi()
          return {
            snapshot,
            addedHosts: merged.addedHosts,
            updatedHosts: merged.updatedHosts,
            skippedHosts: merged.skippedHosts,
            addedSnippets: merged.addedSnippets,
            updatedSnippets: merged.updatedSnippets,
            skippedSnippets: merged.skippedSnippets
          }
        }
      )

      async function execRemoteOnHost(
        host: StoredVpsHost,
        remoteCommand: string,
        timeoutMs: number
      ): Promise<SshExecResult> {
        const ssh = detectSsh()
        if (!ssh.available || !ssh.path) {
          throw hostError(
            'unavailable',
            `Chưa tìm thấy SSH CLI trên máy. Hãy cài đặt: ${ssh.installHints.primary.command}`
          )
        }

        const redactSecrets: string[] = []
        if (host.keyPath) {
          redactSecrets.push(host.keyPath)
        }

        const { effectiveKeyPath: baseKeyPath, secretForAskpass, tempKeyTextToWrite } =
          await resolveHostCredentials(host).catch((err: unknown) => {
            const rawMsg = err instanceof Error ? err.message : String(err)
            const code =
              typeof err === 'object' && err !== null && 'code' in err
                ? String((err as { code?: unknown }).code)
                : 'invalid_params'
            throw hostError(code, sanitizeSensitiveOutput(rawMsg, redactSecrets))
          })
        let effectiveKeyPath = baseKeyPath
        let askpassScriptPath: string | null = null
        const localHandles: DisposableHandle[] = []

        try {
          if (effectiveKeyPath) {
            redactSecrets.push(effectiveKeyPath)
          }
          if (tempKeyTextToWrite) {
            redactSecrets.push(tempKeyTextToWrite, tempKeyTextToWrite.trim())
            const tempKey = trackHandle(tempKeyFactory(tempKeyTextToWrite, platform, timeoutMs + 5_000))
            localHandles.push(tempKey)
            effectiveKeyPath = tempKey.path
            redactSecrets.push(tempKey.path, tempKey.dirPath)
          }
          if (secretForAskpass && secretForAskpass.length > 0) {
            redactSecrets.push(secretForAskpass)
            const srv = trackHandle(await askpassFactory(secretForAskpass, timeoutMs + 5_000))
            localHandles.push(srv)
            redactSecrets.push(srv.token, srv.url)
            const script = trackHandle(
              askpassScriptFactory(srv.port, srv.token, platform, timeoutMs + 10_000)
            )
            localHandles.push(script)
            askpassScriptPath = script.path
            redactSecrets.push(script.path, script.dirPath)
          }

          return await execSsh({
            sshBinaryPath: ssh.path,
            host: host.host,
            port: host.port,
            username: host.username,
            authMethod: host.authMethod,
            keyPath: effectiveKeyPath,
            askpassScriptPath,
            remoteCommand,
            timeoutMs,
            redactSecrets
          })
        } finally {
          await Promise.all(
            localHandles.map(async (handle) => {
              activeHandles.delete(handle)
              try {
                await handle.dispose()
              } catch {
                // Ignore disposal errors for ephemeral SSH helpers.
              }
            })
          )
        }
      }

      orca.commands.register('refresh-status', async () => {
        const snapshot = await syncUi()
        return `VPS Manager: ${snapshot.hosts.length} VPS, ${snapshot.terminals.length} Terminal.`
      })

      const mcpCfg = deps.mcpServer
      if (mcpCfg !== false && mcpCfg?.enabled !== false) {
        try {
          const mcpHandle = trackHandle(
            await startVpsMcpServer({
              host: mcpCfg?.host ?? DEFAULT_MCP_HOST,
              port: mcpCfg?.port ?? DEFAULT_MCP_PORT,
              path: mcpCfg?.path ?? DEFAULT_MCP_PATH,
              context: {
                listHosts: async () => buildHostSummaries(await readStoredHosts(orca)),
                getStoredHosts: async () => readStoredHosts(orca),
                execRemoteOnHost
              }
            })
          )
          orca.log(`VPS Manager MCP server listening at ${mcpHandle.url}`)
          deps.onMcpServerReady?.(mcpHandle)
        } catch (err) {
          const reason = err instanceof Error ? err.message : String(err)
          orca.log(`VPS Manager MCP server could not start: ${reason}`)
        }
      }

      void syncUi()
    },
    { cleanup }
  )
}

const defaultWorker = createWorker()
export default defaultWorker

export async function deactivate(): Promise<void> {
  await defaultWorker.cleanup()
}

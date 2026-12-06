import {
  atom,
  Badge,
  Box,
  Button,
  Callout,
  Card,
  Checkbox,
  Code,
  Collapsible,
  EmptyState,
  Field,
  files,
  Heading,
  IconButton,
  Input,
  KeyValue,
  plugin,
  read,
  Row,
  Select,
  Separator,
  set,
  Spinner,
  Stack,
  Switch,
  Tab,
  Tabs,
  Text,
  Textarea,
  type Atom,
  type PanelContext
} from 'orca'
import {
  validateVpsInput,
  type AuthMethod,
  type ImportMergeMode,
  type ImportPreviewResult,
  type SaveSnippetInput,
  type SaveVpsInput,
  type SnippetSummary,
  type TerminalOption,
  type VpsHostSummary,
  type VpsSnapshot
} from './protocol'
import { filterSnippets, hasDangerousCommand, validateSnippetInput } from './snippets'
import { buildCleanExportBundle } from './transfer'

const ALL_FILTER = '__all__'
const UNGROUPED_FILTER = '__ungrouped__'

const snapshotAtom = atom<VpsSnapshot | null>(null)
const activeTabAtom = atom('activeTab', 'vps')
const busyAtom = atom(false)
const bannerNoticeAtom = atom<{ tone: 'success' | 'accent' | 'warning' | 'danger'; text: string } | null>(null)

// Search & filters for VPS tab
const vpsQueryAtom = atom('vpsQuery', '')
const vpsGroupFilterAtom = atom('vpsGroupFilter', ALL_FILTER)
const vpsTagFilterAtom = atom('vpsTagFilter', ALL_FILTER)
const selectedVpsIdsAtom = atom<string[]>('selectedVpsIds', [])
const confirmDeleteHostIdAtom = atom<string | null>(null)

// Inline VPS form atoms
const vpsFormOpenAtom = atom(false)
const editingHostIdAtom = atom<string | null>(null)
const hostNameAtom = atom('')
const hostGroupAtom = atom('')
const hostTagsAtom = atom('')
const hostAddressAtom = atom('')
const hostPortAtom = atom('22')
const hostUsernameAtom = atom('')
const hostNotesAtom = atom('')
const hostPinnedAtom = atom(false)
const hostAuthMethodAtom = atom<AuthMethod>('key_file')
const hostKeyPathAtom = atom('')
const hostKeyTextAtom = atom('')
const hostPasswordAtom = atom('')
const hostPassphraseAtom = atom('')
const showSecretsAtom = atom(false)
const hostFieldErrorsAtom = atom<Record<string, string>>({})
const hostFormErrorAtom = atom<string | null>(null)

// Snippets tab atoms
const selectedTerminalIdsAtom = atom<string[]>('selectedTerminalIds', [])
const terminalSelectionClearedAtom = atom(false)
const terminalTargetQueryAtom = atom('')
const snippetQueryAtom = atom('snippetQuery', '')
const snippetGroupFilterAtom = atom('snippetGroupFilter', ALL_FILTER)
const snippetTagFilterAtom = atom('snippetTagFilter', ALL_FILTER)
const confirmDeleteSnippetIdAtom = atom<string | null>(null)
const confirmDangerSnippetIdAtom = atom<string | null>(null)

// Inline Snippet form atoms
const snippetFormOpenAtom = atom(false)
const editingSnippetIdAtom = atom<string | null>(null)
const snippetNameAtom = atom('')
const snippetGroupAtom = atom('')
const snippetTagsAtom = atom('')
const snippetDescAtom = atom('')
const snippetCommandAtom = atom('')
const snippetFieldErrorsAtom = atom<Record<string, string>>({})
const snippetFormErrorAtom = atom<string | null>(null)

// Export / Import tab atoms
const exportGroupAtom = atom(ALL_FILTER)
const exportDeselectedHostIdsAtom = atom<string[]>([])
const exportDeselectedSnippetIdsAtom = atom<string[]>([])
const importRawJsonAtom = atom('')
const importPreviewAtom = atom<ImportPreviewResult | null>(null)
const importMergeModeAtom = atom<ImportMergeMode>('skip')
const importGroupFilterAtom = atom(ALL_FILTER)
const importDeselectedHostIndexesAtom = atom<number[]>([])
const importDeselectedSnippetIndexesAtom = atom<number[]>([])

function getErrorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err)
}

function setBanner(
  tone: 'success' | 'accent' | 'warning' | 'danger',
  text: string
): void {
  set(bannerNoticeAtom, { tone, text })
}

function syncSelectedTerminals(snap: VpsSnapshot): void {
  const liveIds = new Set(snap.terminals.map((t) => t.id))
  const valid = read(selectedTerminalIdsAtom).filter((id) => liveIds.has(id))
  if (valid.length > 0) {
    set(selectedTerminalIdsAtom, valid)
    set(terminalSelectionClearedAtom, false)
    return
  }
  if (snap.terminals.length > 0 && !read(terminalSelectionClearedAtom)) {
    set(selectedTerminalIdsAtom, [snap.terminals[0].id])
    return
  }
  if (snap.terminals.length === 0) {
    set(terminalSelectionClearedAtom, false)
  }
  set(selectedTerminalIdsAtom, [])
}

function sanitizeTerminalTitle(title: string): string {
  const cleaned = title.replace(/\s+-EncodedCommand\s+[A-Za-z0-9+/=]+/gi, '').trim()
  return cleaned || 'Terminal'
}

function formatTerminalPrimaryLabel(term: TerminalOption): string {
  return term.hostName || sanitizeTerminalTitle(term.title)
}

function formatTerminalDescription(term: TerminalOption): string {
  if (term.hostName) {
    return term.hostAddress || 'Phiên SSH đang mở'
  }
  return 'Terminal workspace (chưa gắn VPS)'
}

function filterTerminals(terminals: readonly TerminalOption[], query: string): TerminalOption[] {
  const q = query.trim().toLowerCase()
  if (!q) return [...terminals]
  return terminals.filter((term) => {
    const haystacks = [term.hostName ?? '', term.hostAddress ?? '', term.title]
    return haystacks.some((item) => item.toLowerCase().includes(q))
  })
}

function toggleTerminalSelection(terminalId: string, checked: boolean): void {
  const current = read(selectedTerminalIdsAtom)
  const next = checked
    ? Array.from(new Set([...current, terminalId]))
    : current.filter((id) => id !== terminalId)
  set(selectedTerminalIdsAtom, next)
  set(terminalSelectionClearedAtom, next.length === 0)
}

function selectTargetTerminals(targets: readonly TerminalOption[]): void {
  const current = read(selectedTerminalIdsAtom)
  const next = Array.from(new Set([...current, ...targets.map((t) => t.id)]))
  set(selectedTerminalIdsAtom, next)
  set(terminalSelectionClearedAtom, false)
}

function clearTargetTerminals(): void {
  set(selectedTerminalIdsAtom, [])
  set(terminalSelectionClearedAtom, true)
}

function applySnapshot(next: VpsSnapshot): void {
  set(snapshotAtom, next)
  syncSelectedTerminals(next)
  const validHostIds = new Set(next.hosts.map((h) => h.id))
  const currentSelected = read(selectedVpsIdsAtom).filter((id) => validHostIds.has(id))
  set(selectedVpsIdsAtom, currentSelected)
}

function toggleVpsSelection(hostId: string, checked: boolean): void {
  const current = read(selectedVpsIdsAtom)
  const next = checked
    ? Array.from(new Set([...current, hostId]))
    : current.filter((id) => id !== hostId)
  set(selectedVpsIdsAtom, next)
}

function toggleVpsGroupSelection(groupHostIds: readonly string[]): void {
  const current = new Set(read(selectedVpsIdsAtom))
  const allSelected = groupHostIds.length > 0 && groupHostIds.every((id) => current.has(id))
  if (allSelected) {
    for (const id of groupHostIds) current.delete(id)
  } else {
    for (const id of groupHostIds) current.add(id)
  }
  set(selectedVpsIdsAtom, Array.from(current))
}

function openCreateVpsForm(): void {
  set(editingHostIdAtom, null)
  set(hostNameAtom, '')
  set(hostGroupAtom, '')
  set(hostTagsAtom, '')
  set(hostAddressAtom, '')
  set(hostPortAtom, '22')
  set(hostUsernameAtom, '')
  set(hostNotesAtom, '')
  set(hostPinnedAtom, false)
  set(hostAuthMethodAtom, 'key_file')
  set(hostKeyPathAtom, '')
  set(hostKeyTextAtom, '')
  set(hostPasswordAtom, '')
  set(hostPassphraseAtom, '')
  set(showSecretsAtom, false)
  set(hostFieldErrorsAtom, {})
  set(hostFormErrorAtom, null)
  set(snippetFormOpenAtom, false)
  set(vpsFormOpenAtom, true)
}

function openEditVpsForm(item: VpsHostSummary): void {
  set(editingHostIdAtom, item.id)
  set(hostNameAtom, item.name)
  set(hostGroupAtom, item.group)
  set(hostTagsAtom, item.tags.join(', '))
  set(hostAddressAtom, item.host)
  set(hostPortAtom, String(item.port))
  set(hostUsernameAtom, item.username)
  set(hostNotesAtom, item.notes)
  set(hostPinnedAtom, item.pinned)
  set(hostAuthMethodAtom, item.authMethod)
  set(hostKeyPathAtom, item.keyPath ?? '')
  set(hostKeyTextAtom, '')
  set(hostPasswordAtom, '')
  set(hostPassphraseAtom, '')
  set(showSecretsAtom, false)
  set(hostFieldErrorsAtom, {})
  set(hostFormErrorAtom, null)
  set(snippetFormOpenAtom, false)
  set(vpsFormOpenAtom, true)
}

function closeVpsForm(): void {
  set(vpsFormOpenAtom, false)
  set(editingHostIdAtom, null)
  set(hostKeyTextAtom, '')
  set(hostPasswordAtom, '')
  set(hostPassphraseAtom, '')
  set(hostFieldErrorsAtom, {})
  set(hostFormErrorAtom, null)
}

function openCreateSnippetForm(): void {
  set(editingSnippetIdAtom, null)
  set(snippetNameAtom, '')
  set(snippetGroupAtom, '')
  set(snippetTagsAtom, '')
  set(snippetDescAtom, '')
  set(snippetCommandAtom, '')
  set(snippetFieldErrorsAtom, {})
  set(snippetFormErrorAtom, null)
  set(vpsFormOpenAtom, false)
  set(snippetFormOpenAtom, true)
}

function openEditSnippetForm(item: SnippetSummary): void {
  set(editingSnippetIdAtom, item.id)
  set(snippetNameAtom, item.name)
  set(snippetGroupAtom, item.group)
  set(snippetTagsAtom, item.tags.join(', '))
  set(snippetDescAtom, item.description)
  set(snippetCommandAtom, item.command)
  set(snippetFieldErrorsAtom, {})
  set(snippetFormErrorAtom, null)
  set(vpsFormOpenAtom, false)
  set(snippetFormOpenAtom, true)
}

function closeSnippetForm(): void {
  set(snippetFormOpenAtom, false)
  set(editingSnippetIdAtom, null)
  set(snippetFieldErrorsAtom, {})
  set(snippetFormErrorAtom, null)
}

async function pickKeyFile(): Promise<void> {
  if (read(busyAtom)) return
  set(busyAtom, true)
  set(hostFormErrorAtom, null)
  try {
    const res = await plugin.request('vps.pickFile', { kind: 'key' })
    if (res.path) {
      set(hostKeyPathAtom, res.path)
      const prevErrs = { ...read(hostFieldErrorsAtom) }
      delete prevErrs.keyPath
      set(hostFieldErrorsAtom, prevErrs)
    }
  } catch (err) {
    set(hostFormErrorAtom, getErrorMessage(err))
  } finally {
    set(busyAtom, false)
  }
}

async function saveHost(): Promise<void> {
  if (read(busyAtom)) return
  const editingId = read(editingHostIdAtom)
  const payload: SaveVpsInput = {
    ...(editingId ? { id: editingId } : {}),
    name: read(hostNameAtom),
    group: read(hostGroupAtom),
    tags: read(hostTagsAtom),
    host: read(hostAddressAtom),
    port: read(hostPortAtom),
    username: read(hostUsernameAtom),
    notes: read(hostNotesAtom),
    pinned: read(hostPinnedAtom),
    authMethod: read(hostAuthMethodAtom),
    keyPath: read(hostKeyPathAtom),
    ...(read(hostKeyTextAtom).trim() ? { keyText: read(hostKeyTextAtom) } : {}),
    ...(read(hostPasswordAtom) ? { password: read(hostPasswordAtom) } : {}),
    ...(read(hostPassphraseAtom) ? { passphrase: read(hostPassphraseAtom) } : {})
  }

  const check = validateVpsInput(payload)
  if (!check.valid) {
    set(hostFieldErrorsAtom, check.errors)
    set(hostFormErrorAtom, Object.values(check.errors)[0] ?? 'Dữ liệu VPS chưa hợp lệ.')
    return
  }

  set(busyAtom, true)
  set(hostFieldErrorsAtom, {})
  set(hostFormErrorAtom, null)
  try {
    const next = await plugin.request('vps.saveHost', payload)
    applySnapshot(next)
    closeVpsForm()
    setBanner('success', next.lastNotice ?? 'Đã lưu cấu hình VPS.')
  } catch (err) {
    set(hostFormErrorAtom, getErrorMessage(err))
  } finally {
    set(busyAtom, false)
  }
}

async function connectHost(item: VpsHostSummary): Promise<void> {
  if (read(busyAtom)) return
  set(busyAtom, true)
  try {
    const res = await plugin.request('vps.connect', { id: item.id })
    applySnapshot(res.snapshot)
    setBanner(
      res.warning ? 'accent' : 'success',
      res.warning
        ? `Đã mở tab Terminal SSH: ${item.name}. ${res.warning}`
        : `Đã mở tab Terminal SSH: ${item.name}.`
    )
  } catch (err) {
    setBanner('danger', getErrorMessage(err))
  } finally {
    set(busyAtom, false)
  }
}

async function disconnectHost(item: VpsHostSummary): Promise<void> {
  if (read(busyAtom)) return
  set(busyAtom, true)
  try {
    const res = await plugin.request('vps.disconnect', { id: item.id })
    applySnapshot(res.snapshot)
    setBanner(
      res.closedCount > 0 ? 'accent' : 'warning',
      res.snapshot.lastNotice ?? `Đã ngắt kết nối VPS "${item.name}".`
    )
  } catch (err) {
    setBanner('danger', getErrorMessage(err))
  } finally {
    set(busyAtom, false)
  }
}

async function connectBatch(ids: readonly string[]): Promise<void> {
  if (read(busyAtom) || ids.length === 0) return
  set(busyAtom, true)
  try {
    const res = await plugin.request('vps.connectBatch', { ids: [...ids] })
    applySnapshot(res.snapshot)
    setBanner(
      res.failed.length > 0 ? 'warning' : 'success',
      res.snapshot.lastNotice ?? `Đã mở kết nối SSH tới ${res.connectedIds.length} VPS.`
    )
  } catch (err) {
    setBanner('danger', getErrorMessage(err))
  } finally {
    set(busyAtom, false)
  }
}

async function disconnectBatch(ids: readonly string[]): Promise<void> {
  if (read(busyAtom) || ids.length === 0) return
  set(busyAtom, true)
  try {
    const res = await plugin.request('vps.disconnectBatch', { ids: [...ids] })
    applySnapshot(res.snapshot)
    setBanner(
      res.closedCount > 0 ? 'accent' : 'warning',
      res.snapshot.lastNotice ?? `Đã ngắt kết nối ${res.disconnectedIds.length} VPS.`
    )
  } catch (err) {
    setBanner('danger', getErrorMessage(err))
  } finally {
    set(busyAtom, false)
  }
}

async function focusHostTerminal(item: VpsHostSummary): Promise<void> {
  if (read(busyAtom)) return
  set(busyAtom, true)
  try {
    const res = await plugin.request('vps.focusHostTerminal', { id: item.id })
    if (!res.focused) {
      const next = await plugin.request('vps.refreshTerminals')
      applySnapshot(next)
      setBanner('warning', `Phiên Terminal của "${item.name}" đã đóng.`)
    }
  } catch (err) {
    setBanner('danger', getErrorMessage(err))
  } finally {
    set(busyAtom, false)
  }
}

async function togglePinHost(id: string): Promise<void> {
  if (read(busyAtom)) return
  set(busyAtom, true)
  try {
    const next = await plugin.request('vps.togglePin', { id })
    applySnapshot(next)
  } catch (err) {
    setBanner('danger', getErrorMessage(err))
  } finally {
    set(busyAtom, false)
  }
}

async function duplicateHost(id: string): Promise<void> {
  if (read(busyAtom)) return
  set(busyAtom, true)
  try {
    const next = await plugin.request('vps.duplicateHost', { id })
    applySnapshot(next)
    setBanner('accent', next.lastNotice ?? 'Đã nhân bản VPS.')
  } catch (err) {
    setBanner('danger', getErrorMessage(err))
  } finally {
    set(busyAtom, false)
  }
}

async function confirmDeleteHost(id: string): Promise<void> {
  if (read(busyAtom)) return
  set(busyAtom, true)
  try {
    const next = await plugin.request('vps.deleteHost', { id })
    applySnapshot(next)
    set(confirmDeleteHostIdAtom, null)
    if (read(editingHostIdAtom) === id) closeVpsForm()
    setBanner('accent', next.lastNotice ?? 'Đã xóa VPS.')
  } catch (err) {
    setBanner('danger', getErrorMessage(err))
  } finally {
    set(busyAtom, false)
  }
}

async function saveSnippet(): Promise<void> {
  if (read(busyAtom)) return
  const editingId = read(editingSnippetIdAtom)
  const payload: SaveSnippetInput = {
    ...(editingId ? { id: editingId } : {}),
    name: read(snippetNameAtom),
    group: read(snippetGroupAtom),
    tags: read(snippetTagsAtom),
    description: read(snippetDescAtom),
    command: read(snippetCommandAtom)
  }
  const check = validateSnippetInput(payload)
  if (!check.valid) {
    set(snippetFieldErrorsAtom, check.errors)
    set(snippetFormErrorAtom, Object.values(check.errors)[0] ?? 'Dữ liệu Snippet chưa hợp lệ.')
    return
  }

  set(busyAtom, true)
  set(snippetFieldErrorsAtom, {})
  set(snippetFormErrorAtom, null)
  try {
    const next = await plugin.request('vps.saveSnippet', payload)
    applySnapshot(next)
    closeSnippetForm()
    setBanner('success', next.lastNotice ?? 'Đã lưu Snippet.')
  } catch (err) {
    set(snippetFormErrorAtom, getErrorMessage(err))
  } finally {
    set(busyAtom, false)
  }
}

async function confirmDeleteSnippet(id: string): Promise<void> {
  if (read(busyAtom)) return
  set(busyAtom, true)
  try {
    const next = await plugin.request('vps.deleteSnippet', { id })
    applySnapshot(next)
    set(confirmDeleteSnippetIdAtom, null)
    if (read(editingSnippetIdAtom) === id) closeSnippetForm()
    setBanner('accent', next.lastNotice ?? 'Đã xóa Snippet.')
  } catch (err) {
    setBanner('danger', getErrorMessage(err))
  } finally {
    set(busyAtom, false)
  }
}

async function copySnippet(snippet: SnippetSummary): Promise<void> {
  if (read(busyAtom)) return
  set(busyAtom, true)
  try {
    await plugin.request('vps.copySnippet', { id: snippet.id })
    setBanner('success', `Đã sao chép lệnh "${snippet.name}" vào clipboard.`)
  } catch (err) {
    setBanner('danger', getErrorMessage(err))
  } finally {
    set(busyAtom, false)
  }
}

async function sendSnippet(snippet: SnippetSummary, enter: boolean): Promise<void> {
  if (read(busyAtom)) return
  const terminalIds = read(selectedTerminalIdsAtom)
  if (terminalIds.length === 0) {
    setBanner('warning', 'Hãy chọn ít nhất 1 Terminal đích để gửi lệnh.')
    return
  }
  set(busyAtom, true)
  try {
    const res = await plugin.request('vps.sendSnippet', { id: snippet.id, terminalIds, enter })
    set(confirmDangerSnippetIdAtom, null)
    const actionLabel = enter ? 'chạy' : 'dán'
    if (res.failedTerminalIds.length > 0) {
      setBanner(
        'warning',
        `Đã ${actionLabel} lệnh "${snippet.name}" trên ${res.sentCount}/${res.totalCount} Terminal (${res.failedTerminalIds.length} phiên không phản hồi, hãy bấm Làm mới).`
      )
      return
    }
    if (res.totalCount > 1) {
      setBanner(
        'success',
        enter
          ? `Đã chạy lệnh "${snippet.name}" trên ${res.sentCount}/${res.totalCount} Terminal đã chọn.`
          : `Đã dán lệnh "${snippet.name}" vào ${res.sentCount}/${res.totalCount} Terminal (chưa nhấn Enter).`
      )
      return
    }
    setBanner(
      'success',
      enter
        ? `Đã chạy lệnh "${snippet.name}" trên Terminal đang chọn.`
        : `Đã dán lệnh "${snippet.name}" vào Terminal (chưa nhấn Enter).`
    )
  } catch (err) {
    setBanner('danger', getErrorMessage(err))
  } finally {
    set(busyAtom, false)
  }
}

async function refreshSnapshot(): Promise<void> {
  if (read(busyAtom)) return
  set(busyAtom, true)
  try {
    const next = await plugin.request('vps.refreshTerminals')
    applySnapshot(next)
  } catch (err) {
    setBanner('danger', getErrorMessage(err))
  } finally {
    set(busyAtom, false)
  }
}

function applyImportPreviewState(preview: ImportPreviewResult | null): void {
  set(importPreviewAtom, preview)
  set(importGroupFilterAtom, ALL_FILTER)
  set(importDeselectedHostIndexesAtom, [])
  set(importDeselectedSnippetIndexesAtom, [])
}

async function exportBundle(
  selectedHosts: VpsSnapshot['hosts'],
  selectedSnippets: VpsSnapshot['snippets']
): Promise<void> {
  if (selectedHosts.length === 0 && selectedSnippets.length === 0) {
    setBanner('warning', 'Hãy chọn ít nhất 1 VPS hoặc Snippet để xuất.')
    return
  }
  const bundle = buildCleanExportBundle(selectedHosts, selectedSnippets)
  const jsonText = JSON.stringify(bundle, null, 2)
  // Call files.saveAs synchronously from user gesture with clean non-secret snapshot data.
  try {
    const res = await files.saveAs({
      suggestedName: 'vps-manager-export.json',
      mimeType: 'application/json',
      data: jsonText
    })
    if (res.status === 'saved') {
      setBanner(
        'success',
        `Đã xuất ${bundle.hosts.length} VPS và ${bundle.snippets.length} Snippets (không kèm mật khẩu/key).`
      )
    }
  } catch (err) {
    setBanner('danger', getErrorMessage(err))
  }
}

async function pickImportFile(): Promise<void> {
  if (read(busyAtom)) return
  set(busyAtom, true)
  try {
    const res = await plugin.request('vps.pickAndPreviewImportFile')
    if (res.cancelled) return
    if (res.rawJson !== null) {
      set(importRawJsonAtom, res.rawJson)
    }
    if (res.preview) {
      applyImportPreviewState(res.preview)
      if (!res.preview.valid) {
        setBanner('danger', res.preview.error ?? 'Tệp cấu hình không hợp lệ.')
      }
    }
  } catch (err) {
    setBanner('danger', getErrorMessage(err))
  } finally {
    set(busyAtom, false)
  }
}

function truncateCommandPreview(command: string): string {
  const singleLine = command.replace(/\s+/g, ' ').trim()
  return singleLine.length > 68 ? `${singleLine.slice(0, 65)}...` : singleLine
}

function matchesTransferGroup(group: string, filter: string): boolean {
  if (filter === ALL_FILTER) return true
  if (filter === UNGROUPED_FILTER) return group.trim() === ''
  return group.trim() === filter
}

type TransferSection<H, S> = {
  groupKey: string
  groupLabel: string
  hosts: H[]
  snippets: S[]
}

function buildTransferSections<H extends { group: string }, S extends { group: string }>(
  hosts: readonly H[],
  snippets: readonly S[],
  groupFilter: string
): TransferSection<H, S>[] {
  const byGroup = new Map<string, { hosts: H[]; snippets: S[] }>()
  const ensure = (rawGroup: string): { hosts: H[]; snippets: S[] } => {
    const key = rawGroup.trim() || UNGROUPED_FILTER
    const existing = byGroup.get(key)
    if (existing) return existing
    const bucket = { hosts: [], snippets: [] }
    byGroup.set(key, bucket)
    return bucket
  }
  for (const h of hosts) {
    if (matchesTransferGroup(h.group, groupFilter)) ensure(h.group).hosts.push(h)
  }
  for (const s of snippets) {
    if (matchesTransferGroup(s.group, groupFilter)) ensure(s.group).snippets.push(s)
  }
  return [...byGroup.entries()]
    .sort(([a], [b]) => {
      if (a === UNGROUPED_FILTER) return 1
      if (b === UNGROUPED_FILTER) return -1
      return a.localeCompare(b, 'vi')
    })
    .map(([groupKey, bucket]) => ({
      groupKey,
      groupLabel: groupKey === UNGROUPED_FILTER ? 'Chưa phân nhóm' : `Nhóm: ${groupKey}`,
      hosts: bucket.hosts,
      snippets: bucket.snippets
    }))
}

function toggleDeselectedItem<T>(deselectedAtom: Atom<T[]>, value: T, checked: boolean): void {
  const current = read(deselectedAtom)
  set(
    deselectedAtom,
    checked ? current.filter((x) => x !== value) : Array.from(new Set([...current, value]))
  )
}

function setDeselectedGroupItems<T>(
  deselectedAtom: Atom<T[]>,
  values: readonly T[],
  checked: boolean
): void {
  const current = new Set(read(deselectedAtom))
  for (const v of values) {
    if (checked) current.delete(v)
    else current.add(v)
  }
  set(deselectedAtom, [...current])
}

function collectGroups(items: readonly { group: string }[]): string[] {
  const setGroups = new Set<string>()
  for (const item of items) {
    if (item.group) setGroups.add(item.group)
  }
  return [...setGroups].sort((a, b) => a.localeCompare(b, 'vi'))
}

function collectTags(items: readonly { tags: string[] }[]): string[] {
  const map = new Map<string, string>()
  for (const item of items) {
    for (const tag of item.tags) {
      const key = tag.toLowerCase()
      if (!map.has(key)) map.set(key, tag)
    }
  }
  return [...map.values()].sort((a, b) => a.localeCompare(b, 'vi'))
}

function filterVpsHosts(
  hosts: readonly VpsHostSummary[],
  query: string,
  groupFilter: string,
  tagFilter: string
): VpsHostSummary[] {
  const q = query.trim().toLowerCase()
  const t = tagFilter === ALL_FILTER ? '' : tagFilter.toLowerCase()
  return hosts.filter((h) => {
    if (groupFilter === UNGROUPED_FILTER && h.group !== '') return false
    if (groupFilter !== ALL_FILTER && groupFilter !== UNGROUPED_FILTER && h.group !== groupFilter) {
      return false
    }
    if (t && !h.tags.some((tag) => tag.toLowerCase() === t)) return false
    if (!q) return true
    return (
      h.name.toLowerCase().includes(q) ||
      h.host.toLowerCase().includes(q) ||
      h.username.toLowerCase().includes(q) ||
      h.group.toLowerCase().includes(q) ||
      h.tags.some((tag) => tag.toLowerCase().includes(q))
    )
  })
}

function hostAuthBadge(item: VpsHostSummary): {
  label: string
  tone: 'success' | 'warning' | 'danger'
} {
  if (!item.authReady) {
    return {
      label: item.authStatusLabel,
      tone: item.authMethod === 'key_file' ? 'danger' : 'warning'
    }
  }
  return {
    label: item.authMethod === 'password' ? 'Password' : 'SSH Key',
    tone: 'success'
  }
}

export function setup(ctx: PanelContext): void {
  ctx.subscriptions.push(plugin.on('vps.snapshot', (next) => applySnapshot(next)))
  void plugin.request('vps.getSnapshot').then((next) => applySnapshot(next))
}

function renderVpsForm(isBusy: boolean): ReturnType<typeof Card> {
  const editingId = read(editingHostIdAtom)
  const authMethod = read(hostAuthMethodAtom)
  const showSecrets = read(showSecretsAtom)
  const fieldErrors = read(hostFieldErrorsAtom)
  const formError = read(hostFormErrorAtom)

  return (
    <Card
      title={editingId ? 'Chỉnh sửa VPS' : 'Thêm VPS mới'}
      description="Mật khẩu, Passphrase và khóa riêng tư được bảo vệ trong kho bí mật của Orca."
    >
      <Stack gap="md">
        {formError ? (
          <Callout tone="danger" title="Chưa thể lưu" icon="error">
            <Text size="xs">{formError}</Text>
          </Callout>
        ) : null}

        <Box padding="sm" border radius="md" background="muted">
          <Stack gap="sm">
            <Text size="xs" weight="semibold">
              1. Thông tin máy chủ
            </Text>
            <Field label="Tên hiển thị" required error={fieldErrors.name}>
              <Input
                label="Tên hiển thị"
                labelHidden
                placeholder="VD: Prod Web 01"
                invalid={Boolean(fieldErrors.name)}
                value={read(hostNameAtom)}
                onChange={(v) => set(hostNameAtom, v)}
              />
            </Field>
            <Row gap="xs">
              <Box grow>
                <Field label="Địa chỉ IP / Hostname" required error={fieldErrors.host}>
                  <Input
                    label="Địa chỉ IP / Hostname"
                    labelHidden
                    placeholder="VD: 103.120.10.5 hoặc prod.example.com"
                    invalid={Boolean(fieldErrors.host)}
                    value={read(hostAddressAtom)}
                    onChange={(v) => set(hostAddressAtom, v)}
                  />
                </Field>
              </Box>
              <Box width={96}>
                <Field label="Cổng (Port)" required error={fieldErrors.port}>
                  <Input
                    label="Cổng (Port)"
                    labelHidden
                    placeholder="22"
                    invalid={Boolean(fieldErrors.port)}
                    value={read(hostPortAtom)}
                    onChange={(v) => set(hostPortAtom, v)}
                  />
                </Field>
              </Box>
            </Row>
            <Field label="Tên đăng nhập (Username)" required error={fieldErrors.username}>
              <Input
                label="Tên đăng nhập (Username)"
                labelHidden
                placeholder="VD: root hoặc ubuntu"
                invalid={Boolean(fieldErrors.username)}
                value={read(hostUsernameAtom)}
                onChange={(v) => set(hostUsernameAtom, v)}
              />
            </Field>
            <Row gap="xs">
              <Box grow>
                <Field label="Nhóm (Group)">
                  <Input
                    label="Nhóm (Group)"
                    labelHidden
                    placeholder="VD: Production"
                    value={read(hostGroupAtom)}
                    onChange={(v) => set(hostGroupAtom, v)}
                  />
                </Field>
              </Box>
              <Box grow>
                <Field label="Thẻ (Tags)" description="Ngăn cách bằng dấu phẩy.">
                  <Input
                    label="Thẻ (Tags)"
                    labelHidden
                    placeholder="VD: web, nginx, hcm"
                    value={read(hostTagsAtom)}
                    onChange={(v) => set(hostTagsAtom, v)}
                  />
                </Field>
              </Box>
            </Row>
            <Field label="Ghi chú" error={fieldErrors.notes}>
              <Textarea
                label="Ghi chú"
                labelHidden
                rows={2}
                placeholder="Mô tả nhanh vai trò máy chủ..."
                invalid={Boolean(fieldErrors.notes)}
                value={read(hostNotesAtom)}
                onChange={(v) => set(hostNotesAtom, v)}
              />
            </Field>
            <Switch
              label="Ghim lên đầu danh sách"
              checked={read(hostPinnedAtom)}
              onChange={(checked) => set(hostPinnedAtom, checked)}
            />
          </Stack>
        </Box>

        <Box padding="sm" border radius="md" background="muted">
          <Stack gap="sm">
            <Text size="xs" weight="semibold">
              2. Phương thức xác thực
            </Text>
            <Field label="Kiểu xác thực">
              <Select
                label="Kiểu xác thực"
                labelHidden
                value={authMethod}
                options={[
                  { value: 'key_file', label: 'SSH Key (chọn tệp)' },
                  { value: 'key_text', label: 'SSH Key (dán nội dung)' },
                  { value: 'password', label: 'Password' },
                  { value: 'none', label: 'Chưa thiết lập' }
                ]}
                onChange={(v) => set(hostAuthMethodAtom, v as AuthMethod)}
              />
            </Field>

            {authMethod === 'key_file' ? (
              <Stack gap="sm">
                <Field label="Đường dẫn tệp SSH Key" required error={fieldErrors.keyPath}>
                  <Row gap="xs" align="center">
                    <Box grow>
                      <Input
                        label="Đường dẫn tệp SSH Key"
                        labelHidden
                        placeholder="C:\\Users\\...\\.ssh\\id_ed25519"
                        invalid={Boolean(fieldErrors.keyPath)}
                        value={read(hostKeyPathAtom)}
                        onChange={(v) => set(hostKeyPathAtom, v)}
                      />
                    </Box>
                    <Button
                      size="sm"
                      variant="outline"
                      icon="folder"
                      disabled={isBusy}
                      onPress={pickKeyFile}
                    >
                      Chọn tệp khóa...
                    </Button>
                  </Row>
                </Field>
                <Field
                  label="Passphrase (tùy chọn)"
                  description={editingId ? 'Để trống nếu giữ nguyên Passphrase đã lưu.' : undefined}
                >
                  <Input
                    label="Passphrase"
                    labelHidden
                    type={showSecrets ? 'text' : 'password'}
                    placeholder="Nhập Passphrase nếu khóa có mật khẩu"
                    value={read(hostPassphraseAtom)}
                    onChange={(v) => set(hostPassphraseAtom, v)}
                  />
                </Field>
              </Stack>
            ) : null}

            {authMethod === 'key_text' ? (
              <Stack gap="sm">
                <Field
                  label="Nội dung SSH Private Key"
                  required={!editingId}
                  description={
                    editingId
                      ? 'Để trống nếu giữ nguyên nội dung khóa đã lưu.'
                      : 'Dán toàn bộ nội dung -----BEGIN ... PRIVATE KEY-----.'
                  }
                >
                  <Textarea
                    label="Nội dung SSH Private Key"
                    labelHidden
                    rows={4}
                    placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
                    value={read(hostKeyTextAtom)}
                    onChange={(v) => set(hostKeyTextAtom, v)}
                  />
                </Field>
                <Field label="Passphrase (tùy chọn)">
                  <Input
                    label="Passphrase"
                    labelHidden
                    type={showSecrets ? 'text' : 'password'}
                    placeholder="Nhập Passphrase nếu khóa có mật khẩu"
                    value={read(hostPassphraseAtom)}
                    onChange={(v) => set(hostPassphraseAtom, v)}
                  />
                </Field>
              </Stack>
            ) : null}

            {authMethod === 'password' ? (
              <Field
                label="Mật khẩu (Password)"
                required={!editingId}
                description={editingId ? 'Để trống nếu giữ nguyên mật khẩu đã lưu.' : undefined}
              >
                <Input
                  label="Mật khẩu (Password)"
                  labelHidden
                  type={showSecrets ? 'text' : 'password'}
                  placeholder={editingId ? '•••••••• (giữ nguyên nếu để trống)' : 'Nhập mật khẩu SSH'}
                  value={read(hostPasswordAtom)}
                  onChange={(v) => set(hostPasswordAtom, v)}
                />
              </Field>
            ) : null}

            {authMethod !== 'none' ? (
              <Switch
                label="Hiện mật khẩu & Passphrase khi nhập"
                checked={showSecrets}
                onChange={(checked) => set(showSecretsAtom, checked)}
              />
            ) : null}
          </Stack>
        </Box>

        <Row gap="xs">
          <Button size="sm" tone="accent" icon="check" disabled={isBusy} onPress={saveHost}>
            Lưu VPS
          </Button>
          <Button size="sm" variant="ghost" onPress={closeVpsForm}>
            Hủy
          </Button>
        </Row>
      </Stack>
    </Card>
  )
}

function renderSnippetForm(isBusy: boolean): ReturnType<typeof Card> {
  const editingId = read(editingSnippetIdAtom)
  const fieldErrors = read(snippetFieldErrorsAtom)
  const formError = read(snippetFormErrorAtom)
  const commandText = read(snippetCommandAtom)
  const dangerous = hasDangerousCommand(commandText)

  return (
    <Card
      title={editingId ? 'Chỉnh sửa Snippet' : 'Thêm Snippet mới'}
      description="Lưu các câu lệnh thường dùng để sao chép hoặc gửi nhanh vào Terminal."
    >
      <Stack gap="md">
        {formError ? (
          <Callout tone="danger" title="Chưa thể lưu" icon="error">
            <Text size="xs">{formError}</Text>
          </Callout>
        ) : null}

        <Field label="Tên gợi nhớ" required error={fieldErrors.name}>
          <Input
            label="Tên gợi nhớ"
            labelHidden
            placeholder="VD: Xem log Nginx"
            invalid={Boolean(fieldErrors.name)}
            value={read(snippetNameAtom)}
            onChange={(v) => set(snippetNameAtom, v)}
          />
        </Field>
        <Row gap="xs">
          <Box grow>
            <Field label="Nhóm">
              <Input
                label="Nhóm"
                labelHidden
                placeholder="VD: Docker, Nginx"
                value={read(snippetGroupAtom)}
                onChange={(v) => set(snippetGroupAtom, v)}
              />
            </Field>
          </Box>
          <Box grow>
            <Field label="Thẻ (Tags)">
              <Input
                label="Thẻ (Tags)"
                labelHidden
                placeholder="VD: logs, restart"
                value={read(snippetTagsAtom)}
                onChange={(v) => set(snippetTagsAtom, v)}
              />
            </Field>
          </Box>
        </Row>
        <Field label="Mô tả ngắn" error={fieldErrors.description}>
          <Input
            label="Mô tả ngắn"
            labelHidden
            placeholder="Mục đích câu lệnh..."
            invalid={Boolean(fieldErrors.description)}
            value={read(snippetDescAtom)}
            onChange={(v) => set(snippetDescAtom, v)}
          />
        </Field>
        <Field label="Nội dung lệnh" required error={fieldErrors.command}>
          <Textarea
            label="Nội dung lệnh"
            labelHidden
            rows={4}
            placeholder="sudo tail -n 100 /var/log/nginx/error.log"
            invalid={Boolean(fieldErrors.command)}
            value={commandText}
            onChange={(v) => set(snippetCommandAtom, v)}
          />
        </Field>
        {dangerous ? (
          <Callout tone="warning" title="Lệnh rủi ro cao" icon="warning">
            <Text size="xs">
              Lệnh này chứa từ khóa có thể xóa hoặc khởi động lại hệ thống. Khi bấm Chạy ngay, hệ thống sẽ yêu cầu xác nhận thêm một lần nữa.
            </Text>
          </Callout>
        ) : null}

        <Row gap="xs">
          <Button size="sm" tone="accent" icon="check" disabled={isBusy} onPress={saveSnippet}>
            Lưu Snippet
          </Button>
          <Button size="sm" variant="ghost" onPress={closeSnippetForm}>
            Hủy
          </Button>
        </Row>
      </Stack>
    </Card>
  )
}

export default function Panel() {
  const snap = read(snapshotAtom)
  if (!snap) {
    return (
      <Row gap="sm" align="center">
        <Spinner label="Đang tải VPS Manager" labelHidden />
        <Text muted size="sm">
          Đang tải dữ liệu VPS Manager...
        </Text>
      </Row>
    )
  }

  const isBusy = read(busyAtom)
  const banner = read(bannerNoticeAtom)
  const vpsFormOpen = read(vpsFormOpenAtom)
  const snippetFormOpen = read(snippetFormOpenAtom)

  const vpsGroups = collectGroups(snap.hosts)
  const vpsTags = collectTags(snap.hosts)
  const vpsQuery = read(vpsQueryAtom)
  const vpsGroupFilter = read(vpsGroupFilterAtom)
  const vpsTagFilter = read(vpsTagFilterAtom)
  const filteredHosts = filterVpsHosts(snap.hosts, vpsQuery, vpsGroupFilter, vpsTagFilter)
  const hasVpsFilter =
    Boolean(vpsQuery.trim()) || vpsGroupFilter !== ALL_FILTER || vpsTagFilter !== ALL_FILTER

  const snippetGroups = collectGroups(snap.snippets)
  const snippetTags = collectTags(snap.snippets)
  const snippetQuery = read(snippetQueryAtom)
  const snippetGroupFilter = read(snippetGroupFilterAtom)
  const snippetTagFilter = read(snippetTagFilterAtom)
  const selectedTerminalIds = read(selectedTerminalIdsAtom)
  const terminalTargetQuery = read(terminalTargetQueryAtom)
  const filteredTerminals = filterTerminals(snap.terminals, terminalTargetQuery)
  const filteredSnippets = filterSnippets(
    snap.snippets,
    snippetQuery,
    snippetGroupFilter === ALL_FILTER ? '' : snippetGroupFilter,
    snippetTagFilter === ALL_FILTER ? '' : snippetTagFilter
  )
  const hasSnippetFilter =
    Boolean(snippetQuery.trim()) ||
    snippetGroupFilter !== ALL_FILTER ||
    snippetTagFilter !== ALL_FILTER

  const allGroups = collectGroups([...snap.hosts, ...snap.snippets])
  const exportGroupFilter = read(exportGroupAtom)
  const exportDeselectedHostSet = new Set(read(exportDeselectedHostIdsAtom))
  const exportDeselectedSnippetSet = new Set(read(exportDeselectedSnippetIdsAtom))
  const exportSections = buildTransferSections(snap.hosts, snap.snippets, exportGroupFilter)
  const exportFilteredHosts = exportSections.flatMap((s) => s.hosts)
  const exportFilteredSnippets = exportSections.flatMap((s) => s.snippets)
  const selectedExportHosts = exportFilteredHosts.filter((h) => !exportDeselectedHostSet.has(h.id))
  const selectedExportSnippets = exportFilteredSnippets.filter(
    (s) => !exportDeselectedSnippetSet.has(s.id)
  )

  const preview = read(importPreviewAtom)
  const rawImportJson = read(importRawJsonAtom)
  const importGroupFilter = read(importGroupFilterAtom)
  const importDeselectedHostSet = new Set(read(importDeselectedHostIndexesAtom))
  const importDeselectedSnippetSet = new Set(read(importDeselectedSnippetIndexesAtom))
  const previewHostEntries = (preview?.hosts ?? []).map((item) => ({
    ...item,
    group: item.host.group
  }))
  const previewSnippetEntries = (preview?.snippets ?? []).map((item) => ({
    ...item,
    group: item.snippet.group
  }))
  const importGroups = collectGroups([...previewHostEntries, ...previewSnippetEntries])
  const importHasUngrouped = [...previewHostEntries, ...previewSnippetEntries].some(
    (x) => x.group.trim() === ''
  )
  const importSections = buildTransferSections(
    previewHostEntries,
    previewSnippetEntries,
    importGroupFilter
  )
  const importFilteredHosts = importSections.flatMap((s) => s.hosts)
  const importFilteredSnippets = importSections.flatMap((s) => s.snippets)
  const selectedImportHosts = previewHostEntries.filter(
    (item) => !importDeselectedHostSet.has(item.index)
  )
  const selectedImportSnippets = previewSnippetEntries.filter(
    (item) => !importDeselectedSnippetSet.has(item.index)
  )

  const handlePreviewJson = async (): Promise<void> => {
    if (!rawImportJson.trim()) {
      setBanner('warning', 'Hãy dán nội dung JSON hoặc chọn tệp cấu hình để xem trước.')
      return
    }
    set(busyAtom, true)
    try {
      const res = await plugin.request('vps.previewImport', { rawJson: rawImportJson })
      applyImportPreviewState(res)
    } catch (err) {
      setBanner('danger', getErrorMessage(err))
    } finally {
      set(busyAtom, false)
    }
  }

  const handleApplyImport = async (): Promise<void> => {
    if (!rawImportJson.trim()) {
      setBanner('warning', 'Thiếu nội dung JSON cần nhập.')
      return
    }
    if (selectedImportHosts.length === 0 && selectedImportSnippets.length === 0) {
      setBanner('warning', 'Hãy chọn ít nhất 1 VPS hoặc Snippet cần nhập.')
      return
    }
    set(busyAtom, true)
    try {
      const res = await plugin.request('vps.applyImport', {
        rawJson: rawImportJson,
        mode: read(importMergeModeAtom),
        selectedHostIndexes: selectedImportHosts.map((h) => h.index),
        selectedSnippetIndexes: selectedImportSnippets.map((s) => s.index)
      })
      applySnapshot(res.snapshot)
      set(importRawJsonAtom, '')
      applyImportPreviewState(null)
      setBanner(
        'success',
        `Đã nhập: ${res.addedHosts} VPS mới, ${res.updatedHosts} VPS cập nhật, ${res.addedSnippets + res.updatedSnippets} Snippets.`
      )
      set(activeTabAtom, 'vps')
    } catch (err) {
      setBanner('danger', getErrorMessage(err))
    } finally {
      set(busyAtom, false)
    }
  }

  return (
    <Stack gap="md">
      <Box padding="sm" border radius="md" background="card">
        <Stack gap="xs">
          <Row justify="between" align="center" wrap>
            <Row gap="xs" align="center">
              <Heading level={2}>VPS Manager</Heading>
              <Badge tone={snap.ssh.available ? 'success' : 'warning'}>
                {snap.ssh.available ? 'SSH CLI sẵn sàng' : 'Thiếu SSH CLI'}
              </Badge>
            </Row>
            <Row gap="xs" align="center">
              <Badge tone="neutral">{snap.hosts.length} VPS</Badge>
              <IconButton
                icon="refresh"
                label="Làm mới trạng thái"
                size="xs"
                variant="ghost"
                disabled={isBusy}
                onPress={refreshSnapshot}
              />
            </Row>
          </Row>
        </Stack>
      </Box>

      {!snap.ssh.available ? (
        <Callout tone="warning" title="Chưa tìm thấy SSH CLI" icon="warning">
          <Stack gap="xs">
            <Text size="xs">
              Cài đặt OpenSSH Client trên {snap.ssh.installHints.primary.os} để mở kết nối SSH:
            </Text>
            <Code block>{snap.ssh.installHints.primary.command}</Code>
            <Collapsible title="Lệnh cho hệ điều hành khác" defaultOpen={false}>
              <Stack gap="xs">
                {snap.ssh.installHints.others.map((hint) => (
                  <Stack key={hint.os} gap="none">
                    <Text size="xs" weight="medium">
                      {hint.os}
                    </Text>
                    <Code block>{hint.command}</Code>
                  </Stack>
                ))}
              </Stack>
            </Collapsible>
            <Row gap="xs">
              <Button size="xs" variant="outline" icon="refresh" onPress={refreshSnapshot}>
                Kiểm tra lại
              </Button>
            </Row>
          </Stack>
        </Callout>
      ) : null}

      {snap.workspaces.length === 0 ? (
        <Callout tone="warning" title="Chưa có Workspace nào trong Orca" icon="warning">
          <Text size="xs">
            Hãy mở một thư mục hoặc dự án trong Orca để plugin có thể mở tab Terminal cho phiên SSH.
          </Text>
        </Callout>
      ) : null}

      {snap.secretsProtection === 'unavailable' ? (
        <Callout tone="warning" title="Kho bí mật hệ thống chưa khả dụng" icon="warning">
          <Text size="xs">
            OS Keyring chưa sẵn sàng trên máy này. Bạn vẫn có thể sử dụng phương thức "SSH Key (chọn tệp)".
          </Text>
        </Callout>
      ) : null}

      {banner ? (
        <Callout tone={banner.tone} icon={banner.tone === 'danger' ? 'error' : 'info'}>
          <Row justify="between" align="center" gap="xs">
            <Text size="xs">{banner.text}</Text>
            <Button size="xs" variant="ghost" onPress={() => set(bannerNoticeAtom, null)}>
              Đóng
            </Button>
          </Row>
        </Callout>
      ) : null}

      {vpsFormOpen ? (
        renderVpsForm(isBusy)
      ) : snippetFormOpen ? (
        renderSnippetForm(isBusy)
      ) : (
        <Tabs
          label="Điều hướng VPS Manager"
          value={read(activeTabAtom)}
          onChange={(tab) => set(activeTabAtom, tab)}
        >
          <Tab value="vps" label={`VPS (${snap.hosts.length})`} icon="terminal">
            <Stack gap="sm">
              <Row gap="xs" align="center">
                <Box grow>
                  <Input
                    label="Tìm kiếm VPS"
                    labelHidden
                    type="search"
                    placeholder="Tìm theo tên, IP, username, tag..."
                    value={vpsQuery}
                    onChange={(v) => set(vpsQueryAtom, v)}
                  />
                </Box>
                <Button size="sm" tone="accent" icon="add" onPress={openCreateVpsForm}>
                  Thêm VPS
                </Button>
              </Row>

              {snap.hosts.length > 0 ? (
                <Row gap="xs" wrap align="center">
                  <Box grow>
                    <Select
                      label="Lọc theo Nhóm"
                      labelHidden
                      value={vpsGroupFilter}
                      options={[
                        { value: ALL_FILTER, label: 'Tất cả Nhóm' },
                        { value: UNGROUPED_FILTER, label: 'Chưa phân nhóm' },
                        ...vpsGroups.map((g) => ({ value: g, label: g }))
                      ]}
                      onChange={(v) => set(vpsGroupFilterAtom, v)}
                    />
                  </Box>
                  <Box grow>
                    <Select
                      label="Lọc theo Thẻ"
                      labelHidden
                      value={vpsTagFilter}
                      options={[
                        { value: ALL_FILTER, label: 'Tất cả Thẻ (Tag)' },
                        ...vpsTags.map((t) => ({ value: t, label: t }))
                      ]}
                      onChange={(v) => set(vpsTagFilterAtom, v)}
                    />
                  </Box>
                  {hasVpsFilter ? (
                    <Button
                      size="xs"
                      variant="ghost"
                      onPress={() => {
                        set(vpsQueryAtom, '')
                        set(vpsGroupFilterAtom, ALL_FILTER)
                        set(vpsTagFilterAtom, ALL_FILTER)
                      }}
                    >
                      Xóa bộ lọc
                    </Button>
                  ) : null}
                </Row>
              ) : null}

              {filteredHosts.length === 0 ? (
                snap.hosts.length === 0 ? (
                  <EmptyState
                    icon="terminal"
                    title="Chưa có VPS nào"
                    description="Thêm máy chủ VPS để lưu thông tin kết nối an toàn và mở SSH chỉ với 1 chạm."
                  >
                    <Button size="sm" tone="accent" icon="add" onPress={openCreateVpsForm}>
                      Thêm VPS
                    </Button>
                  </EmptyState>
                ) : (
                  <EmptyState
                    icon="search"
                    title="Không tìm thấy VPS phù hợp"
                    description="Không có máy chủ nào khớp với từ khóa hoặc bộ lọc hiện tại."
                  >
                    <Button
                      size="sm"
                      variant="outline"
                      onPress={() => {
                        set(vpsQueryAtom, '')
                        set(vpsGroupFilterAtom, ALL_FILTER)
                        set(vpsTagFilterAtom, ALL_FILTER)
                      }}
                    >
                      Xóa bộ lọc
                    </Button>
                  </EmptyState>
                )
              ) : null}

              {filteredHosts.length > 0
                ? (() => {
                    const selectedSet = new Set(read(selectedVpsIdsAtom))
                    const selectedFilteredIds = filteredHosts
                      .filter((h) => selectedSet.has(h.id))
                      .map((h) => h.id)
                    const selectedConnectedIds = snap.hosts
                      .filter((h) => selectedSet.has(h.id) && (h.activeTerminalIds?.length ?? 0) > 0)
                      .map((h) => h.id)
                    const selectedCount = selectedSet.size
                    const groupBuckets = new Map<string, { label: string; ids: string[] }>()
                    for (const h of filteredHosts) {
                      const rawGroup = h.group.trim()
                      const key = rawGroup || UNGROUPED_FILTER
                      const label = rawGroup || 'Chưa phân nhóm'
                      const bucket = groupBuckets.get(key)
                      if (bucket) {
                        bucket.ids.push(h.id)
                      } else {
                        groupBuckets.set(key, { label, ids: [h.id] })
                      }
                    }
                    const groupList = Array.from(groupBuckets.entries())

                    return (
                      <Box padding="sm" border radius="md" background="muted">
                        <Stack gap="xs">
                          <Row justify="between" align="center" wrap gap="xs">
                            <Text size="xs" weight="semibold">
                              {`Chọn nhiều VPS (${selectedFilteredIds.length}/${filteredHosts.length})`}
                            </Text>
                            <Row gap="xs" wrap>
                              <Button
                                size="xs"
                                variant="ghost"
                                disabled={isBusy || selectedFilteredIds.length === filteredHosts.length}
                                onPress={() =>
                                  set(
                                    selectedVpsIdsAtom,
                                    Array.from(new Set([...selectedSet, ...filteredHosts.map((h) => h.id)]))
                                  )
                                }
                              >
                                Chọn tất cả
                              </Button>
                              {selectedCount > 0 ? (
                                <Button
                                  size="xs"
                                  variant="ghost"
                                  disabled={isBusy}
                                  onPress={() => set(selectedVpsIdsAtom, [])}
                                >
                                  Bỏ chọn
                                </Button>
                              ) : null}
                            </Row>
                          </Row>

                          {groupList.length > 1 ? (
                            <Row gap="xs" wrap align="center">
                              <Text size="xs" muted>
                                Theo nhóm:
                              </Text>
                              {groupList.map(([gKey, bucket]) => {
                                const allInGroup = bucket.ids.every((id) => selectedSet.has(id))
                                return (
                                  <Button
                                    key={gKey}
                                    size="xs"
                                    variant={allInGroup ? 'solid' : 'outline'}
                                    tone={allInGroup ? 'accent' : 'neutral'}
                                    disabled={isBusy}
                                    onPress={() => toggleVpsGroupSelection(bucket.ids)}
                                  >
                                    {`${bucket.label} (${bucket.ids.length})`}
                                  </Button>
                                )
                              })}
                            </Row>
                          ) : null}

                          {selectedCount > 0 ? (
                            <Row gap="xs" wrap align="center">
                              <Button
                                size="xs"
                                tone="accent"
                                icon="play"
                                disabled={isBusy || !snap.ssh.available}
                                onPress={() => connectBatch(Array.from(selectedSet))}
                              >
                                {`Kết nối đã chọn (${selectedCount})`}
                              </Button>
                              <Button
                                size="xs"
                                tone="danger"
                                variant="outline"
                                icon="stop"
                                disabled={isBusy || selectedConnectedIds.length === 0}
                                onPress={() => disconnectBatch(selectedConnectedIds)}
                              >
                                {`Ngắt đã chọn (${selectedConnectedIds.length})`}
                              </Button>
                            </Row>
                          ) : null}
                        </Stack>
                      </Box>
                    )
                  })()
                : null}

              {filteredHosts.map((item) => {
                const authBadge = hostAuthBadge(item)
                const confirmDelete = read(confirmDeleteHostIdAtom) === item.id
                const activeIds = item.activeTerminalIds ?? []
                const isConnected = activeIds.length > 0
                const isSelected = read(selectedVpsIdsAtom).includes(item.id)
                return (
                  <Card
                    key={item.id}
                    title={item.pinned ? `★ ${item.name}` : item.name}
                    description={`${item.username}@${item.host}:${item.port} · ${item.group || 'Chưa phân nhóm'}`}
                  >
                    <Stack gap="xs">
                      <Row gap="xs" wrap align="center">
                        <Checkbox
                          label={`Chọn ${item.name}`}
                          checked={isSelected}
                          disabled={isBusy}
                          onChange={(checked) => toggleVpsSelection(item.id, checked)}
                        />
                        {isConnected ? (
                          <Badge tone="success">
                            {activeIds.length > 1 ? `Đang mở (${activeIds.length} phiên)` : 'Đang kết nối'}
                          </Badge>
                        ) : null}
                        <Badge tone={authBadge.tone}>{authBadge.label}</Badge>
                        {item.pinned ? <Badge tone="accent">Đã ghim</Badge> : null}
                        {item.tags.map((tag) => (
                          <Badge key={tag} tone="neutral">
                            {tag}
                          </Badge>
                        ))}
                      </Row>

                      {item.notes ? (
                        <Text size="xs" muted>
                          {item.notes}
                        </Text>
                      ) : null}

                      {confirmDelete ? (
                        <Callout tone="danger" title={`Xóa VPS "${item.name}"?`} icon="warning">
                          <Stack gap="xs">
                            <Text size="xs">
                              Thao tác này sẽ xóa cấu hình VPS và toàn bộ mật khẩu/khóa liên quan khỏi kho bí mật.
                            </Text>
                            <Row gap="xs">
                              <Button
                                size="xs"
                                tone="danger"
                                disabled={isBusy}
                                onPress={() => confirmDeleteHost(item.id)}
                              >
                                Xác nhận xóa
                              </Button>
                              <Button
                                size="xs"
                                variant="ghost"
                                onPress={() => set(confirmDeleteHostIdAtom, null)}
                              >
                                Hủy
                              </Button>
                            </Row>
                          </Stack>
                        </Callout>
                      ) : null}

                      <Row gap="xs" wrap align="center">
                        {isConnected ? (
                          <>
                            <Button
                              size="xs"
                              tone="accent"
                              icon="terminal"
                              disabled={isBusy}
                              onPress={() => focusHostTerminal(item)}
                            >
                              Mở tab
                            </Button>
                            <Button
                              size="xs"
                              tone="danger"
                              variant="outline"
                              icon="stop"
                              disabled={isBusy}
                              onPress={() => disconnectHost(item)}
                            >
                              Ngắt kết nối
                            </Button>
                            <Button
                              size="xs"
                              variant="ghost"
                              icon="play"
                              disabled={isBusy || !snap.ssh.available}
                              onPress={() => connectHost(item)}
                            >
                              Mở thêm
                            </Button>
                          </>
                        ) : (
                          <Button
                            size="xs"
                            tone="accent"
                            icon="play"
                            disabled={isBusy || !snap.ssh.available}
                            onPress={() => connectHost(item)}
                          >
                            Kết nối SSH
                          </Button>
                        )}
                        {!item.authReady ? (
                          <Button
                            size="xs"
                            variant="outline"
                            onPress={() => openEditVpsForm(item)}
                          >
                            Cập nhật xác thực
                          </Button>
                        ) : null}
                        <IconButton
                          icon="star"
                          label={item.pinned ? 'Bỏ ghim VPS' : 'Ghim VPS'}
                          size="xs"
                          variant="ghost"
                          tone={item.pinned ? 'accent' : 'neutral'}
                          onPress={() => togglePinHost(item.id)}
                        />
                        <IconButton
                          icon="edit"
                          label="Sửa VPS"
                          size="xs"
                          variant="ghost"
                          onPress={() => openEditVpsForm(item)}
                        />
                        <IconButton
                          icon="copy"
                          label="Nhân bản VPS"
                          size="xs"
                          variant="ghost"
                          onPress={() => duplicateHost(item.id)}
                        />
                        <IconButton
                          icon="delete"
                          label="Xóa VPS"
                          size="xs"
                          variant="ghost"
                          tone="danger"
                          onPress={() => set(confirmDeleteHostIdAtom, item.id)}
                        />
                      </Row>
                    </Stack>
                  </Card>
                )
              })}
            </Stack>
          </Tab>

          <Tab value="snippets" label={`Snippets (${snap.snippets.length})`} icon="code">
            <Stack gap="sm">
              <Box padding="sm" border radius="md" background="muted">
                <Stack gap="xs">
                  <Row justify="between" align="center" wrap gap="xs">
                    <Row gap="xs" align="center">
                      <Text size="xs" weight="semibold">
                        Terminal đích để gửi lệnh
                      </Text>
                      {snap.terminals.length > 0 ? (
                        <Badge tone={selectedTerminalIds.length > 0 ? 'accent' : 'neutral'}>
                          {`Đã chọn ${selectedTerminalIds.length}/${snap.terminals.length}`}
                        </Badge>
                      ) : null}
                    </Row>
                    <Row gap="xs" align="center">
                      {snap.terminals.length > 1 ? (
                        <Button
                          size="xs"
                          variant="ghost"
                          disabled={isBusy || filteredTerminals.length === 0}
                          onPress={() => selectTargetTerminals(filteredTerminals)}
                        >
                          Chọn tất cả
                        </Button>
                      ) : null}
                      {selectedTerminalIds.length > 0 && snap.terminals.length > 1 ? (
                        <Button
                          size="xs"
                          variant="ghost"
                          disabled={isBusy}
                          onPress={clearTargetTerminals}
                        >
                          Bỏ chọn
                        </Button>
                      ) : null}
                      <Button
                        size="xs"
                        variant="ghost"
                        icon="refresh"
                        disabled={isBusy}
                        onPress={refreshSnapshot}
                      >
                        Làm mới
                      </Button>
                    </Row>
                  </Row>
                  {snap.terminals.length === 0 ? (
                    <Text size="xs" muted>
                      Chưa có phiên Terminal nào đang mở. Hãy kết nối một VPS trước khi gửi Snippet.
                    </Text>
                  ) : (
                    <Stack gap="xs">
                      {snap.terminals.length > 1 ? (
                        <Input
                          label="Tìm Terminal đích"
                          labelHidden
                          type="search"
                          placeholder="Tìm tên VPS, IP hoặc tiêu đề tab..."
                          value={terminalTargetQuery}
                          onChange={(v) => set(terminalTargetQueryAtom, v)}
                        />
                      ) : null}
                      {filteredTerminals.length === 0 ? (
                        <Text size="xs" muted>
                          Không tìm thấy phiên Terminal nào khớp từ khóa.
                        </Text>
                      ) : (
                        <Box maxHeight={180} scroll="y">
                          <Stack gap="xs">
                            {filteredTerminals.map((term) => (
                              <Checkbox
                                key={term.id}
                                label={formatTerminalPrimaryLabel(term)}
                                description={formatTerminalDescription(term)}
                                checked={selectedTerminalIds.includes(term.id)}
                                disabled={isBusy}
                                onChange={(checked) => toggleTerminalSelection(term.id, checked)}
                              />
                            ))}
                          </Stack>
                        </Box>
                      )}
                    </Stack>
                  )}
                </Stack>
              </Box>

              <Row gap="xs" align="center">
                <Box grow>
                  <Input
                    label="Tìm kiếm Snippet"
                    labelHidden
                    type="search"
                    placeholder="Tìm tên, lệnh, mô tả, tag..."
                    value={snippetQuery}
                    onChange={(v) => set(snippetQueryAtom, v)}
                  />
                </Box>
                <Button size="sm" tone="accent" icon="add" onPress={openCreateSnippetForm}>
                  Thêm Snippet
                </Button>
              </Row>

              {snap.snippets.length > 0 ? (
                <Row gap="xs" wrap align="center">
                  <Box grow>
                    <Select
                      label="Lọc nhóm Snippet"
                      labelHidden
                      value={snippetGroupFilter}
                      options={[
                        { value: ALL_FILTER, label: 'Tất cả Nhóm' },
                        { value: UNGROUPED_FILTER, label: 'Chưa phân nhóm' },
                        ...snippetGroups.map((g) => ({ value: g, label: g }))
                      ]}
                      onChange={(v) => set(snippetGroupFilterAtom, v)}
                    />
                  </Box>
                  <Box grow>
                    <Select
                      label="Lọc tag Snippet"
                      labelHidden
                      value={snippetTagFilter}
                      options={[
                        { value: ALL_FILTER, label: 'Tất cả Thẻ (Tag)' },
                        ...snippetTags.map((t) => ({ value: t, label: t }))
                      ]}
                      onChange={(v) => set(snippetTagFilterAtom, v)}
                    />
                  </Box>
                  {hasSnippetFilter ? (
                    <Button
                      size="xs"
                      variant="ghost"
                      onPress={() => {
                        set(snippetQueryAtom, '')
                        set(snippetGroupFilterAtom, ALL_FILTER)
                        set(snippetTagFilterAtom, ALL_FILTER)
                      }}
                    >
                      Xóa bộ lọc
                    </Button>
                  ) : null}
                </Row>
              ) : null}

              {filteredSnippets.length === 0 ? (
                <EmptyState
                  icon="code"
                  title={snap.snippets.length === 0 ? 'Chưa có Snippet nào' : 'Không tìm thấy Snippet'}
                  description={
                    snap.snippets.length === 0
                      ? 'Lưu các lệnh hay dùng (Docker, Nginx, xem log...) để dán nhanh vào Terminal.'
                      : 'Thử đổi từ khóa tìm kiếm hoặc xóa bộ lọc hiện tại.'
                  }
                >
                  {snap.snippets.length === 0 ? (
                    <Button size="sm" tone="accent" icon="add" onPress={openCreateSnippetForm}>
                      Thêm Snippet
                    </Button>
                  ) : null}
                </EmptyState>
              ) : null}

              {filteredSnippets.map((snippet) => {
                const confirmDanger = read(confirmDangerSnippetIdAtom) === snippet.id
                const confirmDelete = read(confirmDeleteSnippetIdAtom) === snippet.id
                return (
                  <Card
                    key={snippet.id}
                    title={snippet.name}
                    description={
                      snippet.description ||
                      (snippet.group ? `Nhóm: ${snippet.group}` : undefined)
                    }
                  >
                    <Stack gap="xs">
                      <Row gap="xs" wrap>
                        {snippet.isDangerous ? (
                          <Badge tone="warning">Lệnh rủi ro cao</Badge>
                        ) : null}
                        {snippet.tags.map((tag) => (
                          <Badge key={tag} tone="neutral">
                            {tag}
                          </Badge>
                        ))}
                      </Row>

                      <Code block>{snippet.command}</Code>

                      {confirmDanger ? (
                        <Callout tone="warning" title="Xác nhận chạy lệnh rủi ro" icon="warning">
                          <Stack gap="xs">
                            <Text size="xs">
                              {selectedTerminalIds.length > 1
                                ? `Lệnh này có từ khóa nguy hiểm và sẽ chạy ngay trên ${selectedTerminalIds.length} Terminal đã chọn. Bạn chắc chắn muốn chạy?`
                                : 'Lệnh này có từ khóa nguy hiểm và sẽ thực thi ngay khi gửi. Bạn chắc chắn muốn chạy?'}
                            </Text>
                            <Row gap="xs">
                              <Button
                                size="xs"
                                tone="danger"
                                disabled={isBusy}
                                onPress={() => sendSnippet(snippet, true)}
                              >
                                Xác nhận chạy ngay
                              </Button>
                              <Button
                                size="xs"
                                variant="ghost"
                                onPress={() => set(confirmDangerSnippetIdAtom, null)}
                              >
                                Hủy
                              </Button>
                            </Row>
                          </Stack>
                        </Callout>
                      ) : null}

                      {confirmDelete ? (
                        <Callout tone="danger" title={`Xóa Snippet "${snippet.name}"?`} icon="warning">
                          <Row gap="xs">
                            <Button
                              size="xs"
                              tone="danger"
                              disabled={isBusy}
                              onPress={() => confirmDeleteSnippet(snippet.id)}
                            >
                              Xác nhận xóa
                            </Button>
                            <Button
                              size="xs"
                              variant="ghost"
                              onPress={() => set(confirmDeleteSnippetIdAtom, null)}
                            >
                              Hủy
                            </Button>
                          </Row>
                        </Callout>
                      ) : null}

                      <Row gap="xs" wrap align="center">
                        <Button
                          size="xs"
                          variant="outline"
                          icon="copy"
                          disabled={isBusy}
                          onPress={() => copySnippet(snippet)}
                        >
                          Sao chép
                        </Button>
                        <Button
                          size="xs"
                          variant="outline"
                          icon="terminal"
                          disabled={isBusy}
                          onPress={() => sendSnippet(snippet, false)}
                        >
                          Dán vào Terminal
                        </Button>
                        <Button
                          size="xs"
                          tone={snippet.isDangerous ? 'warning' : 'accent'}
                          icon="play"
                          disabled={isBusy}
                          onPress={() => {
                            if (snippet.isDangerous) {
                              set(confirmDangerSnippetIdAtom, snippet.id)
                              return
                            }
                            void sendSnippet(snippet, true)
                          }}
                        >
                          Chạy ngay
                        </Button>
                        <IconButton
                          icon="edit"
                          label="Sửa Snippet"
                          size="xs"
                          variant="ghost"
                          onPress={() => openEditSnippetForm(snippet)}
                        />
                        <IconButton
                          icon="delete"
                          label="Xóa Snippet"
                          size="xs"
                          variant="ghost"
                          tone="danger"
                          onPress={() => set(confirmDeleteSnippetIdAtom, snippet.id)}
                        />
                      </Row>
                    </Stack>
                  </Card>
                )
              })}
            </Stack>
          </Tab>

          <Tab value="transfer" label="Xuất / Nhập" icon="download">
            <Stack gap="md">
              <Card
                title="Xuất cấu hình chia sẻ cho Team"
                description="Loại bỏ 100% Mật khẩu, Passphrase và SSH Private Key khỏi tệp kết quả."
              >
                <Stack gap="sm">
                  <Field label="Phạm vi nhóm">
                    <Select
                      label="Phạm vi xuất"
                      labelHidden
                      value={exportGroupFilter}
                      options={[
                        { value: ALL_FILTER, label: 'Tất cả VPS & Snippets' },
                        { value: UNGROUPED_FILTER, label: 'Chỉ mục chưa phân nhóm' },
                        ...allGroups.map((g) => ({ value: g, label: `Nhóm: ${g}` }))
                      ]}
                      onChange={(v) => {
                        set(exportGroupAtom, v)
                        set(exportDeselectedHostIdsAtom, [])
                        set(exportDeselectedSnippetIdsAtom, [])
                      }}
                    />
                  </Field>

                  <Box padding="sm" border radius="md" background="muted">
                    <Stack gap="xs">
                      <Row justify="between" align="center" wrap gap="xs">
                        <Badge
                          tone={
                            selectedExportHosts.length + selectedExportSnippets.length > 0
                              ? 'accent'
                              : 'neutral'
                          }
                        >
                          {`Đã chọn ${selectedExportHosts.length} VPS · ${selectedExportSnippets.length} Snippet`}
                        </Badge>
                        {exportSections.length > 0 ? (
                          <Row gap="xs" align="center">
                            <Button
                              size="xs"
                              variant="ghost"
                              disabled={isBusy}
                              onPress={() => {
                                setDeselectedGroupItems(
                                  exportDeselectedHostIdsAtom,
                                  exportFilteredHosts.map((h) => h.id),
                                  true
                                )
                                setDeselectedGroupItems(
                                  exportDeselectedSnippetIdsAtom,
                                  exportFilteredSnippets.map((s) => s.id),
                                  true
                                )
                              }}
                            >
                              Chọn tất cả
                            </Button>
                            <Button
                              size="xs"
                              variant="ghost"
                              disabled={isBusy}
                              onPress={() => {
                                setDeselectedGroupItems(
                                  exportDeselectedHostIdsAtom,
                                  exportFilteredHosts.map((h) => h.id),
                                  false
                                )
                                setDeselectedGroupItems(
                                  exportDeselectedSnippetIdsAtom,
                                  exportFilteredSnippets.map((s) => s.id),
                                  false
                                )
                              }}
                            >
                              Bỏ chọn
                            </Button>
                          </Row>
                        ) : null}
                      </Row>

                      {exportSections.length === 0 ? (
                        <Text size="xs" muted>
                          Không có VPS hoặc Snippet nào trong phạm vi này.
                        </Text>
                      ) : (
                        <Box maxHeight={220} scroll="y">
                          <Stack gap="sm">
                            {exportSections.map((section) => {
                              const allChecked =
                                section.hosts.every((h) => !exportDeselectedHostSet.has(h.id)) &&
                                section.snippets.every((s) => !exportDeselectedSnippetSet.has(s.id))
                              return (
                                <Stack key={section.groupKey} gap="xs">
                                  <Row justify="between" align="center" gap="xs">
                                    <Text size="xs" weight="semibold">
                                      {`${section.groupLabel} (${section.hosts.length} VPS · ${section.snippets.length} Snippet)`}
                                    </Text>
                                    <Button
                                      size="xs"
                                      variant="ghost"
                                      disabled={isBusy}
                                      onPress={() => {
                                        setDeselectedGroupItems(
                                          exportDeselectedHostIdsAtom,
                                          section.hosts.map((h) => h.id),
                                          !allChecked
                                        )
                                        setDeselectedGroupItems(
                                          exportDeselectedSnippetIdsAtom,
                                          section.snippets.map((s) => s.id),
                                          !allChecked
                                        )
                                      }}
                                    >
                                      {allChecked ? 'Bỏ nhóm' : 'Chọn nhóm'}
                                    </Button>
                                  </Row>
                                  {section.hosts.map((hostItem) => (
                                    <Checkbox
                                      key={hostItem.id}
                                      label={`[VPS] ${hostItem.name}`}
                                      description={`${hostItem.username}@${hostItem.host}:${hostItem.port}`}
                                      checked={!exportDeselectedHostSet.has(hostItem.id)}
                                      disabled={isBusy}
                                      onChange={(checked) =>
                                        toggleDeselectedItem(
                                          exportDeselectedHostIdsAtom,
                                          hostItem.id,
                                          checked
                                        )
                                      }
                                    />
                                  ))}
                                  {section.snippets.map((snippetItem) => (
                                    <Checkbox
                                      key={snippetItem.id}
                                      label={`[Snippet] ${snippetItem.name}`}
                                      description={truncateCommandPreview(snippetItem.command)}
                                      checked={!exportDeselectedSnippetSet.has(snippetItem.id)}
                                      disabled={isBusy}
                                      onChange={(checked) =>
                                        toggleDeselectedItem(
                                          exportDeselectedSnippetIdsAtom,
                                          snippetItem.id,
                                          checked
                                        )
                                      }
                                    />
                                  ))}
                                </Stack>
                              )
                            })}
                          </Stack>
                        </Box>
                      )}
                    </Stack>
                  </Box>

                  <Row gap="xs">
                    <Button
                      size="sm"
                      tone="accent"
                      icon="download"
                      disabled={
                        isBusy ||
                        (selectedExportHosts.length === 0 && selectedExportSnippets.length === 0)
                      }
                      onPress={() => exportBundle(selectedExportHosts, selectedExportSnippets)}
                    >
                      Xuất cấu hình (Không kèm mật khẩu)
                    </Button>
                  </Row>
                </Stack>
              </Card>

              <Separator />

              <Card
                title="Nhập cấu hình từ tệp chia sẻ"
                description="Xem trước mục mới / mục trùng và chọn từng nhóm hoặc từng mục trước khi nhập."
              >
                <Stack gap="sm">
                  <Row gap="xs" wrap>
                    <Button
                      size="xs"
                      variant="outline"
                      icon="upload"
                      disabled={isBusy}
                      onPress={pickImportFile}
                    >
                      Chọn tệp JSON...
                    </Button>
                  </Row>

                  <Field label="Nội dung JSON cấu hình">
                    <Textarea
                      label="Nội dung JSON cấu hình"
                      labelHidden
                      rows={5}
                      placeholder='Dán nội dung tệp vps-manager-export.json (version: 1)...'
                      value={rawImportJson}
                      onChange={(v) => {
                        set(importRawJsonAtom, v)
                        applyImportPreviewState(null)
                      }}
                    />
                  </Field>

                  <Row gap="xs">
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={isBusy || !rawImportJson.trim()}
                      onPress={handlePreviewJson}
                    >
                      Xem trước dữ liệu nhập
                    </Button>
                  </Row>

                  {preview ? (
                    !preview.valid ? (
                      <Callout tone="danger" title="Tệp cấu hình không hợp lệ" icon="error">
                        <Text size="xs">{preview.error}</Text>
                      </Callout>
                    ) : (
                      <Box padding="sm" border radius="md" background="muted">
                        <Stack gap="sm">
                          <KeyValue
                            items={[
                              { label: 'VPS mới', value: preview.newHostsCount, tone: 'success' },
                              {
                                label: 'VPS trùng',
                                value: preview.duplicateHostsCount,
                                tone: preview.duplicateHostsCount > 0 ? 'warning' : 'neutral'
                              },
                              {
                                label: 'Snippet mới',
                                value: preview.newSnippetsCount,
                                tone: 'success'
                              },
                              {
                                label: 'Snippet trùng',
                                value: preview.duplicateSnippetsCount,
                                tone: preview.duplicateSnippetsCount > 0 ? 'warning' : 'neutral'
                              }
                            ]}
                          />

                          {importGroups.length > 0 || importHasUngrouped ? (
                            <Field label="Lọc nhóm trong tệp">
                              <Select
                                label="Lọc nhóm trong tệp"
                                labelHidden
                                value={importGroupFilter}
                                options={[
                                  { value: ALL_FILTER, label: 'Tất cả nhóm trong tệp' },
                                  ...(importHasUngrouped
                                    ? [{ value: UNGROUPED_FILTER, label: 'Chỉ mục chưa phân nhóm' }]
                                    : []),
                                  ...importGroups.map((g) => ({ value: g, label: `Nhóm: ${g}` }))
                                ]}
                                onChange={(v) => set(importGroupFilterAtom, v)}
                              />
                            </Field>
                          ) : null}

                          <Row justify="between" align="center" wrap gap="xs">
                            <Badge
                              tone={
                                selectedImportHosts.length + selectedImportSnippets.length > 0
                                  ? 'accent'
                                  : 'neutral'
                              }
                            >
                              {`Sẽ nhập ${selectedImportHosts.length} VPS · ${selectedImportSnippets.length} Snippet`}
                            </Badge>
                            {importSections.length > 0 ? (
                              <Row gap="xs" align="center">
                                <Button
                                  size="xs"
                                  variant="ghost"
                                  disabled={isBusy}
                                  onPress={() => {
                                    setDeselectedGroupItems(
                                      importDeselectedHostIndexesAtom,
                                      importFilteredHosts.map((h) => h.index),
                                      true
                                    )
                                    setDeselectedGroupItems(
                                      importDeselectedSnippetIndexesAtom,
                                      importFilteredSnippets.map((s) => s.index),
                                      true
                                    )
                                  }}
                                >
                                  Chọn tất cả
                                </Button>
                                <Button
                                  size="xs"
                                  variant="ghost"
                                  disabled={isBusy}
                                  onPress={() => {
                                    setDeselectedGroupItems(
                                      importDeselectedHostIndexesAtom,
                                      importFilteredHosts.map((h) => h.index),
                                      false
                                    )
                                    setDeselectedGroupItems(
                                      importDeselectedSnippetIndexesAtom,
                                      importFilteredSnippets.map((s) => s.index),
                                      false
                                    )
                                  }}
                                >
                                  Bỏ chọn
                                </Button>
                              </Row>
                            ) : null}
                          </Row>

                          {importSections.length > 0 ? (
                            <Box maxHeight={220} scroll="y">
                              <Stack gap="sm">
                                {importSections.map((section) => {
                                  const allChecked =
                                    section.hosts.every(
                                      (h) => !importDeselectedHostSet.has(h.index)
                                    ) &&
                                    section.snippets.every(
                                      (s) => !importDeselectedSnippetSet.has(s.index)
                                    )
                                  return (
                                    <Stack key={section.groupKey} gap="xs">
                                      <Row justify="between" align="center" gap="xs">
                                        <Text size="xs" weight="semibold">
                                          {`${section.groupLabel} (${section.hosts.length} VPS · ${section.snippets.length} Snippet)`}
                                        </Text>
                                        <Button
                                          size="xs"
                                          variant="ghost"
                                          disabled={isBusy}
                                          onPress={() => {
                                            setDeselectedGroupItems(
                                              importDeselectedHostIndexesAtom,
                                              section.hosts.map((h) => h.index),
                                              !allChecked
                                            )
                                            setDeselectedGroupItems(
                                              importDeselectedSnippetIndexesAtom,
                                              section.snippets.map((s) => s.index),
                                              !allChecked
                                            )
                                          }}
                                        >
                                          {allChecked ? 'Bỏ nhóm' : 'Chọn nhóm'}
                                        </Button>
                                      </Row>
                                      {section.hosts.map((item) => (
                                        <Checkbox
                                          key={`imp_h_${item.index}`}
                                          label={`[VPS] ${item.host.name} (${item.isDuplicate ? 'Trùng' : 'Mới'})`}
                                          description={
                                            item.matchedHostName
                                              ? `${item.host.username}@${item.host.host}:${item.host.port} · Trùng: ${item.matchedHostName}`
                                              : `${item.host.username}@${item.host.host}:${item.host.port}`
                                          }
                                          checked={!importDeselectedHostSet.has(item.index)}
                                          disabled={isBusy}
                                          onChange={(checked) =>
                                            toggleDeselectedItem(
                                              importDeselectedHostIndexesAtom,
                                              item.index,
                                              checked
                                            )
                                          }
                                        />
                                      ))}
                                      {section.snippets.map((item) => (
                                        <Checkbox
                                          key={`imp_s_${item.index}`}
                                          label={`[Snippet] ${item.snippet.name} (${item.isDuplicate ? 'Trùng' : 'Mới'})`}
                                          description={
                                            item.matchedSnippetName
                                              ? `${truncateCommandPreview(item.snippet.command)} · Trùng: ${item.matchedSnippetName}`
                                              : truncateCommandPreview(item.snippet.command)
                                          }
                                          checked={!importDeselectedSnippetSet.has(item.index)}
                                          disabled={isBusy}
                                          onChange={(checked) =>
                                            toggleDeselectedItem(
                                              importDeselectedSnippetIndexesAtom,
                                              item.index,
                                              checked
                                            )
                                          }
                                        />
                                      ))}
                                    </Stack>
                                  )
                                })}
                              </Stack>
                            </Box>
                          ) : null}

                          <Field label="Cách xử lý mục trùng">
                            <Select
                              label="Cách xử lý mục trùng"
                              labelHidden
                              value={read(importMergeModeAtom)}
                              options={[
                                { value: 'skip', label: 'Bỏ qua mục trùng (mặc định)' },
                                {
                                  value: 'update_keep_secrets',
                                  label: 'Cập nhật thông tin cơ bản (giữ nguyên bí mật cũ)'
                                },
                                { value: 'duplicate', label: 'Tạo bản sao mới' }
                              ]}
                              onChange={(v) => set(importMergeModeAtom, v as ImportMergeMode)}
                            />
                          </Field>
                          <Row gap="xs">
                            <Button
                              size="sm"
                              tone="accent"
                              icon="check"
                              disabled={
                                isBusy ||
                                (selectedImportHosts.length === 0 &&
                                  selectedImportSnippets.length === 0)
                              }
                              onPress={handleApplyImport}
                            >
                              Xác nhận nhập
                            </Button>
                          </Row>
                        </Stack>
                      </Box>
                    )
                  ) : null}
                </Stack>
              </Card>
            </Stack>
          </Tab>
        </Tabs>
      )}
    </Stack>
  )
}

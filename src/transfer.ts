import {
  normalizeTags,
  validateVpsInput,
  type ExportBundleV1,
  type ExportHostItem,
  type ExportSnippetItem,
  type ImportHostPreviewItem,
  type ImportMergeMode,
  type ImportPreviewResult,
  type ImportSnippetPreviewItem,
  type StoredSnippet,
  type StoredVpsHost
} from './protocol'
import { validateSnippetInput } from './snippets'

export type ApplyMergeOutput = {
  hosts: StoredVpsHost[]
  snippets: StoredSnippet[]
  addedHosts: number
  updatedHosts: number
  skippedHosts: number
  addedSnippets: number
  updatedSnippets: number
  skippedSnippets: number
}

export type MergeDeps = {
  now?: () => number
  idGenerator?: (prefix: 'vps' | 'snp', seq: number) => string
  selectedHostIndexes?: readonly number[]
  selectedSnippetIndexes?: readonly number[]
}

function matchesGroupFilter(group: string, groupFilters?: readonly string[]): boolean {
  if (!groupFilters || groupFilters.length === 0) return true
  if (group === '' && groupFilters.includes('__ungrouped__')) return true
  return groupFilters.includes(group)
}

/**
 * Builds a sanitized v1 JSON export bundle containing zero secrets (BR-03).
 * Formula: Whitelist only non-sensitive metadata fields; optionally filter by selected groups.
 * Warning: Never include authMethod, keyPath, password, passphrase, or keyText in export output.
 */
export function buildCleanExportBundle(
  hosts: readonly StoredVpsHost[],
  snippets: readonly StoredSnippet[],
  groupFilters?: readonly string[],
  nowMs: number = Date.now()
): ExportBundleV1 {
  const cleanHosts: ExportHostItem[] = hosts
    .filter((h) => matchesGroupFilter(h.group, groupFilters))
    .map((h) => ({
      name: h.name,
      group: h.group,
      tags: [...h.tags],
      host: h.host,
      port: h.port,
      username: h.username,
      notes: h.notes
    }))

  const cleanSnippets: ExportSnippetItem[] = snippets
    .filter((s) => matchesGroupFilter(s.group, groupFilters))
    .map((s) => ({
      name: s.name,
      command: s.command,
      group: s.group,
      tags: [...s.tags],
      description: s.description
    }))

  return {
    version: 1,
    exportedAt: nowMs,
    hosts: cleanHosts,
    snippets: cleanSnippets
  }
}

function invalidPreview(error: string): ImportPreviewResult {
  return {
    valid: false,
    error,
    totalHosts: 0,
    newHostsCount: 0,
    duplicateHostsCount: 0,
    totalSnippets: 0,
    newSnippetsCount: 0,
    duplicateSnippetsCount: 0,
    hosts: [],
    snippets: []
  }
}

function hostIdentityKey(host: string, port: number, username: string): string {
  return `${host.trim().toLowerCase()}|${port}|${username.trim()}`
}

/**
 * Validates raw JSON v1 import payload and detects duplicate VPS/Snippets against local data.
 * Formula: Host duplicates on (host.toLowerCase(), port, username) OR name.toLowerCase(); Snippet on name.toLowerCase().
 * Warning: Returns structured Vietnamese errors on malformed JSON/schema instead of throwing.
 */
export function parseAndPreviewImport(
  rawJson: string,
  existingHosts: readonly StoredVpsHost[],
  existingSnippets: readonly StoredSnippet[]
): ImportPreviewResult {
  let parsed: unknown
  try {
    parsed = JSON.parse(rawJson)
  } catch {
    return invalidPreview('Tệp JSON không hợp lệ hoặc bị hỏng cú pháp.')
  }

  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    return invalidPreview('Cấu trúc tệp cấu hình phải là đối tượng JSON.')
  }

  const doc = parsed as Record<string, unknown>
  if (doc.version !== 1) {
    return invalidPreview('Phiên bản tệp cấu hình không được hỗ trợ (yêu cầu version = 1).')
  }
  if (!Array.isArray(doc.hosts) || !Array.isArray(doc.snippets)) {
    return invalidPreview('Tệp cấu hình thiếu danh sách "hosts" hoặc "snippets" hợp lệ.')
  }

  const hostPreviews: ImportHostPreviewItem[] = []
  for (let i = 0; i < doc.hosts.length; i += 1) {
    const raw = doc.hosts[i]
    if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
      return invalidPreview(`Mục VPS thứ #${i + 1} không đúng định dạng đối tượng.`)
    }
    const r = raw as Record<string, unknown>
    const validated = validateVpsInput({
      name: typeof r.name === 'string' ? r.name : '',
      group: typeof r.group === 'string' ? r.group : '',
      tags: Array.isArray(r.tags) ? (r.tags as string[]) : typeof r.tags === 'string' ? r.tags : [],
      host: typeof r.host === 'string' ? r.host : '',
      port: typeof r.port === 'number' || typeof r.port === 'string' ? r.port : 22,
      username: typeof r.username === 'string' ? r.username : '',
      notes: typeof r.notes === 'string' ? r.notes : '',
      authMethod: 'none'
    })
    if (!validated.valid) {
      const firstErr = Object.values(validated.errors)[0] ?? 'Dữ liệu không hợp lệ.'
      return invalidPreview(`Mục VPS #${i + 1} không hợp lệ: ${firstErr}`)
    }

    const item: ExportHostItem = {
      name: validated.normalized.name,
      group: validated.normalized.group,
      tags: normalizeTags(validated.normalized.tags),
      host: validated.normalized.host,
      port: validated.normalized.port,
      username: validated.normalized.username,
      notes: validated.normalized.notes
    }

    const itemIdentity = hostIdentityKey(item.host, item.port, item.username)
    const itemNameKey = item.name.toLowerCase()
    const matchedByEndpoint = existingHosts.find(
      (h) => hostIdentityKey(h.host, h.port, h.username) === itemIdentity
    )
    const matchedByName = existingHosts.find((h) => h.name.trim().toLowerCase() === itemNameKey)
    const matched = matchedByEndpoint ?? matchedByName ?? null

    const duplicateReason = matchedByEndpoint
      ? 'Trùng IP/Port/Username'
      : matchedByName
        ? 'Trùng tên hiển thị'
        : null

    hostPreviews.push({
      index: i,
      host: item,
      isDuplicate: matched !== null,
      duplicateReason,
      matchedHostId: matched?.id ?? null,
      matchedHostName: matched?.name ?? null
    })
  }

  const snippetPreviews: ImportSnippetPreviewItem[] = []
  for (let i = 0; i < doc.snippets.length; i += 1) {
    const raw = doc.snippets[i]
    if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
      return invalidPreview(`Mục Snippet thứ #${i + 1} không đúng định dạng đối tượng.`)
    }
    const r = raw as Record<string, unknown>
    const validated = validateSnippetInput({
      name: typeof r.name === 'string' ? r.name : '',
      command: typeof r.command === 'string' ? r.command : '',
      group: typeof r.group === 'string' ? r.group : '',
      tags: Array.isArray(r.tags) ? (r.tags as string[]) : typeof r.tags === 'string' ? r.tags : [],
      description: typeof r.description === 'string' ? r.description : ''
    })
    if (!validated.valid) {
      const firstErr = Object.values(validated.errors)[0] ?? 'Dữ liệu không hợp lệ.'
      return invalidPreview(`Mục Snippet #${i + 1} không hợp lệ: ${firstErr}`)
    }

    const item: ExportSnippetItem = {
      name: validated.normalized.name,
      command: validated.normalized.command,
      group: validated.normalized.group,
      tags: normalizeTags(validated.normalized.tags),
      description: validated.normalized.description
    }

    const matched =
      existingSnippets.find((s) => s.name.trim().toLowerCase() === item.name.toLowerCase()) ?? null

    snippetPreviews.push({
      index: i,
      snippet: item,
      isDuplicate: matched !== null,
      matchedSnippetId: matched?.id ?? null,
      matchedSnippetName: matched?.name ?? null
    })
  }

  const duplicateHostsCount = hostPreviews.filter((h) => h.isDuplicate).length
  const duplicateSnippetsCount = snippetPreviews.filter((s) => s.isDuplicate).length

  return {
    valid: true,
    error: null,
    totalHosts: hostPreviews.length,
    newHostsCount: hostPreviews.length - duplicateHostsCount,
    duplicateHostsCount,
    totalSnippets: snippetPreviews.length,
    newSnippetsCount: snippetPreviews.length - duplicateSnippetsCount,
    duplicateSnippetsCount,
    hosts: hostPreviews,
    snippets: snippetPreviews
  }
}

function defaultIdGenerator(prefix: 'vps' | 'snp', seq: number): string {
  return `${prefix}_${Date.now().toString(36)}_${seq.toString(36)}_${Math.random().toString(36).slice(2, 6)}`
}

/**
 * Applies a validated import preview onto local hosts and snippets using the chosen merge mode.
 * Formula: Supports 'skip', 'update_keep_secrets' (preserves id/authMethod/keyPath/pinned), and 'duplicate'.
 * Warning: Never overwrites or erases existing local authMethod, keyPath, or keyring secrets.
 */
export function applyImportMerge(
  preview: ImportPreviewResult,
  existingHosts: readonly StoredVpsHost[],
  existingSnippets: readonly StoredSnippet[],
  mode: ImportMergeMode,
  deps: MergeDeps = {}
): ApplyMergeOutput {
  if (!preview.valid) {
    throw new Error(preview.error ?? 'Dữ liệu nhập không hợp lệ.')
  }

  const now = deps.now ?? (() => Date.now())
  const genId = deps.idGenerator ?? defaultIdGenerator
  const timestamp = now()
  let seq = 0

  const nextHosts = existingHosts.map((h) => ({ ...h, tags: [...h.tags] }))
  const nextSnippets = existingSnippets.map((s) => ({ ...s, tags: [...s.tags] }))

  let addedHosts = 0
  let updatedHosts = 0
  let skippedHosts = 0
  let addedSnippets = 0
  let updatedSnippets = 0
  let skippedSnippets = 0

  const selectedHostSet = deps.selectedHostIndexes ? new Set(deps.selectedHostIndexes) : null
  const selectedSnippetSet = deps.selectedSnippetIndexes ? new Set(deps.selectedSnippetIndexes) : null

  for (const item of preview.hosts) {
    if (selectedHostSet && !selectedHostSet.has(item.index)) {
      continue
    }
    if (!item.isDuplicate) {
      seq += 1
      nextHosts.push({
        id: genId('vps', seq),
        name: item.host.name,
        group: item.host.group,
        tags: [...item.host.tags],
        host: item.host.host,
        port: item.host.port,
        username: item.host.username,
        authMethod: 'none',
        keyPath: null,
        notes: item.host.notes,
        pinned: false,
        createdAt: timestamp,
        updatedAt: timestamp
      })
      addedHosts += 1
      continue
    }

    if (mode === 'skip') {
      skippedHosts += 1
      continue
    }

    if (mode === 'update_keep_secrets' && item.matchedHostId) {
      const idx = nextHosts.findIndex((h) => h.id === item.matchedHostId)
      if (idx >= 0) {
        const current = nextHosts[idx]
        nextHosts[idx] = {
          ...current,
          name: item.host.name,
          group: item.host.group,
          tags: [...item.host.tags],
          host: item.host.host,
          port: item.host.port,
          username: item.host.username,
          notes: item.host.notes,
          updatedAt: timestamp
        }
        updatedHosts += 1
        continue
      }
    }

    seq += 1
    nextHosts.push({
      id: genId('vps', seq),
      name: `${item.host.name} (Bản nhập)`,
      group: item.host.group,
      tags: [...item.host.tags],
      host: item.host.host,
      port: item.host.port,
      username: item.host.username,
      authMethod: 'none',
      keyPath: null,
      notes: item.host.notes,
      pinned: false,
      createdAt: timestamp,
      updatedAt: timestamp
    })
    addedHosts += 1
  }

  for (const item of preview.snippets) {
    if (selectedSnippetSet && !selectedSnippetSet.has(item.index)) {
      continue
    }
    if (!item.isDuplicate) {
      seq += 1
      nextSnippets.push({
        id: genId('snp', seq),
        name: item.snippet.name,
        command: item.snippet.command,
        group: item.snippet.group,
        tags: [...item.snippet.tags],
        description: item.snippet.description,
        createdAt: timestamp,
        updatedAt: timestamp
      })
      addedSnippets += 1
      continue
    }

    if (mode === 'skip') {
      skippedSnippets += 1
      continue
    }

    if (mode === 'update_keep_secrets' && item.matchedSnippetId) {
      const idx = nextSnippets.findIndex((s) => s.id === item.matchedSnippetId)
      if (idx >= 0) {
        const current = nextSnippets[idx]
        nextSnippets[idx] = {
          ...current,
          name: item.snippet.name,
          command: item.snippet.command,
          group: item.snippet.group,
          tags: [...item.snippet.tags],
          description: item.snippet.description,
          updatedAt: timestamp
        }
        updatedSnippets += 1
        continue
      }
    }

    seq += 1
    nextSnippets.push({
      id: genId('snp', seq),
      name: `${item.snippet.name} (Bản nhập)`,
      command: item.snippet.command,
      group: item.snippet.group,
      tags: [...item.snippet.tags],
      description: item.snippet.description,
      createdAt: timestamp,
      updatedAt: timestamp
    })
    addedSnippets += 1
  }

  return {
    hosts: nextHosts,
    snippets: nextSnippets,
    addedHosts,
    updatedHosts,
    skippedHosts,
    addedSnippets,
    updatedSnippets,
    skippedSnippets
  }
}

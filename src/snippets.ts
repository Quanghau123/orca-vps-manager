import { normalizeTags, type SaveSnippetInput } from './protocol'

export type SnippetValidationResult = {
  valid: boolean
  errors: Record<string, string>
  normalized: {
    name: string
    command: string
    group: string
    tags: string[]
    description: string
  }
}

const DANGEROUS_PATTERNS: readonly RegExp[] = [
  /(?:^|[\s;|&(])rm\s+(?:-[^\n]*r[^\n]*f|-[^\n]*f[^\n]*r|--no-preserve-root)\b/i,
  /(?:^|[\s;|&(])mkfs(?:\.[a-z0-9]+)?\b/i,
  /(?:^|[\s;|&(])(?:shutdown|reboot|poweroff|halt)\b/i,
  /(?:^|[\s;|&(])init\s+[06]\b/i,
  /(?:^|[\s;|&(])dd\s+if=/i,
  /:\(\)\s*\{/,
  /(?:^|[\s;|&(])wipefs\b/i,
  />\s*\/dev\/sd[a-z]\b/i
]

/**
 * Validates and normalizes snippet fields before saving or importing.
 * Formula: Trim name/group/description/command; require non-empty name (<=100) and command (<=4000).
 * Warning: Preserves multi-line command structure while stripping leading/trailing blank edges.
 */
export function validateSnippetInput(input: SaveSnippetInput): SnippetValidationResult {
  const errors: Record<string, string> = {}
  const name = (input.name ?? '').trim()
  const command = (input.command ?? '').replace(/\r\n?/g, '\n').trim()
  const group = (input.group ?? '').trim()
  const tags = normalizeTags(input.tags)
  const description = (input.description ?? '').trim()

  if (!name) {
    errors.name = 'Tên gợi nhớ Snippet không được để trống.'
  } else if (name.length > 100) {
    errors.name = 'Tên Snippet tối đa 100 ký tự.'
  }

  if (!command) {
    errors.command = 'Nội dung lệnh không được để trống.'
  } else if (command.length > 4000) {
    errors.command = 'Nội dung lệnh tối đa 4000 ký tự.'
  }

  if (description.length > 300) {
    errors.description = 'Mô tả ngắn tối đa 300 ký tự.'
  }

  return {
    valid: Object.keys(errors).length === 0,
    errors,
    normalized: {
      name,
      command,
      group,
      tags,
      description
    }
  }
}

/**
 * Detects destructive shell patterns requiring confirmation before immediate execution.
 * Formula: Tests command against curated regex signatures (rm -rf, mkfs, shutdown, dd if=, fork bomb).
 * Warning: Heuristic safety guard only; never silently blocks, always pairs with UI confirmation.
 */
export function hasDangerousCommand(command: string): boolean {
  const text = command.trim()
  if (!text) return false
  return DANGEROUS_PATTERNS.some((pattern) => pattern.test(text))
}

/**
 * Filters snippets by search text, group filter, and tag filter without mutating input.
 * Formula: Case-insensitive substring match on name/command/description/group/tags + exact group/tag filters.
 * Warning: Uses '__ungrouped__' sentinel when filtering items with empty group string.
 */
export function filterSnippets<
  T extends { name: string; command: string; group: string; tags: string[]; description: string }
>(
  snippets: readonly T[],
  query: string,
  groupFilter = '',
  tagFilter = ''
): T[] {
  const q = query.trim().toLowerCase()
  const g = groupFilter.trim()
  const t = tagFilter.trim().toLowerCase()

  return snippets.filter((item) => {
    if (g === '__ungrouped__' && item.group !== '') return false
    if (g && g !== '__ungrouped__' && item.group !== g) return false
    if (t && !item.tags.some((tag) => tag.toLowerCase() === t)) return false
    if (!q) return true

    return (
      item.name.toLowerCase().includes(q) ||
      item.command.toLowerCase().includes(q) ||
      item.description.toLowerCase().includes(q) ||
      item.group.toLowerCase().includes(q) ||
      item.tags.some((tag) => tag.toLowerCase().includes(q))
    )
  })
}

import type { StoredVpsHost, VpsHostSummary } from './protocol'
import { quotePosix, type SshExecResult } from './ssh'

export type McpToolDefinition = {
  name: string
  description: string
  inputSchema: {
    type: 'object'
    properties: Record<string, unknown>
    required?: string[]
    additionalProperties: false
  }
  annotations: {
    readOnlyHint: true
    destructiveHint: false
    idempotentHint: true
    openWorldHint: boolean
  }
}

export type McpToolCallResult = {
  content: { type: 'text'; text: string }[]
  isError?: boolean
}

export type McpToolContext = {
  listHosts: () => Promise<VpsHostSummary[]>
  getStoredHosts: () => Promise<StoredVpsHost[]>
  execRemoteOnHost: (
    host: StoredVpsHost,
    remoteCommand: string,
    timeoutMs: number
  ) => Promise<SshExecResult>
}

const CONTROL_CHAR_PATTERN = /[\x00-\x1f\x7f]/
const PATH_TRAVERSAL_PATTERN = /(?:^|\/)\.\.(?:\/|$)/
const BLOCKED_SENSITIVE_PATH_PATTERNS: readonly RegExp[] = [
  /^\/etc\/(?:g?shadow-?|sudoers(?:\.d)?)(?:$|\/)/i,
  /^\/etc\/ssl\/private(?:$|\/)/i,
  /(?:^|\/)\.ssh(?:\/|$)/i,
  /^\/proc\/[^/]+\/environ$/i,
  /(?:^|\/)(?:id_rsa|id_dsa|id_ecdsa|id_ed25519|id_ed25519_sk|id_ecdsa_sk)(?:\.[^/]+)?$/i,
  /\.(?:pem|key|p12|pfx|ppk)$/i,
  /(?:^|\/)\.env(?:\.[^/]+)?$/i,
  /(?:^|\/)(?:\.netrc|\.pgpass|\.my\.cnf|\.git-credentials)$/i,
  /(?:^|\/)\.aws\/credentials$/i,
  /(?:^|\/)\.kube\/config$/i,
  /(?:^|\/)\.docker\/config\.json$/i
]

const DOCKER_CONTAINER_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/
const DOCKER_SINCE_PATTERN = /^[0-9][A-Za-z0-9:T.+-]{0,63}$/
const SYSTEMD_SERVICE_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_.@:-]{0,127}$/

export const MCP_TOOLS: readonly McpToolDefinition[] = [
  {
    name: 'vps_list',
    description:
      'List VPS hosts saved in Orca VPS Manager (read-only metadata only; never exposes passwords, passphrases, or private keys). Use this first to discover VPS IDs or names.',
    inputSchema: {
      type: 'object',
      properties: {
        query: {
          type: 'string',
          description: 'Optional substring search across name, host, username, group, tags, and notes.'
        },
        group: {
          type: 'string',
          description: 'Optional exact group name filter.'
        },
        tag: {
          type: 'string',
          description: 'Optional case-insensitive tag filter.'
        }
      },
      additionalProperties: false
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    }
  },
  {
    name: 'vps_tail_log',
    description:
      'Read the last N lines of a log file on a saved VPS over SSH (read-only tail). Blocks relative paths, path traversal, and sensitive credential files.',
    inputSchema: {
      type: 'object',
      properties: {
        vps: {
          type: 'string',
          description: 'VPS ID or exact name from vps_list.'
        },
        path: {
          type: 'string',
          description: 'Absolute POSIX path to the log file on the VPS (for example /var/log/nginx/error.log).'
        },
        lines: {
          type: 'integer',
          description: 'Number of trailing lines to read (default 100, range 1-1000).',
          minimum: 1,
          maximum: 1000
        },
        useSudo: {
          type: 'boolean',
          description: 'Run with non-interactive sudo -n when the log requires elevated read access (default false).'
        },
        timeoutSeconds: {
          type: 'integer',
          description: 'SSH command timeout in seconds (default 15, range 3-30).',
          minimum: 3,
          maximum: 30
        }
      },
      required: ['vps', 'path'],
      additionalProperties: false
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true
    }
  },
  {
    name: 'vps_grep_log',
    description:
      'Search lines matching a string or regex inside a log file on a saved VPS over SSH (read-only grep, returning up to the latest maxLines matches).',
    inputSchema: {
      type: 'object',
      properties: {
        vps: {
          type: 'string',
          description: 'VPS ID or exact name from vps_list.'
        },
        path: {
          type: 'string',
          description: 'Absolute POSIX path to the log file on the VPS.'
        },
        pattern: {
          type: 'string',
          description: 'Text or pattern to search for (max 256 chars, single line).'
        },
        fixedStrings: {
          type: 'boolean',
          description: 'Treat pattern as literal text (-F, default true). Set false for extended regex (-E).'
        },
        ignoreCase: {
          type: 'boolean',
          description: 'Case-insensitive search (-i, default true).'
        },
        lineNumbers: {
          type: 'boolean',
          description: 'Prefix output lines with line numbers (-n, default true).'
        },
        contextLines: {
          type: 'integer',
          description: 'Context lines around each match (-C, default 0, range 0-10).',
          minimum: 0,
          maximum: 10
        },
        maxLines: {
          type: 'integer',
          description: 'Maximum trailing matched lines returned (default 200, range 1-1000).',
          minimum: 1,
          maximum: 1000
        },
        useSudo: {
          type: 'boolean',
          description: 'Run with non-interactive sudo -n when needed (default false).'
        },
        timeoutSeconds: {
          type: 'integer',
          description: 'SSH command timeout in seconds (default 15, range 3-30).',
          minimum: 3,
          maximum: 30
        }
      },
      required: ['vps', 'path', 'pattern'],
      additionalProperties: false
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true
    }
  },
  {
    name: 'vps_docker_logs',
    description:
      'Read recent stdout/stderr logs of a Docker container on a saved VPS over SSH (read-only docker logs).',
    inputSchema: {
      type: 'object',
      properties: {
        vps: {
          type: 'string',
          description: 'VPS ID or exact name from vps_list.'
        },
        container: {
          type: 'string',
          description: 'Docker container name or container ID.'
        },
        tail: {
          type: 'integer',
          description: 'Number of trailing log lines to fetch (default 100, range 1-1000).',
          minimum: 1,
          maximum: 1000
        },
        since: {
          type: 'string',
          description: 'Optional relative duration or ISO timestamp (for example 10m, 2h, 2026-12-22T00:00:00Z).'
        },
        timestamps: {
          type: 'boolean',
          description: 'Include Docker log timestamps (--timestamps, default true).'
        },
        useSudo: {
          type: 'boolean',
          description: 'Run with non-interactive sudo -n when the SSH user is not in the docker group (default false).'
        },
        timeoutSeconds: {
          type: 'integer',
          description: 'SSH command timeout in seconds (default 15, range 3-30).',
          minimum: 3,
          maximum: 30
        }
      },
      required: ['vps', 'container'],
      additionalProperties: false
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true
    }
  },
  {
    name: 'vps_service_status',
    description:
      'Inspect a systemd service status and optional recent journald logs on a saved VPS over SSH (read-only systemctl status / journalctl).',
    inputSchema: {
      type: 'object',
      properties: {
        vps: {
          type: 'string',
          description: 'VPS ID or exact name from vps_list.'
        },
        service: {
          type: 'string',
          description: 'Systemd unit or service name (for example nginx, postgresql, docker.service).'
        },
        lines: {
          type: 'integer',
          description: 'Recent log lines to include (default 30, range 0-200).',
          minimum: 0,
          maximum: 200
        },
        includeJournal: {
          type: 'boolean',
          description: 'Also fetch full journalctl lines for this unit (default false).'
        },
        useSudo: {
          type: 'boolean',
          description: 'Run with non-interactive sudo -n when journal/status requires elevated privileges (default false).'
        },
        timeoutSeconds: {
          type: 'integer',
          description: 'SSH command timeout in seconds (default 15, range 3-30).',
          minimum: 3,
          maximum: 30
        }
      },
      required: ['vps', 'service'],
      additionalProperties: false
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true
    }
  }
]

function asRecord(raw: unknown): Record<string, unknown> {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    return {}
  }
  return raw as Record<string, unknown>
}

function asOptionalBoolean(raw: unknown, defaultValue: boolean, fieldName: string): boolean {
  if (raw === undefined) return defaultValue
  if (typeof raw !== 'boolean') {
    throw new Error(`Invalid parameter "${fieldName}": must be a boolean.`)
  }
  return raw
}

function asOptionalString(raw: unknown, fieldName: string): string | undefined {
  if (raw === undefined) return undefined
  if (typeof raw !== 'string') {
    throw new Error(`Invalid parameter "${fieldName}": must be a string.`)
  }
  return raw.trim()
}

/**
 * Validates and clamps an optional integer parameter within inclusive bounds.
 * Formula: Reject non-integers/NaN; enforce min <= value <= max.
 * Warning: Never coerces arbitrary strings to avoid silent parameter misinterpretation.
 */
export function validateBoundedInt(
  raw: unknown,
  defaultValue: number,
  min: number,
  max: number,
  fieldName: string
): number {
  if (raw === undefined) return defaultValue
  if (typeof raw !== 'number' || !Number.isInteger(raw) || raw < min || raw > max) {
    throw new Error(`Invalid parameter "${fieldName}": must be an integer between ${min} and ${max}.`)
  }
  return raw
}

/**
 * Collapses duplicate slashes and '.' segments in an absolute POSIX path.
 * Formula: Split on '/', drop empty and '.' segments, and re-prefix leading '/'.
 * Warning: Must run after rejecting '..' traversal so canonical checks cannot be bypassed.
 */
function normalizeAbsolutePosixPath(raw: string): string {
  const segments = raw.split('/').filter((seg) => seg.length > 0 && seg !== '.')
  return `/${segments.join('/')}`
}

/**
 * Validates an absolute POSIX log file path and blocks traversal or sensitive credential files.
 * Formula: Require leading '/', reject control chars and '..', normalize slashes/'.', then block sensitive paths.
 * Warning: Always pair with quotePosix() and '--' before passing to remote commands.
 */
export function validateRemoteLogPath(rawPath: unknown): string {
  if (typeof rawPath !== 'string') {
    throw new Error('Invalid parameter "path": must be a non-empty string.')
  }
  const value = rawPath.trim()
  if (!value || value.length > 512) {
    throw new Error('Invalid parameter "path": must be 1 to 512 characters.')
  }
  if (!value.startsWith('/')) {
    throw new Error('Invalid parameter "path": must be an absolute POSIX path starting with "/".')
  }
  if (CONTROL_CHAR_PATTERN.test(value)) {
    throw new Error('Invalid parameter "path": control characters and newlines are not allowed.')
  }
  if (PATH_TRAVERSAL_PATTERN.test(value)) {
    throw new Error('Invalid parameter "path": path traversal ("..") is not allowed.')
  }
  const normalized = normalizeAbsolutePosixPath(value)
  if (normalized === '/') {
    throw new Error('Invalid parameter "path": must point to a file, not "/".')
  }
  for (const blocked of BLOCKED_SENSITIVE_PATH_PATTERNS) {
    if (blocked.test(normalized)) {
      throw new Error('Access denied: reading credential or private key files is not permitted.')
    }
  }
  return normalized
}

/**
 * Validates a single-line grep search pattern.
 * Formula: Require non-empty string <= 256 chars with no NUL, CR, or LF characters.
 * Warning: Always pass via '-e <quotePosix(pattern)>' so patterns starting with '-' stay data.
 */
export function validateGrepPattern(rawPattern: unknown): string {
  if (typeof rawPattern !== 'string') {
    throw new Error('Invalid parameter "pattern": must be a non-empty string.')
  }
  if (rawPattern.length === 0 || rawPattern.length > 256) {
    throw new Error('Invalid parameter "pattern": must be 1 to 256 characters.')
  }
  if (/[\x00\r\n]/.test(rawPattern)) {
    throw new Error('Invalid parameter "pattern": NUL or newline characters are not allowed.')
  }
  return rawPattern
}

/**
 * Validates a Docker container name or ID against strict character allowlist.
 * Formula: Match /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/ preventing leading '-' and shell chars.
 * Warning: Rejects spaces, quotes, and metacharacters before quoting.
 */
export function validateDockerContainer(rawContainer: unknown): string {
  if (typeof rawContainer !== 'string') {
    throw new Error('Invalid parameter "container": must be a non-empty string.')
  }
  const value = rawContainer.trim()
  if (!DOCKER_CONTAINER_PATTERN.test(value)) {
    throw new Error(
      'Invalid parameter "container": use only letters, digits, ".", "_", or "-" (must not start with "-").'
    )
  }
  return value
}

/**
 * Validates an optional Docker --since duration or ISO-8601 timestamp.
 * Formula: Match /^[0-9][A-Za-z0-9:T.+-]{0,63}$/ when provided.
 * Warning: Rejects leading '-' and shell metacharacters.
 */
export function validateDockerSince(rawSince: unknown): string | undefined {
  if (rawSince === undefined) return undefined
  if (typeof rawSince !== 'string') {
    throw new Error('Invalid parameter "since": must be a string.')
  }
  const value = rawSince.trim()
  if (!value) return undefined
  if (!DOCKER_SINCE_PATTERN.test(value)) {
    throw new Error(
      'Invalid parameter "since": use a duration like "10m"/"2h" or an ISO-8601 timestamp.'
    )
  }
  return value
}

/**
 * Validates a systemd unit or service name against strict character allowlist.
 * Formula: Match /^[A-Za-z0-9][A-Za-z0-9_.@:-]{0,127}$/ supporting template units like app@prod.service.
 * Warning: Rejects '/', whitespace, leading '-', and shell metacharacters.
 */
export function validateServiceName(rawService: unknown): string {
  if (typeof rawService !== 'string') {
    throw new Error('Invalid parameter "service": must be a non-empty string.')
  }
  const value = rawService.trim()
  if (!SYSTEMD_SERVICE_PATTERN.test(value)) {
    throw new Error(
      'Invalid parameter "service": use a valid systemd unit name (letters, digits, ".", "_", "@", ":", "-").'
    )
  }
  return value
}

/**
 * Resolves a target VPS host by exact ID or unique case-insensitive display name.
 * Formula: Prefer exact host.id match, then unique host.name match; error on ambiguity or miss.
 * Warning: Never falls back to fuzzy partial matching to avoid querying the wrong production server.
 */
export function resolveTargetHost(hosts: readonly StoredVpsHost[], rawVps: unknown): StoredVpsHost {
  if (typeof rawVps !== 'string' || !rawVps.trim()) {
    throw new Error('Invalid parameter "vps": provide a VPS ID or exact name from vps_list.')
  }
  const needle = rawVps.trim()
  const byId = hosts.find((h) => h.id === needle)
  if (byId) return byId

  const lower = needle.toLowerCase()
  const byName = hosts.filter((h) => h.name.toLowerCase() === lower)
  if (byName.length === 1) return byName[0]
  if (byName.length > 1) {
    const ids = byName.map((h) => `${h.name} (${h.id})`).join(', ')
    throw new Error(`Ambiguous VPS name "${needle}". Specify one of these IDs: ${ids}`)
  }
  throw new Error(`VPS "${needle}" not found. Call vps_list first to view saved VPS hosts.`)
}

function sudoPrefix(useSudo: boolean): string[] {
  return useSudo ? ['sudo', '-n'] : []
}

/**
 * Builds a shell-safe remote read-only tail command.
 * Formula: [sudo -n] tail -n <lines> -- <quotePosix(path)>.
 * Warning: Assumes path and lines have been validated; never interpolates unquoted strings.
 */
export function buildTailLogCommand(params: {
  path: string
  lines: number
  useSudo: boolean
}): string {
  return [...sudoPrefix(params.useSudo), 'tail', '-n', String(params.lines), '--', quotePosix(params.path)].join(' ')
}

/**
 * Builds a shell-safe remote read-only grep command capped to trailing maxLines matches.
 * Formula: [sudo -n] grep -a [-F|-E] [-i] [-n] [-C <n>] -e <quotePosix(pattern)> -- <quotePosix(path)> | tail -n <maxLines>.
 * Warning: Hardcodes the tail pipe to bound remote transfer size; all user tokens are POSIX single-quoted.
 */
export function buildGrepLogCommand(params: {
  path: string
  pattern: string
  fixedStrings: boolean
  ignoreCase: boolean
  lineNumbers: boolean
  contextLines: number
  maxLines: number
  useSudo: boolean
}): string {
  const parts: string[] = [
    ...sudoPrefix(params.useSudo),
    'grep',
    '-a',
    params.fixedStrings ? '-F' : '-E'
  ]
  if (params.ignoreCase) parts.push('-i')
  if (params.lineNumbers) parts.push('-n')
  if (params.contextLines > 0) parts.push('-C', String(params.contextLines))
  parts.push('-e', quotePosix(params.pattern), '--', quotePosix(params.path))
  return `${parts.join(' ')} | tail -n ${params.maxLines}`
}

/**
 * Builds a shell-safe remote read-only docker logs command.
 * Formula: [sudo -n] docker logs --tail <tail> [--timestamps] [--since <since>] -- <container>.
 * Warning: Never passes --follow (-f) so the command always terminates cleanly.
 */
export function buildDockerLogsCommand(params: {
  container: string
  tail: number
  since?: string
  timestamps: boolean
  useSudo: boolean
}): string {
  const parts: string[] = [...sudoPrefix(params.useSudo), 'docker', 'logs', '--tail', String(params.tail)]
  if (params.timestamps) parts.push('--timestamps')
  if (params.since) parts.push('--since', quotePosix(params.since))
  parts.push('--', quotePosix(params.container))
  return parts.join(' ')
}

/**
 * Builds a shell-safe remote read-only systemctl status command.
 * Formula: [sudo -n] systemctl status --no-pager --full -n <lines> -- <service>.
 * Warning: Uses --no-pager to guarantee non-interactive termination.
 */
export function buildServiceStatusCommand(params: {
  service: string
  lines: number
  useSudo: boolean
}): string {
  return [
    ...sudoPrefix(params.useSudo),
    'systemctl',
    'status',
    '--no-pager',
    '--full',
    '-n',
    String(params.lines),
    '--',
    quotePosix(params.service)
  ].join(' ')
}

/**
 * Builds a shell-safe remote read-only journalctl command for one systemd unit.
 * Formula: [sudo -n] journalctl --no-pager -u <service> -n <lines> --output=short-iso.
 * Warning: Never passes -f/--follow so the call always finishes within timeout.
 */
export function buildServiceJournalCommand(params: {
  service: string
  lines: number
  useSudo: boolean
}): string {
  return [
    ...sudoPrefix(params.useSudo),
    'journalctl',
    '--no-pager',
    '-u',
    quotePosix(params.service),
    '-n',
    String(params.lines),
    '--output=short-iso'
  ].join(' ')
}

function textResult(text: string, isError = false): McpToolCallResult {
  return isError
    ? { content: [{ type: 'text', text }], isError: true }
    : { content: [{ type: 'text', text }] }
}

function formatHostHeader(host: StoredVpsHost): string {
  return `${host.name} (${host.id} · ${host.username}@${host.host}:${host.port})`
}

function formatCommandFailure(host: StoredVpsHost, label: string, res: SshExecResult): McpToolCallResult {
  const reason = res.timedOut
    ? `Timed out while running ${label} on ${formatHostHeader(host)}.`
    : `${label} failed on ${formatHostHeader(host)} (exit code ${res.exitCode}).`
  const details = res.stderr.trim() || res.stdout.trim()
  return textResult(details ? `${reason}\n${details}` : reason, true)
}

/**
 * Executes one of the 5 read-only VPS Manager MCP tools against live plugin storage/secrets.
 * Formula: Validate tool arguments strictly, resolve host, run read-only command, format safe output.
 * Warning: Never returns passwords, passphrases, keyText, or local keyPath in any tool response.
 */
export async function executeMcpTool(
  toolName: string,
  rawArgs: unknown,
  ctx: McpToolContext
): Promise<McpToolCallResult> {
  const args = asRecord(rawArgs)

  try {
    if (toolName === 'vps_list') {
      const query = asOptionalString(args.query, 'query')?.toLowerCase() ?? ''
      const group = asOptionalString(args.group, 'group') ?? ''
      const tag = asOptionalString(args.tag, 'tag')?.toLowerCase() ?? ''
      const hosts = await ctx.listHosts()

      const filtered = hosts
        .filter((h) => {
          if (group && h.group !== group) return false
          if (tag && !h.tags.some((t) => t.toLowerCase() === tag)) return false
          if (!query) return true
          return (
            h.id.toLowerCase().includes(query) ||
            h.name.toLowerCase().includes(query) ||
            h.host.toLowerCase().includes(query) ||
            h.username.toLowerCase().includes(query) ||
            h.group.toLowerCase().includes(query) ||
            h.notes.toLowerCase().includes(query) ||
            h.tags.some((t) => t.toLowerCase().includes(query))
          )
        })
        .map((h) => ({
          id: h.id,
          name: h.name,
          group: h.group,
          tags: h.tags,
          host: h.host,
          port: h.port,
          username: h.username,
          authMethod: h.authMethod,
          authReady: h.authReady,
          authStatus: h.authStatusLabel,
          notes: h.notes,
          pinned: h.pinned
        }))

      return textResult(JSON.stringify({ count: filtered.length, hosts: filtered }, null, 2))
    }

    if (toolName === 'vps_tail_log') {
      const path = validateRemoteLogPath(args.path)
      const lines = validateBoundedInt(args.lines, 100, 1, 1000, 'lines')
      const useSudo = asOptionalBoolean(args.useSudo, false, 'useSudo')
      const timeoutSeconds = validateBoundedInt(args.timeoutSeconds, 15, 3, 30, 'timeoutSeconds')

      const hosts = await ctx.getStoredHosts()
      const host = resolveTargetHost(hosts, args.vps)
      const cmd = buildTailLogCommand({ path, lines, useSudo })
      const res = await ctx.execRemoteOnHost(host, cmd, timeoutSeconds * 1000)

      if (res.timedOut || res.exitCode !== 0) {
        return formatCommandFailure(host, `tail ${path}`, res)
      }

      const header = `[vps_tail_log] ${formatHostHeader(host)} | path=${path} | lines=${lines}${res.truncated ? ' | truncated=true' : ''}`
      const body = res.stdout.trimEnd() || '(file is empty)'
      return textResult(`${header}\n${body}`)
    }

    if (toolName === 'vps_grep_log') {
      const path = validateRemoteLogPath(args.path)
      const pattern = validateGrepPattern(args.pattern)
      const fixedStrings = asOptionalBoolean(args.fixedStrings, true, 'fixedStrings')
      const ignoreCase = asOptionalBoolean(args.ignoreCase, true, 'ignoreCase')
      const lineNumbers = asOptionalBoolean(args.lineNumbers, true, 'lineNumbers')
      const contextLines = validateBoundedInt(args.contextLines, 0, 0, 10, 'contextLines')
      const maxLines = validateBoundedInt(args.maxLines, 200, 1, 1000, 'maxLines')
      const useSudo = asOptionalBoolean(args.useSudo, false, 'useSudo')
      const timeoutSeconds = validateBoundedInt(args.timeoutSeconds, 15, 3, 30, 'timeoutSeconds')

      const hosts = await ctx.getStoredHosts()
      const host = resolveTargetHost(hosts, args.vps)
      const cmd = buildGrepLogCommand({
        path,
        pattern,
        fixedStrings,
        ignoreCase,
        lineNumbers,
        contextLines,
        maxLines,
        useSudo
      })
      const res = await ctx.execRemoteOnHost(host, cmd, timeoutSeconds * 1000)

      if (res.timedOut || res.exitCode !== 0) {
        return formatCommandFailure(host, `grep ${path}`, res)
      }
      if (!res.stdout.trim() && res.stderr.trim()) {
        return textResult(
          `grep ${path} failed on ${formatHostHeader(host)}.\n${res.stderr.trim()}`,
          true
        )
      }

      const header = `[vps_grep_log] ${formatHostHeader(host)} | path=${path} | maxLines=${maxLines}${res.truncated ? ' | truncated=true' : ''}`
      const body = res.stdout.trimEnd() || '(no matching lines)'
      const warning = res.stderr.trim() ? `\n[stderr]\n${res.stderr.trim()}` : ''
      return textResult(`${header}\n${body}${warning}`)
    }

    if (toolName === 'vps_docker_logs') {
      const container = validateDockerContainer(args.container)
      const tail = validateBoundedInt(args.tail, 100, 1, 1000, 'tail')
      const since = validateDockerSince(args.since)
      const timestamps = asOptionalBoolean(args.timestamps, true, 'timestamps')
      const useSudo = asOptionalBoolean(args.useSudo, false, 'useSudo')
      const timeoutSeconds = validateBoundedInt(args.timeoutSeconds, 15, 3, 30, 'timeoutSeconds')

      const hosts = await ctx.getStoredHosts()
      const host = resolveTargetHost(hosts, args.vps)
      const cmd = buildDockerLogsCommand({ container, tail, since, timestamps, useSudo })
      const res = await ctx.execRemoteOnHost(host, cmd, timeoutSeconds * 1000)

      if (res.timedOut || res.exitCode !== 0) {
        return formatCommandFailure(host, `docker logs ${container}`, res)
      }

      const header = `[vps_docker_logs] ${formatHostHeader(host)} | container=${container} | tail=${tail}${since ? ` | since=${since}` : ''}${res.truncated ? ' | truncated=true' : ''}`
      const sections: string[] = []
      if (res.stdout.trim()) sections.push(res.stdout.trimEnd())
      if (res.stderr.trim()) {
        sections.push(sections.length > 0 ? `[stderr]\n${res.stderr.trimEnd()}` : res.stderr.trimEnd())
      }
      const body = sections.length > 0 ? sections.join('\n') : '(no container logs)'
      return textResult(`${header}\n${body}`)
    }

    if (toolName === 'vps_service_status') {
      const service = validateServiceName(args.service)
      const lines = validateBoundedInt(args.lines, 30, 0, 200, 'lines')
      const includeJournal = asOptionalBoolean(args.includeJournal, false, 'includeJournal')
      const useSudo = asOptionalBoolean(args.useSudo, false, 'useSudo')
      const timeoutSeconds = validateBoundedInt(args.timeoutSeconds, 15, 3, 30, 'timeoutSeconds')

      const hosts = await ctx.getStoredHosts()
      const host = resolveTargetHost(hosts, args.vps)
      const statusCmd = buildServiceStatusCommand({ service, lines, useSudo })
      const statusRes = await ctx.execRemoteOnHost(host, statusCmd, timeoutSeconds * 1000)

      // systemctl status returns 0 (active), 1-3 (dead/inactive/failed) with valid status output.
      const validStatusExit =
        !statusRes.timedOut &&
        (statusRes.exitCode === 0 ||
          ((statusRes.exitCode === 1 || statusRes.exitCode === 2 || statusRes.exitCode === 3) &&
            statusRes.stdout.trim().length > 0))

      if (!validStatusExit) {
        return formatCommandFailure(host, `systemctl status ${service}`, statusRes)
      }

      const header = `[vps_service_status] ${formatHostHeader(host)} | service=${service} | exitCode=${statusRes.exitCode}${statusRes.truncated ? ' | truncated=true' : ''}`
      const chunks: string[] = [header, statusRes.stdout.trimEnd()]

      if (includeJournal && lines > 0) {
        const journalCmd = buildServiceJournalCommand({ service, lines, useSudo })
        const journalRes = await ctx.execRemoteOnHost(host, journalCmd, timeoutSeconds * 1000)
        if (!journalRes.timedOut && journalRes.exitCode === 0) {
          chunks.push('[journalctl]', journalRes.stdout.trimEnd() || '(no journal entries)')
        } else {
          const errDetail = journalRes.stderr.trim() || `exit code ${journalRes.exitCode}`
          chunks.push(`[journalctl unavailable: ${errDetail}]`)
        }
      }

      return textResult(chunks.join('\n'))
    }

    return textResult(`Unknown MCP tool: "${toolName}".`, true)
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err)
    return textResult(message, true)
  }
}

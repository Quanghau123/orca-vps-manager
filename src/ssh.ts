import { execFileSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { chmodSync, existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { tmpdir, userInfo } from 'node:os'
import { join } from 'node:path'
import type { AuthMethod, InstallCommandHint, SshBinaryStatus } from './protocol'

const SHELL_METACHAR_PATTERN = /[\s"'`$&|;<>()\\*?[\]{}!~]/

function unrefTimer(timer: unknown): void {
  if (timer && typeof (timer as { unref?: () => void }).unref === 'function') {
    ;(timer as { unref: () => void }).unref()
  }
}

export type AskpassServerHandle = {
  port: number
  token: string
  url: string
  isDisposed: () => boolean
  dispose: () => Promise<void>
}

export type TempFileHandle = {
  path: string
  dirPath: string
  isDisposed: () => boolean
  dispose: () => void
}

export type SshLaunchParams = {
  sshBinaryPath: string
  host: string
  port: number
  username: string
  authMethod: AuthMethod
  keyPath?: string | null
  askpassScriptPath?: string | null
  platform?: NodeJS.Platform
}

export type DetectSshDeps = {
  existsSync?: (path: string) => boolean
  execFileSync?: (file: string, args: readonly string[]) => string
}

export type TempKeyDeps = {
  applyWindowsAcl?: (keyPath: string, username: string) => void
  username?: string
}

/**
 * Returns OS-specific installation instructions when OpenSSH client is missing.
 * Formula: Select primary hint for target platform and list remaining OS hints.
 * Warning: Keeps hints purely informational; never executes package managers.
 */
export function getSshInstallHints(platform: NodeJS.Platform = process.platform): {
  primary: InstallCommandHint
  others: InstallCommandHint[]
} {
  const hints: Record<'win32' | 'darwin' | 'linux', InstallCommandHint> = {
    win32: {
      os: 'Windows (PowerShell Admin)',
      command: 'Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0'
    },
    darwin: {
      os: 'macOS (Xcode CLT)',
      command: 'xcode-select --install'
    },
    linux: {
      os: 'Linux (Ubuntu/Debian)',
      command: 'sudo apt update && sudo apt install -y openssh-client'
    }
  }
  const key = platform === 'win32' || platform === 'darwin' ? platform : 'linux'
  const primary = hints[key]
  const others = (Object.entries(hints) as [keyof typeof hints, InstallCommandHint][])
    .filter(([k]) => k !== key)
    .map(([, v]) => v)
  return { primary, others }
}

/**
 * Detects an available OpenSSH client binary on the current host.
 * Formula: Probe PATH via where/which, then fall back to standard OS locations.
 * Warning: Never throws when ssh is absent; returns available=false with install hints.
 */
export function detectSshBinary(
  platform: NodeJS.Platform = process.platform,
  deps: DetectSshDeps = {}
): SshBinaryStatus {
  const checkExists = deps.existsSync ?? existsSync
  const runExec =
    deps.execFileSync ??
    ((file: string, args: readonly string[]) =>
      execFileSync(file, args, { encoding: 'utf8', timeout: 3000, windowsHide: true }))
  const installHints = getSshInstallHints(platform)

  const probeCmd = platform === 'win32' ? 'where.exe' : 'which'
  try {
    const out = runExec(probeCmd, ['ssh'])
    const firstLine = out
      .split(/\r?\n/)
      .map((line) => line.trim())
      .find((line) => line.length > 0 && checkExists(line))
    if (firstLine) {
      return { available: true, path: firstLine, installHints }
    }
  } catch {
    // Fallback to well-known OS binary paths below.
  }

  const fallbacks =
    platform === 'win32'
      ? ['C:\\Windows\\System32\\OpenSSH\\ssh.exe']
      : ['/usr/bin/ssh', '/usr/local/bin/ssh', '/opt/homebrew/bin/ssh']

  for (const candidate of fallbacks) {
    if (checkExists(candidate)) {
      return { available: true, path: candidate, installHints }
    }
  }

  return { available: false, path: null, installHints }
}

/**
 * Starts a loopback one-time HTTP responder for SSH_ASKPASS in RAM only.
 * Formula: Generate 32-byte hex token; serve secret once with 200, then wipe & close.
 * Warning: Never writes secretValue to disk; unref timer prevents hanging worker exit.
 */
export async function createOneTimeAskpassServer(
  secretValue: string,
  ttlMs = 30_000
): Promise<AskpassServerHandle> {
  const token = randomBytes(32).toString('hex')
  let secret: string | null = secretValue
  let consumed = false
  let disposed = false
  let timer: ReturnType<typeof setTimeout> | null = null

  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const reqUrl = req.url ?? '/'
    const qIdx = reqUrl.indexOf('?')
    const pathname = qIdx >= 0 ? reqUrl.slice(0, qIdx) : reqUrl
    const queryStr = qIdx >= 0 ? reqUrl.slice(qIdx + 1) : ''
    const params = new URLSearchParams(queryStr)
    const headerToken = typeof req.headers['x-orca-token'] === 'string' ? req.headers['x-orca-token'] : ''
    const suppliedToken = params.get('token') ?? headerToken

    if (req.method !== 'GET' || pathname !== '/askpass') {
      res.statusCode = 404
      res.end('Not Found')
      return
    }
    if (consumed || disposed || secret === null) {
      res.statusCode = 410
      res.end('Gone')
      return
    }
    if (suppliedToken !== token) {
      res.statusCode = 403
      res.end('Forbidden')
      return
    }

    // Burn-after-read: wipe secret from RAM immediately after single response.
    const payload = secret
    consumed = true
    secret = null
    if (timer !== null) {
      clearTimeout(timer)
      timer = null
    }
    res.statusCode = 200
    res.setHeader('Content-Type', 'text/plain; charset=utf-8')
    res.setHeader('Cache-Control', 'no-store')
    res.end(payload)
    disposed = true
    server.close()
  })

  await new Promise<void>((resolve, reject) => {
    const onErr = (err: Error) => reject(err)
    server.listen(0, '127.0.0.1', () => resolve())
    void onErr
  })

  const addr = server.address()
  if (!addr || typeof addr === 'string') {
    server.close()
    throw new Error('Không khởi tạo được cổng loopback cho SSH_ASKPASS.')
  }

  const dispose = (): Promise<void> => {
    if (timer !== null) {
      clearTimeout(timer)
      timer = null
    }
    secret = null
    consumed = true
    if (disposed) return Promise.resolve()
    disposed = true
    return new Promise((resolve) => {
      server.close(() => resolve())
    })
  }

  timer = setTimeout(() => {
    void dispose()
  }, ttlMs)
  unrefTimer(timer)
  server.unref()

  return {
    port: addr.port,
    token,
    url: `http://127.0.0.1:${addr.port}/askpass?token=${token}`,
    isDisposed: () => disposed,
    dispose
  }
}

/**
 * Writes a temporary SSH_ASKPASS helper script referencing only the loopback URL + token.
 * Formula: Create isolated temp dir, write .cmd (win32) or .sh (0700 POSIX), auto-clean on TTL.
 * Warning: Must never embed raw passwords or passphrases into the generated script file.
 */
export function createAskpassScript(
  port: number,
  token: string,
  platform: NodeJS.Platform = process.platform,
  ttlMs = 35_000
): TempFileHandle {
  const dirPath = mkdtempSync(join(tmpdir(), 'orca-vps-ask-'))
  const url = `http://127.0.0.1:${port}/askpass?token=${token}`
  let disposed = false
  let timer: ReturnType<typeof setTimeout> | null = null

  const filePath =
    platform === 'win32' ? join(dirPath, 'askpass.cmd') : join(dirPath, 'askpass.sh')

  if (platform === 'win32') {
    const psFallback = `[Console]::Out.Write((Invoke-WebRequest -UseBasicParsing -Uri '${url}').Content)`
    const content = [
      '@echo off',
      `if exist "%SystemRoot%\\System32\\curl.exe" (`,
      `  "%SystemRoot%\\System32\\curl.exe" -fsS --max-time 5 "${url}"`,
      `) else (`,
      `  powershell.exe -NoProfile -NonInteractive -Command "${psFallback}"`,
      `)`,
      ''
    ].join('\r\n')
    writeFileSync(filePath, content, { encoding: 'utf8' })
  } else {
    const content = [
      '#!/bin/sh',
      'if command -v curl >/dev/null 2>&1; then',
      `  exec curl -fsS --max-time 5 "${url}"`,
      'fi',
      `exec wget -qO- "${url}"`,
      ''
    ].join('\n')
    writeFileSync(filePath, content, { encoding: 'utf8', mode: 0o700 })
    chmodSync(filePath, 0o700)
  }

  const dispose = (): void => {
    if (timer !== null) {
      clearTimeout(timer)
      timer = null
    }
    if (disposed) return
    disposed = true
    try {
      rmSync(dirPath, { recursive: true, force: true })
    } catch {
      // Ignore cleanup errors if temp dir was already removed by OS.
    }
  }

  timer = setTimeout(dispose, ttlMs)
  unrefTimer(timer)

  return {
    path: filePath,
    dirPath,
    isDisposed: () => disposed,
    dispose
  }
}

/**
 * Writes a pasted SSH private key to a restricted temporary file with auto-cleanup.
 * Formula: Normalize CRLF to LF + single trailing newline; lock permissions to current user only.
 * Warning: OpenSSH rejects keys with open ACLs; always clean up on timer or worker deactivate.
 */
export function createTempPrivateKeyFile(
  rawKeyText: string,
  platform: NodeJS.Platform = process.platform,
  ttlMs = 20_000,
  deps: TempKeyDeps = {}
): TempFileHandle {
  const trimmed = rawKeyText.trim()
  if (!trimmed) {
    throw new Error('Nội dung SSH Private Key không được để trống.')
  }
  const normalized = `${rawKeyText.replace(/\r\n?/g, '\n').trimEnd()}\n`
  const dirPath = mkdtempSync(join(tmpdir(), 'orca-vps-key-'))
  const filePath = join(dirPath, 'id_key')
  let disposed = false
  let timer: ReturnType<typeof setTimeout> | null = null

  const dispose = (): void => {
    if (timer !== null) {
      clearTimeout(timer)
      timer = null
    }
    if (disposed) return
    disposed = true
    try {
      rmSync(dirPath, { recursive: true, force: true })
    } catch {
      // Best-effort temp cleanup.
    }
  }

  try {
    writeFileSync(filePath, normalized, { encoding: 'utf8', mode: 0o600 })
    if (platform === 'win32') {
      const currentUser = deps.username ?? process.env.USERNAME ?? userInfo().username
      const applyAcl =
        deps.applyWindowsAcl ??
        ((targetPath: string, user: string) => {
          execFileSync('icacls', [targetPath, '/inheritance:r', '/grant:r', `${user}:F`], {
            encoding: 'utf8',
            timeout: 5000,
            windowsHide: true
          })
        })
      applyAcl(filePath, currentUser)
    } else {
      chmodSync(filePath, 0o600)
    }
  } catch (err) {
    dispose()
    throw err
  }

  timer = setTimeout(dispose, ttlMs)
  unrefTimer(timer)

  return {
    path: filePath,
    dirPath,
    isDisposed: () => disposed,
    dispose
  }
}

function quotePosix(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`
}

function quotePowerShell(value: string): string {
  return `'${value.replace(/'/g, "''")}'`
}

/**
 * Builds the SSH CLI argument list for a host and authentication mode.
 * Formula: Force IdentitiesOnly=yes for keys and PubkeyAuthentication=no for passwords.
 * Warning: Validates host, username, and port bounds to prevent argument/shell injection.
 */
export function buildSshArgs(params: Omit<SshLaunchParams, 'sshBinaryPath' | 'askpassScriptPath' | 'platform'>): string[] {
  const host = params.host.trim()
  const username = params.username.trim()
  if (!host || SHELL_METACHAR_PATTERN.test(host)) {
    throw new Error('Địa chỉ IP/Hostname không hợp lệ.')
  }
  if (!username || SHELL_METACHAR_PATTERN.test(username)) {
    throw new Error('Tên đăng nhập (Username) không hợp lệ.')
  }
  if (!Number.isInteger(params.port) || params.port < 1 || params.port > 65535) {
    throw new Error('Cổng (Port) phải nằm trong khoảng 1–65535.')
  }

  const args: string[] = ['-o', 'StrictHostKeyChecking=accept-new', '-p', String(params.port)]
  if (params.authMethod === 'key_file' || params.authMethod === 'key_text') {
    const keyPath = params.keyPath?.trim()
    if (!keyPath) {
      throw new Error('Thiếu đường dẫn tệp SSH Key.')
    }
    args.push('-i', keyPath, '-o', 'IdentitiesOnly=yes')
  } else if (params.authMethod === 'password') {
    args.push('-o', 'PubkeyAuthentication=no', '-o', 'NumberOfPasswordPrompts=1')
  }

  args.push(`${username}@${host}`)
  return args
}

/**
 * Builds a shell-safe terminal command string to launch OpenSSH with optional SSH_ASKPASS.
 * Formula: Use PowerShell -EncodedCommand on win32 (safe in both cmd & pwsh) and env on POSIX.
 * Warning: Never embeds secrets directly in the command string; only references askpass script.
 */
export function buildSshLaunchCommand(params: SshLaunchParams): string {
  const platform = params.platform ?? process.platform
  const args = buildSshArgs(params)

  if (platform === 'win32') {
    const statements: string[] = []
    if (params.askpassScriptPath) {
      statements.push(`$env:SSH_ASKPASS = ${quotePowerShell(params.askpassScriptPath)}`)
      statements.push(`$env:SSH_ASKPASS_REQUIRE = 'force'`)
      statements.push(`$env:DISPLAY = 'orca:0'`)
    }
    const invokeArgs = args.map(quotePowerShell).join(' ')
    statements.push(`& ${quotePowerShell(params.sshBinaryPath)} ${invokeArgs}`)
    const script = statements.join('; ')
    const encoded = Buffer.from(script, 'utf16le').toString('base64')
    return `powershell -NoProfile -EncodedCommand ${encoded}`
  }

  const sshInvocation = [quotePosix(params.sshBinaryPath), ...args.map(quotePosix)].join(' ')
  if (!params.askpassScriptPath) {
    return sshInvocation
  }

  return [
    'env',
    `SSH_ASKPASS=${quotePosix(params.askpassScriptPath)}`,
    'SSH_ASKPASS_REQUIRE=force',
    'DISPLAY=orca:0',
    sshInvocation
  ].join(' ')
}

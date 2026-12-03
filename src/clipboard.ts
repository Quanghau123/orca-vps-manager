import { execFileSync } from 'node:child_process'

export type ClipboardExecRunner = (file: string, args: string[], input: string) => void

function defaultClipboardRunner(file: string, args: string[], input: string): void {
  execFileSync(file, args, {
    input,
    encoding: 'utf8',
    timeout: 5000,
    windowsHide: true
  })
}

/**
 * Writes text to the operating system clipboard across Windows, macOS, and Linux.
 * Formula: PowerShell UTF-8 Set-Clipboard (fallback clip.exe) on win32, pbcopy on darwin, wl-copy/xclip/xsel on linux.
 * Warning: Uses stdin pipe rather than CLI args to support multi-line commands and avoid shell escaping.
 */
export function writeOsClipboard(
  text: string,
  platform: NodeJS.Platform = process.platform,
  execRunner: ClipboardExecRunner = defaultClipboardRunner
): void {
  if (platform === 'win32') {
    const psScript =
      '[Console]::InputEncoding = [System.Text.Encoding]::UTF8; Set-Clipboard -Value ([Console]::In.ReadToEnd())'
    const encoded = Buffer.from(psScript, 'utf16le').toString('base64')
    try {
      execRunner('powershell.exe', ['-NoProfile', '-NonInteractive', '-EncodedCommand', encoded], text)
      return
    } catch {
      execRunner('clip.exe', [], text)
      return
    }
  }

  if (platform === 'darwin') {
    execRunner('pbcopy', [], text)
    return
  }

  const linuxTools: [string, string[]][] = [
    ['wl-copy', []],
    ['xclip', ['-selection', 'clipboard']],
    ['xsel', ['--clipboard', '--input']]
  ]
  for (const [cmd, args] of linuxTools) {
    try {
      execRunner(cmd, args, text)
      return
    } catch {
      // Try next clipboard utility on Linux desktop/Wayland/X11.
    }
  }
  throw new Error('Không tìm thấy công cụ clipboard hệ thống (wl-copy, xclip hoặc xsel).')
}

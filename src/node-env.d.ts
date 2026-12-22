// Minimal ambient Node.js declarations so tsc --noEmit passes without external @types/node.
declare namespace NodeJS {
  type Platform = 'aix' | 'android' | 'darwin' | 'freebsd' | 'haiku' | 'linux' | 'openbsd' | 'sunos' | 'win32' | 'cygwin' | 'netbsd'
  interface ProcessEnv {
    [key: string]: string | undefined
  }
  interface Process {
    readonly platform: Platform
    readonly env: ProcessEnv
  }
}

declare const process: NodeJS.Process

declare class Buffer extends Uint8Array {
  static from(input: string, encoding?: string): Buffer
  static from(input: Uint8Array): Buffer
  static concat(list: readonly Uint8Array[], totalLength?: number): Buffer
  static byteLength(input: string | Uint8Array, encoding?: string): number
  toString(encoding?: string): string
}

declare module 'node:crypto' {
  export function randomBytes(size: number): Buffer
}

declare module 'node:os' {
  export function tmpdir(): string
  export function userInfo(): { username: string }
}

declare module 'node:path' {
  export function join(...paths: string[]): string
  export function resolve(...paths: string[]): string
  export function dirname(p: string): string
  export function basename(p: string): string
}

declare module 'node:fs' {
  export function existsSync(path: string): boolean
  export function statSync(path: string): { mode: number }
  export function readFileSync(path: string, encoding: 'utf8'): string
  export function writeFileSync(path: string, data: string | Uint8Array, options?: { encoding?: string; mode?: number }): void
  export function chmodSync(path: string, mode: number): void
  export function unlinkSync(path: string): void
  export function mkdtempSync(prefix: string): string
  export function rmSync(path: string, options?: { recursive?: boolean; force?: boolean }): void
}

declare module 'node:child_process' {
  export interface ExecFileOptions {
    encoding?: string
    timeout?: number
    maxBuffer?: number
    windowsHide?: boolean
    env?: NodeJS.ProcessEnv
  }
  export interface ExecFileSyncOptions {
    encoding?: string
    timeout?: number
    windowsHide?: boolean
    input?: string
  }
  export type ExecFileError = Error & {
    code?: number | string | null
    killed?: boolean
    signal?: string | null
  }
  export type ExecFileCallback = (error: ExecFileError | null, stdout: string, stderr: string) => void
  export function execFile(file: string, args: readonly string[], options: ExecFileOptions, callback: ExecFileCallback): void
  export function execFileSync(file: string, args: readonly string[], options?: ExecFileSyncOptions): string
}

declare module 'node:http' {
  export interface IncomingMessage {
    method?: string
    url?: string
    headers: Record<string, string | string[] | undefined>
    on(event: 'data', listener: (chunk: Buffer | string) => void): this
    on(event: 'end', listener: () => void): this
    on(event: 'error', listener: (err: Error) => void): this
    resume(): this
    destroy(error?: Error): this
  }
  export interface ServerResponse {
    statusCode: number
    setHeader(name: string, value: string): void
    end(chunk?: string): void
  }
  export interface AddressInfo {
    port: number
    address: string
    family: string
  }
  export interface Server {
    listen(port: number, host: string, cb?: () => void): this
    close(cb?: (err?: Error) => void): this
    closeIdleConnections?(): void
    closeAllConnections?(): void
    address(): AddressInfo | string | null
    unref(): this
    on(event: 'error', listener: (err: Error & { code?: string }) => void): this
    off(event: 'error', listener: (err: Error & { code?: string }) => void): this
  }
  export function createServer(listener: (req: IncomingMessage, res: ServerResponse) => void): Server
}

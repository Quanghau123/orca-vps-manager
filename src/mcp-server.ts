import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { executeMcpTool, MCP_TOOLS, type McpToolContext } from './mcp-tools'

export const DEFAULT_MCP_HOST = '127.0.0.1'
export const DEFAULT_MCP_PORT = 47821
export const DEFAULT_MCP_PATH = '/mcp'

const MAX_BODY_BYTES = 256 * 1024
const SUPPORTED_PROTOCOL_VERSIONS = ['2025-06-18', '2025-03-26', '2024-11-05'] as const
const DEFAULT_PROTOCOL_VERSION = '2025-03-26'

const ALLOWED_HOST_PATTERN = /^(?:127\.0\.0\.1|localhost|\[::1\])(?::\d{1,5})?$/i
const ALLOWED_ORIGIN_PATTERN = /^(?:null|https?:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::\d{1,5})?)$/i

export type VpsMcpServerOptions = {
  context: McpToolContext
  host?: string
  port?: number
  path?: string
  serverVersion?: string
}

export type VpsMcpServerHandle = {
  host: string
  port: number
  path: string
  url: string
  isDisposed: () => boolean
  dispose: () => Promise<void>
}

type JsonRpcId = string | number | null

type JsonRpcRequest = {
  jsonrpc?: unknown
  id?: unknown
  method?: unknown
  params?: unknown
}

type JsonRpcResponse =
  | { jsonrpc: '2.0'; id: JsonRpcId; result: unknown }
  | { jsonrpc: '2.0'; id: JsonRpcId; error: { code: number; message: string } }

function isValidJsonRpcId(value: unknown): value is JsonRpcId {
  return typeof value === 'string' || typeof value === 'number' || value === null
}

function sendJson(res: ServerResponse, statusCode: number, body: unknown): void {
  res.statusCode = statusCode
  res.setHeader('Content-Type', 'application/json; charset=utf-8')
  res.setHeader('Cache-Control', 'no-store')
  res.end(JSON.stringify(body))
}

function sendEmpty(res: ServerResponse, statusCode: number, allow?: string): void {
  res.statusCode = statusCode
  res.setHeader('Cache-Control', 'no-store')
  if (allow) {
    res.setHeader('Allow', allow)
  }
  res.end()
}

function isAllowedHostAndOrigin(req: IncomingMessage): boolean {
  const hostHeader = typeof req.headers.host === 'string' ? req.headers.host.trim() : ''
  if (hostHeader && !ALLOWED_HOST_PATTERN.test(hostHeader)) {
    return false
  }
  const originHeader = typeof req.headers.origin === 'string' ? req.headers.origin.trim() : ''
  if (originHeader && !ALLOWED_ORIGIN_PATTERN.test(originHeader)) {
    return false
  }
  return true
}

function readRequestBody(req: IncomingMessage, maxBytes: number): Promise<string> {
  return new Promise((resolve, reject) => {
    const contentLengthHeader = req.headers['content-length']
    const declaredLength =
      typeof contentLengthHeader === 'string' ? Number(contentLengthHeader) : NaN
    if (Number.isFinite(declaredLength) && declaredLength > maxBytes) {
      req.resume()
      reject(
        Object.assign(new Error('Request body exceeds 256 KiB limit.'), {
          statusCode: 413
        })
      )
      return
    }

    const chunks: Buffer[] = []
    let totalBytes = 0
    let tooLarge = false
    let settled = false

    const fail = (err: Error & { statusCode?: number }) => {
      if (settled) return
      settled = true
      reject(err)
    }

    req.on('data', (chunk: Buffer | string) => {
      if (settled || tooLarge) return
      const buf = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk
      totalBytes += buf.length
      if (totalBytes > maxBytes) {
        tooLarge = true
        chunks.length = 0
        return
      }
      chunks.push(buf)
    })

    req.on('end', () => {
      if (settled) return
      if (tooLarge) {
        fail(
          Object.assign(new Error('Request body exceeds 256 KiB limit.'), {
            statusCode: 413
          })
        )
        return
      }
      settled = true
      resolve(Buffer.concat(chunks, totalBytes).toString('utf8'))
    })

    req.on('error', (err) => {
      fail(err)
    })
  })
}

function negotiateProtocolVersion(rawVersion: unknown): string {
  if (
    typeof rawVersion === 'string' &&
    (SUPPORTED_PROTOCOL_VERSIONS as readonly string[]).includes(rawVersion)
  ) {
    return rawVersion
  }
  return DEFAULT_PROTOCOL_VERSION
}

async function handleRpcMessage(
  raw: unknown,
  ctx: McpToolContext,
  serverVersion: string
): Promise<JsonRpcResponse | null> {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    return {
      jsonrpc: '2.0',
      id: null,
      error: { code: -32600, message: 'Invalid Request' }
    }
  }

  const msg = raw as JsonRpcRequest
  const hasId = Object.prototype.hasOwnProperty.call(msg, 'id') && msg.id !== undefined
  const id: JsonRpcId = hasId && isValidJsonRpcId(msg.id) ? msg.id : null

  if (msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') {
    return hasId
      ? { jsonrpc: '2.0', id, error: { code: -32600, message: 'Invalid Request' } }
      : null
  }

  // Notifications carry no id and receive no JSON-RPC response payload.
  if (!hasId) {
    return null
  }

  const params =
    typeof msg.params === 'object' && msg.params !== null && !Array.isArray(msg.params)
      ? (msg.params as Record<string, unknown>)
      : {}

  if (msg.method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: negotiateProtocolVersion(params.protocolVersion),
        capabilities: {
          tools: { listChanged: false }
        },
        serverInfo: {
          name: 'vps-manager',
          version: serverVersion
        }
      }
    }
  }

  if (msg.method === 'ping') {
    return { jsonrpc: '2.0', id, result: {} }
  }

  if (msg.method === 'tools/list') {
    return {
      jsonrpc: '2.0',
      id,
      result: { tools: MCP_TOOLS }
    }
  }

  if (msg.method === 'tools/call') {
    const toolName = typeof params.name === 'string' ? params.name : ''
    if (!toolName) {
      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32602, message: 'Missing required parameter: name' }
      }
    }
    if (
      params.arguments !== undefined &&
      (typeof params.arguments !== 'object' ||
        params.arguments === null ||
        Array.isArray(params.arguments))
    ) {
      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32602, message: 'Invalid parameter: arguments must be an object' }
      }
    }
    const result = await executeMcpTool(toolName, params.arguments, ctx)
    return { jsonrpc: '2.0', id, result }
  }

  return {
    jsonrpc: '2.0',
    id,
    error: { code: -32601, message: `Method not found: ${msg.method}` }
  }
}

/**
 * Starts the local loopback Streamable HTTP MCP server for Orca VPS Manager.
 * Formula: Bind 127.0.0.1 only, enforce Host/Origin/size checks, serve JSON-RPC 2.0 on POST /mcp.
 * Warning: Always dispose() on worker deactivate; unrefs server so tests and shutdown never hang.
 */
export async function startVpsMcpServer(
  options: VpsMcpServerOptions
): Promise<VpsMcpServerHandle> {
  const host = options.host ?? DEFAULT_MCP_HOST
  const requestedPort = options.port ?? DEFAULT_MCP_PORT
  const endpointPath = options.path ?? DEFAULT_MCP_PATH
  const serverVersion = options.serverVersion ?? '0.2.0'
  let disposed = false

  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    void (async () => {
      if (!isAllowedHostAndOrigin(req)) {
        sendJson(res, 403, { error: 'Forbidden host or origin' })
        return
      }

      const rawUrl = req.url ?? '/'
      const queryIndex = rawUrl.indexOf('?')
      const pathname = queryIndex >= 0 ? rawUrl.slice(0, queryIndex) : rawUrl
      if (pathname !== endpointPath) {
        sendJson(res, 404, { error: 'Not Found' })
        return
      }

      const method = (req.method ?? '').toUpperCase()
      if (method === 'GET') {
        sendEmpty(res, 405, 'POST, DELETE')
        return
      }
      if (method === 'DELETE') {
        sendEmpty(res, 204)
        return
      }
      if (method !== 'POST') {
        sendEmpty(res, 405, 'POST, DELETE')
        return
      }

      let rawBody = ''
      try {
        rawBody = await readRequestBody(req, MAX_BODY_BYTES)
      } catch (err) {
        const status =
          typeof err === 'object' && err !== null && 'statusCode' in err
            ? Number((err as { statusCode?: unknown }).statusCode)
            : 400
        sendJson(res, status === 413 ? 413 : 400, {
          jsonrpc: '2.0',
          id: null,
          error: {
            code: -32700,
            message: err instanceof Error ? err.message : 'Failed to read request body'
          }
        })
        return
      }

      let parsed: unknown
      try {
        parsed = JSON.parse(rawBody)
      } catch {
        sendJson(res, 400, {
          jsonrpc: '2.0',
          id: null,
          error: { code: -32700, message: 'Parse error: invalid JSON' }
        })
        return
      }

      if (Array.isArray(parsed)) {
        if (parsed.length === 0) {
          sendJson(res, 400, {
            jsonrpc: '2.0',
            id: null,
            error: { code: -32600, message: 'Invalid Request: empty batch' }
          })
          return
        }
        const responses = (
          await Promise.all(parsed.map((item) => handleRpcMessage(item, options.context, serverVersion)))
        ).filter((item): item is JsonRpcResponse => item !== null)
        if (responses.length === 0) {
          sendEmpty(res, 202)
          return
        }
        sendJson(res, 200, responses)
        return
      }

      const response = await handleRpcMessage(parsed, options.context, serverVersion)
      if (response === null) {
        sendEmpty(res, 202)
        return
      }
      sendJson(res, 200, response)
    })().catch(() => {
      try {
        sendJson(res, 500, {
          jsonrpc: '2.0',
          id: null,
          error: { code: -32603, message: 'Internal server error' }
        })
      } catch {
        // Response socket already closed.
      }
    })
  })

  await new Promise<void>((resolve, reject) => {
    const onError = (err: Error & { code?: string }) => {
      server.off('error', onError)
      reject(err)
    }
    server.on('error', onError)
    server.listen(requestedPort, host, () => {
      server.off('error', onError)
      resolve()
    })
  })

  const addr = server.address()
  if (!addr || typeof addr === 'string') {
    server.close()
    throw new Error('Failed to bind local loopback address for VPS Manager MCP server.')
  }

  server.unref()

  const dispose = (): Promise<void> => {
    if (disposed) return Promise.resolve()
    disposed = true
    return new Promise((resolve) => {
      server.close(() => resolve())
      server.closeIdleConnections?.()
      server.closeAllConnections?.()
    })
  }

  return {
    host,
    port: addr.port,
    path: endpointPath,
    url: `http://${host}:${addr.port}${endpointPath}`,
    isDisposed: () => disposed,
    dispose
  }
}

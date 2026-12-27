import { assert, mockHost, mountWorker, test } from 'orca/testing'
import {
  buildDockerLogsCommand,
  buildGrepLogCommand,
  buildServiceJournalCommand,
  buildServiceStatusCommand,
  buildTailLogCommand,
  validateDockerContainer,
  validateDockerSince,
  validateGrepPattern,
  validateRemoteLogPath,
  validateServiceName
} from './mcp-tools'
import { startVpsMcpServer, type VpsMcpServerHandle } from './mcp-server'
import {
  buildSshExecArgs,
  runSshReadOnlyCommand,
  sanitizeSensitiveOutput,
  type SshExecParams
} from './ssh'
import { createWorker } from './worker'

function createFakeBinary() {
  return {
    available: true,
    path: 'C:\\Windows\\System32\\OpenSSH\\ssh.exe',
    installHints: {
      primary: { os: 'Windows', command: 'Add-WindowsCapability' },
      others: []
    }
  }
}

async function rpcPost(
  url: string,
  payload: unknown,
  headers: Record<string, string> = {}
): Promise<{ status: number; json: unknown; text: string }> {
  const res = await fetch(url, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
      ...headers
    },
    body: typeof payload === 'string' ? payload : JSON.stringify(payload)
  })
  const text = await res.text()
  let json: unknown = null
  try {
    json = text ? JSON.parse(text) : null
  } catch {
    json = null
  }
  return { status: res.status, json, text }
}

test('MCP validators and command builders block injection, traversal, and credential paths', () => {
  assert.equal(validateRemoteLogPath('/var/log/nginx/error.log'), '/var/log/nginx/error.log')
  assert.equal(validateRemoteLogPath('/home/deploy/my app/error.log'), '/home/deploy/my app/error.log')
  assert.equal(validateRemoteLogPath('/var/log//nginx/./error.log'), '/var/log/nginx/error.log')

  // Reject relative paths, root path, traversal, control characters, and sensitive files (including slash/dot bypasses).
  assert.throws(() => validateRemoteLogPath('var/log/syslog'), /absolute POSIX path/)
  assert.throws(() => validateRemoteLogPath('/'), /not "\/"/)
  assert.throws(() => validateRemoteLogPath('/var/log/../../etc/passwd'), /traversal/)
  assert.throws(() => validateRemoteLogPath('/var/log/app.log\nrm -rf /'), /control characters/)
  assert.throws(() => validateRemoteLogPath('/etc/shadow'), /Access denied/)
  assert.throws(() => validateRemoteLogPath('//etc//shadow'), /Access denied/)
  assert.throws(() => validateRemoteLogPath('/./etc/./shadow-'), /Access denied/)
  assert.throws(() => validateRemoteLogPath('/etc/sudoers'), /Access denied/)
  assert.throws(() => validateRemoteLogPath('/etc/sudoers.d/deploy'), /Access denied/)
  assert.throws(() => validateRemoteLogPath('/etc/ssl/private/server.crt'), /Access denied/)
  assert.throws(() => validateRemoteLogPath('/root/.ssh/id_ed25519'), /Access denied/)
  assert.throws(() => validateRemoteLogPath('/opt/certs/server.pem'), /Access denied/)
  assert.throws(() => validateRemoteLogPath('/opt/certs/tls.key'), /Access denied/)
  assert.throws(() => validateRemoteLogPath('/proc/1/environ'), /Access denied/)
  assert.throws(() => validateRemoteLogPath('//proc/self//environ'), /Access denied/)
  assert.throws(() => validateRemoteLogPath('/srv/app/.env'), /Access denied/)
  assert.throws(() => validateRemoteLogPath('/srv/app/.env.production'), /Access denied/)
  assert.throws(() => validateRemoteLogPath('/home/deploy/.aws/credentials'), /Access denied/)
  assert.throws(() => validateRemoteLogPath('/home/deploy/.kube/config'), /Access denied/)
  assert.throws(() => validateRemoteLogPath('/home/deploy/.docker/config.json'), /Access denied/)
  assert.throws(() => validateRemoteLogPath('/home/deploy/.pgpass'), /Access denied/)

  // Reject shell injection in container, since, service, and pattern inputs.
  assert.equal(validateDockerContainer('api-worker_1.prod'), 'api-worker_1.prod')
  assert.throws(() => validateDockerContainer('-f'), /container/)
  assert.throws(() => validateDockerContainer('app; rm -rf /'), /container/)
  assert.throws(() => validateDockerContainer('$(whoami)'), /container/)

  assert.equal(validateDockerSince('15m'), '15m')
  assert.equal(validateDockerSince('2026-12-22T08:00:00Z'), '2026-12-22T08:00:00Z')
  assert.throws(() => validateDockerSince('--follow'), /since/)
  assert.throws(() => validateDockerSince('10m; id'), /since/)

  assert.equal(validateServiceName('nginx.service'), 'nginx.service')
  assert.equal(validateServiceName('worker@prod.service'), 'worker@prod.service')
  assert.throws(() => validateServiceName('-f'), /service/)
  assert.throws(() => validateServiceName('nginx && reboot'), /service/)
  assert.throws(() => validateServiceName('../nginx'), /service/)

  assert.throws(() => validateGrepPattern(''), /pattern/)
  assert.throws(() => validateGrepPattern('err\nwhoami'), /newline/)

  // Adversarial patterns and paths with single quotes must remain strictly POSIX single-quoted.
  assert.equal(
    buildTailLogCommand({ path: "/var/log/o'reilly.log", lines: 50, useSudo: false }),
    "tail -n 50 -- '/var/log/o'\\''reilly.log'"
  )
  assert.equal(
    buildGrepLogCommand({
      path: '/var/log/app.log',
      pattern: "'; rm -rf / #",
      fixedStrings: true,
      ignoreCase: true,
      lineNumbers: true,
      contextLines: 2,
      maxLines: 100,
      useSudo: true
    }),
    "sudo -n grep -a -F -i -n -C 2 -e ''\\''; rm -rf / #' -- '/var/log/app.log' | tail -n 100"
  )
  assert.equal(
    buildDockerLogsCommand({
      container: 'api_1',
      tail: 80,
      since: '30m',
      timestamps: true,
      useSudo: false
    }),
    "docker logs --tail 80 --timestamps --since '30m' -- 'api_1'"
  )
  assert.equal(
    buildServiceStatusCommand({ service: 'nginx', lines: 25, useSudo: true }),
    "sudo -n systemctl status --no-pager --full -n 25 -- 'nginx'"
  )
  assert.equal(
    buildServiceJournalCommand({ service: 'nginx', lines: 25, useSudo: false }),
    "journalctl --no-pager -u 'nginx' -n 25 --output=short-iso"
  )
})

test('buildSshExecArgs and runSshReadOnlyCommand prevent option injection and redact secrets', async () => {
  // Leading '-' in username or host must be rejected.
  assert.throws(() =>
    buildSshExecArgs({
      host: '-oProxyCommand=evil',
      port: 22,
      username: 'deploy',
      authMethod: 'key_file',
      keyPath: '/keys/id_ed25519',
      remoteCommand: 'tail -n 10 -- /var/log/syslog'
    })
  )
  assert.throws(() =>
    buildSshExecArgs({
      host: '10.0.0.5',
      port: 22,
      username: '-oProxyCommand=evil',
      authMethod: 'key_file',
      keyPath: '/keys/id_ed25519',
      remoteCommand: 'tail -n 10 -- /var/log/syslog'
    })
  )

  // Key auth without askpass enables BatchMode=yes and places '--' before destination.
  const keyArgs = buildSshExecArgs({
    host: '10.0.0.5',
    port: 2222,
    username: 'deploy',
    authMethod: 'key_file',
    keyPath: '/keys/id_ed25519',
    remoteCommand: "tail -n 10 -- '/var/log/syslog'"
  })
  assert.equal(keyArgs.includes('BatchMode=yes'), true)
  assert.equal(keyArgs[keyArgs.length - 3], '--')
  assert.equal(keyArgs[keyArgs.length - 2], 'deploy@10.0.0.5')

  // Password auth with askpass must NOT set BatchMode=yes.
  const pwArgs = buildSshExecArgs({
    host: '10.0.0.5',
    port: 22,
    username: 'deploy',
    authMethod: 'password',
    askpassScriptPath: '/tmp/askpass.sh',
    remoteCommand: "tail -n 10 -- '/var/log/syslog'"
  })
  assert.equal(pwArgs.includes('BatchMode=yes'), false)
  assert.equal(pwArgs.includes('PubkeyAuthentication=no'), true)

  // Output redaction strips private keys, literal passwords, and temp script paths.
  const cleaned = sanitizeSensitiveOutput(
    'debug: -----BEGIN OPENSSH PRIVATE KEY-----\nabc123\n-----END OPENSSH PRIVATE KEY----- pass=S3cr3t! path=/tmp/askpass.sh',
    ['S3cr3t!', '/tmp/askpass.sh']
  )
  assert.equal(cleaned.includes('abc123'), false)
  assert.equal(cleaned.includes('S3cr3t!'), false)
  assert.equal(cleaned.includes('/tmp/askpass.sh'), false)
  assert.match(cleaned, /\[REDACTED_PRIVATE_KEY\]/)

  // runSshReadOnlyCommand passes SSH_ASKPASS via env, preserves exit code, and redacts stderr.
  let seenEnv: NodeJS.ProcessEnv | undefined
  const res = await runSshReadOnlyCommand(
    {
      sshBinaryPath: '/usr/bin/ssh',
      host: '10.0.0.5',
      port: 22,
      username: 'deploy',
      authMethod: 'password',
      askpassScriptPath: '/tmp/orca-ask/askpass.sh',
      remoteCommand: "tail -n 10 -- '/var/log/syslog'",
      redactSecrets: ['TopSecretPass99']
    },
    {
      execFileFn: (_file, _args, opts, cb) => {
        seenEnv = opts.env
        const err = Object.assign(new Error('exit 3'), { code: 3 })
        cb(err, 'line ok', 'auth err TopSecretPass99 /tmp/orca-ask/askpass.sh')
      }
    }
  )
  assert.equal(seenEnv?.SSH_ASKPASS, '/tmp/orca-ask/askpass.sh')
  assert.equal(seenEnv?.SSH_ASKPASS_REQUIRE, 'force')
  assert.equal(res.exitCode, 3)
  assert.equal(res.timedOut, false)
  assert.equal(res.stderr.includes('TopSecretPass99'), false)
  assert.equal(res.stderr.includes('/tmp/orca-ask/askpass.sh'), false)
})

test('Streamable HTTP MCP server handles protocol lifecycle, batching, and Host/Origin/size guards', async () => {
  const handle = await startVpsMcpServer({
    port: 0,
    context: {
      listHosts: async () => [],
      getStoredHosts: async () => [],
      execRemoteOnHost: async () => ({
        stdout: '',
        stderr: '',
        exitCode: 0,
        timedOut: false,
        truncated: false
      })
    }
  })

  try {
    // GET -> 405 Method Not Allowed, DELETE -> 204 No Content, wrong path -> 404.
    const getRes = await fetch(handle.url, { method: 'GET' })
    assert.equal(getRes.status, 405)
    const delRes = await fetch(handle.url, { method: 'DELETE' })
    assert.equal(delRes.status, 204)
    const notFound = await fetch(`http://127.0.0.1:${handle.port}/wrong`, { method: 'POST' })
    assert.equal(notFound.status, 404)

    // Cross-origin browser request blocked with 403.
    const badOrigin = await rpcPost(
      handle.url,
      { jsonrpc: '2.0', id: 1, method: 'ping' },
      { Origin: 'https://evil.example.com' }
    )
    assert.equal(badOrigin.status, 403)

    // Initialize + notifications/initialized + ping + tools/list + unknown method + invalid JSON.
    const init = await rpcPost(handle.url, {
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: { protocolVersion: '2025-06-18', clientInfo: { name: 'test', version: '1.0' } }
    })
    assert.equal(init.status, 200)
    const initBody = init.json as { result: { protocolVersion: string; serverInfo: { name: string } } }
    assert.equal(initBody.result.protocolVersion, '2025-06-18')
    assert.equal(initBody.result.serverInfo.name, 'vps-manager')

    const notif = await rpcPost(handle.url, {
      jsonrpc: '2.0',
      method: 'notifications/initialized'
    })
    assert.equal(notif.status, 202)

    const batch = await rpcPost(handle.url, [
      { jsonrpc: '2.0', id: 'p1', method: 'ping' },
      { jsonrpc: '2.0', method: 'notifications/cancelled' },
      { jsonrpc: '2.0', id: 'u1', method: 'unknown/method' }
    ])
    assert.equal(batch.status, 200)
    const batchItems = batch.json as { id: string; result?: unknown; error?: { code: number } }[]
    assert.equal(batchItems.length, 2)
    assert.deepEqual(batchItems[0], { jsonrpc: '2.0', id: 'p1', result: {} })
    assert.equal(batchItems[1].error?.code, -32601)

    const badJson = await rpcPost(handle.url, '{not-json')
    assert.equal(badJson.status, 400)

    // Non-object tools/call arguments must fail with JSON-RPC -32602 Invalid Params.
    const badArgs = await rpcPost(handle.url, {
      jsonrpc: '2.0',
      id: 'bad-args',
      method: 'tools/call',
      params: { name: 'vps_list', arguments: ['not-an-object'] }
    })
    assert.equal(badArgs.status, 200)
    assert.equal((badArgs.json as { error?: { code: number } }).error?.code, -32602)

    const hugeBody = await rpcPost(handle.url, 'x'.repeat(270 * 1024))
    assert.equal(hugeBody.status, 413)
  } finally {
    await handle.dispose()
  }
  assert.equal(handle.isDisposed(), true)
})

test('Worker integrates MCP server reading live storage/secrets, executing all 5 tools, and cleaning ephemeral handles', async () => {
  let mcpHandle: VpsMcpServerHandle | undefined
  const executedCalls: SshExecParams[] = []
  let askpassDisposedCount = 0
  let scriptDisposedCount = 0
  let tempKeyDisposedCount = 0

  const host = mockHost()
  const workerEntry = createWorker({
    platform: 'win32',
    now: () => 2000,
    detectSshBinary: createFakeBinary,
    existsSync: (p) => p === 'C:\\keys\\prod.pem',
    mcpServer: { port: 0 },
    onMcpServerReady: (h) => {
      mcpHandle = h
    },
    askpassFactory: async () => ({
      port: 49999,
      token: 'ephemeral-token-xyz',
      url: 'http://127.0.0.1:49999/askpass?token=ephemeral-token-xyz',
      isDisposed: () => askpassDisposedCount > 0,
      dispose: async () => {
        askpassDisposedCount += 1
      }
    }),
    askpassScriptFactory: () => ({
      path: 'C:\\Temp\\askpass.cmd',
      dirPath: 'C:\\Temp',
      isDisposed: () => scriptDisposedCount > 0,
      dispose: () => {
        scriptDisposedCount += 1
      }
    }),
    tempKeyFactory: () => ({
      path: 'C:\\Temp\\id_key',
      dirPath: 'C:\\Temp',
      isDisposed: () => tempKeyDisposedCount > 0,
      dispose: () => {
        tempKeyDisposedCount += 1
      }
    }),
    runSshCommand: async (params) => {
      executedCalls.push(params)
      if (params.remoteCommand.startsWith('tail ')) {
        return {
          stdout: '2026-12-22 ERROR db timeout\n2026-12-22 INFO recovered\n',
          stderr: '',
          exitCode: 0,
          timedOut: false,
          truncated: false
        }
      }
      if (params.remoteCommand.startsWith('grep ')) {
        if (params.remoteCommand.includes('missing.log')) {
          return {
            stdout: '',
            stderr: 'grep: /var/log/missing.log: No such file or directory',
            exitCode: 0,
            timedOut: false,
            truncated: false
          }
        }
        return {
          stdout: '42:2026-12-22 ERROR db timeout\n',
          stderr: '',
          exitCode: 0,
          timedOut: false,
          truncated: false
        }
      }
      if (params.remoteCommand.startsWith('docker logs ')) {
        return {
          stdout: '2026-12-22T08:00:00Z started api\n',
          stderr: '2026-12-22T08:00:01Z WARN slow query\n',
          exitCode: 0,
          timedOut: false,
          truncated: false
        }
      }
      if (params.remoteCommand.startsWith('systemctl status ')) {
        if (params.remoteCommand.includes('ghost-svc')) {
          return {
            stdout: '',
            stderr: 'Unit ghost-svc.service could not be found.',
            exitCode: 4,
            timedOut: false,
            truncated: false
          }
        }
        return {
          stdout: '● nginx.service - Nginx HTTP Server\n   Active: inactive (dead)\n',
          stderr: '',
          exitCode: 3,
          timedOut: false,
          truncated: false
        }
      }
      if (params.remoteCommand.startsWith('journalctl ')) {
        return {
          stdout: '2026-12-22T07:59:00+0000 prod nginx[100]: stopped cleanly\n',
          stderr: '',
          exitCode: 0,
          timedOut: false,
          truncated: false
        }
      }
      return { stdout: '', stderr: '', exitCode: 0, timedOut: false, truncated: false }
    }
  })
  const worker = await mountWorker(
    {
      default: workerEntry,
      deactivate: workerEntry.cleanup
    },
    { host }
  )

  const activeMcp = mcpHandle as VpsMcpServerHandle | undefined
  assert.ok(activeMcp)
  const url = activeMcp.url

  // Seed 3 VPS hosts via normal plugin UI RPC handlers.
  const snap1 = await worker.request('vps.saveHost', {
    name: 'Prod API',
    group: 'Production',
    tags: ['api', 'nginx'],
    host: '10.0.1.10',
    port: 22,
    username: 'deploy',
    authMethod: 'password',
    password: 'SuperSecretPassword!123',
    pinned: true
  })
  const prodId = snap1.hosts[0].id

  await worker.request('vps.saveHost', {
    name: 'Staging KeyText',
    group: 'Staging',
    tags: ['docker'],
    host: '10.0.2.20',
    port: 2222,
    username: 'ubuntu',
    authMethod: 'key_text',
    keyText: '-----BEGIN OPENSSH PRIVATE KEY-----\nSECRET_KEY_BODY\n-----END OPENSSH PRIVATE KEY-----',
    passphrase: 'SecretKeyPassphrase!456'
  })

  await worker.request('vps.saveHost', {
    name: 'KeyFile Node',
    group: 'Staging',
    tags: ['worker'],
    host: '10.0.2.21',
    port: 22,
    username: 'ops',
    authMethod: 'key_file',
    keyPath: 'C:\\keys\\prod.pem'
  })

  // 1. tools/list exposes exactly the 5 read-only tools.
  const listToolsRes = await rpcPost(url, { jsonrpc: '2.0', id: 1, method: 'tools/list' })
  assert.equal(listToolsRes.status, 200)
  const listedTools = (
    listToolsRes.json as { result: { tools: { name: string; annotations: { readOnlyHint: boolean; destructiveHint: boolean } }[] } }
  ).result.tools
  assert.deepEqual(
    listedTools.map((t) => t.name),
    ['vps_list', 'vps_tail_log', 'vps_grep_log', 'vps_docker_logs', 'vps_service_status']
  )
  for (const tool of listedTools) {
    assert.equal(tool.annotations.readOnlyHint, true)
    assert.equal(tool.annotations.destructiveHint, false)
  }

  // 2. vps_list returns metadata only — zero passwords, passphrases, private keys, or local keyPaths.
  const vpsListRes = await rpcPost(url, {
    jsonrpc: '2.0',
    id: 2,
    method: 'tools/call',
    params: { name: 'vps_list', arguments: {} }
  })
  const vpsListText = (vpsListRes.json as { result: { content: { text: string }[]; isError?: boolean } }).result.content[0].text
  assert.equal(vpsListText.includes('SuperSecretPassword!123'), false)
  assert.equal(vpsListText.includes('SecretKeyPassphrase!456'), false)
  assert.equal(vpsListText.includes('SECRET_KEY_BODY'), false)
  assert.equal(vpsListText.includes('C:\\\\keys\\\\prod.pem'), false)
  assert.equal(vpsListText.includes('C:\\keys\\prod.pem'), false)
  const parsedList = JSON.parse(vpsListText) as { count: number; hosts: { id: string; name: string }[] }
  assert.equal(parsedList.count, 3)

  // Filtered vps_list by group & tag.
  const filteredRes = await rpcPost(url, {
    jsonrpc: '2.0',
    id: 3,
    method: 'tools/call',
    params: { name: 'vps_list', arguments: { group: 'Staging', tag: 'DOCKER' } }
  })
  const parsedFiltered = JSON.parse(
    (filteredRes.json as { result: { content: { text: string }[] } }).result.content[0].text
  ) as { count: number; hosts: { name: string }[] }
  assert.equal(parsedFiltered.count, 1)
  assert.equal(parsedFiltered.hosts[0].name, 'Staging KeyText')

  // 3. vps_tail_log on key_text + passphrase host disposes temp key & askpass immediately.
  const tailRes = await rpcPost(url, {
    jsonrpc: '2.0',
    id: 4,
    method: 'tools/call',
    params: {
      name: 'vps_tail_log',
      arguments: { vps: 'Staging KeyText', path: '/var/log/syslog', lines: 50 }
    }
  })
  const tailResult = (tailRes.json as { result: { content: { text: string }[]; isError?: boolean } }).result
  assert.equal(tailResult.isError, undefined)
  assert.match(tailResult.content[0].text, /ERROR db timeout/)
  assert.equal(tempKeyDisposedCount, 1)
  assert.equal(askpassDisposedCount, 1)
  assert.equal(scriptDisposedCount, 1)
  assert.equal(executedCalls[0].remoteCommand, "tail -n 50 -- '/var/log/syslog'")
  assert.equal(executedCalls[0].redactSecrets?.includes('SecretKeyPassphrase!456'), true)

  // 4. vps_grep_log handles matches and reports missing-file stderr as error.
  const grepOk = await rpcPost(url, {
    jsonrpc: '2.0',
    id: 5,
    method: 'tools/call',
    params: {
      name: 'vps_grep_log',
      arguments: { vps: prodId, path: '/var/log/app.log', pattern: 'ERROR', maxLines: 50 }
    }
  })
  const grepOkResult = (grepOk.json as { result: { content: { text: string }[]; isError?: boolean } }).result
  assert.equal(grepOkResult.isError, undefined)
  assert.match(grepOkResult.content[0].text, /42:2026-12-22 ERROR db timeout/)

  const grepMissing = await rpcPost(url, {
    jsonrpc: '2.0',
    id: 6,
    method: 'tools/call',
    params: {
      name: 'vps_grep_log',
      arguments: { vps: prodId, path: '/var/log/missing.log', pattern: 'ERROR' }
    }
  })
  const grepMissingResult = (grepMissing.json as { result: { content: { text: string }[]; isError?: boolean } }).result
  assert.equal(grepMissingResult.isError, true)
  assert.match(grepMissingResult.content[0].text, /No such file or directory/)

  // 5. vps_docker_logs returns both stdout and stderr logs from container.
  const dockerRes = await rpcPost(url, {
    jsonrpc: '2.0',
    id: 7,
    method: 'tools/call',
    params: {
      name: 'vps_docker_logs',
      arguments: { vps: 'Prod API', container: 'web-api', tail: 20, since: '10m' }
    }
  })
  const dockerResult = (dockerRes.json as { result: { content: { text: string }[]; isError?: boolean } }).result
  assert.equal(dockerResult.isError, undefined)
  assert.match(dockerResult.content[0].text, /started api/)
  assert.match(dockerResult.content[0].text, /WARN slow query/)

  // 6. vps_service_status treats exitCode=3 (inactive) as valid status + appends journalctl when requested.
  const svcRes = await rpcPost(url, {
    jsonrpc: '2.0',
    id: 8,
    method: 'tools/call',
    params: {
      name: 'vps_service_status',
      arguments: { vps: 'KeyFile Node', service: 'nginx', lines: 15, includeJournal: true }
    }
  })
  const svcResult = (svcRes.json as { result: { content: { text: string }[]; isError?: boolean } }).result
  assert.equal(svcResult.isError, undefined)
  assert.match(svcResult.content[0].text, /Active: inactive \(dead\)/)
  assert.match(svcResult.content[0].text, /\[journalctl\]/)
  assert.match(svcResult.content[0].text, /stopped cleanly/)

  // key_file calls must include host.keyPath in redactSecrets so local paths never leak via stderr.
  const keyFileCall = executedCalls.find((c) => c.keyPath === 'C:\\keys\\prod.pem')
  assert.ok(keyFileCall)
  assert.equal(keyFileCall.redactSecrets?.includes('C:\\keys\\prod.pem'), true)

  // Missing key_file error returned to MCP must also redact the local keyPath.
  let keyFilePresent = true
  const missingKeyHost = mockHost()
  let missingKeyMcp: VpsMcpServerHandle | undefined
  const missingKeyWorkerEntry = createWorker({
    platform: 'win32',
    now: () => 3000,
    detectSshBinary: createFakeBinary,
    existsSync: (p) => keyFilePresent && p === 'C:\\secret-dir\\admin_ed25519',
    mcpServer: { port: 0 },
    onMcpServerReady: (h) => {
      missingKeyMcp = h
    }
  })
  const missingKeyWorker = await mountWorker(
    { default: missingKeyWorkerEntry, deactivate: missingKeyWorkerEntry.cleanup },
    { host: missingKeyHost }
  )
  try {
    await missingKeyWorker.request('vps.saveHost', {
      name: 'Vanished Key Host',
      host: '10.0.4.40',
      port: 22,
      username: 'ops',
      authMethod: 'key_file',
      keyPath: 'C:\\secret-dir\\admin_ed25519'
    })
    keyFilePresent = false
    assert.ok(missingKeyMcp)
    const missingKeyRes = await rpcPost(missingKeyMcp.url, {
      jsonrpc: '2.0',
      id: 99,
      method: 'tools/call',
      params: { name: 'vps_tail_log', arguments: { vps: 'Vanished Key Host', path: '/var/log/syslog' } }
    })
    const missingKeyText = (
      missingKeyRes.json as { result: { content: { text: string }[]; isError?: boolean } }
    ).result
    assert.equal(missingKeyText.isError, true)
    assert.equal(missingKeyText.content[0].text.includes('C:\\secret-dir\\admin_ed25519'), false)
    assert.match(missingKeyText.content[0].text, /\[REDACTED\]/)
  } finally {
    await missingKeyWorker.deactivate()
  }

  // Service not found (exitCode=4) returns isError=true.
  const ghostSvc = await rpcPost(url, {
    jsonrpc: '2.0',
    id: 9,
    method: 'tools/call',
    params: {
      name: 'vps_service_status',
      arguments: { vps: 'KeyFile Node', service: 'ghost-svc' }
    }
  })
  assert.equal(
    (ghostSvc.json as { result: { isError?: boolean } }).result.isError,
    true
  )

  // 7. Unknown VPS and unconfigured authMethod ('none') return clean isError responses.
  const unknownVps = await rpcPost(url, {
    jsonrpc: '2.0',
    id: 10,
    method: 'tools/call',
    params: { name: 'vps_tail_log', arguments: { vps: 'Does Not Exist', path: '/var/log/syslog' } }
  })
  assert.equal((unknownVps.json as { result: { isError?: boolean } }).result.isError, true)

  await worker.request('vps.saveHost', {
    name: 'NoAuth Host',
    host: '10.0.3.30',
    port: 22,
    username: 'root',
    authMethod: 'none'
  })
  const noAuthRes = await rpcPost(url, {
    jsonrpc: '2.0',
    id: 11,
    method: 'tools/call',
    params: { name: 'vps_tail_log', arguments: { vps: 'NoAuth Host', path: '/var/log/syslog' } }
  })
  assert.equal((noAuthRes.json as { result: { isError?: boolean } }).result.isError, true)

  // Deactivating worker shuts down MCP HTTP server cleanly.
  await worker.deactivate()
  assert.equal(activeMcp.isDisposed(), true)
  await assert.rejects(fetch(url))
})

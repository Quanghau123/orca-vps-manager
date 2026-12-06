import { assert, mockHost, mountWorker, test } from 'orca/testing'
import { secretKey } from './protocol'
import { buildCleanExportBundle } from './transfer'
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

test('saves host safely, cleans old secrets on authMethod change and deleteHost', async () => {
  const main = {
    default: createWorker({
      platform: 'win32',
      now: () => 1000,
      detectSshBinary: createFakeBinary,
      existsSync: (p) => p === 'C:\\keys\\prod.pem'
    })
  }
  const host = mockHost()
  const worker = await mountWorker(main, { host })

  const snap1 = await worker.request('vps.saveHost', {
    name: 'Prod API',
    group: 'Production',
    tags: ['api', 'ubuntu', 'API'],
    host: '10.0.0.5',
    port: 22,
    username: 'deploy',
    authMethod: 'password',
    password: 'SecretPass!99',
    pinned: true
  })

  assert.equal(snap1.hosts.length, 1)
  assert.equal(snap1.hosts[0].hasPassword, true)
  assert.equal(snap1.hosts[0].authReady, true)
  assert.deepEqual(snap1.hosts[0].tags, ['api', 'ubuntu'])

  // Secrets must never appear in plain storage
  assert.equal(JSON.stringify(host.data().storage).includes('SecretPass!99'), false)

  const vpsId = snap1.hosts[0].id
  assert.equal(host.data().secrets[secretKey(vpsId, 'password')], 'SecretPass!99')

  // Switch authMethod from password to key_file: old password secret must be deleted
  const snap2 = await worker.request('vps.saveHost', {
    id: vpsId,
    name: 'Prod API',
    host: '10.0.0.5',
    port: 22,
    username: 'deploy',
    authMethod: 'key_file',
    keyPath: ' "C:\\keys\\prod.pem" ',
    passphrase: 'KeyPhrase'
  })

  assert.equal(snap2.hosts[0].authMethod, 'key_file')
  assert.equal(snap2.hosts[0].keyPath, 'C:\\keys\\prod.pem')
  assert.equal(snap2.hosts[0].hasPassword, false)
  assert.equal(snap2.hosts[0].hasPassphrase, true)
  assert.equal(host.data().secrets[secretKey(vpsId, 'password')], undefined)

  // Duplicate must not clone secrets or keep authMethod
  const snapDup = await worker.request('vps.duplicateHost', { id: vpsId })
  assert.equal(snapDup.hosts.length, 2)
  const cloned = snapDup.hosts.find((h) => h.id !== vpsId)!
  assert.equal(cloned.name, 'Prod API (Bản sao)')
  assert.equal(cloned.authMethod, 'none')
  assert.equal(cloned.authReady, false)
  assert.equal(cloned.authStatusLabel, 'Chưa có thông tin đăng nhập')

  // Delete host removes storage item and all keyring secrets
  const snapDel = await worker.request('vps.deleteHost', { id: vpsId })
  assert.equal(snapDel.hosts.length, 1)
  assert.equal(host.data().secrets[secretKey(vpsId, 'passphrase')], undefined)
  assert.equal(host.data().secrets[secretKey(vpsId, 'keyText')], undefined)

  await worker.deactivate()
})

test('blocks connect when key file missing or no workspace exists; falls back to workspace.list when readContext is null', async () => {
  let keyFilePresent = false
  let workspaces: {
    id: string
    kind: 'folder'
    name: string
    path: string
    branch: string | null
    hostId: string | null
  }[] = []

  const host = mockHost({
    results: {
      'workspace.readContext': null,
      'workspace.list': () => ({ workspaces, truncated: false }),
      'terminal.list': () => ({ terminals: [], truncated: false }),
      'terminal.create': ({ workspaceId, title }: { workspaceId: string; title?: string }) => ({
        terminalId: `term_${workspaceId}_${title}`
      }),
      'terminal.focus': () => ({ focused: true }),
      'secrets.protection': () => ({ status: 'os-keyring' })
    }
  })

  let askpassDisposed = false
  const worker = await mountWorker(
    {
      default: createWorker({
        platform: 'win32',
        detectSshBinary: createFakeBinary,
        existsSync: (p) => (p === 'C:\\keys\\app.key' ? keyFilePresent : false),
        askpassFactory: async () => ({
          port: 45555,
          token: 'tok',
          url: 'http://127.0.0.1:45555/askpass?token=tok',
          isDisposed: () => askpassDisposed,
          dispose: async () => {
            askpassDisposed = true
          }
        }),
        askpassScriptFactory: () => ({
          path: 'C:\\Temp\\askpass.cmd',
          dirPath: 'C:\\Temp',
          isDisposed: () => false,
          dispose: () => undefined
        })
      })
    },
    { host }
  )

  keyFilePresent = true
  const saved = await worker.request('vps.saveHost', {
    name: 'App 01',
    host: '192.168.1.20',
    port: 22,
    username: 'root',
    authMethod: 'key_file',
    keyPath: 'C:\\keys\\app.key'
  })
  const id = saved.hosts[0].id

  // Missing key file blocks connect before touching terminal.create
  keyFilePresent = false
  await assert.rejects(worker.request('vps.connect', { id }), /Không tìm thấy tệp SSH Key/)
  assert.equal(host.callsOf('terminal.create').length, 0)

  // Key exists, but no workspace open -> blocks connect clearly
  keyFilePresent = true
  await assert.rejects(worker.request('vps.connect', { id }), /Chưa có Workspace nào/)
  assert.equal(host.callsOf('terminal.create').length, 0)

  // Workspace list available -> fallback works and opens concurrent SSH tabs
  workspaces = [
    {
      id: 'ws_local',
      kind: 'folder',
      name: 'Gengar',
      path: 'C:\\ws\\gengar',
      branch: null,
      hostId: 'local'
    }
  ]
  const conn1 = await worker.request('vps.connect', { id })
  const conn2 = await worker.request('vps.connect', { id })
  assert.notEqual(conn1.terminalId, '')
  assert.notEqual(conn2.terminalId, '')
  assert.equal(host.callsOf('terminal.create').length, 2)
  assert.equal(host.callsOf('terminal.focus').length, 2)

  await worker.deactivate()
})

test('sends snippets with enter=false vs enter=true, copies to clipboard, and preserves secrets on import update', async () => {
  let copiedText = ''
  const host = mockHost({
    results: {
      'workspace.readContext': {
        workspaceId: 'ws_1',
        branch: 'main',
        displayName: 'Project',
        terminals: [{ id: 't1', title: 'SSH: Prod' }]
      },
      'workspace.list': {
        workspaces: [
          {
            id: 'ws_1',
            kind: 'worktree',
            name: 'Project',
            path: 'C:\\proj',
            branch: 'main',
            hostId: 'local'
          }
        ],
        truncated: false
      },
      'terminal.list': {
        terminals: [{ id: 't1', title: 'SSH: Prod' }],
        truncated: false
      },
      'terminal.sendText': { accepted: true },
      'terminal.focus': { focused: true }
    }
  })

  const worker = await mountWorker(
    {
      default: createWorker({
        detectSshBinary: createFakeBinary,
        writeClipboard: (text) => {
          copiedText = text
        }
      })
    },
    { host }
  )

  const snapHost = await worker.request('vps.saveHost', {
    name: 'Prod DB',
    host: '10.0.0.99',
    port: 22,
    username: 'postgres',
    authMethod: 'password',
    password: 'KeepMyLocalPassword'
  })

  const snapSnippet = await worker.request('vps.saveSnippet', {
    name: 'Restart Postgres',
    command: 'sudo systemctl restart postgresql',
    group: 'Database',
    tags: ['pg']
  })
  const snippetId = snapSnippet.snippets[0].id

  await worker.request('vps.copySnippet', { id: snippetId })
  assert.equal(copiedText, 'sudo systemctl restart postgresql')

  await worker.request('vps.sendSnippet', { id: snippetId, terminalId: 't1', enter: false })
  await worker.request('vps.sendSnippet', { id: snippetId, terminalId: 't1', enter: true })
  assert.deepEqual(host.callsOf('terminal.sendText'), [
    { terminalId: 't1', text: 'sudo systemctl restart postgresql', enter: false },
    { terminalId: 't1', text: 'sudo systemctl restart postgresql', enter: true }
  ])

  // Import team bundle updating metadata -> local password and authMethod must remain intact
  const teamBundle = buildCleanExportBundle(
    [
      {
        ...snapHost.hosts[0],
        notes: 'Updated notes from team'
      }
    ],
    []
  )
  const applied = await worker.request('vps.applyImport', {
    rawJson: JSON.stringify(teamBundle),
    mode: 'update_keep_secrets'
  })
  assert.equal(applied.updatedHosts, 1)
  assert.equal(applied.snapshot.hosts[0].notes, 'Updated notes from team')
  assert.equal(applied.snapshot.hosts[0].authMethod, 'password')
  assert.equal(applied.snapshot.hosts[0].hasPassword, true)
  assert.equal(
    host.data().secrets[secretKey(snapHost.hosts[0].id, 'password')],
    'KeepMyLocalPassword'
  )

  await worker.deactivate()
})

test('tracks opened SSH terminals per host and closes only that host terminals on vps.disconnect', async () => {
  let seq = 0
  let liveTerminals: { id: string; title: string }[] = []
  const closedIds: string[] = []
  const host = mockHost({
    results: {
      'workspace.readContext': {
        workspaceId: 'ws_1',
        branch: 'main',
        displayName: 'Project',
        terminals: []
      },
      'workspace.list': {
        workspaces: [
          {
            id: 'ws_1',
            kind: 'worktree',
            name: 'Project',
            path: 'C:\\proj',
            branch: 'main',
            hostId: 'local'
          }
        ],
        truncated: false
      },
      'terminal.list': () => ({ terminals: liveTerminals, truncated: false }),
      'terminal.create': ({ title }: { title?: string }) => {
        const id = `term_${++seq}`
        liveTerminals.push({ id, title: title ?? 'Terminal' })
        return { terminalId: id }
      },
      'terminal.focus': { focused: true },
      'terminal.close': ({ terminalId }: { terminalId: string }) => {
        closedIds.push(terminalId)
        liveTerminals = liveTerminals.filter((t) => t.id !== terminalId)
        return { closed: true }
      }
    }
  })

  const worker = await mountWorker(
    {
      default: createWorker({
        detectSshBinary: createFakeBinary
      })
    },
    { host }
  )

  const snapA = await worker.request('vps.saveHost', {
    name: 'VPS A',
    host: '10.0.0.1',
    port: 22,
    username: 'root',
    authMethod: 'password',
    password: 'pwA'
  })
  const idA = snapA.hosts[0].id

  const snapB = await worker.request('vps.saveHost', {
    name: 'VPS B',
    host: '10.0.0.2',
    port: 22,
    username: 'root',
    authMethod: 'password',
    password: 'pwB'
  })
  const idB = snapB.hosts.find((h) => h.name === 'VPS B')!.id

  const connA = await worker.request('vps.connect', { id: idA })
  const connB = await worker.request('vps.connect', { id: idB })
  assert.deepEqual(
    connB.snapshot.hosts.find((h) => h.id === idA)?.activeTerminalIds,
    [connA.terminalId]
  )
  assert.deepEqual(
    connB.snapshot.hosts.find((h) => h.id === idB)?.activeTerminalIds,
    [connB.terminalId]
  )

  const discA = await worker.request('vps.disconnect', { id: idA })
  assert.equal(discA.closedCount, 1)
  assert.deepEqual(closedIds, [connA.terminalId])
  assert.deepEqual(discA.snapshot.hosts.find((h) => h.id === idA)?.activeTerminalIds, [])
  assert.deepEqual(
    discA.snapshot.hosts.find((h) => h.id === idB)?.activeTerminalIds,
    [connB.terminalId]
  )

  await worker.deactivate()
})

test('enriches terminals with VPS identity across reload and sends snippet to multiple targets', async () => {
  let seq = 0
  const liveTerminals: { id: string; title: string }[] = []
  const host = mockHost({
    results: {
      'workspace.readContext': {
        workspaceId: 'ws_1',
        branch: 'main',
        displayName: 'Project',
        terminals: []
      },
      'workspace.list': {
        workspaces: [
          {
            id: 'ws_1',
            kind: 'worktree',
            name: 'Project',
            path: 'C:\\proj',
            branch: 'main',
            hostId: 'local'
          }
        ],
        truncated: false
      },
      'terminal.list': () => ({ terminals: liveTerminals, truncated: false }),
      'terminal.create': () => {
        const id = `term_${++seq}`
        // Simulate remote SSH shell overwriting terminal title via OSC sequence.
        liveTerminals.push({ id, title: `qc@ubuntu-${seq}: ~` })
        return { terminalId: id }
      },
      'terminal.focus': { focused: true },
      'terminal.sendText': { accepted: true }
    }
  })

  const worker1 = await mountWorker(
    { default: createWorker({ detectSshBinary: createFakeBinary }) },
    { host }
  )
  const snapA = await worker1.request('vps.saveHost', {
    name: 'MTC Local',
    host: '192.168.10.37',
    port: 22,
    username: 'qc',
    authMethod: 'password',
    password: 'pwA'
  })
  const idA = snapA.hosts[0].id
  const snapB = await worker1.request('vps.saveHost', {
    name: 'Staging Node',
    host: '10.0.2.15',
    port: 2222,
    username: 'deploy',
    authMethod: 'password',
    password: 'pwB'
  })
  const idB = snapB.hosts.find((h) => h.name === 'Staging Node')!.id

  const connA = await worker1.request('vps.connect', { id: idA })
  const connB = await worker1.request('vps.connect', { id: idB })
  const snpSnap = await worker1.request('vps.saveSnippet', {
    name: 'Disk Check',
    command: 'df -h'
  })
  const snippetId = snpSnap.snippets[0].id
  await worker1.deactivate()

  // Simulate plugin reload / fresh worker hydrating persisted session mapping from host storage.
  const worker2 = await mountWorker(
    { default: createWorker({ detectSshBinary: createFakeBinary }) },
    { host }
  )
  const snapAfterReload = await worker2.request('vps.refreshTerminals')
  const termA = snapAfterReload.terminals.find((t) => t.id === connA.terminalId)
  const termB = snapAfterReload.terminals.find((t) => t.id === connB.terminalId)
  assert.equal(termA?.hostName, 'MTC Local')
  assert.equal(termA?.hostAddress, 'qc@192.168.10.37:22')
  assert.equal(termB?.hostName, 'Staging Node')
  assert.equal(termB?.hostAddress, 'deploy@10.0.2.15:2222')

  const sendRes = await worker2.request('vps.sendSnippet', {
    id: snippetId,
    terminalIds: [connA.terminalId, connB.terminalId],
    enter: true
  })
  assert.equal(sendRes.sent, true)
  assert.equal(sendRes.sentCount, 2)
  assert.equal(sendRes.totalCount, 2)
  assert.deepEqual(sendRes.failedTerminalIds, [])
  assert.deepEqual(host.callsOf('terminal.sendText'), [
    { terminalId: connA.terminalId, text: 'df -h', enter: true },
    { terminalId: connB.terminalId, text: 'df -h', enter: true }
  ])

  await worker2.deactivate()
})

test('connectBatch and disconnectBatch open/close multiple selected VPSs and isolate per-host failures', async () => {
  let seq = 0
  const closedIds: string[] = []
  const liveTerminals = new Set<string>()
  const host = mockHost({
    results: {
      'workspace.readContext': {
        workspaceId: 'ws_1',
        branch: 'main',
        displayName: 'Project',
        terminals: []
      },
      'workspace.list': {
        workspaces: [
          {
            id: 'ws_1',
            kind: 'worktree',
            name: 'Project',
            path: 'C:\\proj',
            branch: 'main',
            hostId: 'local'
          }
        ],
        truncated: false
      },
      'terminal.list': () => ({
        terminals: Array.from(liveTerminals).map((id) => ({ id, title: `SSH ${id}` })),
        truncated: false
      }),
      'terminal.create': () => {
        const id = `term_batch_${++seq}`
        liveTerminals.add(id)
        return { terminalId: id }
      },
      'terminal.close': ({ terminalId }: { terminalId: string }) => {
        closedIds.push(terminalId)
        liveTerminals.delete(terminalId)
        return { closed: true }
      },
      'terminal.focus': { focused: true }
    }
  })

  const worker = await mountWorker(
    { default: createWorker({ detectSshBinary: createFakeBinary }) },
    { host }
  )

  const s1 = await worker.request('vps.saveHost', {
    name: 'Prod 1',
    group: 'Prod',
    host: '10.0.1.1',
    port: 22,
    username: 'root',
    authMethod: 'password',
    password: 'pw1'
  })
  const id1 = s1.hosts[0].id
  const s2 = await worker.request('vps.saveHost', {
    name: 'Prod 2',
    group: 'Prod',
    host: '10.0.1.2',
    port: 22,
    username: 'root',
    authMethod: 'password',
    password: 'pw2'
  })
  const id2 = s2.hosts.find((h) => h.name === 'Prod 2')!.id
  const s3 = await worker.request('vps.saveHost', {
    name: 'Broken Host',
    group: 'Prod',
    host: '10.0.1.3',
    port: 22,
    username: 'root',
    authMethod: 'none'
  })
  const id3 = s3.hosts.find((h) => h.name === 'Broken Host')!.id

  const batchConn = await worker.request('vps.connectBatch', { ids: [id1, id2, id3] })
  assert.deepEqual(batchConn.connectedIds, [id1, id2])
  assert.equal(batchConn.failed.length, 1)
  assert.equal(batchConn.failed[0].id, id3)
  assert.equal(batchConn.snapshot.hosts.find((h) => h.id === id1)?.activeTerminalIds?.length, 1)
  assert.equal(batchConn.snapshot.hosts.find((h) => h.id === id2)?.activeTerminalIds?.length, 1)

  const batchDisc = await worker.request('vps.disconnectBatch', { ids: [id1, id2] })
  assert.equal(batchDisc.closedCount, 2)
  assert.deepEqual(batchDisc.disconnectedIds, [id1, id2])
  assert.equal(closedIds.length, 2)
  assert.deepEqual(batchDisc.snapshot.hosts.find((h) => h.id === id1)?.activeTerminalIds, [])
  assert.deepEqual(batchDisc.snapshot.hosts.find((h) => h.id === id2)?.activeTerminalIds, [])

  await worker.deactivate()
})

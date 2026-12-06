import { assert, mockHost, mount, test } from 'orca/testing'
import * as panel from './panel'
import type { SaveVpsInput, SnippetSummary, VpsHostSummary, VpsSnapshot } from './protocol'
import { applyImportMerge, parseAndPreviewImport } from './transfer'

function baseSnapshot(overrides: Partial<VpsSnapshot> = {}): VpsSnapshot {
  return {
    ssh: {
      available: true,
      path: 'C:\\Windows\\System32\\OpenSSH\\ssh.exe',
      installHints: {
        primary: { os: 'Windows', command: 'Add-WindowsCapability' },
        others: [{ os: 'Linux', command: 'sudo apt install -y openssh-client' }]
      }
    },
    secretsProtection: 'os-keyring',
    focusedWorkspaceId: 'ws_1',
    selectedWorkspaceId: null,
    effectiveWorkspaceId: 'ws_1',
    workspaces: [
      {
        id: 'ws_1',
        name: 'Gengar',
        kind: 'folder',
        path: 'C:\\ws\\gengar',
        hostId: 'local',
        focused: true
      }
    ],
    terminals: [
      {
        id: 'term_1',
        title: 'SSH: Prod Web',
        workspaceId: 'ws_1',
        hostId: null,
        hostName: null,
        hostAddress: null
      }
    ],
    hosts: [],
    snippets: [],
    lastNotice: null,
    ...overrides
  }
}

function makeHostSummary(input: SaveVpsInput, id = 'vps_1'): VpsHostSummary {
  return {
    id,
    name: input.name,
    group: input.group ?? '',
    tags: typeof input.tags === 'string' ? input.tags.split(',').map((t) => t.trim()).filter(Boolean) : (input.tags ?? []),
    host: input.host,
    port: Number(input.port ?? 22),
    username: input.username,
    authMethod: input.authMethod,
    keyPath: input.keyPath ?? null,
    notes: input.notes ?? '',
    pinned: Boolean(input.pinned),
    createdAt: 1000,
    updatedAt: 1000,
    hasPassword: Boolean(input.password),
    hasPassphrase: Boolean(input.passphrase),
    hasKeyText: Boolean(input.keyText),
    keyFileExists: input.authMethod === 'key_file' && Boolean(input.keyPath),
    authReady: input.authMethod !== 'none',
    authStatusLabel: input.authMethod === 'none' ? 'Chưa có thông tin đăng nhập' : 'Sẵn sàng',
    activeTerminalIds: []
  }
}

test('creates VPS via key picker, validates invalid port, searches/filters, duplicates, and confirms delete', async () => {
  let state = baseSnapshot()
  let savedPayload: SaveVpsInput | null = null

  const host = mockHost({
    requests: {
      'vps.getSnapshot': () => state,
      'vps.pickFile': () => ({ path: 'C:\\keys\\prod_ed25519' }),
      'vps.saveHost': (input) => {
        savedPayload = input
        const created = makeHostSummary(input, `vps_${state.hosts.length + 1}`)
        state = baseSnapshot({
          hosts: [...state.hosts, created],
          lastNotice: `Đã lưu cấu hình VPS "${created.name}".`
        })
        return state
      },
      'vps.duplicateHost': ({ id }) => {
        const src = state.hosts.find((h) => h.id === id)!
        const clone: VpsHostSummary = {
          ...src,
          id: 'vps_clone',
          name: `${src.name} (Bản sao)`,
          authMethod: 'none',
          keyPath: null,
          authReady: false,
          authStatusLabel: 'Chưa có thông tin đăng nhập',
          activeTerminalIds: []
        }
        state = baseSnapshot({ hosts: [...state.hosts, clone] })
        return state
      },
      'vps.deleteHost': ({ id }) => {
        state = baseSnapshot({ hosts: state.hosts.filter((h) => h.id !== id) })
        return state
      }
    }
  })

  const view = await mount(panel, { host })
  assert.notEqual(view.find({ text: /Chưa có VPS nào/ }), null)

  await view.press({ text: 'Thêm VPS' })
  await view.type({ label: 'Tên hiển thị' }, 'Prod Web 01')
  await view.type({ label: 'Địa chỉ IP / Hostname' }, '10.0.1.10')
  await view.type({ label: 'Cổng (Port)' }, '70000', { replace: true })
  await view.type({ label: 'Tên đăng nhập (Username)' }, 'deploy')
  await view.press({ text: 'Chọn tệp khóa...' })
  await view.press({ text: 'Lưu VPS' })

  // Invalid port blocked locally with Vietnamese validation error
  assert.equal(savedPayload, null)
  assert.notEqual(view.find({ text: /1 đến 65535/ }), null)

  await view.type({ label: 'Cổng (Port)' }, '2222', { replace: true })
  await view.type({ label: 'Nhóm (Group)' }, 'Production')
  await view.type({ label: 'Thẻ (Tags)' }, 'web, nginx')
  await view.press({ text: 'Lưu VPS' })
  await view.settled()

  assert.equal((savedPayload as SaveVpsInput | null)?.keyPath, 'C:\\keys\\prod_ed25519')
  assert.notEqual(view.find({ label: 'Prod Web 01' }), null)

  // Search non-matching shows empty search state
  await view.type({ label: 'Tìm kiếm VPS' }, 'nonexistent')
  assert.notEqual(view.find({ text: /Không tìm thấy VPS phù hợp/ }), null)
  await view.press({ text: 'Xóa bộ lọc' })
  assert.notEqual(view.find({ label: 'Prod Web 01' }), null)

  // Duplicate & delete with inline confirmation
  await view.press({ label: 'Nhân bản VPS' })
  assert.notEqual(view.find({ label: 'Prod Web 01 (Bản sao)' }), null)

  const deleteButtons = view.findAll({ label: 'Xóa VPS' })
  await view.press(deleteButtons[1])
  assert.notEqual(view.find({ text: /Xóa VPS "Prod Web 01 \(Bản sao\)"\?/ }), null)
  await view.press({ text: 'Xác nhận xóa' })
  assert.equal(view.find({ label: 'Prod Web 01 (Bản sao)' }), null)

  assert.deepEqual(view.errors, [])
  assert.deepEqual(view.refusals, [])
  await view.unmount()
})

test('handles snippets paste vs dangerous command confirmation, clean export, and import merge', async () => {
  const sentCalls: { id: string; terminalId?: string; terminalIds?: string[]; enter: boolean }[] = []
  let savedFileData = ''

  const sampleHost: VpsHostSummary = {
    id: 'vps_1',
    name: 'Prod API',
    group: 'Production',
    tags: ['api'],
    host: '10.0.1.50',
    port: 22,
    username: 'root',
    authMethod: 'password',
    keyPath: null,
    notes: 'API Server',
    pinned: true,
    createdAt: 1000,
    updatedAt: 1000,
    hasPassword: true,
    hasPassphrase: false,
    hasKeyText: false,
    keyFileExists: false,
    authReady: true,
    authStatusLabel: 'Sẵn sàng',
    activeTerminalIds: []
  }

  const safeSnippet: SnippetSummary = {
    id: 'snp_1',
    name: 'Xem container',
    command: 'docker ps -a',
    group: 'Docker',
    tags: ['docker'],
    description: 'Liệt kê container',
    createdAt: 1000,
    updatedAt: 1000,
    isDangerous: false
  }

  const dangerSnippet: SnippetSummary = {
    id: 'snp_2',
    name: 'Xóa cache',
    command: 'rm -rf /tmp/cache/*',
    group: 'Bảo trì',
    tags: ['cleanup'],
    description: 'Dọn dẹp',
    createdAt: 1000,
    updatedAt: 1000,
    isDangerous: true
  }

  let state = baseSnapshot({
    hosts: [sampleHost],
    snippets: [safeSnippet, dangerSnippet]
  })

  const host = mockHost({
    results: {
      'files.saveAs': ({ data }: { data: string }) => {
        savedFileData = data
        return { status: 'saved' }
      }
    },
    requests: {
      'vps.getSnapshot': () => state,
      'vps.sendSnippet': (input) => {
        sentCalls.push(input)
        const count = input.terminalIds?.length ?? (input.terminalId ? 1 : 0)
        return { sent: true, sentCount: count, totalCount: count, failedTerminalIds: [] }
      },
      'vps.previewImport': ({ rawJson }) => parseAndPreviewImport(rawJson, state.hosts, state.snippets),
      'vps.applyImport': ({ rawJson, mode, selectedHostIndexes, selectedSnippetIndexes }) => {
        const preview = parseAndPreviewImport(rawJson, state.hosts, state.snippets)
        const merged = applyImportMerge(preview, state.hosts, state.snippets, mode, {
          selectedHostIndexes,
          selectedSnippetIndexes
        })
        state = baseSnapshot({
          hosts: merged.hosts.map((h) => ({
            ...h,
            hasPassword: h.id === 'vps_1',
            hasPassphrase: false,
            hasKeyText: false,
            keyFileExists: false,
            authReady: h.id === 'vps_1',
            authStatusLabel: h.id === 'vps_1' ? 'Sẵn sàng' : 'Chưa có thông tin đăng nhập',
            activeTerminalIds: []
          })),
          snippets: state.snippets
        })
        return {
          snapshot: state,
          addedHosts: merged.addedHosts,
          updatedHosts: merged.updatedHosts,
          skippedHosts: merged.skippedHosts,
          addedSnippets: merged.addedSnippets,
          updatedSnippets: merged.updatedSnippets,
          skippedSnippets: merged.skippedSnippets
        }
      }
    }
  })

  const view = await mount(panel, { host })

  // Switch to Snippets tab
  await view.select({ type: 'Tabs' }, 'snippets')
  const pasteButtons = view.findAll({ text: 'Dán vào Terminal' })
  await view.press(pasteButtons[0])
  assert.deepEqual(sentCalls, [{ id: 'snp_1', terminalIds: ['term_1'], enter: false }])

  // Dangerous snippet asks inline confirmation before sending enter: true
  const runButtons = view.findAll({ text: 'Chạy ngay' })
  await view.press(runButtons[1])
  assert.equal(sentCalls.length, 1)
  assert.notEqual(view.find({ text: /Xác nhận chạy lệnh rủi ro/ }), null)
  await view.press({ text: 'Xác nhận chạy ngay' })
  assert.deepEqual(sentCalls[1], { id: 'snp_2', terminalIds: ['term_1'], enter: true })

  // Switch to Export / Import tab
  await view.select({ type: 'Tabs' }, 'transfer')
  await view.press({ text: 'Xuất cấu hình (Không kèm mật khẩu)' })
  assert.ok(savedFileData.length > 0)
  assert.equal(savedFileData.includes('password'), false)
  assert.equal(savedFileData.includes('passphrase'), false)
  assert.equal(savedFileData.includes('keyText'), false)

  // Preview and apply import of a new team VPS
  const importPayload = JSON.stringify({
    version: 1,
    exportedAt: 2000,
    hosts: [
      {
        name: 'Team Staging 02',
        group: 'Staging',
        tags: ['node'],
        host: '10.0.2.88',
        port: 22,
        username: 'ubuntu',
        notes: 'Server team'
      }
    ],
    snippets: []
  })
  await view.type({ label: 'Nội dung JSON cấu hình' }, importPayload)
  await view.press({ text: 'Xem trước dữ liệu nhập' })
  assert.notEqual(view.find({ text: 'Xác nhận nhập' }), null)
  await view.press({ text: 'Xác nhận nhập' })
  await view.settled()

  assert.notEqual(view.find({ label: 'Team Staging 02' }), null)
  assert.notEqual(view.find({ text: 'Chưa có thông tin đăng nhập' }), null)
  assert.deepEqual(view.errors, [])
  assert.deepEqual(view.refusals, [])
  await view.unmount()
})

test('shows connected badge and disconnects only the selected VPS when Ngắt kết nối is pressed', async () => {
  const hostA = {
    ...makeHostSummary(
      { name: 'VPS A', host: '10.0.0.1', port: 22, username: 'root', authMethod: 'password', password: 'pw' },
      'vps_a'
    ),
    activeTerminalIds: ['term_a']
  }
  const hostB = {
    ...makeHostSummary(
      { name: 'VPS B', host: '10.0.0.2', port: 22, username: 'root', authMethod: 'password', password: 'pw' },
      'vps_b'
    ),
    activeTerminalIds: ['term_b']
  }
  let state = baseSnapshot({ hosts: [hostA, hostB] })
  const disconnectedIds: string[] = []

  const host = mockHost({
    requests: {
      'vps.getSnapshot': () => state,
      'vps.disconnect': ({ id }) => {
        disconnectedIds.push(id)
        state = baseSnapshot({
          hosts: state.hosts.map((h) => (h.id === id ? { ...h, activeTerminalIds: [] } : h)),
          lastNotice: `Đã ngắt kết nối VPS "${id}".`
        })
        return { snapshot: state, closedCount: 1 }
      }
    }
  })

  const view = await mount(panel, { host })
  assert.equal(view.findAll({ text: 'Đang kết nối' }).length, 2)
  assert.equal(view.findAll({ text: 'Ngắt kết nối' }).length, 2)

  await view.press(view.findAll({ text: 'Ngắt kết nối' })[0])
  await view.settled()

  assert.deepEqual(disconnectedIds, ['vps_a'])
  assert.equal(view.findAll({ text: 'Đang kết nối' }).length, 1)
  assert.equal(view.findAll({ text: 'Kết nối SSH' }).length, 1)
  assert.deepEqual(view.errors, [])
  assert.deepEqual(view.refusals, [])
  await view.unmount()
})

test('displays VPS name on open terminals, filters them, and runs a snippet on multiple selected VPSs', async () => {
  const sentCalls: { id: string; terminalIds?: string[]; enter: boolean }[] = []
  const snippet: SnippetSummary = {
    id: 'snp_check',
    name: 'Kiểm tra RAM',
    command: 'free -h',
    group: 'Monitor',
    tags: ['ram'],
    description: 'Xem dung lượng RAM',
    createdAt: 1000,
    updatedAt: 1000,
    isDangerous: false
  }

  const state = baseSnapshot({
    terminals: [
      {
        id: 'term_prod',
        title: 'C:\\Windows\\SYSTEM32\\cmd.exe - powershell -NoProfile -EncodedCommand JABlAG4AdgA6AFMAUwBI',
        workspaceId: 'ws_1',
        hostId: 'vps_prod',
        hostName: 'MTC Local - 192.168.10.37',
        hostAddress: 'qc@192.168.10.37:22'
      },
      {
        id: 'term_staging',
        title: 'ubuntu@ip-10-0-2-20: ~',
        workspaceId: 'ws_1',
        hostId: 'vps_staging',
        hostName: 'Staging API',
        hostAddress: 'ubuntu@10.0.2.20:2222'
      }
    ],
    snippets: [snippet]
  })

  const host = mockHost({
    requests: {
      'vps.getSnapshot': () => state,
      'vps.sendSnippet': (input) => {
        sentCalls.push(input)
        const count = input.terminalIds?.length ?? 0
        return { sent: true, sentCount: count, totalCount: count, failedTerminalIds: [] }
      }
    }
  })

  const view = await mount(panel, { host })
  await view.select({ type: 'Tabs' }, 'snippets')

  // Shows exact VPS name cleanly without raw Windows EncodedCommand launcher title
  assert.notEqual(view.find({ label: 'MTC Local - 192.168.10.37' }), null)
  assert.notEqual(view.find({ label: 'Staging API' }), null)
  assert.equal(view.find({ text: /EncodedCommand/ }), null)
  assert.notEqual(view.find({ text: 'qc@192.168.10.37:22' }), null)

  // Filter terminals by VPS name or IP
  await view.type({ label: 'Tìm Terminal đích' }, '10.0.2.20')
  assert.equal(view.find({ label: 'MTC Local - 192.168.10.37' }), null)
  assert.notEqual(view.find({ label: 'Staging API' }), null)
  await view.type({ label: 'Tìm Terminal đích' }, '', { replace: true })

  // Select all open VPS terminals and execute snippet simultaneously
  await view.press({ text: 'Chọn tất cả' })
  await view.press({ text: 'Chạy ngay' })
  assert.deepEqual(sentCalls, [
    { id: 'snp_check', terminalIds: ['term_prod', 'term_staging'], enter: true }
  ])
  assert.notEqual(view.find({ text: /2\/2 Terminal đã chọn/ }), null)

  assert.deepEqual(view.errors, [])
  assert.deepEqual(view.refusals, [])
  await view.unmount()
})

test('allows cherry-picking individual VPS and Snippets inside groups for both Export and Import', async () => {
  let savedJson = ''
  const receivedImportPayloads: {
    selectedHostIndexes?: number[]
    selectedSnippetIndexes?: number[]
  }[] = []

  const hostProdA = makeHostSummary(
    {
      name: 'Prod API',
      group: 'Production',
      host: '10.0.1.10',
      port: 22,
      username: 'root',
      authMethod: 'password',
      password: 'pw1'
    },
    'vps_prod_a'
  )
  const hostProdB = makeHostSummary(
    {
      name: 'Prod Worker',
      group: 'Production',
      host: '10.0.1.11',
      port: 22,
      username: 'root',
      authMethod: 'password',
      password: 'pw2'
    },
    'vps_prod_b'
  )
  const snpProd: SnippetSummary = {
    id: 'snp_prod_1',
    name: 'Xem log',
    command: 'tail -n 50 /var/log/syslog',
    group: 'Production',
    tags: ['log'],
    description: '',
    createdAt: 1000,
    updatedAt: 1000,
    isDangerous: false
  }

  let state = baseSnapshot({ hosts: [hostProdA, hostProdB], snippets: [snpProd] })
  const host = mockHost({
    results: {
      'files.saveAs': ({ data }: { data: string }) => {
        savedJson = data
        return { status: 'saved' }
      }
    },
    requests: {
      'vps.getSnapshot': () => state,
      'vps.previewImport': ({ rawJson }) => parseAndPreviewImport(rawJson, state.hosts, state.snippets),
      'vps.applyImport': ({ rawJson, mode, selectedHostIndexes, selectedSnippetIndexes }) => {
        receivedImportPayloads.push({ selectedHostIndexes, selectedSnippetIndexes })
        const preview = parseAndPreviewImport(rawJson, state.hosts, state.snippets)
        const merged = applyImportMerge(preview, state.hosts, state.snippets, mode, {
          selectedHostIndexes,
          selectedSnippetIndexes
        })
        state = baseSnapshot({
          hosts: merged.hosts.map((h) => ({
            ...h,
            hasPassword: false,
            hasPassphrase: false,
            hasKeyText: false,
            keyFileExists: false,
            authReady: false,
            authStatusLabel: 'Chưa có thông tin đăng nhập',
            activeTerminalIds: []
          })),
          snippets: merged.snippets.map((s) => ({ ...s, isDangerous: false }))
        })
        return {
          snapshot: state,
          addedHosts: merged.addedHosts,
          updatedHosts: merged.updatedHosts,
          skippedHosts: merged.skippedHosts,
          addedSnippets: merged.addedSnippets,
          updatedSnippets: merged.updatedSnippets,
          skippedSnippets: merged.skippedSnippets
        }
      }
    }
  })

  const view = await mount(panel, { host })
  await view.select({ type: 'Tabs' }, 'transfer')

  // Uncheck Prod Worker inside Production group before exporting
  await view.toggle({ label: '[VPS] Prod Worker' })
  assert.notEqual(view.find({ text: 'Đã chọn 1 VPS · 1 Snippet' }), null)
  await view.press({ text: 'Xuất cấu hình (Không kèm mật khẩu)' })

  const parsedExport = JSON.parse(savedJson) as {
    hosts: { name: string }[]
    snippets: { name: string }[]
  }
  assert.deepEqual(
    parsedExport.hosts.map((h) => h.name),
    ['Prod API']
  )
  assert.deepEqual(
    parsedExport.snippets.map((s) => s.name),
    ['Xem log']
  )

  // Preview import with 2 VPS and 1 Snippet in Team group, uncheck Team B, and apply
  const importBundle = JSON.stringify({
    version: 1,
    exportedAt: 2000,
    hosts: [
      {
        name: 'Team A',
        group: 'Team',
        tags: [],
        host: '10.0.2.1',
        port: 22,
        username: 'ubuntu',
        notes: ''
      },
      {
        name: 'Team B',
        group: 'Team',
        tags: [],
        host: '10.0.2.2',
        port: 22,
        username: 'ubuntu',
        notes: ''
      }
    ],
    snippets: [
      {
        name: 'Team Health',
        command: 'uptime',
        group: 'Team',
        tags: [],
        description: ''
      }
    ]
  })
  await view.type({ label: 'Nội dung JSON cấu hình' }, importBundle)
  await view.press({ text: 'Xem trước dữ liệu nhập' })
  assert.notEqual(view.find({ text: 'Sẽ nhập 2 VPS · 1 Snippet' }), null)

  await view.toggle({ label: '[VPS] Team B (Mới)' })
  assert.notEqual(view.find({ text: 'Sẽ nhập 1 VPS · 1 Snippet' }), null)
  await view.press({ text: 'Xác nhận nhập' })
  await view.settled()

  assert.deepEqual(receivedImportPayloads, [
    { selectedHostIndexes: [0], selectedSnippetIndexes: [0] }
  ])
  assert.notEqual(view.find({ label: 'Team A' }), null)
  assert.equal(view.find({ label: 'Team B' }), null)

  assert.deepEqual(view.errors, [])
  assert.deepEqual(view.refusals, [])
  await view.unmount()
})

test('allows selecting a VPS group or subset of VPSs to connect and disconnect in batch', async () => {
  const h1 = makeHostSummary(
    { name: 'Prod A', group: 'Production', host: '10.0.1.1', port: 22, username: 'root', authMethod: 'password', password: 'p1' },
    'h_1'
  )
  const h2 = makeHostSummary(
    { name: 'Prod B', group: 'Production', host: '10.0.1.2', port: 22, username: 'root', authMethod: 'password', password: 'p2' },
    'h_2'
  )
  const h3 = makeHostSummary(
    { name: 'Dev A', group: 'Staging', host: '10.0.2.1', port: 22, username: 'ubuntu', authMethod: 'password', password: 'p3' },
    'h_3'
  )

  let snap = baseSnapshot({ hosts: [h1, h2, h3] })
  const connectPayloads: string[][] = []
  const disconnectPayloads: string[][] = []

  const host = mockHost({
    requests: {
      'vps.getSnapshot': () => snap,
      'vps.connectBatch': ({ ids }) => {
        connectPayloads.push(ids)
        snap = baseSnapshot({
          hosts: snap.hosts.map((h) =>
            ids.includes(h.id) ? { ...h, activeTerminalIds: [`t_${h.id}`] } : h
          ),
          lastNotice: `Đã mở kết nối SSH tới ${ids.length} VPS đã chọn.`
        })
        return { snapshot: snap, connectedIds: ids, failed: [] }
      },
      'vps.disconnectBatch': ({ ids }) => {
        disconnectPayloads.push(ids)
        snap = baseSnapshot({
          hosts: snap.hosts.map((h) =>
            ids.includes(h.id) ? { ...h, activeTerminalIds: [] } : h
          ),
          lastNotice: `Đã ngắt kết nối ${ids.length} VPS.`
        })
        return { snapshot: snap, disconnectedIds: ids, closedCount: ids.length }
      }
    }
  })

  const view = await mount(panel, { host })

  await view.press({ text: 'Production (2)' })
  assert.notEqual(view.find({ text: 'Chọn nhiều VPS (2/3)' }), null)
  await view.toggle({ label: 'Chọn Prod B' })
  assert.notEqual(view.find({ text: 'Chọn nhiều VPS (1/3)' }), null)

  await view.press({ text: 'Kết nối đã chọn (1)' })
  assert.deepEqual(connectPayloads, [['h_1']])

  await view.press({ text: 'Ngắt đã chọn (1)' })
  assert.deepEqual(disconnectPayloads, [['h_1']])

  assert.deepEqual(view.errors, [])
  assert.deepEqual(view.refusals, [])
  await view.unmount()
})

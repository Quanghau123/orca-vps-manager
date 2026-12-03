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
    terminals: [{ id: 'term_1', title: 'SSH: Prod Web', workspaceId: 'ws_1' }],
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
  const sentCalls: { id: string; terminalId: string; enter: boolean }[] = []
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
        return { sent: true }
      },
      'vps.previewImport': ({ rawJson }) => parseAndPreviewImport(rawJson, state.hosts, state.snippets),
      'vps.applyImport': ({ rawJson, mode }) => {
        const preview = parseAndPreviewImport(rawJson, state.hosts, state.snippets)
        const merged = applyImportMerge(preview, state.hosts, state.snippets, mode)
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
  assert.deepEqual(sentCalls, [{ id: 'snp_1', terminalId: 'term_1', enter: false }])

  // Dangerous snippet asks inline confirmation before sending enter: true
  const runButtons = view.findAll({ text: 'Chạy ngay' })
  await view.press(runButtons[1])
  assert.equal(sentCalls.length, 1)
  assert.notEqual(view.find({ text: /Xác nhận chạy lệnh rủi ro/ }), null)
  await view.press({ text: 'Xác nhận chạy ngay' })
  assert.deepEqual(sentCalls[1], { id: 'snp_2', terminalId: 'term_1', enter: true })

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

import { assert, test } from 'orca/testing'
import { writeOsClipboard } from './clipboard'
import type { StoredSnippet, StoredVpsHost } from './protocol'
import { filterSnippets, hasDangerousCommand, validateSnippetInput } from './snippets'
import { applyImportMerge, buildCleanExportBundle, parseAndPreviewImport } from './transfer'

const SAMPLE_HOST: StoredVpsHost = {
  id: 'vps_1',
  name: 'Prod Web 01',
  group: 'Production',
  tags: ['web', 'nginx'],
  host: '10.0.1.10',
  port: 22,
  username: 'deploy',
  authMethod: 'password',
  keyPath: null,
  notes: 'Server chính',
  pinned: true,
  createdAt: 1000,
  updatedAt: 1000
}

const SAMPLE_SNIPPET: StoredSnippet = {
  id: 'snp_1',
  name: 'Xem log Nginx',
  command: 'sudo tail -n 100 /var/log/nginx/error.log',
  group: 'Production',
  tags: ['nginx', 'logs'],
  description: 'Theo dõi log lỗi',
  createdAt: 1000,
  updatedAt: 1000
}

test('buildCleanExportBundle strips all secrets and sensitive auth fields and supports group filtering', () => {
  const otherHost: StoredVpsHost = {
    ...SAMPLE_HOST,
    id: 'vps_2',
    name: 'Staging DB',
    group: 'Staging',
    host: '10.0.2.20',
    authMethod: 'key_file',
    keyPath: 'C:\\Users\\dev\\.ssh\\id_ed25519'
  }
  const bundleAll = buildCleanExportBundle([SAMPLE_HOST, otherHost], [SAMPLE_SNIPPET], undefined, 5000)
  const serialized = JSON.stringify(bundleAll)
  assert.equal(bundleAll.version, 1)
  assert.equal(bundleAll.hosts.length, 2)
  assert.equal(serialized.includes('password'), false)
  assert.equal(serialized.includes('passphrase'), false)
  assert.equal(serialized.includes('keyText'), false)
  assert.equal(serialized.includes('keyPath'), false)
  assert.equal(serialized.includes('authMethod'), false)
  assert.equal(serialized.includes('id_ed25519'), false)

  const filtered = buildCleanExportBundle([SAMPLE_HOST, otherHost], [SAMPLE_SNIPPET], ['Staging'])
  assert.equal(filtered.hosts.length, 1)
  assert.equal(filtered.hosts[0].name, 'Staging DB')
  assert.equal(filtered.snippets.length, 0)
})

test('parseAndPreviewImport rejects malformed JSON, wrong schema version, and invalid host fields', () => {
  const badSyntax = parseAndPreviewImport('{bad-json', [], [])
  assert.equal(badSyntax.valid, false)
  assert.notEqual(badSyntax.error, null)

  const wrongVersion = parseAndPreviewImport(JSON.stringify({ version: 99, hosts: [], snippets: [] }), [], [])
  assert.equal(wrongVersion.valid, false)

  const badPort = parseAndPreviewImport(
    JSON.stringify({
      version: 1,
      hosts: [{ name: 'Bad', host: '1.2.3.4', port: 70000, username: 'root' }],
      snippets: []
    }),
    [],
    []
  )
  assert.equal(badPort.valid, false)
  assert.match(badPort.error ?? '', /Port/)
})

test('applyImportMerge handles skip, update_keep_secrets, and duplicate modes while preserving local secrets/authMethod', () => {
  const bundle = buildCleanExportBundle(
    [
      { ...SAMPLE_HOST, notes: 'Ghi chú mới từ team', group: 'Core Prod' },
      { ...SAMPLE_HOST, id: 'vps_new', name: 'Worker 02', host: '10.0.1.11', notes: 'Mới' }
    ],
    [
      { ...SAMPLE_SNIPPET, command: 'sudo tail -n 200 /var/log/nginx/error.log' },
      { ...SAMPLE_SNIPPET, id: 'snp_new', name: 'Disk Free', command: 'df -h' }
    ]
  )
  const rawJson = JSON.stringify(bundle)
  const preview = parseAndPreviewImport(rawJson, [SAMPLE_HOST], [SAMPLE_SNIPPET])
  assert.equal(preview.valid, true)
  assert.equal(preview.newHostsCount, 1)
  assert.equal(preview.duplicateHostsCount, 1)
  assert.equal(preview.newSnippetsCount, 1)
  assert.equal(preview.duplicateSnippetsCount, 1)

  const skipOut = applyImportMerge(preview, [SAMPLE_HOST], [SAMPLE_SNIPPET], 'skip', {
    now: () => 2000,
    idGenerator: (p, seq) => `${p}_test_${seq}`
  })
  assert.equal(skipOut.hosts.length, 2)
  assert.equal(skipOut.skippedHosts, 1)
  assert.equal(skipOut.addedHosts, 1)
  assert.equal(skipOut.hosts[1].authMethod, 'none')

  const updateOut = applyImportMerge(preview, [SAMPLE_HOST], [SAMPLE_SNIPPET], 'update_keep_secrets', {
    now: () => 3000,
    idGenerator: (p, seq) => `${p}_test_${seq}`
  })
  assert.equal(updateOut.hosts.length, 2)
  assert.equal(updateOut.updatedHosts, 1)
  assert.equal(updateOut.hosts[0].notes, 'Ghi chú mới từ team')
  assert.equal(updateOut.hosts[0].group, 'Core Prod')
  assert.equal(updateOut.hosts[0].authMethod, 'password')
  assert.equal(updateOut.hosts[0].pinned, true)
  assert.equal(updateOut.snippets[0].command, 'sudo tail -n 200 /var/log/nginx/error.log')

  const dupOut = applyImportMerge(preview, [SAMPLE_HOST], [SAMPLE_SNIPPET], 'duplicate', {
    now: () => 4000,
    idGenerator: (p, seq) => `${p}_test_${seq}`
  })
  assert.equal(dupOut.hosts.length, 3)
  assert.equal(dupOut.addedHosts, 2)
  assert.match(dupOut.hosts[1].name, /\(Bản nhập\)/)
  assert.equal(dupOut.hosts[1].authMethod, 'none')
  assert.equal(dupOut.snippets.length, 3)
})

test('hasDangerousCommand, validateSnippetInput, filterSnippets, and writeOsClipboard work accurately', () => {
  assert.equal(hasDangerousCommand('rm -rf /var/tmp/old'), true)
  assert.equal(hasDangerousCommand('sudo reboot'), true)
  assert.equal(hasDangerousCommand('mkfs.ext4 /dev/sdb'), true)
  assert.equal(hasDangerousCommand('dd if=/dev/zero of=/dev/sda'), true)
  assert.equal(hasDangerousCommand(':(){ :|:& };:'), true)
  assert.equal(hasDangerousCommand('docker ps -a && df -h'), false)

  const invalid = validateSnippetInput({ name: '  ', command: '' })
  assert.equal(invalid.valid, false)
  assert.ok(invalid.errors.name)
  assert.ok(invalid.errors.command)

  const filtered = filterSnippets([SAMPLE_SNIPPET], 'nginx', 'Production', 'logs')
  assert.equal(filtered.length, 1)
  assert.equal(filterSnippets([SAMPLE_SNIPPET], 'docker').length, 0)

  let captured: { file: string; input: string } | null = null
  writeOsClipboard('docker logs -f api', 'darwin', (file, _args, input) => {
    captured = { file, input }
  })
  assert.deepEqual(captured, { file: 'pbcopy', input: 'docker logs -f api' })
})

test('applyImportMerge imports only explicitly selected host and snippet indexes when provided', () => {
  const bundle = buildCleanExportBundle(
    [
      { ...SAMPLE_HOST, id: 'vps_1', name: 'Prod A', host: '10.0.1.1' },
      { ...SAMPLE_HOST, id: 'vps_2', name: 'Prod B', host: '10.0.1.2' }
    ],
    [
      { ...SAMPLE_SNIPPET, id: 'snp_1', name: 'Check Nginx', command: 'nginx -t' },
      { ...SAMPLE_SNIPPET, id: 'snp_2', name: 'Restart Nginx', command: 'systemctl restart nginx' }
    ]
  )
  const preview = parseAndPreviewImport(JSON.stringify(bundle), [], [])
  assert.equal(preview.valid, true)

  const partial = applyImportMerge(preview, [], [], 'skip', {
    now: () => 5000,
    idGenerator: (p, seq) => `${p}_${seq}`,
    selectedHostIndexes: [1],
    selectedSnippetIndexes: [0]
  })
  assert.equal(partial.addedHosts, 1)
  assert.equal(partial.addedSnippets, 1)
  assert.deepEqual(
    partial.hosts.map((h) => h.name),
    ['Prod B']
  )
  assert.deepEqual(
    partial.snippets.map((s) => s.name),
    ['Check Nginx']
  )
})

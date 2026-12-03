import { existsSync, readFileSync, statSync } from 'node:fs'
import { assert, test } from 'orca/testing'
import {
  buildSshLaunchCommand,
  createAskpassScript,
  createOneTimeAskpassServer,
  createTempPrivateKeyFile,
  detectSshBinary
} from './ssh'

test('detectSshBinary finds Windows fallback ssh.exe and returns OS hints when missing', () => {
  const found = detectSshBinary('win32', {
    execFileSync: () => {
      throw new Error('not found')
    },
    existsSync: (p) => p === 'C:\\Windows\\System32\\OpenSSH\\ssh.exe'
  })
  assert.equal(found.available, true)
  assert.equal(found.path, 'C:\\Windows\\System32\\OpenSSH\\ssh.exe')

  const missingLinux = detectSshBinary('linux', {
    execFileSync: () => '',
    existsSync: () => false
  })
  assert.equal(missingLinux.available, false)
  assert.equal(missingLinux.path, null)
  assert.match(missingLinux.installHints.primary.command, /openssh-client/)
})

test('createOneTimeAskpassServer serves secret once, rejects bad token with 403, burns after read, and expires on TTL', async () => {
  const secret = 'S3cr3t!Pass#2026'
  const srv = await createOneTimeAskpassServer(secret, 5000)
  try {
    const wrongRes = await fetch(`http://127.0.0.1:${srv.port}/askpass?token=wrong-token`)
    assert.equal(wrongRes.status, 403)
    assert.equal(srv.isDisposed(), false)

    const firstRes = await fetch(srv.url)
    assert.equal(firstRes.status, 200)
    assert.equal(await firstRes.text(), secret)
    assert.equal(srv.isDisposed(), true)

    await assert.rejects(fetch(srv.url))
  } finally {
    await srv.dispose()
  }

  const expiring = await createOneTimeAskpassServer('TempSecret', 40)
  await new Promise((r) => setTimeout(r, 90))
  assert.equal(expiring.isDisposed(), true)
  await expiring.dispose()
})

test('createAskpassScript omits raw secrets and cleans up temp file on dispose', () => {
  const secret = 'SuperSecretShouldNeverAppear'
  const winHandle = createAskpassScript(41234, 'tok123', 'win32', 5000)
  try {
    assert.equal(existsSync(winHandle.path), true)
    const content = readFileSync(winHandle.path, 'utf8')
    assert.equal(content.includes('http://127.0.0.1:41234/askpass?token=tok123'), true)
    assert.equal(content.includes(secret), false)
  } finally {
    winHandle.dispose()
  }
  assert.equal(existsSync(winHandle.path), false)
  assert.equal(winHandle.isDisposed(), true)

  if (process.platform !== 'win32') {
    const posixHandle = createAskpassScript(41234, 'tok123', 'linux', 5000)
    try {
      const mode = statSync(posixHandle.path).mode & 0o777
      assert.equal(mode, 0o700)
    } finally {
      posixHandle.dispose()
    }
  }
})

test('createTempPrivateKeyFile normalizes CRLF to LF with trailing newline and cleans up', () => {
  let aclArgs: { keyPath: string; username: string } | null = null
  const handle = createTempPrivateKeyFile(
    '-----BEGIN OPENSSH PRIVATE KEY-----\r\nabc\r\n-----END OPENSSH PRIVATE KEY-----',
    'win32',
    5000,
    {
      username: 'tester',
      applyWindowsAcl: (keyPath, username) => {
        aclArgs = { keyPath, username }
      }
    }
  )
  try {
    const diskText = readFileSync(handle.path, 'utf8')
    assert.equal(diskText.includes('\r'), false)
    assert.equal(diskText.endsWith('\n'), true)
    assert.deepEqual(aclArgs, { keyPath: handle.path, username: 'tester' })
  } finally {
    handle.dispose()
  }
  assert.equal(existsSync(handle.path), false)
})

test('buildSshLaunchCommand constructs safe commands for win32, darwin, linux and blocks missing keyPath', () => {
  const winCmd = buildSshLaunchCommand({
    sshBinaryPath: 'C:\\Windows\\System32\\OpenSSH\\ssh.exe',
    host: '10.10.0.5',
    port: 2222,
    username: 'deploy',
    authMethod: 'password',
    askpassScriptPath: 'C:\\Users\\Test User\\Temp\\askpass.cmd',
    platform: 'win32'
  })
  assert.equal(winCmd.startsWith('powershell -NoProfile -EncodedCommand '), true)
  const b64 = winCmd.replace('powershell -NoProfile -EncodedCommand ', '')
  const decoded = Buffer.from(b64, 'base64').toString('utf16le')
  assert.equal(decoded.includes('$env:SSH_ASKPASS_REQUIRE = \'force\''), true)
  assert.equal(decoded.includes('$env:DISPLAY = \'orca:0\''), true)
  assert.equal(decoded.includes("'-o' 'StrictHostKeyChecking=accept-new'"), true)
  assert.equal(decoded.includes("'-o' 'PubkeyAuthentication=no' '-o' 'NumberOfPasswordPrompts=1'"), true)
  assert.equal(decoded.includes('\'deploy@10.10.0.5\''), true)

  const linuxCmd = buildSshLaunchCommand({
    sshBinaryPath: '/usr/bin/ssh',
    host: 'prod.example.com',
    port: 22,
    username: 'ubuntu',
    authMethod: 'key_file',
    keyPath: '/home/ubuntu/.ssh/id ed25519',
    askpassScriptPath: '/tmp/orca-ask/askpass.sh',
    platform: 'linux'
  })
  assert.equal(linuxCmd.includes("SSH_ASKPASS='/tmp/orca-ask/askpass.sh'"), true)
  assert.equal(linuxCmd.includes('SSH_ASKPASS_REQUIRE=force'), true)
  assert.equal(linuxCmd.includes("'-i' '/home/ubuntu/.ssh/id ed25519' '-o' 'IdentitiesOnly=yes'"), true)

  const macDirectCmd = buildSshLaunchCommand({
    sshBinaryPath: '/usr/bin/ssh',
    host: '192.168.1.10',
    port: 22,
    username: 'root',
    authMethod: 'key_file',
    keyPath: '/Users/dev/.ssh/id_rsa',
    platform: 'darwin'
  })
  assert.equal(macDirectCmd.includes('SSH_ASKPASS'), false)
  assert.equal(macDirectCmd.includes("'-i' '/Users/dev/.ssh/id_rsa'"), true)

  assert.throws(() =>
    buildSshLaunchCommand({
      sshBinaryPath: 'ssh',
      host: '10.0.0.1',
      port: 22,
      username: 'root',
      authMethod: 'key_file',
      keyPath: ''
    })
  )
})

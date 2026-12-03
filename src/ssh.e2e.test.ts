import { execFile, execFileSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { assert, test } from 'orca/testing'
import {
  buildSshLaunchCommand,
  createAskpassScript,
  createOneTimeAskpassServer,
  createTempPrivateKeyFile,
  detectSshBinary
} from './ssh'

function execFileAsync(
  file: string,
  args: readonly string[],
  env: NodeJS.ProcessEnv
): Promise<{ stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    execFile(
      file,
      args,
      { encoding: 'utf8', timeout: 10_000, windowsHide: true, env },
      (err, stdout, stderr) => {
        if (err) {
          reject(new Error(`${err.message}\n${stderr}`))
          return
        }
        resolve({ stdout, stderr })
      }
    )
  })
}

test('E2E: real OpenSSH binary decrypts icacls/0600 temp key via real SSH_ASKPASS loopback server and cleans up completely', async () => {
  const ssh = detectSshBinary()
  assert.equal(ssh.available, true)
  assert.ok(ssh.path)

  const scratchDir = mkdtempSync(join(tmpdir(), 'orca-e2e-src-'))
  const sourceKeyPath = join(scratchDir, 'id_ed25519')
  const passphrase = 'E2e!Pass#2026'

  let expectedPubKey = ''
  try {
    execFileSync(
      'ssh-keygen',
      ['-t', 'ed25519', '-N', passphrase, '-f', sourceKeyPath, '-q'],
      { encoding: 'utf8', timeout: 10_000, windowsHide: true }
    )
    const rawKeyText = readFileSync(sourceKeyPath, 'utf8')
    expectedPubKey = readFileSync(`${sourceKeyPath}.pub`, 'utf8').trim().split(' ').slice(0, 2).join(' ')
    rmSync(scratchDir, { recursive: true, force: true })

    const tempKey = createTempPrivateKeyFile(rawKeyText, process.platform, 15_000)
    const srv = await createOneTimeAskpassServer(passphrase, 15_000)
    const script = createAskpassScript(srv.port, srv.token, process.platform, 15_000)

    try {
      const { stdout } = await execFileAsync('ssh-keygen', ['-y', '-f', tempKey.path], {
        ...process.env,
        SSH_ASKPASS: script.path,
        SSH_ASKPASS_REQUIRE: 'force',
        DISPLAY: 'orca:0'
      })

      const derivedPubKey = stdout.trim().split(' ').slice(0, 2).join(' ')
      assert.equal(derivedPubKey, expectedPubKey)
      assert.equal(srv.isDisposed(), true)
    } finally {
      script.dispose()
      tempKey.dispose()
      await srv.dispose()
    }

    assert.equal(existsSync(tempKey.path), false)
    assert.equal(existsSync(script.path), false)
    assert.equal(existsSync(tempKey.dirPath), false)
    assert.equal(existsSync(script.dirPath), false)
  } finally {
    rmSync(scratchDir, { recursive: true, force: true })
  }
})

test('E2E: buildSshLaunchCommand executes real ssh binary wrapper cleanly across host shell', async () => {
  const ssh = detectSshBinary()
  assert.equal(ssh.available, true)
  assert.ok(ssh.path)

  const launchCmd = buildSshLaunchCommand({
    sshBinaryPath: ssh.path!,
    host: '127.0.0.1',
    port: 22,
    username: 'e2euser',
    authMethod: 'password',
    askpassScriptPath: null,
    platform: process.platform
  })

  if (process.platform === 'win32') {
    const b64 = launchCmd.replace('powershell -NoProfile -EncodedCommand ', '')
    const decoded = Buffer.from(b64, 'base64').toString('utf16le')
    assert.equal(decoded.includes(ssh.path!), true)
    const { stderr } = await execFileAsync(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-Command', `& '${ssh.path!.replace(/'/g, "''")}' -V`],
      process.env
    )
    assert.match(stderr, /OpenSSH/)
    const { stdout: resolvedCfg } = await execFileAsync(
      ssh.path!,
      ['-G', '-o', 'StrictHostKeyChecking=accept-new', '-o', 'NumberOfPasswordPrompts=1', 'e2euser@127.0.0.1'],
      process.env
    )
    assert.match(resolvedCfg, /stricthostkeychecking accept-new/)
    assert.match(resolvedCfg, /numberofpasswordprompts 1/)
  } else {
    const { stderr } = await execFileAsync(ssh.path!, ['-V'], process.env)
    assert.match(stderr, /OpenSSH/)
  }
})

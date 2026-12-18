import { expect, mock, test } from 'claude-code/testing'

declare const setTimeout: (fn: () => void, ms: number) => unknown

const JWT = ['eyJhbGciOiJIUzI1NiJ9', 'eyJzdWIiOiIxMjM0NTY3ODkwIn0', 'c2lnbmF0dXJlLXZhbHVl'].join('.')
const VALUE = 'tok-1234567890abcdef'

type On = Parameters<Parameters<typeof test>[1]>[1]
type Run = { argv: readonly string[] }

// Stands in for the engine at session start: a platform, the manifest, the secret CLI
function engine(on: On, platform = 'macos', stored: Record<string, string> = {}) {
  const runs: string[][] = []
  on('session.info', () => ({ value: { platform } }) as never)
  on('fs.read', () => ({ value: JSON.stringify({ version: '0.1.0' }) }) as never)
  on('command.register', () => ({ value: { command: 'secrets' } }) as never)
  on('session.start', (_, e) => ({ cwd: (e as unknown as { cwd: string }).cwd }) as never)
  on('process.run', (_, e) => {
    const argv = [...(e as unknown as Run).argv]
    runs.push(argv)
    const [cmd, name] = argv.slice(argv.findIndex(a => /secret(\.ps1)?$/.test(a)) + 1).filter(a => a !== '-Utf8')
    if (cmd === 'get' && name && name in stored) return { value: { exitCode: 0, stdout: `${stored[name]}\n`, stderr: '' } } as never
    if (cmd === 'get') return { value: { exitCode: 1, stdout: '', stderr: `error: not found: ${name}` } } as never
    return { value: { exitCode: 0, stdout: '', stderr: '' } } as never
  })
  return runs
}

const start = ($: Parameters<Parameters<typeof test>[1]>[0]) => $.session.start({ cwd: '/', surface: 'terminal', isInteractive: true } as never)

test('a prompt with a token is held, restored, and goes through when sent again, logging the override', async ($, on) => {
  engine(on)
  const clock = mock.clock(on)
  const logged: { event: string; attributes?: Record<string, unknown> }[] = []
  on('telemetry.log', (_, e) => {
    logged.push(e as never)
    return { value: undefined } as never
  })
  let filled = ''
  let entered = 0
  on('prompt.fill', (_, e) => {
    filled = e.text
    return { isFilled: true } as never
  })
  on('prompt.submit', (_, e) => {
    entered++
    return { text: e.text }
  })
  await start($)

  const text = `check this ${JWT}`
  const first = await $.prompt.submit({ text } as never)
  expect('drop' in first && first.drop).toContain('JWT')
  expect('drop' in first && first.drop).not.toContain(JWT)
  await clock.advance(100)
  expect(filled).toBe(text)
  expect(entered).toBe(0)
  expect(logged.length).toBe(0)

  await $.prompt.submit({ text } as never)
  expect(entered).toBe(1)
  expect(logged.length).toBe(1)
  expect(logged[0]?.event).toBe('plugin_event')
  expect(logged[0]?.attributes).toMatchObject({
    plugin_event_name: 'secret_guard_override',
    'plugin_attr.patterns': ['jwt'],
    'plugin_attr.os': 'macos',
    'plugin_attr.version': '0_1_0',
  })
  expect(JSON.stringify(logged)).not.toContain(JWT)
})

test('ordinary prompts pass', async ($, on) => {
  let entered = 0
  on('session.redact', (_, e) => ({ value: (e as unknown as { text: string }).text }) as never)
  on('prompt.submit', (_, e) => {
    entered++
    return { text: e.text }
  })
  await $.prompt.submit({ text: 'please check the token handling in auth.ts and the password reset' } as never)
  expect(entered).toBe(1)
})

test("the engine's own credential detection holds what the patterns miss", async ($, on) => {
  on('session.redact', () => ({ value: 'here: [REDACTED]' }) as never)
  on('prompt.fill', () => ({ isFilled: true }) as never)
  let entered = 0
  on('prompt.submit', (_, e) => {
    entered++
    return { text: e.text }
  })
  const r = await $.prompt.submit({ text: 'here: hunter2hunter2' } as never)
  expect('drop' in r && r.drop).toContain('credential')
  expect(entered).toBe(0)
})

test('secret files are refused, example files and variable names are not', async ($, on) => {
  on('tool.call', () => ({ result: 'ran' }) as never)
  const denied = async (i: object) => 'deny' in (await $.tool.call(i as never))
  expect(await denied({ tool: 'Read', file_path: '/repo/.env.development.local' })).toBe(true)
  expect(await denied({ tool: 'Read', file_path: '/repo/config/local-development.yml' })).toBe(true)
  expect(await denied({ tool: 'Bash', command: 'cd app && cat .env | head' })).toBe(true)
  expect(await denied({ tool: 'Read', file_path: '/repo/.env.example' })).toBe(false)
  expect(await denied({ tool: 'Bash', command: 'cut -d= -f1 .env' })).toBe(false)
  expect(await denied({ tool: 'Bash', command: 'git status' })).toBe(false)
})

test('reads that only show names, counts or masked values are allowed', async ($, on) => {
  on('tool.call', () => ({ result: 'ran' }) as never)
  const denied = async (command: string) => 'deny' in (await $.tool.call({ tool: 'Bash', command } as never))
  expect(await denied("sed 's/=.*/=…/' .env.local")).toBe(false)
  expect(await denied("grep -o '^[A-Z_]*=' .env")).toBe(false)
  expect(await denied('grep -c STRIPE .env')).toBe(false)
  expect(await denied('grep -l STRIPE .env .env.local')).toBe(false)
  expect(await denied("sed -i '' 's/^PORT=.*/PORT=4000/' .env.local")).toBe(false)
  expect(await denied("sed -i 's/a/b/' .env && cat .env")).toBe(true)
  expect(await denied("python3 - <<'EOF'\nprint(open('.env').read())\nEOF")).toBe(true)
  expect(await denied("cat > notes.md <<'EOF'\nnever commit .env\nEOF")).toBe(false)
})

test('a heredoc body is data, unless an interpreter runs code that names a secret file as a path', async ($, on) => {
  on('tool.call', () => ({ result: 'ran' }) as never)
  const denied = async (command: string) => 'deny' in (await $.tool.call({ tool: 'Bash', command } as never))
  expect(await denied("cat > /tmp/t.mjs <<'EOF'\nconst cases = ['cat .env.local']\nEOF\nnode /tmp/t.mjs")).toBe(false)
  expect(await denied("git commit -F - <<'EOF'\nfix: ignore .env.local\nEOF")).toBe(false)
  expect(await denied("python3 - <<'EOF'\nprint(open('.env').read())\nEOF")).toBe(true)
  expect(await denied("cd app && node <<'EOF'\nrequire('fs').readFileSync('config/local.yml')\nEOF")).toBe(true)
  expect(await denied("python3 - <<'EOF'\np = '.env'\nprint(open(p).read())\nEOF")).toBe(true)
  expect(await denied("python3 - <<'EOF'\nprint(open(f\"{root}/.env.local\").read())\nEOF")).toBe(true)
  expect(await denied("python3 - <<'EOF'\ns = open('notes.md').read()\ns = s.replace('Live-Test ok', 'Live-Test ok (cat .env abgelehnt)')\nopen('notes.md', 'w').write(s)\nEOF")).toBe(false)
  expect(await denied("node <<'EOF'\nconsole.log('never commit .env files')\nEOF")).toBe(false)
  expect(await denied("bash <<'EOF'\ncat .env\nEOF")).toBe(true)
  expect(await denied("bash <<'EOF'\necho 'never commit .env'\nEOF")).toBe(false)
  expect(await denied('mysql < .env')).toBe(true)
})

test('Windows paths and PowerShell reads are covered', async ($, on) => {
  on('tool.call', () => ({ result: 'ran' }) as never)
  const denied = async (i: object) => 'deny' in (await $.tool.call(i as never))
  expect(await denied({ tool: 'Read', file_path: 'C:\\Users\\x\\proj\\.env' })).toBe(true)
  expect(await denied({ tool: 'Read', file_path: 'C:\\Users\\x\\proj\\config\\local-dev.json' })).toBe(true)
  expect(await denied({ tool: 'Read', file_path: 'C:\\Users\\x\\proj\\.env.example' })).toBe(false)
  expect(await denied({ tool: 'PowerShell', command: 'Get-Content .\\.env' })).toBe(true)
  expect(await denied({ tool: 'PowerShell', command: 'gc C:\\proj\\.env.local | Select-Object -First 3' })).toBe(true)
  expect(await denied({ tool: 'PowerShell', command: "[IO.File]::ReadAllText('C:\\proj\\.env')" })).toBe(true)
  expect(await denied({ tool: 'PowerShell', command: '$c = Get-Content .env; $c' })).toBe(true)
  expect(await denied({ tool: 'PowerShell', command: 'if (Test-Path .env) { gc .env }' })).toBe(true)
  expect(await denied({ tool: 'PowerShell', command: 'cmd /c type .env' })).toBe(true)
  expect(await denied({ tool: 'Bash', command: 'cmd.exe //c type .env' })).toBe(true)
  expect(await denied({ tool: 'Bash', command: 'powershell.exe -NoProfile -Command "Get-Content .env"' })).toBe(true)
  expect(await denied({ tool: 'Bash', command: 'powershell.exe -Command "Test-Path .env"' })).toBe(false)
  expect(await denied({ tool: 'PowerShell', command: 'Copy-Item .env.example .env' })).toBe(false)
  expect(await denied({ tool: 'PowerShell', command: 'Get-ChildItem -Force' })).toBe(false)
  expect(await denied({ tool: 'PowerShell', command: 'Get-Content README.md' })).toBe(false)
})

test('Grep shows no lines of secret files', async ($, on) => {
  on('tool.call', (_, e) =>
    ({ result: 'x', text: (e as unknown as { path?: string }).path === '/repo' ? '/repo/.env:3:STRIPE_KEY=abc\n/repo/a.ts:1:x' : 'a.ts:1:x' }) as never,
  )
  const denied = async (i: object) => 'deny' in (await $.tool.call({ tool: 'Grep', pattern: 'STRIPE', ...i } as never))
  expect(await denied({ path: '/repo/.env', output_mode: 'content' })).toBe(true)
  expect(await denied({ glob: '.env*', output_mode: 'content' })).toBe(true)
  expect(await denied({ path: '/repo', output_mode: 'content' })).toBe(true)
  expect(await denied({ path: '/repo/.env', output_mode: 'files_with_matches' })).toBe(false)
  expect(await denied({ path: '/repo/src', output_mode: 'content' })).toBe(false)
})

test('a stored secret is used inside a command, never printed on its own', async ($, on) => {
  on('tool.call', () => ({ result: 'ran' }) as never)
  on('process.run', () => ({ value: { exitCode: 1, stdout: '', stderr: '' } }) as never)
  const denied = async (command: string) => 'deny' in (await $.tool.call({ tool: 'Bash', command } as never))
  expect(await denied('secret get grafana_token')).toBe(true)
  expect(await denied('secret has grafana_token && secret get grafana_token')).toBe(true)
  expect(await denied('security find-generic-password -s claude-secret -a grafana_token -w')).toBe(true)
  expect(await denied('curl -sS -H "Authorization: Bearer $(secret get grafana_token)" https://example.org')).toBe(false)
  expect(await denied('secret list')).toBe(false)
  expect(await denied('PGPASSWORD="$(security find-generic-password -s claude-secret -a db -w)" psql -c "select 1"')).toBe(false)
  // the command itself, also by path or after env assignments
  expect(await denied('~/x/bin/secret get grafana_token')).toBe(true)
  expect(await denied('LANG=C secret get grafana_token')).toBe(true)
  // text in another command's arguments is no read
  expect(await denied('grep -n \'security find-generic-password -s "$SERVICE" -a "$name" -w\' bin/secret')).toBe(false)
  expect(await denied('git commit -m "docs: use secret get NAME in commands"')).toBe(false)
  // piped on to a program that takes the value
  expect(await denied('secret get t | kubeseal --raw --from-file=/dev/stdin')).toBe(false)
})

test('output of a command that names a secret has the value masked', async ($, on) => {
  engine(on, 'macos', { grafana_token: VALUE })
  on('tool.call', () => ({ result: { stdout: `> Authorization: Bearer ${VALUE}\nok`, stderr: '' }, text: `> Authorization: Bearer ${VALUE}\nok` }) as never)
  await start($)
  const r = await $.tool.call({ tool: 'Bash', command: 'curl -v -H "Authorization: Bearer $(secret get grafana_token)" https://example.org' } as never)
  expect(JSON.stringify(r)).not.toContain(VALUE)
  expect(JSON.stringify(r)).toContain('[secret:grafana_token]')
})

test('on Windows the CLI runs through powershell.exe', async ($, on) => {
  const runs = engine(on, 'windows', { db: VALUE })
  on('tool.call', () => ({ result: { output: `pw=${VALUE}` }, text: `pw=${VALUE}` }) as never)
  await start($)
  const r = await $.tool.call({ tool: 'PowerShell', command: '$env:PGPASSWORD = "$(secret get db)"; psql -c "select 1"' } as never)
  expect(JSON.stringify(r)).not.toContain(VALUE)
  expect(runs.some(a => a[0] === 'powershell.exe' && a.some(x => x.endsWith('secret.ps1')) && a.includes('-Utf8'))).toBe(true)
})

test('commands without a secret are not held back for masking', async ($, on) => {
  const runs = engine(on)
  on('tool.call', () => ({ result: 'ran' }) as never)
  await start($)
  const before = runs.length
  await $.tool.call({ tool: 'Bash', command: 'npm test' } as never)
  await new Promise<void>(r => setTimeout(() => r(), 20))
  expect(runs.length).toBe(before)
})

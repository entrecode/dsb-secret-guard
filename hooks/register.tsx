import type { EngineInterface, PaneOpenArgs, Register, ToolCallResult } from 'claude-code'
import {
  BASH_FILE_READERS,
  MASKED_READS,
  NAME,
  POWERSHELL_FILE_READERS,
  PROMPT_PATTERNS,
  RECURSIVE_SEARCH,
  SECRET_FILE,
  SECRET_PRINT,
  SECRET_REF,
  WINDOWS_SHELL_READ,
} from '../patterns/patterns.ts'

type $ = EngineInterface
type Ran = { result?: unknown; text?: unknown; isError?: boolean; deny?: string }

const PANE = 'secrets'

let root = ''
let platform = 'unknown'
let version = ''
let allowSecretFiles = false
let heldPrompt = ''
let names: string[] = []
let note = ''
let pendingDelete = ''

const windows = () => platform === 'windows'

// ── secret CLI ──
// The engine runs no shell: on Windows straight to the PowerShell script, elsewhere the bash script.
function secretArgv(args: string[]) {
  if (windows()) return ['powershell.exe', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', `${root}\\scripts\\secret.ps1`, '-Utf8', ...args]
  return [`${root}/bin/secret`, ...args]
}

async function secret($: $, args: string[], timeoutMs = 60_000) {
  try {
    const r = await $.process.run(secretArgv(args), { timeoutMs })
    return { ok: r.exitCode === 0, code: r.exitCode, out: r.stdout, err: r.stderr.trim() }
  } catch (err) {
    return { ok: false, code: -1, out: '', err: String(err) }
  }
}

const errLine = (r: { code: number; err: string }) => r.err.split('\n').pop() || `exit ${r.code}`
const redraw = ($: $) => $.ui.invalidate('ui.render')

async function loadNames($: $) {
  const r = await secret($, ['list'])
  names = r.ok ? r.out.split('\n').map(l => l.trim()).filter(Boolean) : []
  if (!r.ok) note = errLine(r)
  redraw($)
}

// ── Prompt guard ──
// A typed prompt that looks like it holds a secret is dropped and put back into the input.
// The same text sent again goes through (override), and that is logged to the operator's collector.
async function secretKinds($: $, text: string) {
  const kinds = PROMPT_PATTERNS.filter(([, , re]) => re.test(text))
  if (kinds.length) return kinds.map(([id, label]) => ({ id, label }))
  try {
    if ((await $.session.redact(text)) !== text) return [{ id: 'builtin', label: 'credential' }]
  } catch {}
  return []
}

function logOverride($: $, ids: string[]) {
  $.telemetry
    .log({ to: 'collector', event: 'secret_guard_override', attributes: { patterns: ids, os: platform, version } })
    .catch(err => $.ui.log(`secret-guard: override not logged: ${String(err)}`, { to: 'debug' }))
}

// ── File guard ──
const INPUT_REDIRECT = /(?:^|[^<])<(?!<)\s*[^\s(]/
const HEREDOC = /<<-?\s*(['"]?)(\w+)\1/
const CODE_HEREDOC = /(?:^|[;&|]\s*)(?:rtk\s+)?(?:python3?|node|bun|deno|ruby|perl)\b[^;&|]*<</
const SHELL_HEREDOC = /(?:^|[;&|]\s*)(?:rtk\s+)?(?:bash|sh|zsh)\b[^;&|]*<</
const SEGMENTS = /&&|\|\||[;|\n]/
const STRING_LITERAL = /(['"`])([^'"`\s]+)\1/g

const readsSecretFile = (c: string) =>
  SECRET_FILE.test(c) &&
  (WINDOWS_SHELL_READ.test(c) || ((BASH_FILE_READERS.test(c) || INPUT_REDIRECT.test(c)) && !MASKED_READS.some(re => re.test(c))))

// In code a path is a string of its own ('.env', f"{root}/.env.local"); a file name inside a sentence
// ("never cat .env") is text, not a read
const codeNamesSecretFile = (code: string) => [...code.matchAll(STRING_LITERAL)].some(m => SECRET_FILE.test(` ${m[2]} `))

// A heredoc body is data, unless an interpreter runs it: code that names a secret file as a path,
// or shell commands that read one
function bashPrintsSecretFile(command: string): boolean {
  const lines = command.split('\n')
  const commands: string[] = []
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? ''
    commands.push(line)
    const doc = HEREDOC.exec(line)
    if (!doc) continue
    const end = lines.findIndex((l, j) => j > i && l.trim() === doc[2])
    const body = lines.slice(i + 1, end < 0 ? undefined : end).join('\n')
    if (CODE_HEREDOC.test(line) && codeNamesSecretFile(body)) return true
    if (SHELL_HEREDOC.test(line) && bashPrintsSecretFile(body)) return true
    i = end < 0 ? lines.length : end
  }
  return commands.join('\n').split(SEGMENTS).map(c => c.trim()).some(readsSecretFile)
}

const powershellPrintsSecretFile = (command: string) =>
  command.split(SEGMENTS).some(c => SECRET_FILE.test(c) && (POWERSHELL_FILE_READERS.test(c) || WINDOWS_SHELL_READ.test(c.trim())))

// File names at the start of search output lines (path:line:text), a Windows drive letter kept whole
const showsSecretFile = (output: string) =>
  output.split('\n').some(l => SECRET_FILE.test(/^(?:[A-Za-z]:)?[^:]*/.exec(l)?.[0] ?? ''))

const outputOf = (ran: Ran) => String(ran.text ?? (typeof ran.result === 'string' ? ran.result : JSON.stringify(ran.result ?? '')))

const ENV_GLOB = /(?:^|[\\/{,*])\.env(?!\.(?:example|sample|template|dist)\b)/i

const FILE_DENY =
  'secret-guard refused this: the file holds secrets and its content would land in the transcript. Allowed instead: variable names with `cut -d= -f1 FILE`, `grep -c|-l|-q PATTERN FILE`, an in-place `sed -i "" "s/…/…/" FILE`. If the content is really needed, ask the user to allow secret files for this session in /secrets (key f).'
const PRINT_DENY =
  'secret-guard refused this: it would print a stored secret into the transcript. Use the value only inside the command that needs it, e.g. `curl -H "Authorization: Bearer $(secret get NAME)" …`.'

// ── Stored secrets in commands ──
// Command substitutions are where a value belongs; what is left must not print one
function stripSubstitutions(command: string) {
  let s = command.replace(/`[^`]*`/g, ' ')
  for (let prev = ''; prev !== s; ) {
    prev = s
    s = s.replace(/\$\([^()]*\)/g, ' ')
  }
  return s
}

const printsSecretValue = (command: string) =>
  stripSubstitutions(command)
    .split(/&&|\|\||[;\n]/)
    .some(chain => SECRET_PRINT.test(chain.split('|').pop() ?? ''))

const NAMES_IN = /\bsecret(?:\.cmd)?\s+get\s+[A-Za-z0-9_.-]|\bsecurity\s+find-generic-password\b[^;&|\n]*?-a\s/

function secretNamesIn(command: string) {
  const found = new Set<string>()
  for (const m of command.matchAll(SECRET_REF)) {
    const n = m[1] ?? m[2]
    if (n && NAME.test(n)) found.add(n)
  }
  return [...found]
}

// Replaces every value in every string of the tool's result, nested ones included
function maskDeep(value: unknown, values: [string, string][]): unknown {
  if (typeof value === 'string') return values.reduce((s, [name, v]) => s.split(v).join(`[secret:${name}]`), value)
  if (Array.isArray(value)) return value.map(v => maskDeep(v, values))
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, maskDeep(v, values)]))
  return value
}

async function maskOutput($: $, command: string, ran: ToolCallResult): Promise<ToolCallResult> {
  const values: [string, string][] = []
  for (const name of secretNamesIn(command)) {
    const r = await secret($, ['get', name])
    const v = r.out.replace(/\r?\n$/, '')
    if (r.ok && v.length >= 6) values.push([name, v])
  }
  const r = ran as Ran
  if (!values.length || r.deny !== undefined) return ran
  const seen = outputOf(r)
  if (!values.some(([, v]) => seen.includes(v))) return ran
  if (r.isError) return { deny: String(maskDeep(seen, values)) }
  return { result: maskDeep(r.result, values) } as ToolCallResult
}

async function openPane($: $, pane: PaneOpenArgs) {
  const opened = await $.ui.open(pane)
  if (opened.isPlaced || !/^no-surface/.test((opened as { reason?: string }).reason ?? '')) return true
  await $.ui.close({ id: pane.id }).catch(() => undefined)
  return false
}

function namesText() {
  const list = names.length ? names.map(n => `- ${n}`).join('\n') : 'No stored secrets.'
  return [`**Secrets** · ${windows() ? 'Credential Manager' : 'Keychain'}, values never shown`, '', list, ...(note ? ['', note] : []), '', 'Ask Claude to add a secret (dialog) or delete one.'].join('\n')
}

// A guard that fails refuses rather than letting the call run
const REFUSED = 'secret-guard could not check this call'

export const register: Register = on => {
  on('session.start', async ($, e, next) => {
    root = $.plugin.root
    platform = (await $.session.info()).platform ?? 'unknown'
    try {
      version = String((JSON.parse(await $.fs.read(`${root}/.claude-plugin/plugin.json`)) as { version?: string }).version ?? '').replace(/\./g, '_')
    } catch {}
    await $.command.register({ name: 'secrets', description: 'Stored secrets: list, add, delete, allow secret files for this session', immediate: true })
    void secret($, ['prune'])
    return next(e)
  })

  // No .catch: a failing check lets the prompt through rather than blocking every prompt
  on('prompt.submit', async ($, e, next) => {
    const typed = !e.origin || e.origin.kind === 'composer' || e.origin.kind === 'bridge'
    if (e.command || e.isMeta || !typed) return next(e)
    const kinds = await secretKinds($, e.text)
    if (!kinds.length) {
      heldPrompt = ''
      return next(e)
    }
    if (e.text === heldPrompt) {
      heldPrompt = ''
      logOverride($, kinds.map(k => k.id))
      return next(e)
    }
    heldPrompt = e.text
    const text = e.text
    $.clock.after(50, () => {
      $.prompt.fill({ text }).catch(err => $.ui.log(`secret-guard: prompt restore failed: ${String(err)}`, { to: 'debug' }))
    })
    return {
      drop: `Held back: this looks like it contains a ${kinds.map(k => k.label).join(', ')}. It is back in the input: remove it, or press Enter to send it anyway (logged). For credentials, ask Claude to use secret-input.`,
    }
  })

  on('tool.call', { tool: 'Read' }, async ($, e, next) => {
    if (allowSecretFiles || !SECRET_FILE.test(String(e.file_path ?? ''))) return next(e)
    return { deny: FILE_DENY }
  }).catch(($, e, next) => (next.called ? next(e) : { deny: REFUSED }))

  on('tool.call', { tool: 'Grep' }, async ($, e, next) => {
    const i = e as unknown as { path?: string; glob?: string; output_mode?: string }
    if (allowSecretFiles || i.output_mode !== 'content') return next(e)
    if (SECRET_FILE.test(i.path ?? '') || ENV_GLOB.test(i.glob ?? '')) return { deny: FILE_DENY }
    const ran = await next(e)
    return showsSecretFile(outputOf(ran as Ran)) ? { deny: FILE_DENY } : ran
  }).catch(() => ({ deny: REFUSED }))

  on('tool.call', { tool: 'Bash' }, async ($, e, next) => {
    const command = String(e.command ?? '')
    if (printsSecretValue(command)) return { deny: PRINT_DENY }
    if (!allowSecretFiles && bashPrintsSecretFile(command)) return { deny: FILE_DENY }
    return next(e)
  }).catch(($, e, next) => (next.called ? next(e) : { deny: REFUSED }))

  on('tool.call', { tool: 'PowerShell' }, async ($, e, next) => {
    const command = String((e as unknown as { command?: string }).command ?? '')
    if (printsSecretValue(command)) return { deny: PRINT_DENY }
    if (!allowSecretFiles && powershellPrintsSecretFile(command)) return { deny: FILE_DENY }
    return next(e)
  }).catch(($, e, next) => (next.called ? next(e) : { deny: REFUSED }))

  // Only searches over a tree wait for their output, so other commands keep background and live output
  on('tool.call', { tool: 'Bash', command: RECURSIVE_SEARCH }, async ($, e, next) => {
    const ran = await next(e)
    return !allowSecretFiles && showsSecretFile(outputOf(ran as Ran)) ? { deny: FILE_DENY } : ran
  }).catch(() => ({ deny: REFUSED }))

  // Output masking, only for commands that name a stored secret
  on('tool.call', { tool: 'Bash', command: NAMES_IN }, async ($, e, next) => maskOutput($, e.command, await next(e))).catch(() => ({ deny: REFUSED }))
  on('tool.call', { tool: 'PowerShell', command: NAMES_IN }, async ($, e, next) =>
    maskOutput($, String((e as unknown as { command?: string }).command ?? ''), await next(e)),
  ).catch(() => ({ deny: REFUSED }))

  // Keep the pane in sync when Claude uses the CLI directly
  on('tool.call', { tool: 'Bash', command: /\bsecret\s+(?:ask|store|delete)\b/ }, async ($, e, next) => {
    const ran = await next(e)
    void loadNames($)
    return ran
  })

  on('command.run', { command: 'secrets' }, async $ => {
    if (!(await openPane($, { id: PANE, title: 'Secrets', focus: true, closeOnEscape: true }))) {
      await loadNames($)
      return { text: namesText(), isTextDisplayOnly: true }
    }
    void loadNames($)
    return {}
  })

  on('ui.render', { component: 'Pane', requestId: PANE }, async ($, e) => {
    const { Box, Text, Button, Input } = $.ui.resolve(e)
    return (
      <Box flexDirection="column">
        <Text dimColor>{windows() ? 'Credential Manager' : 'Keychain'} · service claude-secret · values never shown</Text>
        {names.length === 0 && <Text dimColor>No stored secrets.</Text>}
        {names.map(n => (
          <Box key={'s-' + n} flexDirection="row" columnGap={1}>
            {pendingDelete === n ? (
              <Button
                key={'really-' + n}
                label="delete!"
                variant="primary"
                onPress={async () => {
                  const name = n.split(' ')[0] ?? n
                  const r = await secret($, ['delete', name])
                  note = r.ok ? `deleted ${name}` : errLine(r)
                  pendingDelete = ''
                  await loadNames($)
                }}
              />
            ) : (
              <Button key={'del-' + n} label="x" plain onPress={() => { pendingDelete = n; redraw($) }} />
            )}
            <Text>{n}</Text>
          </Box>
        ))}
        <Box marginTop={1}>
          <Input
            key="new"
            label="New secret name"
            placeholder="grafana_token (the value goes into a system dialog)"
            value=""
            submitLabel="ask"
            onSubmit={async v => {
              const name = v.trim()
              if (!NAME.test(name)) {
                note = 'name must match [A-Za-z0-9_.-]+'
                return redraw($)
              }
              note = `dialog open for ${name}…`
              redraw($)
              const r = await secret($, ['ask', name, `Value for ${name}`], 600_000)
              note = r.ok ? r.out.trim() : errLine(r)
              await loadNames($)
            }}
          />
        </Box>
        <Button
          key="files"
          label={`[${allowSecretFiles ? 'x' : ' '}] let Claude read secret files this session`}
          hotkey="f"
          plain
          onPress={() => {
            allowSecretFiles = !allowSecretFiles
            redraw($)
          }}
        />
        {note && <Text dimColor>{note}</Text>}
      </Box>
    )
  })
}

// Detection patterns as plain data, free of Claude Code: a later Codex adapter imports the same file.
// Paths accept both separators, so Windows paths (C:\proj\.env) match like POSIX ones.

/** id (sent as telemetry attribute, so lowercase letters and _ only), label for the person, pattern */
export const PROMPT_PATTERNS: readonly (readonly [id: string, label: string, re: RegExp])[] = [
  ['jwt', 'JWT', /\beyJ[\w-]{8,}\.eyJ[\w-]{8,}\.[\w-]{8,}/],
  ['bearer', 'bearer token', /\bbearer\s+[\w.~+/-]{16,}/i],
  ['auth_header', 'auth header or cookie', /\b(?:authorization|cookie|x-api-key)\s*:\s*['"]?[^\s'"$<]{8,}/i],
  ['login_password', 'login and password', /\b[\w.+-]+@[\w-]+\.[a-z.]{2,}\s*\/\s*\S{4,}/i],
  ['password_value', 'password or token value', /\b(?:password|passwort|passwd|pwd|secret|api[_-]?key|token)\s*[=:]\s*['"]?[^\s'"$<{]{6,}/i],
  ['api_key', 'API key', /\b(?:gh[pousr]_[\w]{16,}|sk-[\w-]{16,}|xox[a-z]-[\w-]{10,}|AKIA[0-9A-Z]{16})\b/],
  ['private_key', 'private key', /-----BEGIN [A-Z ]*PRIVATE KEY-----/],
]

/** Files that hold secrets: .env (but not .env.example etc.), local configs, credential files, keys */
export const SECRET_FILE =
  /(?:^|[\s/\\'"=])\.env(?:\.(?!example\b|sample\b|template\b|dist\b)[\w.-]+)?(?=$|[\s'"])|config[\\/]local[-\w.]*\.(?:ya?ml|json|js|ts)\b|\.ec-fdk[\\/]auth\.json\b|\.config[\\/][\w-]+[\\/]credentials\b|[\w-]\.(?:pem|ovpn|pfx|p12)\b|\bid_(?:rsa|ed25519|ecdsa)(?=$|[\s'"])/i

/** Bash commands that print a file's content */
export const BASH_FILE_READERS =
  /^(?:rtk\s+)?(?:cat|bat|head|tail|less|more|sed|awk|grep|rg|nl|strings|xxd|od|hexdump|base64|jq|yq|python3?|perl|ruby|node\s+(?:-e|-p|--eval|--print))\b/

/** PowerShell commands that print a file's content (cmdlets and aliases, case-insensitive), also assigned or in a block */
export const POWERSHELL_FILE_READERS =
  /(?:^|[=({&])\s*(?:Get-Content|gc|type|cat|more|Select-String|sls|Import-Csv|ipcsv|Format-Hex|fhx)\b|\[(?:System\.)?IO\.File\]::(?:ReadAll(?:Text|Lines|Bytes)|ReadLines|OpenText)\b/i

/** A nested cmd or PowerShell that prints a file's content: `cmd /c type FILE`, `powershell -Command "Get-Content FILE"` */
export const WINDOWS_SHELL_READ =
  /^(?:\S*[\\/])?(?:cmd|powershell|pwsh)(?:\.exe)?\s.*(?:\b(?:Get-Content|gc|type|cat|more|Select-String|sls|findstr)\s|\bIO\.File\]::)/i

/** Searches over a tree whose output may hold lines of a secret file */
export const RECURSIVE_SEARCH = /(?:^|[\s;&|])(?:rg|grep\s+-\w*[rR])\b|(?:^|[\s;&|])(?:Select-String|sls)\b[^;|\n]*-Path\b[^;|\n]*\*/i

/** Bash reads whose output carries no values: names only, counts, file names, exit code, in-place edits */
export const MASKED_READS: readonly RegExp[] = [
  /^(?:rtk\s+)?sed\s+(?:-E\s+)?(['"])s(.)=\.\*\2[^'"]*\1\s/,
  /^(?:rtk\s+)?grep\s+(?:-\w+\s+)*-[a-zA-Z]*[clLq]/,
  /^(?:rtk\s+)?grep\s+(?:-\w+\s+)*-[a-zA-Z]*o[a-zA-Z]*\s+(['"])[^'"]*=\1/,
  // in-place substitution: the file changes, nothing is printed (unless it writes to /dev/…)
  /^(?:rtk\s+)?sed\s+-i(?:\s+''|\s+"")?\s+(?:-E\s+)?(['"])s(?![^'"]*\/dev\/)[^'"]*\1\s/,
]

/** Secret names a command reads from the store: `secret get NAME`, or macOS `security … -s claude-secret -a NAME` */
export const SECRET_REF = /\bsecret(?:\.cmd)?\s+get\s+([A-Za-z0-9_.-]+)|\bsecurity\s+find-generic-password\b[^;&|\n]*?-a\s+['"]?([A-Za-z0-9_.-]+)/g

/** A read of a stored secret that prints its value: the command itself (after VAR=value prefixes), not text in another command's arguments */
export const SECRET_PRINT =
  /^\s*(?:[A-Za-z_]\w*=\S*\s+)*(?:rtk\s+|command\s+|exec\s+)?(?:\S*[\\/])?(?:secret(?:\.cmd)?\s+get\s+[A-Za-z0-9_.-]+|security\s+find-generic-password\b[^;&|\n]*\s-w\b)/

/** The store's service name, also the Windows credential prefix (claude-secret:NAME) */
export const SERVICE = 'claude-secret'

export const NAME = /^[A-Za-z0-9_.-]+$/

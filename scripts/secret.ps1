# secret for Windows: credentials in the Windows Credential Manager as generic credentials
# "claude-secret:NAME" (UTF-8), entered in a dialog with hidden input.
# Called by bin/secret (Git Bash) and bin/secret.cmd (PowerShell, cmd) with powershell.exe 5.1.
# Never prints a value except for `get`; values never travel as command-line arguments.
# -Utf8: stdin and stdout are UTF-8 (Git Bash, Claude Code), otherwise the console code page (PowerShell, cmd).

param(
  [Parameter(Position = 0)] [string] $Command = '',
  [Parameter(Position = 1)] [string] $Name = '',
  [Parameter(Position = 2)] [string] $Prompt = '',
  [switch] $Utf8
)

$ErrorActionPreference = 'Stop'
$Service = 'claude-secret'

function Fail([string] $Message, [int] $Code = 1) {
  [Console]::Error.WriteLine("error: $Message")
  exit $Code
}

function Assert-Name([string] $Value) {
  if ($Value -notmatch '^[A-Za-z0-9_.-]+$') { Fail 'name must match [A-Za-z0-9_.-]+' }
}

if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
  Fail "PowerShell runs in $($ExecutionContext.SessionState.LanguageMode) (AppLocker/WDAC): the Credential Manager is not reachable" 3
}

$IoEncoding = if ($Utf8) { New-Object Text.UTF8Encoding $false } else { [Console]::OutputEncoding }

Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

public static class ClaudeSecretCred {
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
  struct CREDENTIAL {
    public int Flags; public int Type; public string TargetName; public string Comment;
    public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten;
    public int CredentialBlobSize; public IntPtr CredentialBlob; public int Persist;
    public int AttributeCount; public IntPtr Attributes; public string TargetAlias; public string UserName;
  }
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
  static extern bool CredWriteW(ref CREDENTIAL cred, int flags);
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
  static extern bool CredReadW(string target, int type, int flags, out IntPtr cred);
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
  static extern bool CredDeleteW(string target, int type, int flags);
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
  static extern bool CredEnumerateW(string filter, int flags, out int count, out IntPtr creds);
  [DllImport("advapi32.dll")]
  static extern void CredFree(IntPtr buffer);
  const int GENERIC = 1, LOCAL_MACHINE = 2;

  public static void Write(string target, string user, string comment, string value) {
    byte[] blob = Encoding.UTF8.GetBytes(value);
    IntPtr mem = Marshal.AllocHGlobal(blob.Length);
    try {
      Marshal.Copy(blob, 0, mem, blob.Length);
      var c = new CREDENTIAL { Type = GENERIC, TargetName = target, UserName = user, Comment = comment,
        CredentialBlobSize = blob.Length, CredentialBlob = mem, Persist = LOCAL_MACHINE };
      if (!CredWriteW(ref c, 0)) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
    } finally {
      for (int i = 0; i < blob.Length; i++) Marshal.WriteByte(mem, i, 0);
      Marshal.FreeHGlobal(mem);
    }
  }

  public static string Read(string target) {
    IntPtr p;
    if (!CredReadW(target, GENERIC, 0, out p)) return null;
    try {
      var c = (CREDENTIAL)Marshal.PtrToStructure(p, typeof(CREDENTIAL));
      byte[] blob = new byte[c.CredentialBlobSize];
      if (blob.Length > 0) Marshal.Copy(c.CredentialBlob, blob, 0, blob.Length);
      return Encoding.UTF8.GetString(blob);
    } finally { CredFree(p); }
  }

  public static bool Delete(string target) { return CredDeleteW(target, GENERIC, 0); }

  // target<TAB>comment for every credential matching the filter (e.g. "claude-secret:*")
  public static string[] List(string filter) {
    int n; IntPtr arr;
    var list = new List<string>();
    if (!CredEnumerateW(filter, 0, out n, out arr)) return list.ToArray();
    try {
      for (int i = 0; i < n; i++) {
        var c = (CREDENTIAL)Marshal.PtrToStructure(Marshal.ReadIntPtr(arr, i * IntPtr.Size), typeof(CREDENTIAL));
        list.Add(c.TargetName + "\t" + (c.Comment ?? ""));
      }
    } finally { CredFree(arr); }
    return list.ToArray();
  }
}
'@

function Target([string] $N) { "${Service}:$N" }

# exp claim of a JWT value, $null for anything else
function Get-JwtExp([string] $Value) {
  if ($Value -notmatch '^[A-Za-z0-9_-]+\.([A-Za-z0-9_-]+)\.[A-Za-z0-9_-]*$') { return $null }
  $p = $Matches[1].Replace('-', '+').Replace('_', '/')
  while ($p.Length % 4) { $p += '=' }
  try {
    $json = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($p)) | ConvertFrom-Json
    if ($json.exp) { return [long][math]::Floor([double]$json.exp) }
  } catch {}
  return $null
}

function Format-Epoch([long] $Epoch) {
  [DateTimeOffset]::FromUnixTimeSeconds($Epoch).ToLocalTime().ToString('yyyy-MM-dd HH:mm')
}

function Save([string] $N, [string] $Value) {
  $bytes = [Text.Encoding]::UTF8.GetByteCount($Value)
  if ($bytes -gt 2560) { Fail "value too long for the Credential Manager ($bytes of 2560 bytes), nothing stored" }
  $exp = Get-JwtExp $Value
  $comment = if ($exp) { "exp=$exp" } else { '' }
  [ClaudeSecretCred]::Write((Target $N), $N, $comment, $Value)
  $note = if ($exp) { ", expires $(Format-Epoch $exp)" } else { '' }
  "stored '$N' in Credential Manager ($($Value.Length) chars$note)"
}

function Entries {
  foreach ($line in [ClaudeSecretCred]::List("${Service}:*")) {
    $target, $comment = $line -split "`t", 2
    [pscustomobject]@{ Name = $target.Substring($Service.Length + 1); Comment = $comment }
  }
}

function Prune {
  $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
  foreach ($e in Entries) {
    if ($e.Comment -match '^exp=(\d+)$' -and [long]$Matches[1] -le $now) {
      if ([ClaudeSecretCred]::Delete((Target $e.Name))) { "deleted expired: $($e.Name)" }
    }
  }
}

# Own dialog: Get-Credential cuts the value off at 255 characters without an error. $null when cancelled.
function Read-Secret([string] $Message) {
  Add-Type -AssemblyName System.Windows.Forms, System.Drawing
  [Windows.Forms.Application]::EnableVisualStyles()
  $form = New-Object Windows.Forms.Form -Property @{
    Text = 'Claude Code - secure input'; ClientSize = '420,130'; StartPosition = 'CenterScreen'
    FormBorderStyle = 'FixedDialog'; MaximizeBox = $false; MinimizeBox = $false; TopMost = $true
    Font = New-Object Drawing.Font 'Segoe UI', 9
  }
  $label = New-Object Windows.Forms.Label -Property @{ Text = $Message; Location = '12,12'; Size = '396,36'; UseMnemonic = $false }
  $box = New-Object Windows.Forms.TextBox -Property @{ Location = '12,52'; Width = 396; UseSystemPasswordChar = $true; MaxLength = 0 }
  $save = New-Object Windows.Forms.Button -Property @{ Text = 'Save'; Location = '252,90'; Size = '75,27'; DialogResult = 'OK' }
  $cancel = New-Object Windows.Forms.Button -Property @{ Text = 'Cancel'; Location = '333,90'; Size = '75,27'; DialogResult = 'Cancel' }
  $form.Controls.AddRange(@($label, $box, $save, $cancel))
  $form.AcceptButton = $save
  $form.CancelButton = $cancel
  $form.Add_Shown({ $form.Activate(); [void]$box.Focus() })
  try { if ($form.ShowDialog() -eq 'OK') { return $box.Text } } finally { $form.Dispose() }
  return $null
}

switch ($Command) {
  'ask' {
    Assert-Name $Name
    $message = if ($Prompt) { $Prompt } else { "Enter value for $Name" }
    $value = Read-Secret $message
    if ($null -eq $value) { Fail 'cancelled by user' }
    if (-not $value) { Fail 'empty value, nothing stored' }
    Save $Name $value
  }
  'store' {
    Assert-Name $Name
    $encoding = if ($Utf8) { $IoEncoding } else { [Console]::InputEncoding }
    $reader = New-Object IO.StreamReader ([Console]::OpenStandardInput()), $encoding
    $value = $reader.ReadToEnd().TrimEnd("`r", "`n")
    if (-not $value) { Fail 'empty value on stdin, nothing stored' }
    Save $Name $value
  }
  'get' {
    Assert-Name $Name
    $value = [ClaudeSecretCred]::Read((Target $Name))
    if ($null -eq $value) { Fail "not found: $Name" }
    $bytes = $IoEncoding.GetBytes($value)
    if ($IoEncoding.GetString($bytes) -cne $value) {
      Fail "'$Name' has characters the console code page $($IoEncoding.CodePage) cannot show: use it in the Bash tool, or set [Console]::OutputEncoding to UTF-8 first"
    }
    $stdout = [Console]::OpenStandardOutput()
    $stdout.Write($bytes, 0, $bytes.Length)
    $stdout.Flush()
  }
  'has' {
    Assert-Name $Name
    if ($null -ne [ClaudeSecretCred]::Read((Target $Name))) { "present: $Name" } else { "missing: $Name"; exit 1 }
  }
  'delete' {
    Assert-Name $Name
    if ([ClaudeSecretCred]::Delete((Target $Name))) { "deleted: $Name" } else { Fail "not found: $Name" }
  }
  'prune' { Prune }
  'list' {
    Prune | ForEach-Object { [Console]::Error.WriteLine($_) }
    Entries | Sort-Object Name | ForEach-Object {
      if ($_.Comment -match '^exp=(\d+)$') { "$($_.Name) (expires $(Format-Epoch ([long]$Matches[1])))" } else { $_.Name }
    }
  }
  default {
    [Console]::Error.WriteLine(@'
usage: secret ask <name> [prompt]   # dialog with hidden input, stores the value
       secret store <name> < value  # store from stdin (for scripts), no dialog
       secret get <name>            # prints the value: only inside a command, "$(secret get <name>)"
       secret has <name>            # check presence (exit 1 if missing)
       secret list                  # names only (prunes expired JWTs first)
       secret delete <name>
       secret prune                 # delete stored JWTs whose exp has passed
'@)
    exit 2
  }
}

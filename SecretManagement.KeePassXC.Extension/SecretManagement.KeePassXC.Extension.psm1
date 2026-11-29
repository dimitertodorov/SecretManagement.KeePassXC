<#
.SYNOPSIS
    SecretManagement extension functions for a KeePassXC database, driven through keepassxc-cli.

.DESCRIPTION
    Every call runs keepassxc-cli once (or a few times when Set-Secret has to create groups).
    The database password and the secret value are written to the CLI's stdin, never put on
    its command line. Only the entry path, the user name and the type marker in Notes are
    passed as arguments.

    Vault parameters (Register-SecretVault -VaultParameters):
        Path             Database file (.kdbx). Required.
        KeyFile          Key file.
        PasswordFile     File whose first line is the database password.
        YubiKey          Challenge-response slot, optionally with a serial: "2" or "2:12345678".
        RequirePassword  $true when the database has a password but no PasswordFile: run
                         Unlock-SecretVault once per session to supply it.
        PasswordCache    Opt-in. How long Unlock-SecretVault keeps the password in the OS keystore
                         for later sessions: "30m", "8h", "1d" or "08:00:00". Implies RequirePassword.
        Group           Group that holds the secrets. Default "SecretManagement"; "" is the root.
        CliPath          keepassxc-cli to use. Default: PATH, then the usual install folders.

    See README.md for how entries map to secret types.
#>

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$script:TypeMarker    = 'SecretManagement-Type'
$script:DefaultGroup  = 'SecretManagement'
# Passwords given to Unlock-SecretVault, by vault name. Kept for the session only.
$script:VaultPasswords = @{}
# Service name of PasswordCache entries in the OS keystore, and folder name of the Windows cache.
$script:CacheService   = 'SecretManagement.KeePassXC'

# ---------- configuration ----------

function Resolve-KpPath([string] $Path, [string] $What) {
    if ([string]::IsNullOrWhiteSpace($Path)) { return $null }
    $p = [Environment]::ExpandEnvironmentVariables($Path)
    if ($p -eq '~' -or $p -match '^~[\\/]') { $p = $HOME + $p.Substring(1) }
    if (-not [IO.Path]::IsPathRooted($p)) { throw "$What must be an absolute path, got '$Path'." }
    $p = [IO.Path]::GetFullPath($p)
    if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { throw "$What not found: $p" }
    $p
}

function Find-KeePassXCCli([string] $Configured) {
    if ($Configured) { return Resolve-KpPath $Configured 'CliPath' }
    $cmd = Get-Command 'keepassxc-cli' -CommandType Application -ErrorAction Ignore | Select-Object -First 1
    if ($cmd) { return $cmd.Source }
    $candidates = if ($IsWindows) {
        @("$env:ProgramFiles\KeePassXC\keepassxc-cli.exe", "${env:ProgramFiles(x86)}\KeePassXC\keepassxc-cli.exe",
          "$env:LOCALAPPDATA\Programs\KeePassXC\keepassxc-cli.exe")
    }
    elseif ($IsMacOS) {
        @('/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli', "$HOME/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli",
          '/opt/homebrew/bin/keepassxc-cli', '/usr/local/bin/keepassxc-cli')
    }
    else {
        @('/usr/bin/keepassxc-cli', '/usr/local/bin/keepassxc-cli', '/snap/bin/keepassxc.cli')
    }
    foreach ($c in $candidates) { if ($c -and (Test-Path -LiteralPath $c -PathType Leaf)) { return $c } }
    throw 'keepassxc-cli not found. Install KeePassXC or set the CliPath vault parameter.'
}

function Test-Truthy($Value) {
    if ($null -eq $Value) { return $false }
    if ($Value -is [bool]) { return $Value }
    [string]$Value -in 'true', '1', 'yes', '$true'
}

function ConvertTo-CacheSpan($Value) {
    if ($null -eq $Value -or [string]::IsNullOrWhiteSpace([string]$Value)) { return $null }
    $text = ([string]$Value).Trim()
    $span = $null
    if ($text -match '^(\d+)\s*([smhd])$') {
        $n = [double]$Matches[1]
        $span = switch ($Matches[2]) {
            's' { [timespan]::FromSeconds($n) }
            'm' { [timespan]::FromMinutes($n) }
            'h' { [timespan]::FromHours($n) }
            'd' { [timespan]::FromDays($n) }
        }
    }
    elseif ($text -notmatch '^\d+$') {
        # A bare number is refused: TimeSpan would read it as days.
        $parsed = [timespan]::Zero
        if ([timespan]::TryParse($text, [cultureinfo]::InvariantCulture, [ref]$parsed)) { $span = $parsed }
    }
    if ($null -eq $span -or $span -le [timespan]::Zero) {
        throw "PasswordCache must be a time span such as '30m', '8h', '1d' or '08:00:00', got '$Value'."
    }
    $span
}

function Get-VaultConfig([string] $VaultName, [hashtable] $AdditionalParameters) {
    $p = if ($AdditionalParameters) { $AdditionalParameters } else { @{} }
    # SecretManagement passes the caller's -Verbose here, not as a common parameter.
    $script:VerbosePreference = if (Test-Truthy $p['Verbose']) { 'Continue' } else { 'SilentlyContinue' }
    if (-not $p['Path']) { throw "Vault '$VaultName' has no 'Path' vault parameter." }
    $cacheSpan = ConvertTo-CacheSpan $p['PasswordCache']

    $cfg = [pscustomobject]@{
        VaultName       = $VaultName
        Cli             = Find-KeePassXCCli $p['CliPath']
        Path            = Resolve-KpPath $p['Path'] 'Database (Path)'
        KeyFile         = Resolve-KpPath $p['KeyFile'] 'KeyFile'
        PasswordFile    = Resolve-KpPath $p['PasswordFile'] 'PasswordFile'
        YubiKey         = if ($p['YubiKey']) { [string]$p['YubiKey'] } else { $null }
        # A cached password is still a password: without one the vault is locked, not password-less.
        RequirePassword = (Test-Truthy $p['RequirePassword']) -or ($null -ne $cacheSpan)
        PasswordCache   = $cacheSpan
        Group          = if ($p.ContainsKey('Group') -and $null -ne $p['Group']) { ([string]$p['Group']).Trim('/') } else { $script:DefaultGroup }
    }
    if ($cfg.YubiKey -and $cfg.YubiKey -notmatch '^[12](:\d+)?$') {
        throw "Vault '$VaultName': YubiKey must look like '2' or '2:<serial>', got '$($cfg.YubiKey)'."
    }
    if (-not ($cfg.KeyFile -or $cfg.PasswordFile -or $cfg.YubiKey -or $cfg.RequirePassword -or $script:VaultPasswords.ContainsKey($VaultName))) {
        throw "Vault '$VaultName' needs at least one of KeyFile, PasswordFile, YubiKey or RequirePassword."
    }
    $cfg
}

function Get-DbPassword($Cfg) {
    if ($script:VaultPasswords.ContainsKey($Cfg.VaultName)) {
        return [Net.NetworkCredential]::new('', $script:VaultPasswords[$Cfg.VaultName]).Password
    }
    if ($Cfg.PasswordFile) {
        # First line only; drops the newline but keeps leading/trailing spaces.
        $line = Get-Content -LiteralPath $Cfg.PasswordFile -TotalCount 1 -Encoding utf8
        if ([string]::IsNullOrEmpty($line)) { throw "Password file is empty: $($Cfg.PasswordFile)" }
        return $line
    }
    if ($Cfg.PasswordCache) {
        $cached = Read-PasswordCache $Cfg
        if (-not [string]::IsNullOrEmpty($cached)) { return $cached }
    }
    if ($Cfg.RequirePassword) {
        throw "Vault '$($Cfg.VaultName)' is locked. Run: Unlock-SecretVault -Name '$($Cfg.VaultName)'"
    }
    $null
}

# ---------- password cache (opt-in, PasswordCache vault parameter) ----------
#
# Unlock-SecretVault stores { expires, path, password } in the per-user OS keystore:
#   Windows  a DPAPI-protected file under %LOCALAPPDATA%\SecretManagement.KeePassXC
#   macOS    a login Keychain item, through the "security" tool
#   Linux    a Secret Service item (GNOME Keyring, KWallet), through "secret-tool"
# The password reaches those tools on stdin, never on a command line. The expiry is checked
# when the entry is read: it limits how long this module uses the entry, not who can read it.

function Get-CacheId([string] $VaultName) {
    $hash = [Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($VaultName.ToLowerInvariant()))
    [Convert]::ToHexString($hash).Substring(0, 32).ToLowerInvariant()
}

function Get-CacheBackend {
    if ($IsWindows) { return [pscustomobject]@{ Kind = 'Dpapi'; Tool = $null } }
    $kind, $name = if ($IsMacOS) { 'Keychain', 'security' } else { 'SecretService', 'secret-tool' }
    $cmd = Get-Command $name -CommandType Application -ErrorAction Ignore | Select-Object -First 1
    if ($cmd) { [pscustomobject]@{ Kind = $kind; Tool = $cmd.Source } }
}

function Get-CacheFile([string] $Id) {
    Join-Path (Join-Path $env:LOCALAPPDATA $script:CacheService) "$Id.bin"
}

function Invoke-KeystoreTool([string] $Exe, [string[]] $Arguments, [string] $StdIn) {
    $psi = [Diagnostics.ProcessStartInfo]::new($Exe)
    foreach ($a in $Arguments) { $psi.ArgumentList.Add($a) }
    $psi.RedirectStandardInput  = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError  = $true
    $psi.UseShellExecute        = $false
    $psi.CreateNoWindow         = $true
    $psi.StandardInputEncoding  = [Text.UTF8Encoding]::new($false)

    $proc = [Diagnostics.Process]::Start($psi)
    try {
        $outTask = $proc.StandardOutput.ReadToEndAsync()
        $null = $proc.StandardError.ReadToEndAsync()
        if ($StdIn) { $proc.StandardInput.Write($StdIn) }
        $proc.StandardInput.Close()
        # A keystore with no session to talk to can wait for a prompt nobody will see.
        if (-not $proc.WaitForExit(15000)) {
            try { $proc.Kill() } catch { Write-Verbose "Could not stop $([IO.Path]::GetFileName($Exe)): $($_.Exception.Message)" }
            return [pscustomobject]@{ ExitCode = -1; Out = '' }
        }
        [pscustomobject]@{ ExitCode = $proc.ExitCode; Out = $outTask.Result }
    }
    finally { $proc.Dispose() }
}

function Write-CacheBlob($Backend, [string] $Id, [byte[]] $Bytes) {
    switch ($Backend.Kind) {
        'Dpapi' {
            $file = Get-CacheFile $Id
            $null = New-Item -ItemType Directory -Path (Split-Path $file) -Force
            $entropy = [Text.Encoding]::UTF8.GetBytes($Id)
            [IO.File]::WriteAllBytes($file, [Security.Cryptography.ProtectedData]::Protect($Bytes, $entropy, 'CurrentUser'))
        }
        'Keychain' {
            # "security -i" reads the command from stdin, which keeps the value out of the process list.
            $line = "add-generic-password -U -a $Id -s $($script:CacheService) -w $([Convert]::ToBase64String($Bytes))`n"
            $null = Invoke-KeystoreTool $Backend.Tool @('-i') $line
        }
        'SecretService' {
            $null = Invoke-KeystoreTool $Backend.Tool @('store', '--label', $script:CacheService, 'service', $script:CacheService, 'account', $Id) ([Convert]::ToBase64String($Bytes))
        }
    }
}

function Read-CacheBlob($Backend, [string] $Id) {
    if ($Backend.Kind -eq 'Dpapi') {
        $file = Get-CacheFile $Id
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { return $null }
        $entropy = [Text.Encoding]::UTF8.GetBytes($Id)
        return , [Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($file), $entropy, 'CurrentUser')
    }
    $toolArgs = if ($Backend.Kind -eq 'Keychain') { @('find-generic-password', '-a', $Id, '-s', $script:CacheService, '-w') }
                else { @('lookup', 'service', $script:CacheService, 'account', $Id) }
    $r = Invoke-KeystoreTool $Backend.Tool $toolArgs
    if ($r.ExitCode -ne 0 -or [string]::IsNullOrWhiteSpace($r.Out)) { return $null }
    , [Convert]::FromBase64String($r.Out.Trim())
}

function Remove-CacheBlob($Backend, [string] $Id) {
    switch ($Backend.Kind) {
        'Dpapi'         { Remove-Item -LiteralPath (Get-CacheFile $Id) -Force -ErrorAction Ignore }
        'Keychain'      { $null = Invoke-KeystoreTool $Backend.Tool @('delete-generic-password', '-a', $Id, '-s', $script:CacheService) }
        'SecretService' { $null = Invoke-KeystoreTool $Backend.Tool @('clear', 'service', $script:CacheService, 'account', $Id) }
    }
}

function Remove-PasswordCache([string] $VaultName) {
    try {
        $backend = Get-CacheBackend
        if ($backend) { Remove-CacheBlob $backend (Get-CacheId $VaultName) }
    }
    catch { Write-Verbose "Could not clear the password cache of vault '$VaultName': $($_.Exception.Message)" }
}

# Returns the cached password, or nothing when there is none, it has expired or it belongs to
# another database. An entry that can't be used is removed.
function Read-PasswordCache($Cfg, [switch] $Quiet) {
    try {
        $backend = Get-CacheBackend
        if (-not $backend) { return $null }
        $id = Get-CacheId $Cfg.VaultName
        $bytes = Read-CacheBlob $backend $id
        if ($null -eq $bytes) { return $null }
        $data = ConvertFrom-Json ([Text.Encoding]::UTF8.GetString($bytes)) -AsHashtable
        $expires = [DateTimeOffset]::FromUnixTimeSeconds([long]$data['expires'])
        $why = if ([string]$data['path'] -ne $Cfg.Path) { 'is for another database' }
               elseif ($expires -le [DateTimeOffset]::UtcNow) { "expired at $($expires.LocalDateTime.ToString('g'))" }
        if ($why) {
            Remove-CacheBlob $backend $id
            if (-not $Quiet) { Write-Verbose "Vault '$($Cfg.VaultName)': the cached password $why and was removed." }
            return $null
        }
        if (-not $Quiet) {
            Write-Verbose "Vault '$($Cfg.VaultName)': using the cached password ($($backend.Kind)), which expires at $($expires.LocalDateTime.ToString('g'))."
        }
        [string]$data['password']
    }
    catch {
        Write-Verbose "Could not read the password cache of vault '$($Cfg.VaultName)': $($_.Exception.Message)"
        $null
    }
}

# Stores the password and reads it back. $false means the keystore did not keep it.
function Save-PasswordCache {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', 'Password',
        Justification = 'The keystore entry holds the password as text inside the protected blob.')]
    param($Cfg, [string] $Password)

    try {
        $backend = Get-CacheBackend
        if (-not $backend) { return $false }
        $json = [ordered]@{
            expires  = [DateTimeOffset]::UtcNow.Add($Cfg.PasswordCache).ToUnixTimeSeconds()
            path     = $Cfg.Path
            password = $Password
        } | ConvertTo-Json -Compress
        Write-CacheBlob $backend (Get-CacheId $Cfg.VaultName) ([Text.Encoding]::UTF8.GetBytes($json))
        if ((Read-PasswordCache $Cfg -Quiet) -cne $Password) { return $false }
        Write-Verbose "Vault '$($Cfg.VaultName)': cached the password ($($backend.Kind)) for $($Cfg.PasswordCache)."
        $true
    }
    catch {
        Write-Verbose "Could not write the password cache of vault '$($Cfg.VaultName)': $($_.Exception.Message)"
        $false
    }
}

# ---------- keepassxc-cli ----------

# Runs one keepassxc-cli command. Stdin gets the database password (when there is one) and then
# each line of -EntryInput, matching the order of the CLI's prompts.
function Invoke-KpCli {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '',
        Justification = 'The YubiKey hint must reach the screen even when the caller captures output.')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', 'Password',
        Justification = 'keepassxc-cli reads the password as text on stdin.')]
    param(
        $Cfg,
        [string] $Command,
        [string[]] $Options = @(),
        [string[]] $Arguments = @(),
        [string[]] $EntryInput = @(),
        [string] $Password
    )
    $hasPassword = -not [string]::IsNullOrEmpty($Password)
    $cliArgs = @($Command)
    if ($Cfg.KeyFile)      { $cliArgs += '--key-file', $Cfg.KeyFile }
    if (-not $hasPassword) { $cliArgs += '--no-password' }
    if ($Cfg.YubiKey)      { $cliArgs += '--yubikey', $Cfg.YubiKey }
    $cliArgs += $Options
    $cliArgs += $Cfg.Path
    $cliArgs += $Arguments

    if ($Cfg.YubiKey) {
        # The CLI's own touch prompt only shows up once it exits, so say it first.
        Write-Host "KeePassXC: using YubiKey slot $($Cfg.YubiKey) - touch it if it flashes" -ForegroundColor Yellow
    }

    $psi = [Diagnostics.ProcessStartInfo]::new($Cfg.Cli)
    foreach ($a in $cliArgs) { $psi.ArgumentList.Add([string]$a) }
    $utf8 = [Text.UTF8Encoding]::new($false)
    $psi.RedirectStandardInput  = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError  = $true
    $psi.UseShellExecute        = $false
    # Without this, a host that has no console (an IDE, a scheduled task) flashes one per call.
    $psi.CreateNoWindow         = $true
    $psi.StandardInputEncoding  = $utf8
    $psi.StandardOutputEncoding = $utf8
    $psi.StandardErrorEncoding  = $utf8

    $proc = [Diagnostics.Process]::Start($psi)
    try {
        $outTask = $proc.StandardOutput.ReadToEndAsync()
        $errTask = $proc.StandardError.ReadToEndAsync()
        if ($hasPassword) { $proc.StandardInput.WriteLine($Password) }
        foreach ($line in $EntryInput) { $proc.StandardInput.WriteLine($line) }
        $proc.StandardInput.Close()
        $proc.WaitForExit()

        $err = @($errTask.Result -split '\r?\n' | Where-Object {
                $_.Trim() -and $_ -notmatch '^\s*(Enter password to unlock|Please present or touch your YubiKey|Enter (new )?password for)' }) -join ' '
        [pscustomobject]@{ ExitCode = $proc.ExitCode; Out = $outTask.Result; Err = $err }
    }
    finally { $proc.Dispose() }
}

function Invoke-KpCliChecked {
    param($Cfg, [string] $Command, [string[]] $Options = @(), [string[]] $Arguments = @(), [string[]] $EntryInput = @())
    $r = Invoke-KpCli -Cfg $Cfg -Command $Command -Options $Options -Arguments $Arguments -EntryInput $EntryInput -Password (Get-DbPassword $Cfg)
    if ($r.ExitCode -ne 0) { throw "keepassxc-cli $Command failed (exit $($r.ExitCode)): $($r.Err)" }
    $r
}

# ---------- names and types ----------

function Get-EntryPath($Cfg, [string] $Name) {
    if ([string]::IsNullOrWhiteSpace($Name)) { throw 'Secret name is empty.' }
    $segments = $Name -split '/'
    if (@($segments | Where-Object { [string]::IsNullOrWhiteSpace($_) }).Count) {
        throw "Secret name '$Name' has an empty path segment. Use 'group/sub/title' without leading, trailing or double slashes."
    }
    if ($Cfg.Group) { "$($Cfg.Group)/$Name" } else { $Name }
}

function Get-TypeFromNote([string] $Notes, [string] $UserName) {
    if ($Notes -match "(?m)^$([regex]::Escape($script:TypeMarker)):\s*(\w+)\s*$") {
        $t = $Matches[1]
        if ($t -in 'String', 'SecureString', 'PSCredential', 'ByteArray', 'Hashtable') { return $t }
    }
    # Entries made by hand in KeePassXC: user name + password is a credential, else a password.
    if ($UserName) { 'PSCredential' } else { 'SecureString' }
}

function ConvertTo-PlainText([securestring] $Secure) {
    [Net.NetworkCredential]::new('', $Secure).Password
}

function ConvertTo-Secure([string] $Plain) {
    $s = [securestring]::new()
    foreach ($c in $Plain.ToCharArray()) { $s.AppendChar($c) }
    $s.MakeReadOnly()
    $s
}

function ConvertTo-HashtableJson([System.Collections.IDictionary] $Table) {
    $out = [ordered]@{}
    foreach ($k in $Table.Keys) {
        $v = $Table[$k]
        # if/elseif rather than switch: switch would enumerate a byte[] value.
        $out[[string]$k] =
            if ($null -eq $v) { $null }
            elseif ($v -is [securestring]) { [ordered]@{ '$type' = 'SecureString'; value = ConvertTo-PlainText $v } }
            elseif ($v -is [pscredential]) { [ordered]@{ '$type' = 'PSCredential'; username = $v.UserName; password = $v.GetNetworkCredential().Password } }
            elseif ($v -is [byte[]]) { [ordered]@{ '$type' = 'ByteArray'; value = [Convert]::ToBase64String($v) } }
            elseif ($v -is [string] -or $v -is [bool] -or $v -is [int] -or $v -is [long] -or $v -is [double] -or $v -is [decimal]) { $v }
            else { throw "Hashtable value '$k' has unsupported type [$($v.GetType().FullName)]. Use string, number, bool, SecureString, PSCredential or byte[]." }
    }
    $out | ConvertTo-Json -Compress -Depth 5
}

function ConvertFrom-HashtableJson([string] $Json) {
    $parsed = if ($Json) { ConvertFrom-Json -InputObject $Json -AsHashtable } else { @{} }
    $result = @{}
    foreach ($k in $parsed.Keys) {
        $v = $parsed[$k]
        if ($v -is [System.Collections.IDictionary] -and $v.Contains('$type')) {
            $v = switch ($v['$type']) {
                'SecureString' { ConvertTo-Secure ([string]$v['value']) }
                'PSCredential' { [pscredential]::new([string]$v['username'], (ConvertTo-Secure ([string]$v['password']))) }
                'ByteArray'    { , [Convert]::FromBase64String([string]$v['value']) }
                default        { $v }
            }
        }
        $result[$k] = $v
    }
    $result
}

# KDBX 4 writes times as base64 of an int64 count of seconds since 0001-01-01 UTC; KDBX 3 as ISO 8601.
function ConvertFrom-KdbxTime([string] $Text) {
    if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
    $iso = [datetime]::MinValue
    if ([datetime]::TryParse($Text, [Globalization.CultureInfo]::InvariantCulture,
            [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$iso)) { return $iso }
    try {
        $bytes = [Convert]::FromBase64String($Text)
        if ($bytes.Length -eq 8) {
            return [datetime]::new(1, 1, 1, 0, 0, 0, [DateTimeKind]::Utc).AddSeconds([BitConverter]::ToInt64($bytes, 0))
        }
    }
    catch { Write-Debug "Not a KDBX time: '$Text'" }
    $null
}

# Turns a secret into the entry fields keepassxc-cli will store.
function ConvertTo-EntryField($Secret) {
    $s = $Secret
    if ($s -is [psobject] -and $s -isnot [pscredential]) { $s = $s.psobject.BaseObject }
    $f =
        if ($s -is [string]) { @{ Type = 'String'; UserName = $null; Password = $s } }
        elseif ($s -is [securestring]) { @{ Type = 'SecureString'; UserName = $null; Password = ConvertTo-PlainText $s } }
        elseif ($s -is [pscredential]) { @{ Type = 'PSCredential'; UserName = $s.UserName; Password = $s.GetNetworkCredential().Password } }
        elseif ($s -is [byte[]]) { @{ Type = 'ByteArray'; UserName = $null; Password = [Convert]::ToBase64String($s) } }
        elseif ($s -is [System.Collections.IDictionary]) { @{ Type = 'Hashtable'; UserName = $null; Password = ConvertTo-HashtableJson $s } }
        elseif ($null -eq $s) { throw 'The secret is null.' }
        else { throw "Unsupported secret type [$($s.GetType().FullName)]." }
    if ($f.Password -match '[\r\n]') {
        throw 'The secret contains a line break, which keepassxc-cli cannot read from stdin. Store it as a byte[] or inside a Hashtable instead.'
    }
    $f
}

# ---------- extension vault functions ----------

function Get-Secret {
    [CmdletBinding()]
    param([string] $Name, [string] $VaultName, [hashtable] $AdditionalParameters)

    $cfg = Get-VaultConfig $VaultName $AdditionalParameters
    $entry = Get-EntryPath $cfg $Name
    $r = Invoke-KpCli -Cfg $cfg -Command 'show' -Password (Get-DbPassword $cfg) `
        -Options @('--show-protected', '--attributes', 'UserName', '--attributes', 'Password', '--attributes', 'Notes') -Arguments @($entry)
    if ($r.ExitCode -ne 0) {
        if ($r.Err -match 'Could not find entry') { return }
        throw "keepassxc-cli show failed (exit $($r.ExitCode)): $($r.Err)"
    }

    # One line each for UserName and Password; Notes is the rest and may span lines.
    $lines = @(($r.Out -replace '\r?\n\z', '') -split '\r?\n')
    $user  = $lines[0]
    $pw    = if ($lines.Count -gt 1) { $lines[1] } else { '' }
    $notes = if ($lines.Count -gt 2) { $lines[2..($lines.Count - 1)] -join "`n" } else { '' }

    switch (Get-TypeFromNote $notes $user) {
        'String'       { $pw }
        'SecureString' { ConvertTo-Secure $pw }
        'PSCredential' { [pscredential]::new($user, (ConvertTo-Secure $pw)) }
        'ByteArray'    { , [Convert]::FromBase64String($pw) }
        'Hashtable'    { ConvertFrom-HashtableJson $pw }
    }
}

function Set-Secret {
    [CmdletBinding()]
    param([string] $Name, [object] $Secret, [string] $VaultName, [hashtable] $AdditionalParameters, [hashtable] $Metadata)

    if ($Metadata -and $Metadata.Count) { throw 'This vault does not support secret metadata.' }
    $cfg   = Get-VaultConfig $VaultName $AdditionalParameters
    $entry = Get-EntryPath $cfg $Name
    $f     = ConvertTo-EntryField $Secret

    $opts = @('--password-prompt', '--notes', "$($script:TypeMarker): $($f.Type)")
    if ($f.Type -eq 'PSCredential') { $opts += '--username', $f.UserName }
    $dbPw = Get-DbPassword $cfg

    # Update in place when the entry exists (keeps its history), else add it.
    $r = Invoke-KpCli -Cfg $cfg -Command 'edit' -Options $opts -Arguments @($entry) -EntryInput @($f.Password) -Password $dbPw
    if ($r.ExitCode -eq 0) { return }
    if ($r.Err -notmatch 'Could not find entry') { throw "keepassxc-cli edit failed (exit $($r.ExitCode)): $($r.Err)" }

    $r = Invoke-KpCli -Cfg $cfg -Command 'add' -Options $opts -Arguments @($entry) -EntryInput @($f.Password) -Password $dbPw
    if ($r.ExitCode -eq 0) { return }
    if ($r.Err -notmatch 'Could not create entry') { throw "keepassxc-cli add failed (exit $($r.ExitCode)): $($r.Err)" }

    # The group is missing: create each level, then add again.
    $segments = @($entry -split '/')
    for ($i = 0; $i -lt $segments.Count - 1; $i++) {
        $group = $segments[0..$i] -join '/'
        $m = Invoke-KpCli -Cfg $cfg -Command 'mkdir' -Arguments @($group) -Password $dbPw
        if ($m.ExitCode -ne 0 -and $m.Err -notmatch 'already exists') {
            throw "keepassxc-cli mkdir '$group' failed (exit $($m.ExitCode)): $($m.Err)"
        }
    }
    $null = Invoke-KpCliChecked -Cfg $cfg -Command 'add' -Options $opts -Arguments @($entry) -EntryInput @($f.Password)
}

function Remove-Secret {
    [CmdletBinding()]
    param([string] $Name, [string] $VaultName, [hashtable] $AdditionalParameters)

    $cfg   = Get-VaultConfig $VaultName $AdditionalParameters
    $entry = Get-EntryPath $cfg $Name
    $r = Invoke-KpCli -Cfg $cfg -Command 'rm' -Arguments @($entry) -Password (Get-DbPassword $cfg)
    if ($r.ExitCode -ne 0) {
        if ($r.Err -match 'Could not find entry|Entry .* not found') { throw "Secret '$Name' not found in vault '$VaultName'." }
        throw "keepassxc-cli rm failed (exit $($r.ExitCode)): $($r.Err)"
    }
}

function Get-SecretInfo {
    [CmdletBinding()]
    param([string] $Filter, [string] $VaultName, [hashtable] $AdditionalParameters)

    $cfg = Get-VaultConfig $VaultName $AdditionalParameters
    if ([string]::IsNullOrEmpty($Filter)) { $Filter = '*' }

    # One unlock for the whole listing. The export holds every value in memory for a moment;
    # only titles, user names, URLs, notes and times are kept from it.
    $r = Invoke-KpCliChecked -Cfg $cfg -Command 'export' -Options @('--format', 'xml')
    $xml = [xml]$r.Out
    $r = $null

    $recycleBin = $xml.SelectSingleNode('/KeePassFile/Meta/RecycleBinUUID')
    $recycleId  = if ($recycleBin) { $recycleBin.InnerText } else { '' }
    $node = $xml.SelectSingleNode('/KeePassFile/Root/Group')
    foreach ($seg in @(if ($cfg.Group) { $cfg.Group -split '/' })) {
        $node = $node.SelectNodes('Group') | Where-Object { $_.SelectSingleNode('Name').InnerText -eq $seg } | Select-Object -First 1
        if (-not $node) { return }
    }

    $found = [Collections.Generic.List[object]]::new()
    $walk = {
        param($group, [string] $prefix)
        foreach ($e in $group.SelectNodes('Entry')) {
            $fields = @{}
            foreach ($s in $e.SelectNodes('String')) {
                $key = $s.SelectSingleNode('Key').InnerText
                if ($key -in 'Title', 'UserName', 'URL', 'Notes') { $fields[$key] = $s.SelectSingleNode('Value').InnerText }
            }
            $modified = $e.SelectSingleNode('Times/LastModificationTime')
            $found.Add([pscustomobject]@{
                    Name     = $prefix + [string]$fields['Title']
                    UserName = [string]$fields['UserName']
                    URL      = [string]$fields['URL']
                    Notes    = [string]$fields['Notes']
                    Modified = if ($modified) { $modified.InnerText } else { $null }
                })
        }
        foreach ($g in $group.SelectNodes('Group')) {
            if ($recycleId -and $g.SelectSingleNode('UUID').InnerText -eq $recycleId) { continue }
            & $walk $g ($prefix + $g.SelectSingleNode('Name').InnerText + '/')
        }
    }
    & $walk $node ''
    $xml = $null

    # KeePassXC allows several entries with one title in a group; SecretManagement refuses a listing
    # with a repeated name. Keep the first, which is also the one keepassxc-cli opens by path.
    $seen   = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $unique = [Collections.Generic.List[object]]::new()
    $extra  = [ordered]@{}
    foreach ($i in $found) {
        if ($i.Name -notlike $Filter) { continue }
        if ($seen.Add($i.Name)) { $unique.Add($i) }
        else { $extra[$i.Name.ToLowerInvariant()] = 1 + [int]$extra[$i.Name.ToLowerInvariant()] }
    }
    foreach ($k in $extra.Keys) {
        $first = ($unique | Where-Object { $_.Name -eq $k } | Select-Object -First 1).Name
        Write-Warning "Vault '$VaultName': $($extra[$k] + 1) entries are named '$first'. Only the first is listed and can be read; rename the others in KeePassXC to reach them."
    }

    foreach ($i in @($unique | Sort-Object Name)) {
        $meta = [Collections.Generic.Dictionary[string, object]]::new()
        $meta['EntryPath'] = if ($cfg.Group) { "$($cfg.Group)/$($i.Name)" } else { $i.Name }
        if ($i.UserName) { $meta['UserName'] = $i.UserName }
        if ($i.URL) { $meta['URL'] = $i.URL }
        $modified = ConvertFrom-KdbxTime $i.Modified
        if ($modified) { $meta['Modified'] = $modified }

        [Microsoft.PowerShell.SecretManagement.SecretInformation]::new(
            $i.Name,
            [Microsoft.PowerShell.SecretManagement.SecretType](Get-TypeFromNote $i.Notes $i.UserName),
            $VaultName,
            [Collections.ObjectModel.ReadOnlyDictionary[string, object]]::new($meta))
    }
}

function Test-SecretVault {
    [CmdletBinding()]
    param([string] $VaultName, [hashtable] $AdditionalParameters)

    try {
        $cfg = Get-VaultConfig $VaultName $AdditionalParameters
        $null = Invoke-KpCliChecked -Cfg $cfg -Command 'ls'
        $true
    }
    catch {
        Write-Error -Message "Vault '$VaultName': $($_.Exception.Message)" -ErrorAction Continue
        $false
    }
}

function Unlock-SecretVault {
    [CmdletBinding()]
    param([securestring] $Password, [string] $VaultName, [hashtable] $AdditionalParameters)

    $script:VaultPasswords[$VaultName] = $Password
    try {
        $cfg = Get-VaultConfig $VaultName $AdditionalParameters
        $null = Invoke-KpCliChecked -Cfg $cfg -Command 'ls'
    }
    catch {
        $script:VaultPasswords.Remove($VaultName)
        # A failed unlock also drops the cached password, so it doubles as "lock now".
        if ($AdditionalParameters -and $AdditionalParameters['PasswordCache']) { Remove-PasswordCache $VaultName }
        throw "Could not unlock vault '$VaultName': $($_.Exception.Message)"
    }
    if ($cfg.PasswordCache -and -not (Save-PasswordCache $cfg (ConvertTo-PlainText $Password))) {
        Write-Warning "Vault '$VaultName': no usable OS keystore for PasswordCache, so the password is kept for this session only."
    }
}

function Unregister-SecretVault {
    [CmdletBinding()]
    param([string] $VaultName, [hashtable] $AdditionalParameters)

    $script:VaultPasswords.Remove($VaultName)
    if ($AdditionalParameters -and $AdditionalParameters['PasswordCache']) { Remove-PasswordCache $VaultName }
}

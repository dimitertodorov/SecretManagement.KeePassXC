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
        Group            Group that holds the secrets. Default "SecretManagement"; "" is the root.
        CliPath          keepassxc-cli to use. Default: PATH, then the usual install folders.

    See README.md for how entries map to secret types.
#>

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$script:TypeMarker    = 'SecretManagement-Type'
$script:DefaultGroup  = 'SecretManagement'
# Passwords given to Unlock-SecretVault, by vault name. Kept for the session only.
$script:VaultPasswords = @{}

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

function Get-VaultConfig([string] $VaultName, [hashtable] $AdditionalParameters) {
    $p = if ($AdditionalParameters) { $AdditionalParameters } else { @{} }
    if (-not $p['Path']) { throw "Vault '$VaultName' has no 'Path' vault parameter." }

    $cfg = [pscustomobject]@{
        VaultName       = $VaultName
        Cli             = Find-KeePassXCCli $p['CliPath']
        Path            = Resolve-KpPath $p['Path'] 'Database (Path)'
        KeyFile         = Resolve-KpPath $p['KeyFile'] 'KeyFile'
        PasswordFile    = Resolve-KpPath $p['PasswordFile'] 'PasswordFile'
        YubiKey         = if ($p['YubiKey']) { [string]$p['YubiKey'] } else { $null }
        RequirePassword = Test-Truthy $p['RequirePassword']
        Group           = if ($p.ContainsKey('Group') -and $null -ne $p['Group']) { ([string]$p['Group']).Trim('/') } else { $script:DefaultGroup }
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
    if ($Cfg.RequirePassword) {
        throw "Vault '$($Cfg.VaultName)' is locked. Run: Unlock-SecretVault -Name '$($Cfg.VaultName)'"
    }
    $null
}

# ---------- keepassxc-cli ----------

# Runs one keepassxc-cli command. Stdin gets the database password (when there is one) and then
# each line of -EntryInput, matching the order of the CLI's prompts.
function Invoke-KpCli {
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

function Get-TypeFromNotes([string] $Notes, [string] $UserName) {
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
    catch { }
    $null
}

# Turns a secret into the entry fields keepassxc-cli will store.
function ConvertTo-EntryFields($Secret) {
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

    switch (Get-TypeFromNotes $notes $user) {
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
    $f     = ConvertTo-EntryFields $Secret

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

    foreach ($i in @($found | Where-Object { $_.Name -like $Filter } | Sort-Object Name)) {
        $meta = [Collections.Generic.Dictionary[string, object]]::new()
        $meta['EntryPath'] = if ($cfg.Group) { "$($cfg.Group)/$($i.Name)" } else { $i.Name }
        if ($i.UserName) { $meta['UserName'] = $i.UserName }
        if ($i.URL) { $meta['URL'] = $i.URL }
        $modified = ConvertFrom-KdbxTime $i.Modified
        if ($modified) { $meta['Modified'] = $modified }

        [Microsoft.PowerShell.SecretManagement.SecretInformation]::new(
            $i.Name,
            [Microsoft.PowerShell.SecretManagement.SecretType](Get-TypeFromNotes $i.Notes $i.UserName),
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
        throw "Could not unlock vault '$VaultName': $($_.Exception.Message)"
    }
}

function Unregister-SecretVault {
    [CmdletBinding()]
    param([string] $VaultName, [hashtable] $AdditionalParameters)

    $script:VaultPasswords.Remove($VaultName)
}

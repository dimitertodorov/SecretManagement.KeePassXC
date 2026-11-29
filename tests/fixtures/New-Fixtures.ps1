<#
.SYNOPSIS
    Build the fixture KeePassXC databases described in fixtures.json.

.DESCRIPTION
    Each fixture vault gets the same seeded entries: one of each SecretManagement type in the
    on-disk format the module writes, two "hand-made" entries without a type marker, and one
    entry outside the SecretManagement group. The tests only ever open copies of these files.

    Files written next to this script, per vault:
        <name>.kdbx   the database
        <name>.keyx   key file, when "keyFile" is true
        <name>.pw     password file (first line), when "password" is set

    Vaults marked "manual" need a YubiKey challenge-response, which keepassxc-cli cannot add.
    The script builds them as password-only databases and prints the KeePassXC steps to finish.
    They are only built when named with -Name.

.EXAMPLE
    ./New-Fixtures.ps1                            # all CLI-made fixtures, skip existing
    ./New-Fixtures.ps1 -Force                     # rebuild them
    ./New-Fixtures.ps1 -Name password-yubikey     # base for the YubiKey fixture
#>
[CmdletBinding()]
param(
    [string[]] $Name,
    [switch] $Force,
    [string] $CliPath
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$manifest = Get-Content (Join-Path $PSScriptRoot 'fixtures.json') -Raw -Encoding utf8 | ConvertFrom-Json -AsHashtable

$cli = if ($CliPath) { $CliPath } else {
    $c = (Get-Command keepassxc-cli -CommandType Application -ErrorAction Ignore | Select-Object -First 1)
    if ($c) { $c.Source } else {
        @("$env:ProgramFiles\KeePassXC\keepassxc-cli.exe", '/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli',
          '/opt/homebrew/bin/keepassxc-cli', '/usr/bin/keepassxc-cli') |
            Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -First 1
    }
}
if (-not $cli) { throw 'keepassxc-cli not found. Pass -CliPath.' }

function Invoke-Cli([string[]] $CliArgs, [string[]] $StdIn = @()) {
    $psi = [Diagnostics.ProcessStartInfo]::new($cli)
    foreach ($a in $CliArgs) { $psi.ArgumentList.Add($a) }
    $psi.RedirectStandardInput = $true; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $psi.StandardInputEncoding = [Text.UTF8Encoding]::new($false)
    $p = [Diagnostics.Process]::Start($psi)
    $o = $p.StandardOutput.ReadToEndAsync(); $e = $p.StandardError.ReadToEndAsync()
    foreach ($l in $StdIn) { $p.StandardInput.WriteLine($l) }
    $p.StandardInput.Close(); $p.WaitForExit()
    if ($p.ExitCode -ne 0) { throw "keepassxc-cli $($CliArgs[0]) failed: $($e.Result.Trim())" }
    $o.Result
}

$group = $manifest['group']
$vaults = @($manifest['vaults'] | Where-Object { if ($Name) { $_['name'] -in $Name } else { -not $_['manual'] } })
if ($Name) {
    $unknown = @($Name | Where-Object { $_ -notin @($manifest['vaults'] | ForEach-Object { $_['name'] }) })
    if ($unknown.Count) { throw "Unknown fixture(s): $($unknown -join ', ')" }
}

foreach ($v in $vaults) {
    $n   = $v['name']
    $db  = Join-Path $PSScriptRoot "$n.kdbx"
    $key = if ($v['keyFile']) { Join-Path $PSScriptRoot "$n.keyx" } else { $null }
    $pwFile = if ($v['password']) { Join-Path $PSScriptRoot "$n.pw" } else { $null }
    $pw  = $v['password']

    if ((Test-Path -LiteralPath $db) -and -not $Force) { Write-Host "  skip    $n (exists; -Force to rebuild)" -ForegroundColor DarkGray; continue }
    foreach ($f in @($db, $key, $pwFile) | Where-Object { $_ }) { Remove-Item -LiteralPath $f -Force -ErrorAction Ignore }

    # Create. A short decryption time keeps the tests quick.
    $create = @('db-create', '--decryption-time', '100')
    if ($key) { $create += '--set-key-file', $key }
    $stdin = @()
    if ($pw) { $create += '--set-password'; $stdin = @($pw, $pw) }
    $null = Invoke-Cli ($create + $db) $stdin
    if ($pwFile) { [IO.File]::WriteAllText($pwFile, "$pw`n", [Text.UTF8Encoding]::new($false)) }

    $cred = @()
    if ($key) { $cred += '--key-file', $key }
    if (-not $pw) { $cred += '--no-password' }
    $unlock = @(if ($pw) { $pw })

    # Groups, parents first.
    $paths = @($manifest['entries'] | ForEach-Object { "$group/$($_['name'])" }) + @($manifest['outside'] | ForEach-Object { $_['path'] })
    $groups = [Collections.Generic.List[string]]::new()
    foreach ($p in $paths) {
        $segs = $p -split '/'
        for ($i = 0; $i -lt $segs.Count - 1; $i++) {
            $g = $segs[0..$i] -join '/'
            if (-not $groups.Contains($g)) { $groups.Add($g) }
        }
    }
    foreach ($g in $groups) { $null = Invoke-Cli (@('mkdir') + $cred + @($db, $g)) $unlock }

    # Entries.
    foreach ($e in $manifest['entries']) {
        $a = @('add') + $cred + @('--password-prompt')
        if ($e['type']) { $a += '--notes', "SecretManagement-Type: $($e['type'])" }
        if ($e.Contains('username') -and $e['username']) { $a += '--username', $e['username'] }
        $null = Invoke-Cli ($a + @($db, "$group/$($e['name'])")) ($unlock + @($e['password']))
    }
    foreach ($e in $manifest['outside']) {
        $null = Invoke-Cli (@('add') + $cred + @('--password-prompt', $db, $e['path'])) ($unlock + @($e['password']))
    }
    Write-Host "  built   $n" -ForegroundColor Green

    if ($v['manual']) {
        Write-Host @"

  '$n' needs a YubiKey challenge-response, which only the KeePassXC app can add:
    1. Open $db in KeePassXC (password: the first line of $pwFile).
    2. Database > Database Security > Add additional protection > Add YubiKey Challenge-Response.
    3. Pick slot $($v['yubikey']) of a connected key, OK, then save the database.
  Any YubiKey holding the same slot-$($v['yubikey']) secret opens it afterwards.
"@ -ForegroundColor Yellow
    }
}

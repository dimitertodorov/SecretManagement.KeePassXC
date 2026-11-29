<#
.SYNOPSIS
    Pester tests for SecretManagement.KeePassXC.

.DESCRIPTION
    Runs against the fixture databases in ./fixtures (see fixtures.json and New-Fixtures.ps1).
    Every test works on a temp COPY of a fixture, registered as a SecretManagement vault under a
    random name and unregistered afterwards. Your own vaults and the default vault are left alone.

    Covered by default:
        key-password    key file + password (PasswordFile)
        key-only        key file, no password
        password-only   password, both from a PasswordFile and from Unlock-SecretVault
    Plus a root-group vault, and a database freshly made with keepassxc-cli db-create.

    The password-yubikey fixture runs only when it exists and $env:KPXC_TEST_YUBIKEY is set, to a
    slot such as "2" or "2:12345678", or to any other value to use the manifest's slot. A key must
    be plugged in.

.EXAMPLE
    Invoke-Pester ./tests -Output Detailed

.EXAMPLE
    $env:KPXC_TEST_YUBIKEY = '2'; Invoke-Pester ./tests -Output Detailed
#>

BeforeDiscovery {
    $fixtureDir = Join-Path $PSScriptRoot 'fixtures'
    $manifest = Get-Content (Join-Path $fixtureDir 'fixtures.json') -Raw -Encoding utf8 | ConvertFrom-Json -AsHashtable

    $FixtureCases = foreach ($v in $manifest['vaults']) {
        if (-not (Test-Path -LiteralPath (Join-Path $fixtureDir "$($v['name']).kdbx"))) { continue }
        if ($v.Contains('yubikey') -and $v['yubikey'] -and -not $env:KPXC_TEST_YUBIKEY) { continue }
        @{ Fixture = $v['name']; Auth = 'PasswordFile' }
        if ($v['password'] -and -not $v['keyFile'] -and -not ($v.Contains('yubikey') -and $v['yubikey'])) {
            @{ Fixture = $v['name']; Auth = 'Unlock' }
        }
    }

    # PasswordCache needs the OS keystore: DPAPI on Windows, "security" on macOS, "secret-tool" on Linux.
    $HasKeystore = $IsWindows -or [bool](Get-Command ($IsMacOS ? 'security' : 'secret-tool') -CommandType Application -ErrorAction Ignore)

    # Every key present on every entry, so StrictMode is happy in the It blocks.
    $Entries = foreach ($e in $manifest['entries']) {
        @{
            EntryName = $e['name']
            Type      = if ($e['type']) { $e['type'] } else { $e['expect'] }
            UserName  = if ($e.Contains('username')) { $e['username'] } else { $null }
            Stored    = $e['password']
        }
    }
}

BeforeAll {
    $ErrorActionPreference = 'Stop'
    Set-StrictMode -Version Latest
    Import-Module Microsoft.PowerShell.SecretManagement

    $script:ModuleDir  = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
    $script:FixtureDir = Join-Path $PSScriptRoot 'fixtures'
    $script:Manifest   = Get-Content (Join-Path $script:FixtureDir 'fixtures.json') -Raw -Encoding utf8 | ConvertFrom-Json -AsHashtable

    $script:Cli = (Get-Command keepassxc-cli -CommandType Application -ErrorAction Ignore | Select-Object -First 1)?.Source
    if (-not $script:Cli) {
        $script:Cli = @("$env:ProgramFiles\KeePassXC\keepassxc-cli.exe", '/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli',
            '/opt/homebrew/bin/keepassxc-cli', '/usr/bin/keepassxc-cli') |
            Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -First 1
    }
    if (-not $script:Cli) { throw 'keepassxc-cli not found.' }

    $script:Root   = Join-Path ([IO.Path]::GetTempPath()) ('kpxc-sm-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    $script:Prefix = 'KpxcTest' + [guid]::NewGuid().ToString('N').Substring(0, 6)
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    $script:DefaultBefore = @(Get-SecretVault | Where-Object IsDefault | ForEach-Object Name)
    $script:Registered = [Collections.Generic.List[string]]::new()

    function Invoke-TestCli([string[]] $CliArgs, [string[]] $StdIn = @()) {
        $psi = [Diagnostics.ProcessStartInfo]::new($script:Cli)
        foreach ($a in $CliArgs) { $psi.ArgumentList.Add($a) }
        $psi.RedirectStandardInput = $true; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
        $psi.UseShellExecute = $false
        $psi.StandardInputEncoding = [Text.UTF8Encoding]::new($false)
        $p = [Diagnostics.Process]::Start($psi)
        $o = $p.StandardOutput.ReadToEndAsync(); $e = $p.StandardError.ReadToEndAsync()
        foreach ($l in $StdIn) { $p.StandardInput.WriteLine($l) }
        $p.StandardInput.Close(); $p.WaitForExit()
        if ($p.ExitCode -ne 0) { throw "keepassxc-cli $($CliArgs[0]) failed: $($e.Result)" }
        $o.Result
    }

    function Register-TestVault([string] $Suffix, [hashtable] $Params) {
        $name = "$($script:Prefix)-$Suffix"
        Register-SecretVault -Name $name -ModuleName $script:ModuleDir -VaultParameters $Params
        $script:Registered.Add($name)
        $name
    }

    # Copies a fixture database to the temp folder and returns vault parameters for the copy.
    # -Auth Unlock leaves out the password file; the caller runs Unlock-SecretVault.
    function Get-FixtureParams([string] $Fixture, [string] $Auth = 'PasswordFile') {
        $v = $script:Manifest['vaults'] | Where-Object { $_['name'] -eq $Fixture }
        $copy = Join-Path $script:Root "$Fixture-$Auth-$([guid]::NewGuid().ToString('N').Substring(0, 6)).kdbx"
        Copy-Item -LiteralPath (Join-Path $script:FixtureDir "$Fixture.kdbx") -Destination $copy
        $p = @{ Path = $copy }
        if ($v['keyFile']) { $p.KeyFile = Join-Path $script:FixtureDir "$Fixture.keyx" }
        if ($v['password']) {
            if ($Auth -eq 'Unlock') { $p.RequirePassword = $true }
            else { $p.PasswordFile = Join-Path $script:FixtureDir "$Fixture.pw" }
        }
        if ($v.Contains('yubikey') -and $v['yubikey']) {
            $p.YubiKey = if ($env:KPXC_TEST_YUBIKEY -match '^[12](:\d+)?$') { $env:KPXC_TEST_YUBIKEY } else { $v['yubikey'] }
        }
        $p
    }

    function Get-FixturePassword([string] $Fixture) {
        ($script:Manifest['vaults'] | Where-Object { $_['name'] -eq $Fixture })['password']
    }

    $script:Entries = foreach ($e in $script:Manifest['entries']) {
        [pscustomobject]@{ EntryName = $e['name']; Type = if ($e['type']) { $e['type'] } else { $e['expect'] } }
    }

    function ConvertTo-Plain([securestring] $s) { [Net.NetworkCredential]::new('', $s).Password }
    # SecretManagement turns Hashtable SecureStrings into strings for -AsPlainText (and strings into
    # SecureStrings without it), so compare plain values.
    function Get-Plain($v) { if ($v -is [securestring]) { ConvertTo-Plain $v } else { $v } }
}

AfterAll {
    foreach ($n in $script:Registered) { Unregister-SecretVault -Name $n -ErrorAction SilentlyContinue }
    if ($script:Root -and (Test-Path $script:Root)) { Remove-Item -LiteralPath $script:Root -Recurse -Force }
}

Describe 'Module' {
    It 'imports and exports the extension functions' {
        $m = Import-Module $script:ModuleDir -PassThru -Force
        $ext = $m.NestedModules | Where-Object Name -eq 'SecretManagement.KeePassXC.Extension'
        $ext | Should -Not -BeNullOrEmpty
        foreach ($f in 'Get-Secret', 'Set-Secret', 'Remove-Secret', 'Get-SecretInfo', 'Test-SecretVault', 'Unlock-SecretVault') {
            $ext.ExportedFunctions.Keys | Should -Contain $f
        }
        Remove-Module $m.Name -Force
    }

    It 'registers a vault without changing the default vault' {
        $null = Register-TestVault 'register-check' (Get-FixtureParams 'key-only')
        $defaultNow = @(Get-SecretVault | Where-Object IsDefault | ForEach-Object Name)
        if ($script:DefaultBefore.Count) {
            $defaultNow | Should -Be $script:DefaultBefore
        }
        else {
            # With no vaults at all (a fresh CI runner) SecretManagement makes the first one the default.
            @($defaultNow | Where-Object { $_ -notlike "$($script:Prefix)-*" }).Count | Should -Be 0
        }
    }
}

Describe 'Fixture <Fixture> (<Auth>)' -ForEach $FixtureCases {
    BeforeAll {
        $vault = Register-TestVault "$Fixture-$Auth" (Get-FixtureParams $Fixture $Auth)
        if ($Auth -eq 'Unlock') {
            Unlock-SecretVault -Name $vault -Password (ConvertTo-SecureString (Get-FixturePassword $Fixture) -AsPlainText -Force)
        }
    }

    It 'passes Test-SecretVault' {
        Test-SecretVault -Name $vault | Should -BeTrue
    }

    Context 'seeded entries' {
        It 'reads <EntryName> as <Type>' -ForEach $Entries {
            switch ($Type) {
                'String' {
                    Get-Secret -Vault $vault -Name $EntryName -AsPlainText | Should -BeExactly $Stored
                }
                'SecureString' {
                    $s = Get-Secret -Vault $vault -Name $EntryName
                    $s | Should -BeOfType [securestring]
                    ConvertTo-Plain $s | Should -BeExactly $Stored
                }
                'PSCredential' {
                    $c = Get-Secret -Vault $vault -Name $EntryName
                    $c | Should -BeOfType [pscredential]
                    $c.UserName | Should -BeExactly $UserName
                    $c.GetNetworkCredential().Password | Should -BeExactly $Stored
                }
                'ByteArray' {
                    $b = Get-Secret -Vault $vault -Name $EntryName
                    $b.GetType() | Should -Be ([byte[]])
                    [Convert]::ToBase64String($b) | Should -BeExactly $Stored
                }
                'Hashtable' {
                    $h = Get-Secret -Vault $vault -Name $EntryName -AsPlainText
                    $h | Should -BeOfType [hashtable]
                    $want = ConvertFrom-Json $Stored -AsHashtable
                    @($h.Keys | Sort-Object) | Should -Be @($want.Keys | Sort-Object)
                    foreach ($k in $want.Keys) {
                        $w = $want[$k]
                        if ($w -is [System.Collections.IDictionary]) {
                            switch ($w['$type']) {
                                'SecureString' { Get-Plain $h[$k] | Should -BeExactly $w['value'] }
                                'PSCredential' {
                                    $h[$k].UserName | Should -BeExactly $w['username']
                                    $h[$k].GetNetworkCredential().Password | Should -BeExactly $w['password']
                                }
                                'ByteArray' { [Convert]::ToBase64String($h[$k]) | Should -BeExactly $w['value'] }
                            }
                        }
                        else { $h[$k] | Should -Be $w }
                    }
                }
                default { throw "Unknown type '$Type' in fixtures.json" }
            }
        }

        It 'lists exactly the seeded entries with Get-SecretInfo' {
            $info = @(Get-SecretInfo -Vault $vault | Where-Object Name -notlike 'rt-*')
            @($info.Name | Sort-Object) | Should -Be @($script:Entries.EntryName | Sort-Object)
            foreach ($e in $script:Entries) {
                ($info | Where-Object Name -eq $e.EntryName).Type | Should -Be $e.Type
            }
            $info.Name | Should -Not -Contain 'not-a-secret'
            ($info | Where-Object Name -eq 'cred').Metadata['UserName'] | Should -Be 'DOMAIN\alice'
            ($info | Where-Object Name -eq 'apps/prod/token').Metadata['EntryPath'] | Should -Be 'SecretManagement/apps/prod/token'
            ($info | Where-Object Name -eq 'string').Metadata['Modified'] | Should -BeOfType [datetime]
        }

        It 'filters Get-SecretInfo by name' {
            @(Get-SecretInfo -Vault $vault -Name 'apps/*').Name | Should -Be @('apps/prod/token')
            @(Get-SecretInfo -Vault $vault -Name 'handmade-*').Count | Should -Be 2
        }
    }

    Context 'writing' {
        It 'round-trips a String' {
            Set-Secret -Vault $vault -Name 'rt-string' -Secret 'hello wörld €$`"''<>&|; x'
            Get-Secret -Vault $vault -Name 'rt-string' -AsPlainText | Should -BeExactly 'hello wörld €$`"''<>&|; x'
            (Get-SecretInfo -Vault $vault -Name 'rt-string').Type | Should -Be 'String'
        }

        It 'round-trips a SecureString' {
            Set-Secret -Vault $vault -Name 'rt-secure' -SecureStringSecret (ConvertTo-SecureString 's3cure!' -AsPlainText -Force)
            ConvertTo-Plain (Get-Secret -Vault $vault -Name 'rt-secure') | Should -BeExactly 's3cure!'
            (Get-SecretInfo -Vault $vault -Name 'rt-secure').Type | Should -Be 'SecureString'
        }

        It 'round-trips an empty String' {
            Set-Secret -Vault $vault -Name 'rt-empty' -Secret ''
            Get-Secret -Vault $vault -Name 'rt-empty' -AsPlainText | Should -BeExactly ''
        }

        It 'round-trips a PSCredential' {
            Set-Secret -Vault $vault -Name 'rt-cred' -Secret ([pscredential]::new('bob@example', (ConvertTo-SecureString 'pw!' -AsPlainText -Force)))
            $c = Get-Secret -Vault $vault -Name 'rt-cred'
            $c.UserName | Should -BeExactly 'bob@example'
            $c.GetNetworkCredential().Password | Should -BeExactly 'pw!'
            (Get-SecretInfo -Vault $vault -Name 'rt-cred').Type | Should -Be 'PSCredential'
        }

        It 'round-trips a ByteArray' {
            [byte[]] $bytes = 0..255
            Set-Secret -Vault $vault -Name 'rt-bytes' -Secret $bytes
            $got = Get-Secret -Vault $vault -Name 'rt-bytes'
            $got.GetType() | Should -Be ([byte[]])
            [Convert]::ToBase64String($got) | Should -BeExactly ([Convert]::ToBase64String($bytes))
        }

        It 'round-trips a Hashtable with mixed values' {
            Set-Secret -Vault $vault -Name 'rt-table' -Secret @{
                text = "multi`nline ä"; num = 42; flag = $true
                sec  = ConvertTo-SecureString 'inner-sec' -AsPlainText -Force
                cred = [pscredential]::new('bob', (ConvertTo-SecureString 'inner-pw' -AsPlainText -Force))
                bytes = [byte[]](1, 2, 3)
            }
            $got = Get-Secret -Vault $vault -Name 'rt-table' -AsPlainText
            $got.text | Should -BeExactly "multi`nline ä"
            $got.num | Should -Be 42
            $got.flag | Should -BeTrue
            Get-Plain $got.sec | Should -BeExactly 'inner-sec'
            $got.cred.GetNetworkCredential().Password | Should -Be 'inner-pw'
            $got.bytes.GetType() | Should -Be ([byte[]])
        }

        It 'keeps value types inside a Hashtable (extension called directly)' {
            $ext = Import-Module (Join-Path $script:ModuleDir 'SecretManagement.KeePassXC.Extension') -PassThru -Force
            try {
                $params = @{}
                $vp = (Get-SecretVault -Name $vault).VaultParameters
                foreach ($k in $vp.Keys) { $params[$k] = $vp[$k] }
                $pw = if ($Auth -eq 'Unlock') { ConvertTo-SecureString (Get-FixturePassword $Fixture) -AsPlainText -Force }
                $h = & $ext {
                    param($n, $v, $p, $pw)
                    if ($pw) { Unlock-SecretVault -Password $pw -VaultName $v -AdditionalParameters $p }
                    Get-Secret -Name $n -VaultName $v -AdditionalParameters $p
                } 'table' $vault $params $pw
                $h.user | Should -BeOfType [string]
                $h.port | Should -Be 5432
                $h.token | Should -BeOfType [securestring]
                $h.login | Should -BeOfType [pscredential]
                $h.blob.GetType() | Should -Be ([byte[]])
            }
            finally { Remove-Module $ext -Force }
        }

        It 'creates nested groups for a new name with slashes' {
            Set-Secret -Vault $vault -Name 'rt-new/deep/key' -Secret 'nested'
            Get-Secret -Vault $vault -Name 'rt-new/deep/key' -AsPlainText | Should -BeExactly 'nested'
        }

        It 'overwrites a seeded entry, including a type change' {
            Set-Secret -Vault $vault -Name 'string' -Secret 'replaced'
            Get-Secret -Vault $vault -Name 'string' -AsPlainText | Should -BeExactly 'replaced'
            Set-Secret -Vault $vault -Name 'string' -Secret @{ a = 'b' }
            (Get-Secret -Vault $vault -Name 'string' -AsPlainText).a | Should -Be 'b'
            @(Get-SecretInfo -Vault $vault -Name 'string').Count | Should -Be 1
        }

        It 'removes a secret' {
            Remove-Secret -Vault $vault -Name 'handmade-pw'
            { Get-Secret -Vault $vault -Name 'handmade-pw' -ErrorAction Stop } | Should -Throw
            @(Get-SecretInfo -Vault $vault -Name 'handmade-pw').Count | Should -Be 0
        }

        It 'errors when removing a missing secret' {
            $e = { Remove-Secret -Vault $vault -Name 'never-there' -ErrorAction Stop } | Should -Throw -PassThru
            $e.Exception.InnerException.Message | Should -BeLike '*not found*'
        }

        It 'rejects a String with a line break' {
            $e = { Set-Secret -Vault $vault -Name 'bad' -Secret "a`nb" -ErrorAction Stop } | Should -Throw -PassThru
            $e.Exception.InnerException.Message | Should -BeLike '*line break*'
        }

        It 'rejects malformed names' {
            $e = { Set-Secret -Vault $vault -Name 'a//b' -Secret 'x' -ErrorAction Stop } | Should -Throw -PassThru
            $e.Exception.InnerException.Message | Should -BeLike '*empty path segment*'
        }
    }
}

Describe 'Locked and wrong credentials' {
    BeforeAll {
        $vault = Register-TestVault 'locked' (Get-FixtureParams 'password-only' 'Unlock')
    }

    It 'reports locked before Unlock-SecretVault' {
        Test-SecretVault -Name $vault -ErrorAction SilentlyContinue | Should -BeFalse
        { Get-Secret -Vault $vault -Name 'string' -ErrorAction Stop } | Should -Throw
    }

    It 'refuses a wrong password and stays locked' {
        { Unlock-SecretVault -Name $vault -Password (ConvertTo-SecureString 'wrong' -AsPlainText -Force) -ErrorAction Stop } | Should -Throw
        Test-SecretVault -Name $vault -ErrorAction SilentlyContinue | Should -BeFalse
    }

    It 'fails with the wrong key file' {
        $p = Get-FixtureParams 'key-password'
        $p.KeyFile = Join-Path $script:FixtureDir 'key-only.keyx'
        $bad = Register-TestVault 'wrong-key' $p
        Test-SecretVault -Name $bad -ErrorAction SilentlyContinue | Should -BeFalse
    }
}

Describe 'PasswordCache' -Skip:(-not $HasKeystore) {
    BeforeAll {
        # A new pwsh process stands in for "a later session": it has no unlocked password of its own.
        # Both ends use UTF-8, or a console on a legacy code page (437, 1252) mangles non-ASCII values.
        function Invoke-NewSession([string] $Command) {
            $exe = (Get-Process -Id $PID).Path
            $saved = [Console]::OutputEncoding
            try {
                [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
                $out = & $exe -NoProfile -NonInteractive -Command "[Console]::OutputEncoding = [Text.UTF8Encoding]::new(`$false); $Command" 2>$null
            }
            finally { [Console]::OutputEncoding = $saved }
            [string](@($out) | Select-Object -Last 1)
        }
        function Test-InNewSession([string] $Vault) {
            Invoke-NewSession "Test-SecretVault -Name '$Vault' -ErrorAction SilentlyContinue"
        }
        function Register-CacheVault([string] $Suffix, $Cache) {
            $p = Get-FixtureParams 'password-only' 'Unlock'
            $p.Remove('RequirePassword')
            if ($Cache) { $p.PasswordCache = $Cache }
            else { $p.RequirePassword = $true }
            Register-TestVault $Suffix $p
        }
        $script:CachePw = ConvertTo-SecureString (Get-FixturePassword 'password-only') -AsPlainText -Force
    }

    It 'is locked until Unlock-SecretVault, without RequirePassword being set' {
        $vault = Register-CacheVault 'cache-locked' '1h'
        $e = { Get-Secret -Vault $vault -Name 'string' -ErrorAction Stop } | Should -Throw -PassThru
        "$($e.Exception.InnerException.Message)" | Should -BeLike '*locked*'
    }

    It 'lets a new session use the password after Unlock-SecretVault' {
        $vault = Register-CacheVault 'cache-hit' '1h'
        Unlock-SecretVault -Name $vault -Password $script:CachePw
        Test-InNewSession $vault | Should -Be 'True'
        Invoke-NewSession "Get-Secret -Vault '$vault' -Name 'string' -AsPlainText" |
            Should -BeExactly (($script:Manifest['entries'] | Where-Object { $_['name'] -eq 'string' })['password'])
    }

    It 'says so with -Verbose when the cached password is used' {
        $vault = Register-CacheVault 'cache-verbose' '1h'
        Unlock-SecretVault -Name $vault -Password $script:CachePw
        $exe = (Get-Process -Id $PID).Path
        $out = (& $exe -NoProfile -NonInteractive -Command "Test-SecretVault -Name '$vault' -Verbose 4>&1 | Out-String -Width 500" 2>$null) -join "`n"
        $out | Should -BeLike '*using the cached password*expires at*'
        # Not when the session holds the password itself, and not without -Verbose.
        (Test-SecretVault -Name $vault -Verbose 4>&1 | Out-String) | Should -Not -BeLike '*cached password*'
        (& $exe -NoProfile -NonInteractive -Command "Test-SecretVault -Name '$vault' 4>&1 | Out-String" 2>$null) -join "`n" |
            Should -Not -BeLike '*cached password*'
    }

    It 'leaves a new session locked when PasswordCache is not set' {
        $vault = Register-CacheVault 'cache-off' $null
        Unlock-SecretVault -Name $vault -Password $script:CachePw
        Test-SecretVault -Name $vault | Should -BeTrue
        Test-InNewSession $vault | Should -Be 'False'
    }

    It 'expires' {
        $vault = Register-CacheVault 'cache-expiry' '2s'
        Unlock-SecretVault -Name $vault -Password $script:CachePw
        Start-Sleep -Seconds 3
        Test-InNewSession $vault | Should -Be 'False'
    }

    It 'is cleared by a failed Unlock-SecretVault' {
        $vault = Register-CacheVault 'cache-relock' '1h'
        Unlock-SecretVault -Name $vault -Password $script:CachePw
        { Unlock-SecretVault -Name $vault -Password (ConvertTo-SecureString 'wrong' -AsPlainText -Force) -ErrorAction Stop } | Should -Throw
        Test-InNewSession $vault | Should -Be 'False'
    }

    It 'is cleared by Unregister-SecretVault' {
        $vault = Register-CacheVault 'cache-unreg' '1h'
        $params = @{}
        $vp = (Get-SecretVault -Name $vault).VaultParameters
        foreach ($k in $vp.Keys) { $params[$k] = $vp[$k] }
        Unlock-SecretVault -Name $vault -Password $script:CachePw
        Unregister-SecretVault -Name $vault
        Register-SecretVault -Name $vault -ModuleName $script:ModuleDir -VaultParameters $params
        Test-InNewSession $vault | Should -Be 'False'
    }

    It 'rejects a value that is not a time span' {
        foreach ($bad in 'soon', '8', '0h') {
            $vault = Register-CacheVault "cache-bad-$bad" $bad
            $e = { Get-Secret -Vault $vault -Name 'string' -ErrorAction Stop } | Should -Throw -PassThru
            "$($e.Exception.InnerException.Message)" | Should -BeLike '*PasswordCache must be a time span*'
        }
    }

    It 'does not write the password to disk in the clear' -Skip:(-not $IsWindows) {
        $vault = Register-CacheVault 'cache-disk' '1h'
        Unlock-SecretVault -Name $vault -Password $script:CachePw
        $ext = Import-Module (Join-Path $script:ModuleDir 'SecretManagement.KeePassXC.Extension') -PassThru -Force
        try { $file = & $ext { param($v) Get-CacheFile (Get-CacheId $v) } $vault }
        finally { Remove-Module $ext -Force }
        $file | Should -Exist
        $raw = [IO.File]::ReadAllBytes($file)
        $pw = Get-FixturePassword 'password-only'
        foreach ($enc in [Text.Encoding]::UTF8, [Text.Encoding]::Unicode) {
            $enc.GetString($raw) | Should -Not -BeLike "*$pw*"
        }
    }
}

Describe 'Root group vault' {
    BeforeAll {
        $p = Get-FixtureParams 'key-only'
        $p.Group = ''
        $vault = Register-TestVault 'root' $p
    }

    It 'addresses everything by its full path' {
        Get-Secret -Vault $vault -Name 'SecretManagement/apps/prod/token' -AsPlainText | Should -BeExactly 'nested-value'
        ConvertTo-Plain (Get-Secret -Vault $vault -Name 'Other/not-a-secret') | Should -BeExactly 'outside-the-group'
    }

    It 'leaves the Recycle Bin out of Get-SecretInfo' {
        Remove-Secret -Vault $vault -Name 'Other/not-a-secret'
        $names = @(Get-SecretInfo -Vault $vault).Name
        $names | Should -Not -Contain 'Other/not-a-secret'
        @($names | Where-Object { $_ -like 'Recycle Bin/*' }).Count | Should -Be 0
        $names | Should -Contain 'SecretManagement/cred'
    }
}

Describe 'Entries that share a title' {
    BeforeAll {
        $db  = Join-Path $script:Root 'twins.kdbx'
        $key = Join-Path $script:Root 'twins.keyx'
        $null = Invoke-TestCli @('db-create', '--decryption-time', '100', '--set-key-file', $key, $db)
        $vault = Register-TestVault 'twins' @{ Path = $db; KeyFile = $key }
        Set-Secret -Vault $vault -Name 'a/twin' -Secret 'first'
        Set-Secret -Vault $vault -Name 'b/twin' -Secret 'second'
        Set-Secret -Vault $vault -Name 'a/solo' -Secret 'alone'
        # The CLI won't add a second entry with a taken title, but it will move one in, as the app does.
        $null = Invoke-TestCli @('mv', '--key-file', $key, '--no-password', $db, 'SecretManagement/b/twin', 'SecretManagement/a')
    }

    It 'lists the name once and warns about it' {
        $info = @(Get-SecretInfo -Vault $vault -WarningVariable warned -WarningAction SilentlyContinue)
        @($info.Name | Sort-Object) | Should -Be @('a/solo', 'a/twin')
        @($warned).Count | Should -Be 1
        "$warned" | Should -BeLike "*2 entries are named 'a/twin'*"
    }

    It 'reads the first of them' {
        Get-Secret -Vault $vault -Name 'a/twin' -AsPlainText | Should -BeExactly 'first'
    }

    It 'stays quiet when the filter leaves them out' {
        $info = @(Get-SecretInfo -Vault $vault -Name 'a/s*' -WarningVariable warned -WarningAction SilentlyContinue)
        $info.Name | Should -Be @('a/solo')
        @($warned).Count | Should -Be 0
    }
}

Describe 'Fresh database from db-create' {
    BeforeAll {
        $db  = Join-Path $script:Root 'fresh.kdbx'
        $key = Join-Path $script:Root 'fresh.keyx'
        $null = Invoke-TestCli @('db-create', '--decryption-time', '100', '--set-key-file', $key, $db)
        $vault = Register-TestVault 'fresh' @{ Path = $db; KeyFile = $key }
    }

    It 'creates the SecretManagement group on first write' {
        @(Get-SecretInfo -Vault $vault).Count | Should -Be 0
        Set-Secret -Vault $vault -Name 'first' -Secret 'one'
        Get-Secret -Vault $vault -Name 'first' -AsPlainText | Should -BeExactly 'one'
        (Get-SecretInfo -Vault $vault).Metadata['EntryPath'] | Should -Be 'SecretManagement/first'
    }
}

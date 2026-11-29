<#
.SYNOPSIS
    Checks, tests, packages and (with -Publish) publishes SecretManagement.KeePassXC from this machine.

.DESCRIPTION
    Without -Publish this is a dry run that changes nothing outside ./out and a temp folder:
      1. Checks that both manifests have the same version, CHANGELOG.md has a section for it, and
         the version isn't on the gallery yet. With -Publish it also checks that the tree is clean,
         you are on main, main matches origin/main, and the version has no git tag yet.
      2. Runs the Pester suite (skip with -SkipTests) and PSScriptAnalyzer when it is installed.
      3. Stages the package in ./out/SecretManagement.KeePassXC, with the CHANGELOG section as the
         manifest's ReleaseNotes. Tests and fixtures are left out.
      4. Publishes the staged module to a throwaway local repository, installs it from there into a
         temp folder, and in a new pwsh registers a vault by module name against a fixture database.
    With -Publish, after a confirmation prompt:
      5. Publishes to -Repository with the API key read from SecretManagement, then tags the commit
         v<version> locally. Pushing the tag is left to you.

.PARAMETER Publish
    Publish for real. Without it, nothing leaves this machine.

.PARAMETER ApiKeySecret
    Name of the SecretManagement secret that holds the gallery API key. Default 'PSGalleryApiKey'.

.PARAMETER ApiKeyVault
    Vault that holds the API key. Default: SecretManagement's default vault.

.EXAMPLE
    ./Build.ps1                       # dry run

.EXAMPLE
    ./Build.ps1 -Publish -ApiKeyVault personal
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [switch] $Publish,
    [string] $Repository = 'PSGallery',
    [string] $ApiKeySecret = 'PSGalleryApiKey',
    [string] $ApiKeyVault,
    [switch] $SkipTests
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$ModuleName = 'SecretManagement.KeePassXC'
$Root       = $PSScriptRoot
$OutDir     = Join-Path $Root 'out'
$Stage      = Join-Path $OutDir $ModuleName
$Pwsh       = (Get-Process -Id $PID).Path

function Write-Step([string] $Text) { Write-Host "`n== $Text" -ForegroundColor Cyan }

# A failed check stops a real publish and only warns in a dry run.
function Assert-Release([bool] $Ok, [string] $Message) {
    if ($Ok) { return }
    if ($Publish) { throw $Message }
    Write-Warning "$Message (a real publish would stop here)"
}

function Invoke-Git {
    $out = & git -C $Root @args 2>&1
    if ($LASTEXITCODE -ne 0) { throw "git $($args -join ' ') failed: $out" }
    $out
}

# ---------- 1. checks ----------

Write-Step 'Checks'
$rootManifest = Test-ModuleManifest (Join-Path $Root "$ModuleName.psd1")
$extManifest  = Test-ModuleManifest (Join-Path $Root "$ModuleName.Extension\$ModuleName.Extension.psd1")
$Version = $rootManifest.Version
if ($extManifest.Version -ne $Version) {
    throw "Version mismatch: $ModuleName.psd1 has $Version, the extension manifest has $($extManifest.Version)."
}
Write-Host "Version $Version"

$changelog = Get-Content (Join-Path $Root 'CHANGELOG.md') -Raw -Encoding utf8
$section = [regex]::Match($changelog, '(?ms)^## ' + [regex]::Escape("$Version") + '\s*$(.*?)(?=^## |\z)')
if (-not $section.Success -or -not $section.Groups[1].Value.Trim()) {
    throw "CHANGELOG.md has no '## $Version' section. Add one before publishing."
}
$ReleaseNotes = $section.Groups[1].Value.Trim()

$branch = "$(Invoke-Git rev-parse --abbrev-ref HEAD)".Trim()
$dirty  = @(Invoke-Git status --porcelain)
Assert-Release ($branch -eq 'main') "On branch '$branch', not main."
Assert-Release ($dirty.Count -eq 0) "The working tree has $($dirty.Count) uncommitted change(s)."
if ($Publish) {
    $null = Invoke-Git fetch --quiet origin main
    $head = "$(Invoke-Git rev-parse HEAD)".Trim()
    $remote = "$(Invoke-Git rev-parse origin/main)".Trim()
    Assert-Release ($head -eq $remote) 'HEAD is not the same commit as origin/main. Push (or pull) first.'
    Assert-Release (-not (Invoke-Git tag --list "v$Version")) "Tag v$Version already exists."
}

$published = Find-PSResource -Name $ModuleName -Version "$Version" -Repository $Repository -ErrorAction SilentlyContinue
Assert-Release (-not $published) "$ModuleName $Version is already on $Repository. Bump ModuleVersion in both manifests."

# ---------- 2. tests and analysis ----------

if ($SkipTests) {
    Assert-Release $false 'Tests were skipped (-SkipTests).'
}
else {
    Write-Step 'Pester'
    $config = New-PesterConfiguration
    $config.Run.Path = Join-Path $Root 'tests'
    $config.Run.PassThru = $true
    $config.Output.Verbosity = 'Normal'
    $result = Invoke-Pester -Configuration $config
    if ($result.FailedCount -gt 0 -or $result.Result -ne 'Passed') {
        throw "Pester: $($result.FailedCount) failed. Fix them before publishing."
    }
}

Write-Step 'PSScriptAnalyzer'
if (Get-Module -ListAvailable PSScriptAnalyzer) {
    # The gallery rejects packages with Error-level findings.
    $findings = @(Invoke-ScriptAnalyzer -Path (Join-Path $Root "$ModuleName.Extension") -Recurse -Settings (Join-Path $Root 'PSScriptAnalyzerSettings.psd1'))
    $findings | Format-Table Severity, RuleName, ScriptName, Line, Message -AutoSize -Wrap | Out-Host
    if (@($findings | Where-Object Severity -eq 'Error').Count) { throw 'PSScriptAnalyzer reported errors.' }
    Write-Host "$($findings.Count) warning(s)."
}
else {
    Write-Warning 'PSScriptAnalyzer is not installed, so the check the gallery runs was skipped: Install-PSResource PSScriptAnalyzer'
}

# ---------- 3. stage ----------

Write-Step "Stage $Stage"
if (Test-Path $OutDir) { Remove-Item $OutDir -Recurse -Force }
$null = New-Item -ItemType Directory -Path $Stage
Copy-Item (Join-Path $Root "$ModuleName.psd1"), (Join-Path $Root 'README.md'), (Join-Path $Root 'LICENSE'), (Join-Path $Root 'CHANGELOG.md') $Stage
Copy-Item (Join-Path $Root "$ModuleName.Extension") $Stage -Recurse

$stagedManifest = Join-Path $Stage "$ModuleName.psd1"
$text = Get-Content $stagedManifest -Raw -Encoding utf8
$notes = "ReleaseNotes = @'`r`n$($ReleaseNotes -replace '\r?\n', "`r`n")`r`n'@"
$replaced = [regex]::Replace($text, "(?m)^(\s*)ReleaseNotes\s*=\s*'[^']*'", { param($m) $m.Groups[1].Value + $notes })
if ($replaced -eq $text) { throw "Could not find the ReleaseNotes line in $ModuleName.psd1." }
[IO.File]::WriteAllText($stagedManifest, $replaced, [Text.UTF8Encoding]::new($false))
$null = Test-ModuleManifest $stagedManifest
Get-ChildItem $Stage -Recurse -File | ForEach-Object { $_.FullName.Substring($Stage.Length + 1) } | Out-Host

# ---------- 4. package smoke test ----------

Write-Step 'Package smoke test'
$tmp     = Join-Path ([IO.Path]::GetTempPath()) ('kpxc-build-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
$repoDir = Join-Path $tmp 'repo'
$install = Join-Path $tmp 'modules'
$repo    = 'KpxcBuild' + [guid]::NewGuid().ToString('N').Substring(0, 6)
$null = New-Item -ItemType Directory -Path $repoDir, $install
Register-PSResourceRepository -Name $repo -Uri $repoDir -Trusted
try {
    # The local repository has no SecretManagement, so its dependency check would fail.
    Publish-PSResource -Path $Stage -Repository $repo -SkipDependenciesCheck
    $nupkg = Get-ChildItem $repoDir -Filter '*.nupkg' | Select-Object -First 1
    Write-Host "Package: $($nupkg.Name) ($([math]::Round($nupkg.Length / 1KB)) KB)"
    Save-PSResource -Name $ModuleName -Repository $repo -Path $install -SkipDependencyCheck -TrustRepository -Quiet

    $installed = Get-ChildItem $install -Recurse -File | ForEach-Object { $_.FullName.Substring($install.Length + 1) }
    $leaked = @($installed | Where-Object { $_ -match '(^|[\\/])(tests|fixtures)[\\/]|\.(kdbx|keyx|pw)$' })
    if ($leaked.Count) { throw "The package contains test files: $($leaked -join ', ')" }

    Copy-Item (Join-Path $Root 'tests\fixtures\key-only.kdbx') (Join-Path $tmp 'smoke.kdbx')
    $smoke = @"
`$ErrorActionPreference = 'Stop'
`$env:PSModulePath = '$install' + [IO.Path]::PathSeparator + `$env:PSModulePath
`$name = '$repo'
Register-SecretVault -Name `$name -ModuleName '$ModuleName' -VaultParameters @{ Path = '$(Join-Path $tmp 'smoke.kdbx')'; KeyFile = '$(Join-Path $Root 'tests\fixtures\key-only.keyx')' }
try {
    `$v = Get-SecretVault -Name `$name
    if (-not `$v.ModulePath.StartsWith('$install')) { throw "Vault loaded the module from `$(`$v.ModulePath), not the package." }
    if (-not (Test-SecretVault -Name `$name)) { throw 'Test-SecretVault failed.' }
    if ((Get-Secret -Vault `$name -Name secure -AsPlainText) -cne 's3cure!') { throw 'Get-Secret returned the wrong value.' }
    'OK ' + `$v.ModulePath
}
finally { Unregister-SecretVault -Name `$name }
"@
    $out = & $Pwsh -NoProfile -NonInteractive -Command $smoke 2>&1
    if ($LASTEXITCODE -ne 0 -or -not ($out | Where-Object { "$_" -like 'OK *' })) { throw "Smoke test failed: $($out -join "`n")" }
    Write-Host ($out | Where-Object { "$_" -like 'OK *' })
}
finally {
    Unregister-PSResourceRepository -Name $repo
    Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
}

# ---------- 5. publish ----------

if (-not $Publish) {
    Write-Step "Dry run finished. The package is in $Stage. Run with -Publish to publish $Version to $Repository."
    return
}
if (-not $PSCmdlet.ShouldProcess("$ModuleName $Version", "Publish to $Repository")) { return }

Write-Step "Publish to $Repository"
$keyArgs = @{ Name = $ApiKeySecret; AsPlainText = $true }
if ($ApiKeyVault) { $keyArgs.Vault = $ApiKeyVault }
$apiKey = Get-Secret @keyArgs
if (-not $apiKey) { throw "No API key: secret '$ApiKeySecret' not found." }
try { Publish-PSResource -Path $Stage -Repository $Repository -ApiKey $apiKey }
finally { $apiKey = $null }

$null = Invoke-Git tag -a "v$Version" -m "$ModuleName $Version"
Write-Step "Published $ModuleName $Version and tagged v$Version locally. Push the tag with: git push origin v$Version"

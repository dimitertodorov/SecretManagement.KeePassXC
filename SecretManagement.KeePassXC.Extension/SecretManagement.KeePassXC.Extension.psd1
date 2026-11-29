@{
    ModuleVersion     = '0.2.0'
    GUID              = 'c4e2a9d1-7f36-4b8a-a5e0-3d9b6c1f2e84'
    RootModule        = 'SecretManagement.KeePassXC.Extension.psm1'
    PowerShellVersion = '7.2'
    RequiredModules   = @('Microsoft.PowerShell.SecretManagement')
    FunctionsToExport = @(
        'Get-Secret'
        'Get-SecretInfo'
        'Set-Secret'
        'Remove-Secret'
        'Test-SecretVault'
        'Unlock-SecretVault'
        'Unregister-SecretVault'
    )
    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = @()
}

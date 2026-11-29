@{
    ModuleVersion        = '0.1.0'
    GUID                 = '6b0c8f3e-2a51-4d7e-9c4b-8f1e3a7d5c21'
    Author               = 'Dimiter Todorov'
    Copyright            = '(c) Dimiter Todorov. All rights reserved.'
    Description          = 'SecretManagement extension vault that stores secrets in a KeePassXC database through keepassxc-cli.'
    PowerShellVersion    = '7.2'
    CompatiblePSEditions = @('Core')

    RequiredModules      = @('Microsoft.PowerShell.SecretManagement')
    NestedModules        = @('.\SecretManagement.KeePassXC.Extension')

    FunctionsToExport    = @()
    CmdletsToExport      = @()
    VariablesToExport    = @()
    AliasesToExport      = @()

    PrivateData          = @{
        PSData = @{
            Tags       = @('SecretManagement', 'KeePassXC', 'KeePass', 'Secrets', 'SecretVault')
            LicenseUri = 'https://github.com/dimitertodorov/SecretManagement.KeePassXC/blob/main/LICENSE'
            ProjectUri = 'https://github.com/dimitertodorov/SecretManagement.KeePassXC'
            # Build.ps1 replaces this with the CHANGELOG.md section for ModuleVersion in the package.
            ReleaseNotes = 'See https://github.com/dimitertodorov/SecretManagement.KeePassXC/blob/main/CHANGELOG.md'
        }
    }
}

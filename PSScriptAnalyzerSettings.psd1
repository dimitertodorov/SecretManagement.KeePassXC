@{
    Severity     = @('Error', 'Warning')
    ExcludeRules = @(
        # Set-Secret and Remove-Secret have the parameters SecretManagement passes and no others, and
        # SecretManagement's own cmdlets handle -WhatIf/-Confirm. The cache helpers only run inside them.
        'PSUseShouldProcessForStateChangingFunctions'
    )
}

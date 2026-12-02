@{
    RootModule        = 'FidelirTsa.psm1'
    ModuleVersion     = '1.0.0'
    GUID              = 'f1d311a0-75a0-4c30-8f01-f1de11a03000'
    Author            = 'Fidelir Trust Services'
    CompanyName       = 'Fidelir Trust Services'
    Copyright         = '(c) Fidelir Trust Services. MIT License.'
    Description       = 'Stateless, in-memory RFC 3161 client and hardened local verifier SDK for the Fidelir Trust Services public TSA.'
    PowerShellVersion = '7.4'
    CompatiblePSEditions = @('Core')
    FunctionsToExport = @(
        'ConvertTo-FidelirJson',
        'Invoke-FidelirStamp',
        'Test-FidelirTimestamp'
    )
    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = @()
}

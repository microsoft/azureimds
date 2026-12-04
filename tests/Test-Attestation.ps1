$ErrorActionPreference = "Stop"

# Load functions without querying IMDS.
$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $PSScriptRoot "..\IMDSSample.ps1"), [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count) { throw $parseErrors[0] }
$ast.FindAll({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst]
}, $false) | ForEach-Object { Invoke-Expression $_.Extent.Text }

$nonces = @(1..100 | ForEach-Object { New-AttestationNonce })
if (@($nonces | Where-Object { $_ -cnotmatch '^\d{10}$' }).Count -or
    @($nonces | Select-Object -Unique).Count -ne $nonces.Count)
{
    throw "Nonce generation failed."
}

$nonce = "0123456789"
$future = [DateTimeOffset]::UtcNow.AddMinutes(5).ToString("MM/dd/yy HH:mm:ss '+0000'",
    [System.Globalization.CultureInfo]::InvariantCulture)
Validate-AttestedPayload (@{ nonce = $nonce; timeStamp = @{ expiresOn = $future } } | ConvertTo-Json) $nonce

$cases = @(
    @{ nonce = "prefix$nonce"; timeStamp = @{ expiresOn = $future } },
    @{ nonce = "wrong"; other = $nonce; timeStamp = @{ expiresOn = $future } },
    @{ nonce = 1234567890; timeStamp = @{ expiresOn = $future } },
    @{ nonce = $nonce },
    @{ nonce = $nonce; timeStamp = @{ expiresOn = $null } },
    @{ nonce = $nonce; timeStamp = @{ expiresOn = "not a timestamp" } },
    @{ nonce = $nonce; timeStamp = @{ expiresOn = "02/30/30 00:00:00 -0000" } },
    @{ nonce = $nonce; timeStamp = @{ expiresOn = "01/01/30 00:00:00 +9999" } },
    @{ nonce = $nonce; timeStamp = @{ expiresOn = "01/01/20 00:00:00 -0000" } },
    @{ nonce = $nonce; timeStamp = @{ expiresOn = [DateTimeOffset]::UtcNow.ToString(
        "MM/dd/yy HH:mm:ss '+0000'", [System.Globalization.CultureInfo]::InvariantCulture) } }
)
foreach ($case in $cases)
{
    $rejected = $false
    try { Validate-AttestedPayload ($case | ConvertTo-Json) $nonce }
    catch { $rejected = $true }
    if (-not $rejected) { throw "Accepted an invalid payload: $($case | ConvertTo-Json -Compress)" }
}
Write-Host "PowerShell attestation payload checks passed."

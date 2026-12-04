#requires -Version 7.4
$ErrorActionPreference = 'Stop'

$references = @((Get-ChildItem (Join-Path $PSHOME 'ref') -Filter '*.dll').FullName)
$references += [System.Security.Cryptography.Pkcs.SignedCms].Assembly.Location
# Data-contract fields are populated by the serializer.
$compiledTypes = Add-Type -Path (Join-Path $PSScriptRoot '..\IMDSSample.cs') -ReferencedAssemblies $references -CompilerOptions '/nowarn:0649' -PassThru
$sampleType = $compiledTypes[0].Assembly.GetType('Samples.IMDSSample', $true)

function Invoke-Sample([string]$Name, [object[]]$Arguments = @())
{
    $method = $sampleType.GetMethod($Name, [Reflection.BindingFlags]'NonPublic, Static')
    for ($i = 0; $i -lt $Arguments.Length; $i++)
    {
        if ($null -ne $Arguments[$i])
        {
            $Arguments[$i] = $Arguments[$i].PSObject.BaseObject
        }
    }
    return $method.Invoke($null, $Arguments)
}

function Assert-Rejected([scriptblock]$Action, [string]$Message)
{
    try
    {
        & $Action
    }
    catch
    {
        $cause = $_.Exception.GetBaseException()
        if ($cause -isnot [System.Security.Cryptography.CryptographicException] -or
            ($Message -and -not $cause.Message.Contains($Message)))
        {
            throw
        }
        if (-not $Message -and $cause.Message -eq 'Attested-document signer certificate chain is not trusted.')
        {
            throw 'Invalid signatures must be rejected before certificate-chain validation.'
        }
        return
    }
    throw 'Expected attestation validation to reject the input.'
}

function New-TestCertificate([string[]]$DnsNames, [string]$Subject = 'CN=metadata.azure.com')
{
    $key = [System.Security.Cryptography.RSA]::Create(2048)
    try
    {
        $request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
            $Subject, $key, [System.Security.Cryptography.HashAlgorithmName]::SHA256,
            [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
        if ($DnsNames.Count -gt 0)
        {
            $san = [System.Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
            foreach ($name in $DnsNames)
            {
                $san.AddDnsName($name)
            }
            $request.CertificateExtensions.Add($san.Build())
        }
        return $request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddDays(1))
    }
    finally
    {
        $key.Dispose()
    }
}

function New-Cms([string]$Content, [System.Security.Cryptography.X509Certificates.X509Certificate2[]]$Signers)
{
    $cms = [System.Security.Cryptography.Pkcs.SignedCms]::new(
        [System.Security.Cryptography.Pkcs.ContentInfo]::new([Text.Encoding]::UTF8.GetBytes($Content)))
    foreach ($certificate in $Signers)
    {
        $signer = [System.Security.Cryptography.Pkcs.CmsSigner]::new($certificate)
        $signer.IncludeOption = [System.Security.Cryptography.X509Certificates.X509IncludeOption]::EndCertOnly
        $cms.ComputeSignature($signer)
    }
    return $cms
}

function New-Response([byte[]]$Blob)
{
    return @{ encoding = 'pkcs7'; signature = [Convert]::ToBase64String($Blob) } | ConvertTo-Json -Compress
}

$nonce = '0123456789'
$expiry = [DateTimeOffset]::UtcNow.AddHours(1).ToString(
    'MM/dd/yy HH:mm:ss zzz', [Globalization.CultureInfo]::InvariantCulture).Replace('+00:00', '-0000')
$payload = @{ nonce = $nonce; timeStamp = @{ expiresOn = $expiry } } | ConvertTo-Json -Compress
$certificates = @(
    (New-TestCertificate -DnsNames @('metadata.azure.com')),
    (New-TestCertificate -DnsNames @('unrelated.example', 'EASTUS.METADATA.AZURE.COM')),
    (New-TestCertificate -DnsNames @('metadata.azure.com.example')),
    (New-TestCertificate -DnsNames @('notmetadata.azure.com')),
    (New-TestCertificate -DnsNames @())
)

try
{
    $nonces = @(1..16 | ForEach-Object { Invoke-Sample 'GenerateNonce' })
    if (@($nonces | Where-Object { $_ -cnotmatch '^[0-9]{10}$' }).Count -gt 0 -or
        @($nonces | Select-Object -Unique).Count -lt 2)
    {
        throw 'Expected fresh random nonces in the documented 10-digit format.'
    }

    Invoke-Sample 'ValidateSignerName' @($certificates[0])
    Invoke-Sample 'ValidateSignerName' @($certificates[1])
    foreach ($certificate in $certificates[2..4])
    {
        Assert-Rejected { Invoke-Sample 'ValidateSignerName' @($certificate) } 'not valid for Azure IMDS'
    }

    foreach ($domain in @('metadata.azure.us', 'metadata.azure.cn'))
    {
        $domainCertificates = @(
            (New-TestCertificate -DnsNames @($domain)),
            (New-TestCertificate -DnsNames @('unrelated.example', "region.$domain".ToUpperInvariant())),
            (New-TestCertificate -DnsNames @("$domain.example")),
            (New-TestCertificate -DnsNames @("not$domain"))
        )
        try
        {
            Invoke-Sample 'ValidateSignerName' @($domainCertificates[0])
            Invoke-Sample 'ValidateSignerName' @($domainCertificates[1])
            foreach ($certificate in $domainCertificates[2..3])
            {
                Assert-Rejected { Invoke-Sample 'ValidateSignerName' @($certificate) } 'not valid for Azure IMDS'
            }

            $domainCms = New-Cms $payload @($domainCertificates[0])
            $domainResponse = New-Response $domainCms.Encode()
            Assert-Rejected { Invoke-Sample 'ParseAttestedResponse' @($domainResponse, $nonce) } 'chain is not trusted'
        }
        finally
        {
            foreach ($certificate in $domainCertificates)
            {
                $certificate.Dispose()
            }
        }
    }

    $cms = New-Cms $payload @($certificates[0])
    $cms.CheckSignature($true)
    $response = New-Response $cms.Encode()
    Assert-Rejected { Invoke-Sample 'ParseAttestedResponse' @($response, $nonce) } 'chain is not trusted'

    $wrongSigner = New-Cms $payload @($certificates[2])
    $wrongResponse = New-Response $wrongSigner.Encode()
    Assert-Rejected { Invoke-Sample 'ParseAttestedResponse' @($wrongResponse, $nonce) } 'not valid for Azure IMDS'

    $tampered = $cms.Encode()
    $contentOffset = [Text.Encoding]::Latin1.GetString($tampered).IndexOf($payload, [StringComparison]::Ordinal)
    if ($contentOffset -lt 0)
    {
        throw 'Signed payload was not found in the test fixture.'
    }
    $tampered[$contentOffset + $payload.IndexOf($nonce, [StringComparison]::Ordinal)] = [byte][char]'9'
    $tamperedResponse = New-Response $tampered
    Assert-Rejected { Invoke-Sample 'ParseAttestedResponse' @($tamperedResponse, $nonce) }

    $multipleSigners = New-Cms $payload @($certificates[0], $certificates[1])
    $multipleResponse = New-Response $multipleSigners.Encode()
    Assert-Rejected { Invoke-Sample 'ParseAttestedResponse' @($multipleResponse, $nonce) } 'exactly one'

    $unsigned = New-Cms $payload @()
    $unsigned.ComputeSignature([System.Security.Cryptography.Pkcs.CmsSigner]::new(
        [System.Security.Cryptography.Pkcs.SubjectIdentifierType]::NoSignature))
    $unsignedResponse = New-Response $unsigned.Encode()
    Assert-Rejected { Invoke-Sample 'ParseAttestedResponse' @($unsignedResponse, $nonce) }
    foreach ($invalidResponse in @('null', '{}', '{"encoding":"other","signature":"AAAA"}'))
    {
        Assert-Rejected { Invoke-Sample 'ParseAttestedResponse' @($invalidResponse, $nonce) } 'not PKCS#7 encoded'
    }

    $originalCulture = [Globalization.CultureInfo]::CurrentCulture
    try
    {
        [Globalization.CultureInfo]::CurrentCulture = [Globalization.CultureInfo]::GetCultureInfo('fr-FR')
        Invoke-Sample 'ValidateAttestedData' @($cms, $nonce)
    }
    finally
    {
        [Globalization.CultureInfo]::CurrentCulture = $originalCulture
    }
    Assert-Rejected { Invoke-Sample 'ValidateAttestedData' @($cms, '9876543210') } 'nonce does not match'
    Assert-Rejected { Invoke-Sample 'ValidateAttestedData' @($cms, '') } 'nonce does not match'

    foreach ($invalidData in @(
        'null',
        (@{ timeStamp = @{ expiresOn = $expiry } } | ConvertTo-Json -Compress)
    ))
    {
        $invalidCms = New-Cms $invalidData @()
        Assert-Rejected { Invoke-Sample 'ValidateAttestedData' @($invalidCms, $nonce) } 'nonce does not match'
    }
    $past = [DateTimeOffset]::UtcNow.AddMinutes(-1).ToString('MM/dd/yy HH:mm:ss zzz', [Globalization.CultureInfo]::InvariantCulture)
    foreach ($invalidData in @(
        (@{ nonce = $nonce } | ConvertTo-Json -Compress),
        (@{ nonce = $nonce; timeStamp = @{} } | ConvertTo-Json -Compress),
        (@{ nonce = $nonce; timeStamp = @{ expiresOn = 'invalid' } } | ConvertTo-Json -Compress),
        (@{ nonce = $nonce; timeStamp = @{ expiresOn = $past } } | ConvertTo-Json -Compress)
    ))
    {
        $invalidCms = New-Cms $invalidData @()
        Assert-Rejected { Invoke-Sample 'ValidateAttestedData' @($invalidCms, $nonce) } 'expiry is missing, invalid, or in the past'
    }

    Write-Host 'C# attestation regression checks passed.'
}
finally
{
    foreach ($certificate in $certificates)
    {
        $certificate.Dispose()
    }
}

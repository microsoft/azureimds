#  Azure Instance Metadata Samples

This repo contains samples in various languages to call into Azure Instance Metadata Service from within the VM in Azure. Please refer to LICENSE terms for use. 

More details on Azure Instance Metadata service can be found here https://aka.ms/azureimds

## C# attestation validation

The C# sample requires .NET 8 or later and `System.Security.Cryptography.Pkcs`.
It verifies the PKCS#7 signature, requires an Azure IMDS DNS name in the signer's
Subject Alternative Name extension, and validates the signer's chain against the
operating system trust store with online revocation checks. Certificate-chain or
revocation failures are fatal; ensure the VM can reach the issuer's certificate
and revocation endpoints.

Recognized signer domains are `metadata.azure.com` (public Azure),
`metadata.azure.us` (Azure Government), and `metadata.azure.cn` (Azure operated by
21Vianet), including their subdomains, as listed in the
[IMDS signature validation guidance](https://learn.microsoft.com/en-us/azure/virtual-machines/instance-metadata-service#signature-validation-guidance).

The signed payload is displayed only after the request nonce matches and its
`timeStamp.expiresOn` is valid and has not passed. Keep the system clock accurate.
Each attestation request uses a new cryptographically random 10-digit nonce,
following the documented IMDS format.

Run the C# regression checks locally with PowerShell 7.4 or later:

```powershell
pwsh -NoProfile -File .\tests\IMDSSample.Tests.ps1
```

These checks use temporary, untrusted certificates without contacting IMDS or
changing the operating system trust store. They cover signature tampering,
untrusted or unexpected signers, missing SANs, nonce mismatches, and invalid or
expired timestamps. A live Azure VM is still needed for an end-to-end service check.

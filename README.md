#  Azure Instance Metadata Samples

This repo contains samples in various languages to call into Azure Instance Metadata Service from within the VM in Azure. Please refer to LICENSE terms for use.

More details on Azure Instance Metadata service can be found here https://aka.ms/azureimds

The Java, PowerShell, Python, Ruby, and Bash attestation samples generate a fresh
10-digit cryptographic nonce and reject responses unless the CMS signature,
signer's certificate chain, Azure public-cloud DNS SAN (`metadata.azure.com` or
a subdomain), exact nonce, and future `timeStamp.expiresOn` are valid. Sovereign
clouds require their corresponding metadata DNS suffix instead.

Python requires Python 3.6+, `requests`, and OpenSSL 1.1.1+ on `PATH`. Bash
requires Bash, curl, jq, OpenSSL 1.1.1+, and GNU date. Ruby requires Ruby 2.5+
with OpenSSL support. Keep the system CA trust store current: embedded or
downloaded intermediates are never trusted as roots. OpenSSL-based chain
validation does not automatically perform online revocation checks; configure
revocation checking for your deployment's certificate policy.

Only validated documents are printed by these attestation samples. Consumers
must additionally check the signed VM, subscription, and plan fields against
their own expected values before making authorization decisions.

Regression checks (no Azure VM required):

```text
python -m unittest discover -s tests -v
pwsh -File tests/Test-Attestation.ps1
```

The Python suite uses locally generated CMS fixtures and also exercises Ruby
and Bash when those runtimes (and jq for Bash) are available. With the Java
sample saved as `IMDSSample.java` and its Gson and BouncyCastle dependencies on
the classpath, compile it with `tests/AttestationTest.java` and run
`AttestationTest` to check Java nonce generation and expiry validation.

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

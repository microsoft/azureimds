#!/usr/bin/env python3

import base64
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import secrets
import subprocess
import tempfile

import requests

imds_server_base_url = "http://169.254.169.254"
instance_endpoint = imds_server_base_url + "/metadata/instance?api-version=2023-07-01"
attested_endpoint = imds_server_base_url + "/metadata/attested/document?api-version=2023-07-01"


def api_call(endpoint):
    # trust_env=False also bypasses proxies configured through environment variables.
    with requests.Session() as session:
        session.trust_env = False
        response = session.get(endpoint, headers={'Metadata': 'True'}, timeout=30)
        response.raise_for_status()
        return response.json()


def openssl(*args):
    return subprocess.run(
        ["openssl", *map(str, args)], check=True, stdout=subprocess.PIPE
    ).stdout


def validate_attested_data(content, expected_nonce):
    data = json.loads(content)
    if data["nonce"] != expected_nonce:
        raise ValueError("Attested-document nonce does not match the request")
    expiry = datetime.strptime(data["timeStamp"]["expiresOn"], "%m/%d/%y %H:%M:%S %z")
    if expiry <= datetime.now(timezone.utc):
        raise ValueError("Attested document is expired")
    return data


def validate_attested_cert(attested_signature, expected_nonce):
    with tempfile.TemporaryDirectory() as directory:
        directory = Path(directory)
        signature = directory / "signature.der"
        signer = directory / "signer.pem"
        content = directory / "content.json"
        certificates = directory / "certificates.pem"
        signature.write_bytes(base64.b64decode(attested_signature, validate=True))

        # Verify the CMS signature first; validate its actual signer's trust chain below.
        openssl("cms", "-verify", "-inform", "DER", "-in", signature,
                "-noverify", "-signer", signer, "-out", content)
        if signer.read_bytes().count(b"-----BEGIN CERTIFICATE-----") != 1:
            raise ValueError("Expected exactly one attested-document signer")

        names = openssl("x509", "-in", signer, "-noout", "-ext", "subjectAltName").decode("ascii")
        dns_names = re.findall(r"(?:^|,)\s*DNS:([^,\s]+)\s*(?=,|$)", names, re.MULTILINE)
        metadata_names = [name for name in dns_names if name.lower() == "metadata.azure.com" or
                          name.lower().endswith(".metadata.azure.com")]
        if not metadata_names:
            raise ValueError("Signer certificate is not valid for Azure IMDS")

        certificates.write_bytes(openssl(
            "pkcs7", "-in", signature, "-inform", "DER", "-print_certs"))
        aia = openssl("x509", "-in", signer, "-noout", "-ext", "authorityInfoAccess").decode("ascii")
        issuer_urls = re.findall(r"CA Issuers - URI:(https?://\S+)", aia)
        if issuer_urls:
            response = requests.get(issuer_urls[0], timeout=30)
            response.raise_for_status()
            intermediate = directory / "intermediate.cer"
            intermediate.write_bytes(response.content)
            with certificates.open("ab") as bundle:
                bundle.write(openssl("x509", "-inform", "DER", "-in", intermediate))

        # Embedded/downloaded certificates are untrusted; roots come from the system store.
        hostname = metadata_names[0]
        if hostname.startswith("*."):
            hostname = "imds." + hostname[2:]
        openssl("verify", "-purpose", "any", "-verify_hostname", hostname,
                "-untrusted", certificates, signer)
        return validate_attested_data(content.read_bytes(), expected_nonce)


def main():
    print("Instance provider data:")
    print(json.dumps(api_call(instance_endpoint), indent=4))

    nonce = ''.join(str(secrets.randbelow(10)) for _ in range(10))
    response = api_call(attested_endpoint + "&nonce=" + nonce)
    if response["encoding"].lower() != "pkcs7":
        raise ValueError("Attested document is not PKCS#7 encoded")
    data = validate_attested_cert(response["signature"], nonce)
    print("Validated attested data:")
    print(json.dumps(data, indent=4))


if __name__ == "__main__":
    main()

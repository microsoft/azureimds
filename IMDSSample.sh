#!/usr/bin/env bash
set -euo pipefail

# Requires curl, jq, OpenSSL, and GNU date.
work_dir=$(mktemp -d)
trap 'rm -rf -- "$work_dir"' EXIT

# NOTE: Proxies must be bypassed when calling Azure IMDS.
curl --fail --silent --show-error -H Metadata:True --noproxy "*" \
    "http://169.254.169.254/metadata/instance?api-version=2023-07-01&format=json" | jq .

# Rejection sampling produces ten unbiased decimal digits from the OS CSPRNG.
nonce=$(openssl rand 64 | od -An -tu1 | awk '
    { for (i = 1; i <= NF; i++) if ($i < 250 && length(nonce) < 10) nonce = nonce ($i % 10) }
    END { if (length(nonce) != 10) exit 1; print nonce }')
curl --fail --silent --show-error -H Metadata:True --noproxy "*" \
    "http://169.254.169.254/metadata/attested/document?api-version=2023-07-01&nonce=$nonce" \
    | jq -er 'if (.encoding | ascii_downcase) == "pkcs7" then .signature else error("Expected PKCS#7") end' \
    | openssl base64 -d -A > "$work_dir/signature.der"

# Verify the CMS signature first; validate its actual signer's trust chain below.
openssl cms -verify -inform DER -in "$work_dir/signature.der" -noverify \
    -signer "$work_dir/signer.pem" -out "$work_dir/content.json"
if [[ $(grep -c '^-----BEGIN CERTIFICATE-----$' "$work_dir/signer.pem") != 1 ]]; then
    echo "Expected exactly one attested-document signer" >&2
    exit 1
fi

openssl x509 -in "$work_dir/signer.pem" -noout -ext subjectAltName > "$work_dir/san"
if ! dns_name=$(tr ',' '\n' < "$work_dir/san" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//' \
    | grep -Ei '^DNS:([a-z0-9*-]+\.)*metadata\.azure\.com$' | head -n 1); then
    echo "Signer certificate is not valid for Azure IMDS" >&2
    exit 1
fi

openssl pkcs7 -in "$work_dir/signature.der" -inform DER -print_certs -out "$work_dir/certificates.pem"
openssl x509 -in "$work_dir/signer.pem" -noout -ext authorityInfoAccess > "$work_dir/aia"
issuer_url=$(sed -n 's/^[[:space:]]*CA Issuers - URI:\(https\?:\/\/[^[:space:]]*\).*$/\1/p' "$work_dir/aia" | head -n 1)
if [[ -n "$issuer_url" ]]; then
    curl --fail --silent --show-error --proto '=http,https' --max-time 30 \
        -o "$work_dir/intermediate.cer" "$issuer_url"
    openssl x509 -inform DER -in "$work_dir/intermediate.cer" >> "$work_dir/certificates.pem"
fi
# Embedded/downloaded certificates are untrusted; roots come from the system store.
dns_name=${dns_name#DNS:}
if [[ "$dns_name" == \*.* ]]; then
    dns_name="imds.${dns_name:2}"
fi
openssl verify -purpose any -verify_hostname "$dns_name" \
    -untrusted "$work_dir/certificates.pem" "$work_dir/signer.pem"

jq -e --arg nonce "$nonce" 'if .nonce == $nonce then true
    else error("Attested-document nonce does not match the request") end' "$work_dir/content.json" > /dev/null
expires_on=$(jq -er '.timeStamp.expiresOn | if type == "string" then
    if test("^[0-9]{2}/[0-9]{2}/[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} [+-][0-9]{4}$") then .
    else error("Invalid expiry timestamp") end else error("Missing expiry timestamp") end' "$work_dir/content.json")
if [[ $(date -u -d "$expires_on" +%s) -le $(date -u +%s) ]]; then
    echo "Attested document is expired" >&2
    exit 1
fi

echo "Validated attested data:"
jq . "$work_dir/content.json"

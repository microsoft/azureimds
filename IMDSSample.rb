require 'base64'
require 'openssl'
require 'open-uri'
require 'json'
require 'securerandom'
require 'time'
require 'date'

URL_METADATA = 'http://169.254.169.254/metadata/attested/document?api-version=2025-04-07'.freeze

def validate_attested_data(content, expected_nonce)
  data = JSON.parse(content)
  raise 'Attested-document nonce does not match the request' unless data.fetch('nonce') == expected_nonce

  expires_on = data.fetch('timeStamp').fetch('expiresOn')
  unless expires_on.is_a?(String) && expires_on.match?(/\A\d{2}\/\d{2}\/\d{2} \d{2}:\d{2}:\d{2} [+-]\d{4}\z/)
    raise 'Attested document has an invalid expiry timestamp'
  end
  parsed_expiry = DateTime.strptime(expires_on, '%m/%d/%y %H:%M:%S %z')
  unless parsed_expiry.strftime('%m/%d/%y %H:%M:%S %z') == expires_on.sub(/-0000\z/, '+0000')
    raise 'Attested document has an invalid expiry timestamp'
  end
  expiry = parsed_expiry.to_time
  raise 'Attested document is expired' unless expiry > Time.now

  data
end

def validate_attested_document(signature, expected_nonce)
  p7 = OpenSSL::PKCS7.new(Base64.strict_decode64(signature))
  raise 'Expected exactly one attested-document signer' unless p7.signers.length == 1

  signer = p7.signers.first
  matches = p7.certificates.select { |candidate| candidate.issuer == signer.issuer && candidate.serial == signer.serial }
  raise 'Unable to identify the attested-document signer certificate' unless matches.length == 1

  cert = matches.first

  san = cert.extensions.find { |extension| extension.oid == 'subjectAltName' }
  names = san ? OpenSSL::ASN1.decode(OpenSSL::ASN1.decode(san.to_der).value.last.value).value : []
  unless names.any? { |name| name.tag_class == :CONTEXT_SPECIFIC && name.tag == 2 &&
    (name.value.downcase == 'metadata.azure.com' || name.value.downcase.end_with?('.metadata.azure.com')) }
    raise 'Signer certificate is not valid for Azure IMDS'
  end

  store = OpenSSL::X509::Store.new
  store.set_default_paths
  store.purpose = OpenSSL::X509::PURPOSE_ANY
  certificates = p7.certificates
  aia = cert.extensions.find { |extension| extension.oid == 'authorityInfoAccess' }
  issuer_url = aia&.value&.match(/CA Issuers - URI:(https?:\/\/\S+)/)&.[](1)
  if issuer_url
    certificates << OpenSSL::X509::Certificate.new(URI(issuer_url).open(read_timeout: 30, open_timeout: 30).read)
  end
  unless p7.verify(certificates, store, nil, OpenSSL::PKCS7::BINARY)
    raise "Attested-document signature or certificate chain is invalid: #{p7.error_string}"
  end

  validate_attested_data(p7.data, expected_nonce)
end

if $PROGRAM_NAME == __FILE__
  nonce = Array.new(10) { SecureRandom.random_number(10) }.join
  metadata = URI("#{URL_METADATA}&nonce=#{nonce}").open('Metadata' => 'true', proxy: nil,
                                                     read_timeout: 30, open_timeout: 30).read
  response = JSON.parse(metadata)
  raise 'Attested document is not PKCS#7 encoded' unless response.fetch('encoding').downcase == 'pkcs7'

  data = validate_attested_document(response.fetch('signature'), nonce)
  puts 'Validated attested data:'
  puts JSON.pretty_generate(data)
end

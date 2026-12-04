using System;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.Tasks;

namespace Samples
{
    class IMDSSample
    {
        const string ImdsServer = "http://169.254.169.254";
        const string InstanceEndpoint = ImdsServer + "/metadata/instance";
        const string AttestedEndpoint = ImdsServer + "/metadata/attested/document";
        private static readonly string[] ImdsSignerDomains =
        {
            "metadata.azure.com",
            "metadata.azure.us",
            "metadata.azure.cn"
        };

        static async Task Main(string[] args)
        {
            // Query /instance metadata
            var result = await QueryInstanceEndpoint();
            ParseInstanceResponse(result);

            // Make Attested call and parse the response
            string nonce = GenerateNonce();
            result = await QueryAttestedEndpoint(nonce);
            ParseAttestedResponse(result, nonce);
        }

        private static void ParseAttestedResponse(string response, string expectedNonce)
        {
            Console.WriteLine("Parsing Attested response");
            AttestedDocument document = (AttestedDocument)SerializeObjectFromJsonString(typeof(AttestedDocument), response);
            if (document == null ||
                !string.Equals(document.Encoding, "pkcs7", StringComparison.OrdinalIgnoreCase) ||
                string.IsNullOrEmpty(document.Signature))
            {
                throw new CryptographicException("Attested document is not PKCS#7 encoded.");
            }

            SignedCms signedCms = new SignedCms();
            signedCms.Decode(Convert.FromBase64String(document.Signature));
            if (signedCms.SignerInfos.Count != 1)
            {
                throw new CryptographicException("Expected exactly one attested-document signer.");
            }

            signedCms.SignerInfos[0].CheckSignature(verifySignatureOnly: true);
            ValidateCertificate(signedCms);
            ValidateAttestedData(signedCms, expectedNonce);
        }

        private static void ValidateCertificate(SignedCms signedCms)
        {
            X509Certificate2 cert = signedCms.SignerInfos[0].Certificate;
            if (cert == null)
            {
                throw new CryptographicException("The attested-document signer certificate is missing.");
            }

            ValidateSignerName(cert);

            using (X509Chain chain = new X509Chain())
            {
                chain.ChainPolicy.RevocationMode = X509RevocationMode.Online;
                chain.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
                chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
                chain.ChainPolicy.ExtraStore.AddRange(signedCms.Certificates);
                if (!chain.Build(cert))
                {
                    throw new CryptographicException("Attested-document signer certificate chain is not trusted.");
                }

                foreach (X509ChainElement element in chain.ChainElements)
                {
                    Console.WriteLine("Element issuer: {0}", element.Certificate.Issuer);
                    Console.WriteLine("Element subject: {0}", element.Certificate.Subject);
                    Console.WriteLine("Element certificate valid until: {0}", element.Certificate.NotAfter);
                    Console.WriteLine("Element error status length: {0}", element.ChainElementStatus.Length);
                    Console.WriteLine("Element information: {0}", element.Information);
                    Console.WriteLine("Number of element extensions: {0}{1}", element.Certificate.Extensions.Count, Environment.NewLine);
                }
            }
        }

        private static void ValidateSignerName(X509Certificate2 cert)
        {
            foreach (X509Extension extension in cert.Extensions)
            {
                if (extension.Oid.Value != "2.5.29.17")
                {
                    continue;
                }

                var subjectAlternativeName = new X509SubjectAlternativeNameExtension(extension.RawData, extension.Critical);
                foreach (string dnsName in subjectAlternativeName.EnumerateDnsNames())
                {
                    foreach (string domain in ImdsSignerDomains)
                    {
                        if (string.Equals(dnsName, domain, StringComparison.OrdinalIgnoreCase) ||
                            dnsName.EndsWith("." + domain, StringComparison.OrdinalIgnoreCase))
                        {
                            return;
                        }
                    }
                }
            }

            throw new CryptographicException("Signer certificate is not valid for Azure IMDS.");
        }

        private static void ValidateAttestedData(SignedCms signedCms, string expectedNonce)
        {
            string result = Encoding.UTF8.GetString(signedCms.ContentInfo.Content);
            AttestedData data = SerializeObjectFromJsonString(typeof(AttestedData), result) as AttestedData;
            if (data == null || string.IsNullOrEmpty(expectedNonce) ||
                !string.Equals(data.Nonce, expectedNonce, StringComparison.Ordinal))
            {
                throw new CryptographicException("Attested-document nonce does not match the request.");
            }

            DateTimeOffset expiresOn;
            string[] timestampFormats = { "M/d/yy H:mm:ss zzz", "M/d/yyyy H:mm:ss zzz", "O" };
            if (data.TimeStamp == null ||
                !DateTimeOffset.TryParseExact(data.TimeStamp.ExpiryDate, timestampFormats, CultureInfo.InvariantCulture,
                    DateTimeStyles.None, out expiresOn) ||
                DateTimeOffset.UtcNow > expiresOn)
            {
                throw new CryptographicException("Attested-document expiry is missing, invalid, or in the past.");
            }

            Console.WriteLine("Attested data: {0}", result);
            Console.WriteLine("Nonce values match");
        }

        private static void ParseInstanceResponse(string response)
        {
            // Display raw json
            Console.WriteLine("Instance response: {0}{1}", response, Environment.NewLine);
        }

        private static Task<string> QueryInstanceEndpoint()
        {
            return QueryImds(InstanceEndpoint, "2023-07-01");
        }

        private static string GenerateNonce()
        {
            // IMDS documents a 10-digit nonce, which limits entropy to about 33 bits.
            char[] nonce = new char[10];
            for (int i = 0; i < nonce.Length; i++)
            {
                nonce[i] = (char)('0' + RandomNumberGenerator.GetInt32(10));
            }
            return new string(nonce);
        }

        private static Task<string> QueryAttestedEndpoint(string nonce)
        {
            return QueryImds(AttestedEndpoint, "2023-07-01", "nonce=" + Uri.EscapeDataString(nonce));
        }

        // Query IMDS server and retrieve JSON result
        private static Task<string> QueryImds(string path, string apiVersion)
        {
            return QueryImds(path, apiVersion, "");
        }

        private static async Task<string> QueryImds(string path, string apiVersion, string otherParams)
        {
            string imdsUri = path + "?api-version=" + apiVersion;
            if (otherParams != null &&
                !otherParams.Equals(string.Empty))
            {
                imdsUri += "&" + otherParams;
            }
            string jsonResult = string.Empty;
            using (var httpClient = new HttpClient())
            {
                // IMDS requires bypassing proxies.
                WebProxy proxy = new WebProxy();
                HttpClient.DefaultProxy = proxy;
                httpClient.DefaultRequestHeaders.Add("Metadata", "True");
                try
                {
                    jsonResult = await httpClient.GetStringAsync(imdsUri);
                }
                catch (AggregateException ex)
                {
                    // Handle response failures
                    Console.WriteLine("Request failed: " + ex.GetBaseException());
                }
            }
            return jsonResult;
        }

        private static object SerializeObjectFromJsonString(Type objectType, string json)
        {
            DataContractJsonSerializer jsonSerializer = new DataContractJsonSerializer(objectType);
            using (MemoryStream memoryStream = new MemoryStream(Encoding.UTF8.GetBytes(json)))
            {
                return jsonSerializer.ReadObject(memoryStream);
            }
        }

        [DataContract]
        public class AttestedDocument
        {
            [DataMember(Name = "encoding")]
            public string Encoding { get; set; }

            [DataMember(Name = "signature")]
            public string Signature { get; set; }
        }

        [DataContract]
        public class AttestedData
        {
            [DataMember(Name = "nonce")]
            public string Nonce { get; set; }

            [DataMember(Name = "vmId")]
            public string VmId { get; set; }

            [DataMember(Name = "subscriptionId")]
            public string SubscriptionId { get; set; }

            [DataMember(Name = "plan")] public AttestedDataPlanInfo PlanInfo;

            [DataMember(Name = "timeStamp")] public AttestedDataTimeStamp TimeStamp;
        }

        [DataContract]
        public class AttestedDataPlanInfo
        {
            [DataMember(Name = "name")]
            public string Name { get; set; }

            [DataMember(Name = "product")]
            public string Product { get; set; }

            [DataMember(Name = "publisher")]
            public string Publisher { get; set; }
        }

        [DataContract]
        public class AttestedDataTimeStamp
        {
            [DataMember(Name = "createdOn")]
            public string CreatedDate { get; set; }

            [DataMember(Name = "expiresOn")]
            public string ExpiryDate { get; set; }
        }
    }
}

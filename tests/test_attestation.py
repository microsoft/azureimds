import base64
from datetime import datetime, timedelta, timezone
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("imds", ROOT / "IMDSSample.py")
imds = importlib.util.module_from_spec(spec)
spec.loader.exec_module(imds)
NONCE = "1111111111"


def payload(expiry=None, nonce=NONCE):
    if expiry is None:
        expiry = datetime.now(timezone.utc) + timedelta(minutes=5)
    if isinstance(expiry, datetime):
        expiry = expiry.strftime("%m/%d/%y %H:%M:%S %z")
    return {"nonce": nonce, "timeStamp": {"expiresOn": expiry}}


class PayloadTests(unittest.TestCase):
    def test_future_expiry_and_exact_nonce(self):
        data = payload()
        self.assertEqual(imds.validate_attested_data(json.dumps(data), NONCE), data)

    def test_invalid_freshness_or_nonce(self):
        cases = [
            payload(datetime.now(timezone.utc) - timedelta(minutes=1)),
            payload(datetime.now(timezone.utc)),
            payload("not a timestamp"),
            payload("02/30/30 00:00:00 -0000"),
            payload("01/01/30 00:00:00 +9999"),
            payload(nonce="prefix" + NONCE),
            payload(nonce=int(NONCE)),
            {"nonce": "wrong", "other": NONCE},
            {"nonce": NONCE},
            {"nonce": NONCE, "timeStamp": {"expiresOn": None}},
        ]
        for data in cases:
            with self.subTest(data=data), self.assertRaises((ValueError, KeyError, TypeError)):
                imds.validate_attested_data(json.dumps(data), NONCE)


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL is required")
class SignatureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.directory = Path(cls.temp.name)
        cls.run_openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-keyout", "root.key", "-out", "root.pem", "-days", "2",
                        "-subj", "/CN=IMDS test root", "-addext", "basicConstraints=critical,CA:TRUE")
        for name, dns in [("azure", "eastus.metadata.azure.com"),
                          ("wildcard", "*.metadata.azure.com"),
                          ("wrong", "metadata.azure.com.attacker.example"),
                          ("suffix", "evilmetadata.azure.com"),
                          ("cn_only", None)]:
            cls.run_openssl("req", "-newkey", "rsa:2048", "-nodes",
                            "-keyout", name + ".key", "-out", name + ".csr",
                            "-subj", "/CN=metadata.azure.com")
            extensions = "basicConstraints=critical,CA:FALSE\nkeyUsage=digitalSignature\n"
            if dns:
                extensions += "subjectAltName=DNS:" + dns + "\n"
            (cls.directory / "extensions").write_text(extensions, encoding="ascii")
            cls.run_openssl("x509", "-req", "-in", name + ".csr", "-CA", "root.pem",
                            "-CAkey", "root.key", "-CAcreateserial", "-out", name + ".pem",
                            "-days", "1", "-extfile", "extensions")

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    @classmethod
    def run_openssl(cls, *args):
        return subprocess.run(["openssl", *args], cwd=cls.directory,
                              check=True, capture_output=True).stdout

    def sign(self, data, signer="azure", multiple=False):
        (self.directory / "content.json").write_text(json.dumps(data), encoding="utf-8")
        args = ["cms", "-sign", "-binary", "-nodetach", "-in", "content.json",
                "-signer", signer + ".pem", "-inkey", signer + ".key",
                "-certfile", "root.pem", "-outform", "DER", "-out", "signature.der"]
        if multiple:
            args += ["-signer", "wrong.pem", "-inkey", "wrong.key"]
        self.run_openssl(*args)
        return base64.b64encode((self.directory / "signature.der").read_bytes()).decode("ascii")

    def validators(self, signature, trusted=True):
        env = dict(os.environ, SSL_CERT_FILE=str(self.directory / ("root.pem" if trusted else "azure.pem")),
                   SSL_CERT_DIR=str(self.directory / "empty-store"))
        with patch.dict(os.environ, env):
            try:
                imds.validate_attested_cert(signature, NONCE)
                yield "python", True
            except (ValueError, KeyError, TypeError, subprocess.CalledProcessError):
                yield "python", False

        if shutil.which("ruby"):
            result = subprocess.run(
                ["ruby", "-r", str(ROOT / "IMDSSample.rb"), "-e",
                 "validate_attested_document(ARGV[0], ARGV[1])", signature, NONCE],
                env=env, capture_output=True)
            yield "ruby", result.returncode == 0

        if shutil.which("bash") and shutil.which("jq"):
            # Only transport and randomness are stubbed; all cryptographic checks
            # and payload validation execute through the real sample and OpenSSL.
            mock_bin = self.directory / "bin"
            mock_bin.mkdir(exist_ok=True)
            response = self.directory / "response.json"
            response.write_text(json.dumps({"encoding": "pkcs7", "signature": signature}), encoding="ascii")
            (mock_bin / "openssl").write_text(
                '#!/usr/bin/env bash\n'
                'if [[ "$1" == rand ]]; then printf "\\001%.0s" {1..64}; '
                'else exec "$REAL_OPENSSL" "$@"; fi\n', encoding="ascii")
            (mock_bin / "curl").write_text(
                '#!/usr/bin/env bash\ncase "$*" in\n'
                '  *"/metadata/instance?"*) echo "{}" ;;\n'
                '  *"nonce=1111111111"*) cat "$IMDS_RESPONSE" ;;\n'
                '  *) echo "Unexpected request or nonce" >&2; exit 1 ;;\nesac\n', encoding="ascii")
            for name in ("openssl", "curl"):
                (mock_bin / name).chmod(0o755)
            env.update(REAL_OPENSSL=self.shell_path(Path(shutil.which("openssl"))),
                       IMDS_RESPONSE=self.shell_path(response),
                       IMDS_MOCK_BIN=self.shell_path(mock_bin),
                       IMDS_SAMPLE=self.shell_path(ROOT / "IMDSSample.sh"))
            result = subprocess.run(
                ["bash", "-c", 'export PATH="$IMDS_MOCK_BIN:$PATH"; bash "$IMDS_SAMPLE"'],
                env=env, capture_output=True)
            yield "bash", result.returncode == 0

    @staticmethod
    def shell_path(path):
        if os.name == "nt":
            return "/" + path.drive[0].lower() + path.as_posix()[2:]
        return str(path)

    def assert_validation(self, signature, expected, trusted=True):
        for language, accepted in self.validators(signature, trusted):
            with self.subTest(language=language):
                self.assertEqual(accepted, expected)

    def test_valid_document(self):
        for signer in ("azure", "wildcard"):
            with self.subTest(signer=signer):
                self.assert_validation(self.sign(payload(), signer), True)

    def test_untrusted_root_even_when_embedded(self):
        self.assert_validation(self.sign(payload()), False, trusted=False)

    def test_wrong_signer_identity(self):
        for signer in ("wrong", "suffix", "cn_only"):
            with self.subTest(signer=signer):
                self.assert_validation(self.sign(payload(), signer), False)

    def test_tampered_signed_content(self):
        signature = base64.b64decode(self.sign(payload()))
        self.assertIn(NONCE.encode("ascii"), signature)
        tampered = signature.replace(NONCE.encode("ascii"), b"2222222222")
        self.assert_validation(base64.b64encode(tampered).decode("ascii"), False)

    def test_multiple_signers(self):
        self.assert_validation(self.sign(payload(), multiple=True), False)

    def test_signed_stale_or_mismatched_payload(self):
        for data in [payload(datetime.now(timezone.utc) - timedelta(minutes=1)),
                     payload(datetime.now(timezone.utc)), payload("not a timestamp"),
                     payload("02/30/30 00:00:00 -0000"),
                     payload("01/01/30 00:00:00 +9999"),
                     payload(nonce="prefix" + NONCE),
                     dict(payload(nonce="wrong"), other=NONCE),
                     {"nonce": NONCE}]:
            with self.subTest(data=data):
                self.assert_validation(self.sign(data), False)


if __name__ == "__main__":
    unittest.main()

"""Unit tests for agent-env-secret-proxy-broker."""
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from agent_env_secret_proxy_broker import (
    EgressBinding,
    SecretBrokerError,
    SecretProxyBroker,
)
from agent_env_secret_proxy_broker.cli import main as cli_main


class TestAgentEnvSecretProxyBroker(unittest.TestCase):
    def setUp(self) -> None:
        self.broker = SecretProxyBroker(signing_key=b"test-key-32-bytes-long-enough!!")
        self.handle = self.broker.register_secret(
            env_var="GITHUB_TOKEN",
            secret_value="ghp_super_secret_token_12345",
            bindings=[
                EgressBinding(
                    host_pattern="api.github.com",
                    path_prefix="/repos/acme/",
                    methods=("GET", "POST"),
                    expires_at=2000.0,
                )
            ],
        )

    def test_sanitized_env_hides_raw_secret(self) -> None:
        env = self.broker.export_sanitized_env({"PATH": "/usr/bin"})
        self.assertTrue(env["GITHUB_TOKEN"].startswith("agpx_"))
        self.assertNotIn("ghp_super_secret_token_12345", json.dumps(env))

    def test_resolves_valid_binding_and_injects_header(self) -> None:
        res = self.broker.resolve_egress(
            self.handle, "GET", "https://api.github.com/repos/acme/app/issues", now=1500.0
        )
        self.assertTrue(res.allowed)
        self.assertEqual(res.header_name, "Authorization")
        self.assertEqual(res.header_value, "Bearer ghp_super_secret_token_12345")

    def test_blocks_host_path_method_scheme_and_userinfo_smuggling(self) -> None:
        cases = [
            ("GET", "https://evil.com/repos/acme/x", "HOST_MISMATCH"),
            ("GET", "https://api.github.com/repos/acme_other/x", "PATH_MISMATCH"),
            ("DELETE", "https://api.github.com/repos/acme/x", "METHOD_FORBIDDEN"),
            ("GET", "http://api.github.com/repos/acme/x", "SCHEME_FORBIDDEN"),
            ("GET", "https://api.github.com@evil.com/repos/acme/x", "USERINFO_SMUGGLING"),
            ("GET", "https://api.github.com/repos/acme/../other", "PATH_MISMATCH"),
        ]
        for verb, url, expected_reason in cases:
            res = self.broker.resolve_egress(self.handle, verb, url, now=1500.0)
            self.assertFalse(res.allowed, msg=f"Expected block for {url}")
            self.assertEqual(res.reason, expected_reason)
            self.assertIsNone(res.header_value)

    def test_blocks_expired_handle_and_wildcard_subdomain(self) -> None:
        expired = self.broker.resolve_egress(
            self.handle, "GET", "https://api.github.com/repos/acme/x", now=2500.0
        )
        self.assertFalse(expired.allowed)
        self.assertEqual(expired.reason, "HANDLE_EXPIRED")

        sub_handle = self.broker.register_secret(
            "CLOUD_KEY",
            "ck-999",
            [EgressBinding(host_pattern="*.internal.example", path_prefix="/api")],
        )
        ok = self.broker.resolve_egress(sub_handle, "GET", "https://svc.internal.example/api/v1")
        apex = self.broker.resolve_egress(sub_handle, "GET", "https://internal.example/api/v1")
        self.assertTrue(ok.allowed)
        self.assertFalse(apex.allowed)

    def test_scrub_text_and_validation_errors(self) -> None:
        scrubbed = self.broker.scrub_text("Authorization: Bearer ghp_super_secret_token_12345 leaked")
        self.assertNotIn("ghp_super_secret_token_12345", scrubbed)
        self.assertIn("[REDACTED:GITHUB_TOKEN]", scrubbed)
        with self.assertRaises(SecretBrokerError):
            EgressBinding(host_pattern="api.github.com", path_prefix="no-slash")
        with self.assertRaises(SecretBrokerError):
            self.broker.register_secret("X", "val", [])

    def test_cli_demo_and_input_file(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["--demo", "--json"])
        self.assertEqual(rc, 0)
        out = json.loads(buf.getvalue())
        self.assertTrue(out["demo"])
        self.assertTrue(out["resolutions"][0]["allowed"])
        self.assertFalse(out["resolutions"][1]["allowed"])
        self.assertNotIn("sk-demo-real-credential-001", buf.getvalue())

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "broker.json"
            p.write_text(
                json.dumps(
                    {
                        "secrets": [
                            {
                                "env_var": "API_KEY",
                                "secret_value": "real-xyz",
                                "bindings": [{"host_pattern": "api.example.com", "path_prefix": "/"}],
                            }
                        ],
                        "requests": [{"env_var": "API_KEY", "method": "GET", "url": "https://api.example.com/ok"}],
                    }
                ),
                encoding="utf-8",
            )
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = cli_main(["--input", str(p)])
            self.assertEqual(rc2, 0)
            self.assertTrue(json.loads(buf2.getvalue())["resolutions"][0]["allowed"])


if __name__ == "__main__":
    unittest.main()

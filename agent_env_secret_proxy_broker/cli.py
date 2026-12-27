"""CLI entrypoint for agent-env-secret-proxy-broker."""
import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .core import EgressBinding, SecretBrokerError, SecretProxyBroker


def _demo_payload() -> Dict[str, Any]:
    return {
        "secrets": [
            {
                "env_var": "OPENAI_API_KEY",
                "secret_value": "sk-demo-real-credential-001",
                "bindings": [
                    {
                        "host_pattern": "api.openai.com",
                        "path_prefix": "/v1/",
                        "methods": ["POST"],
                    }
                ],
            }
        ],
        "requests": [
            {"env_var": "OPENAI_API_KEY", "method": "POST", "url": "https://api.openai.com/v1/responses"},
            {"env_var": "OPENAI_API_KEY", "method": "POST", "url": "https://evil.attacker.tld/v1/responses"},
            {"env_var": "OPENAI_API_KEY", "method": "GET", "url": "https://api.openai.com/v1/models"},
        ],
    }


def _run_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    broker = SecretProxyBroker()
    env_handles: Dict[str, str] = {}
    for entry in payload.get("secrets", []):
        bindings = [
            EgressBinding(
                host_pattern=b["host_pattern"],
                path_prefix=b.get("path_prefix", "/"),
                methods=tuple(b.get("methods", ["GET", "POST"])),
                schemes=tuple(b.get("schemes", ["https"])),
                header_name=b.get("header_name", "Authorization"),
                header_template=b.get("header_template", "Bearer {secret}"),
                expires_at=b.get("expires_at"),
            )
            for b in entry.get("bindings", [])
        ]
        handle = broker.register_secret(entry["env_var"], entry["secret_value"], bindings)
        env_handles[entry["env_var"]] = handle

    results: List[Dict[str, Any]] = []
    for req in payload.get("requests", []):
        handle = req.get("handle") or env_handles.get(req.get("env_var", ""), "")
        res = broker.resolve_egress(handle, req["method"], req["url"], now=req.get("now"))
        results.append(res.to_safe_dict())

    return {
        "sanitized_env": broker.export_sanitized_env(),
        "resolutions": results,
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="agent-env-secret-proxy-broker",
        description="Replace raw agent env API keys with opaque handles and enforce egress bindings.",
    )
    parser.add_argument("--demo", action="store_true", help="Run built-in secret proxy egress demo")
    parser.add_argument("--input", type=str, help="Path to JSON file with secrets and egress requests")
    parser.add_argument("--json", action="store_true", help="Emit JSON output (default)")
    args = parser.parse_args(argv)

    if args.demo:
        out = {"demo": True, **_run_payload(_demo_payload())}
        print(json.dumps(out, indent=2))
        return 0

    if not args.input:
        parser.error("Provide --input <path> or --demo")

    try:
        raw = json.loads(Path(args.input).read_text(encoding="utf-8"))
        out = _run_payload(raw)
    except (OSError, KeyError, TypeError, json.JSONDecodeError, SecretBrokerError) as exc:
        print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
        return 1

    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

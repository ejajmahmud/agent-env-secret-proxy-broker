# Agent Env Secret Proxy Broker ⚡

<p align="center">
  <img src="assets/architecture.svg" alt="Agent Env Secret Proxy Broker Architecture" width="100%">
</p>

<p align="center">
  <a href="https://github.com/ejajmahmud/agent-env-secret-proxy-broker/releases"><img src="https://img.shields.io/github/v/release/ejajmahmud/agent-env-secret-proxy-broker?color=blue&label=version" alt="GitHub release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.9+-3776AB.svg?style=flat&logo=python&logoColor=white" alt="Python 3.9+"></a>
  <a href="https://github.com/ejajmahmud/agent-env-secret-proxy-broker/actions"><img src="https://img.shields.io/badge/tests-passing-brightgreen.svg" alt="Tests"></a>
</p>

**Agent Env Secret Proxy Broker** is a production-ready developer tool and connector: Replaces raw API keys with opaque scoped handles and resolves auth headers only on matching egress bindings.

---

## 🚀 Problem Statement

Placing raw API keys in an AI agent sandbox environment allows prompt-injected code or shell tools to print, exfiltrate, or replay credentials against arbitrary attacker-controlled domains.

---

## ⚡ Architecture Flow

```mermaid
flowchart LR
    Raw["Raw Env Secrets"] --> Vault["Isolated Secret Vault"]
    Vault --> Handles["Opaque Proxy Handles"]
    Handles --> Sandbox["Sanitized Agent Env"]
    Req["Agent HTTP Request"] --> Parse["Strict URL & Scheme Guard"]
    Parse --> Match["Egress Binding Matcher"]
    Vault --> Match
    Match -->|Allowed| Header["Injected Auth Header"]
    Match -->|Denied| Block["EgressDenied + Scrubbed Audit"]
```

---

## 📊 Performance Benchmarks

| Metric | Raw Env Injection | Static Proxy Header | Agent Env Secret Proxy Broker | Improvement |
|---|---|---|---|---|
| Sandbox Exfil Blast Radius | Full raw secret leaked | Host-wide credential | Opaque handle useless outside | **Zero raw key exposure** |
| Path & Method Scoping | None | Host-only ACL | Host + path prefix + verb | **Least-privilege egress** |
| URL Smuggling Defense | Vulnerable | Basic prefix check | Rejects userinfo & HTTP | **Blocks host confusion** |

---

## 🛠️ Installation & Quickstart

```bash
pip install agent_env_secret_proxy_broker
```

### Python API

```python
from agent_env_secret_proxy_broker import EgressBinding, SecretProxyBroker

broker = SecretProxyBroker(signing_key=b"broker-master-key")
handle = broker.register_secret(
    env_var="OPENAI_API_KEY",
    secret_value="sk-live-secret-999",
    bindings=[EgressBinding(host_pattern="api.openai.com", path_prefix="/v1/", methods=("POST",))],
)
res = broker.resolve_egress(handle, method="POST", url="https://api.openai.com/v1/chat/completions")
print(res.allowed, res.header_name, broker.scrub_text("leak sk-live-secret-999"))
```

### CLI Usage

```bash
agent-env-secret-proxy-broker --help
```

---

## 📄 License

MIT License © 2026 Ejaj Mahmud

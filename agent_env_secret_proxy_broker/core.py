"""Isolated secret vault, opaque handle minting, and strict URL egress binding resolution."""
import hmac
import hashlib
import posixpath
import secrets
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit


class SecretBrokerError(ValueError):
    """Raised when secret registration, binding, or resolution parameters are invalid."""


@dataclass(frozen=True)
class EgressBinding:
    """Scoped egress rule authorizing where a proxy handle may resolve."""

    host_pattern: str
    path_prefix: str = "/"
    methods: Tuple[str, ...] = ("GET", "POST")
    schemes: Tuple[str, ...] = ("https",)
    header_name: str = "Authorization"
    header_template: str = "Bearer {secret}"
    allowed_ports: Tuple[int, ...] = ()
    expires_at: Optional[float] = None

    def __post_init__(self) -> None:
        if not self.host_pattern or any(c.isspace() for c in self.host_pattern):
            raise SecretBrokerError(f"Invalid host_pattern: {self.host_pattern!r}")
        if not self.path_prefix.startswith("/"):
            raise SecretBrokerError(f"path_prefix must start with '/': {self.path_prefix!r}")
        if "{secret}" not in self.header_template:
            raise SecretBrokerError("header_template must contain '{secret}'.")


@dataclass(frozen=True)
class EgressResolution:
    """Outcome of resolving an opaque handle for an outbound HTTP request."""

    allowed: bool
    reason: str
    handle: str
    target_host: str
    target_path: str
    header_name: Optional[str] = None
    header_value: Optional[str] = None

    def to_safe_dict(self) -> Dict[str, object]:
        """Serialize resolution without exposing the resolved secret header value."""
        return {
            "allowed": self.allowed,
            "reason": self.reason,
            "handle": self.handle,
            "target_host": self.target_host,
            "target_path": self.target_path,
            "header_name": self.header_name,
            "header_injected": self.header_value is not None,
        }


@dataclass(frozen=True)
class AuditEntry:
    """Scrubbed audit log event for handle resolution attempts."""

    timestamp: float
    handle: str
    method: str
    url: str
    allowed: bool
    reason: str

    def to_dict(self) -> Dict[str, object]:
        return {
            "timestamp": self.timestamp,
            "handle": self.handle,
            "method": self.method,
            "url": self.url,
            "allowed": self.allowed,
            "reason": self.reason,
        }


@dataclass
class _VaultRecord:
    env_var: str
    secret_value: str
    handle: str
    bindings: Tuple[EgressBinding, ...]


def _host_matches(pattern: str, host: str) -> bool:
    pat = pattern.lower().strip(".")
    h = host.lower().strip(".")
    if pat.startswith("*."):
        suffix = pat[2:]
        return h.endswith("." + suffix) and len(h) > len(suffix) + 1
    return h == pat


def _normalize_url_path(raw_path: str) -> str:
    path = raw_path or "/"
    norm = posixpath.normpath(path)
    if not norm.startswith("/"):
        norm = "/" + norm
    if path.endswith("/") and not norm.endswith("/"):
        norm += "/"
    return norm


def _path_matches(prefix: str, target_path: str) -> bool:
    norm_prefix = _normalize_url_path(prefix)
    if norm_prefix == "/":
        return True
    trimmed_prefix = norm_prefix.rstrip("/")
    if target_path == trimmed_prefix:
        return True
    return target_path.startswith(trimmed_prefix + "/")


class SecretProxyBroker:
    """Vault that replaces raw env secrets with opaque handles and enforces egress bindings."""

    def __init__(self, signing_key: Optional[bytes] = None) -> None:
        self._signing_key = signing_key or secrets.token_bytes(32)
        self._records_by_handle: Dict[str, _VaultRecord] = {}
        self._handle_by_env: Dict[str, str] = {}
        self._audit_log: List[AuditEntry] = []

    def __repr__(self) -> str:
        return f"SecretProxyBroker(secrets={len(self._records_by_handle)}, audits={len(self._audit_log)})"

    def register_secret(
        self,
        env_var: str,
        secret_value: str,
        bindings: Sequence[EgressBinding],
    ) -> str:
        """Store a raw secret in the vault and mint an opaque scoped handle."""
        if not env_var or not env_var.strip():
            raise SecretBrokerError("env_var must be a non-empty string.")
        if not secret_value:
            raise SecretBrokerError("secret_value must be non-empty.")
        if not bindings:
            raise SecretBrokerError("At least one EgressBinding is required.")

        nonce = secrets.token_hex(8)
        mac = hmac.new(
            self._signing_key,
            f"{env_var}:{nonce}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()[:24]
        handle = f"agpx_{nonce}_{mac}"
        rec = _VaultRecord(
            env_var=env_var.strip(),
            secret_value=secret_value,
            handle=handle,
            bindings=tuple(bindings),
        )
        self._records_by_handle[handle] = rec
        self._handle_by_env[rec.env_var] = handle
        return handle

    def export_sanitized_env(self, base_env: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        """Return an environment mapping where registered keys hold opaque proxy handles."""
        env = dict(base_env or {})
        for env_var, handle in self._handle_by_env.items():
            env[env_var] = handle
        return env

    def scrub_text(self, text: str) -> str:
        """Redact any registered raw secrets from arbitrary text/log output."""
        scrubbed = text
        for rec in sorted(self._records_by_handle.values(), key=lambda r: len(r.secret_value), reverse=True):
            if rec.secret_value in scrubbed:
                scrubbed = scrubbed.replace(rec.secret_value, f"[REDACTED:{rec.env_var}]")
        return scrubbed

    def audit_entries(self) -> Tuple[AuditEntry, ...]:
        return tuple(self._audit_log)

    def _record_audit(self, now: float, handle: str, method: str, url: str, allowed: bool, reason: str) -> None:
        safe_url = self.scrub_text(url)
        self._audit_log.append(
            AuditEntry(
                timestamp=now,
                handle=handle,
                method=method.upper(),
                url=safe_url,
                allowed=allowed,
                reason=reason,
            )
        )

    def resolve_egress(
        self,
        handle: str,
        method: str,
        url: str,
        now: Optional[float] = None,
    ) -> EgressResolution:
        """Resolve an opaque handle into an auth header only if URL and method match bindings."""
        ts = time.time() if now is None else float(now)
        verb = (method or "").strip().upper()
        if not verb:
            raise SecretBrokerError("HTTP method must be non-empty.")

        rec: Optional[_VaultRecord] = None
        for known_handle, candidate in self._records_by_handle.items():
            if hmac.compare_digest(known_handle, handle):
                rec = candidate
                break

        if rec is None:
            self._record_audit(ts, handle, verb, url, False, "UNKNOWN_HANDLE")
            return EgressResolution(False, "UNKNOWN_HANDLE", handle, "", "")

        try:
            parts = urlsplit(url)
        except ValueError:
            self._record_audit(ts, handle, verb, url, False, "MALFORMED_URL")
            return EgressResolution(False, "MALFORMED_URL", handle, "", "")

        scheme = (parts.scheme or "").lower()
        host = (parts.hostname or "").lower()
        norm_path = _normalize_url_path(parts.path)

        if parts.username is not None or parts.password is not None:
            self._record_audit(ts, handle, verb, url, False, "USERINFO_SMUGGLING")
            return EgressResolution(False, "USERINFO_SMUGGLING", handle, host, norm_path)

        if not scheme or not host or "\\" in parts.netloc:
            self._record_audit(ts, handle, verb, url, False, "INVALID_URL_AUTHORITY")
            return EgressResolution(False, "INVALID_URL_AUTHORITY", handle, host, norm_path)

        try:
            port = parts.port
        except ValueError:
            self._record_audit(ts, handle, verb, url, False, "INVALID_PORT")
            return EgressResolution(False, "INVALID_PORT", handle, host, norm_path)

        denial_reasons: List[str] = []
        for binding in rec.bindings:
            if binding.expires_at is not None and ts > binding.expires_at:
                denial_reasons.append("HANDLE_EXPIRED")
                continue
            if scheme not in tuple(s.lower() for s in binding.schemes):
                denial_reasons.append("SCHEME_FORBIDDEN")
                continue
            if not _host_matches(binding.host_pattern, host):
                denial_reasons.append("HOST_MISMATCH")
                continue
            if binding.allowed_ports and (port not in binding.allowed_ports):
                denial_reasons.append("PORT_FORBIDDEN")
                continue
            if not _path_matches(binding.path_prefix, norm_path):
                denial_reasons.append("PATH_MISMATCH")
                continue
            if verb not in tuple(m.upper() for m in binding.methods):
                denial_reasons.append("METHOD_FORBIDDEN")
                continue

            header_val = binding.header_template.format(secret=rec.secret_value)
            self._record_audit(ts, handle, verb, url, True, "ALLOWED")
            return EgressResolution(
                allowed=True,
                reason="ALLOWED",
                handle=handle,
                target_host=host,
                target_path=norm_path,
                header_name=binding.header_name,
                header_value=header_val,
            )

        reason = denial_reasons[0] if denial_reasons else "EGRESS_DENIED"
        self._record_audit(ts, handle, verb, url, False, reason)
        return EgressResolution(False, reason, handle, host, norm_path)

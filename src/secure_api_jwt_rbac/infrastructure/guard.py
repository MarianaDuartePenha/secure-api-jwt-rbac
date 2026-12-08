"""Relógio do sistema e validação de URL contra SSRF."""

from __future__ import annotations

from datetime import UTC, datetime
from urllib.parse import urlparse

from ..domain.errors import BlockedRequestError


class SystemClock:
    def now(self) -> datetime:
        return datetime.now(UTC)


def validate_outbound_url(url: str, allowed_hosts: list[str]) -> str:
    """Aceita apenas http/https, sem credenciais, host da allowlist e porta padrão."""
    if not url or len(url) > 2048:
        raise BlockedRequestError("url inválida")
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        raise BlockedRequestError("esquema não permitido")
    if parsed.username or parsed.password:
        raise BlockedRequestError("credenciais na URL não são permitidas")
    if parsed.port not in {None, 80, 443}:
        raise BlockedRequestError("porta não permitida")
    host = (parsed.hostname or "").lower()
    if host not in {allowed.lower() for allowed in allowed_hosts}:
        raise BlockedRequestError("host fora da allowlist")
    return url

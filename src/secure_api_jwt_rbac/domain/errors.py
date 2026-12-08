"""Erros de domínio/aplicação."""


class SecurityError(Exception):
    """Erro base."""


class UnauthorizedError(SecurityError):
    """Credencial ausente, inválida ou expirada."""


class ForbiddenError(SecurityError):
    """Autenticado, mas sem escopo suficiente."""


class NotFoundError(SecurityError):
    """Recurso inexistente ou fora do escopo do dono (404 por design)."""


class UpstreamError(SecurityError):
    """Falha ao consumir uma API externa."""


class BlockedRequestError(SecurityError):
    """Requisição bloqueada por política (SSRF, payload, etc.)."""


class RateLimitedError(SecurityError):
    """Limite de tentativas excedido."""

"""Fronteira de worker propositalmente inativa.

Não há navegador, cliente HTTP, DNS, subprocesso ou integração com o app aqui.
Até que isolamento externo e egress sejam verificados em infraestrutura real,
qualquer pedido de visita é recusado. Declarações, variáveis de ambiente e flags
fornecidas pelo chamador não habilitam o worker.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import NoReturn


@dataclass(frozen=True)
class WorkerStatus:
    enabled: bool
    code: str
    detail: str


_DISABLED = WorkerStatus(
    enabled=False,
    code="external_isolation_unverified",
    detail=(
        "Visitas desativadas: serviço/VM isolado e política externa de egress "
        "ainda não foram comprovados em infraestrutura real."
    ),
)


class VisitBlocked(RuntimeError):
    """O pedido não foi executado; nenhum acesso de rede foi iniciado."""


def worker_status() -> WorkerStatus:
    """Estado fixo e fail-closed; não consulta flags nem variáveis do ambiente."""
    return _DISABLED


def visit_site(_target: object, **_untrusted_claims: object) -> NoReturn:
    """Recusa toda visita, inclusive quando o chamador alega que há isolamento."""
    # Não validar nem usar o alvo: nenhum cliente HTTP/browser existe neste pacote.
    raise VisitBlocked(_DISABLED.detail)

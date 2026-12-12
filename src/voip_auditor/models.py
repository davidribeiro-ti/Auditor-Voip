"""Estruturas de dados e exceções do VoIP PCAP Auditor."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional, Tuple


class VoipAuditorError(Exception):
    """Erro base do VoIP PCAP Auditor."""


class TsharkNotFoundError(VoipAuditorError):
    """Exceção lançada quando o executável tshark não é encontrado no sistema."""


class InvalidPcapError(VoipAuditorError):
    """Exceção lançada quando o arquivo PCAP/PCAPNG está ausente, vazio ou corrompido."""


@dataclass
class SipPacket:
    """Representa um pacote SIP extraído pelo tshark."""

    frame_number: int
    time_relative: float
    src_ip: str
    src_port: str
    dst_ip: str
    dst_port: str
    call_id: str
    method: Optional[str]
    status_code: Optional[int]
    status_line: str
    cseq_method: Optional[str]
    cseq_seq: Optional[str]
    from_header: str
    to_header: str
    user_agent: str
    sdp_endpoints_raw: List[Tuple[str, int]] = field(default_factory=list)

    @property
    def is_request(self) -> bool:
        return bool(self.method)

    @property
    def summary_label(self) -> str:
        """Rótulo curto da mensagem SIP para tabelas e diagramas."""
        if self.method:
            return self.method
        if self.status_code is not None:
            reason = self.status_line
            if reason.upper().startswith("SIP/2.0"):
                reason = reason[7:].strip()
            if not reason:
                reason = str(self.status_code)
            if self.cseq_method:
                return f"{reason} ({self.cseq_method})"
            return reason
        return "SIP"


@dataclass
class SdpEndpoint:
    """Endpoint IP:Porta de mídia anunciado no SDP de uma chamada."""

    ip: str
    port: int
    announced_by_ip: str
    source_message: str
    frame_number: int
    is_private_ip: bool
    rtp_received: bool = False
    matched_stream_ssrcs: List[str] = field(default_factory=list)

    @property
    def address(self) -> str:
        return f"{self.ip}:{self.port}"


@dataclass
class RtpStream:
    """Estatísticas de um fluxo unidirecional RTP com estimativa de MOS."""

    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    ssrc: str
    payload: str
    packets: int
    lost: int
    loss_pct: float
    max_delta_ms: float
    max_jitter_ms: float
    mean_jitter_ms: float
    problems: bool
    mos: float
    r_factor: float
    quality_label: str
    call_id: Optional[str] = None

    @property
    def src_endpoint(self) -> str:
        return f"{self.src_ip}:{self.src_port}"

    @property
    def dst_endpoint(self) -> str:
        return f"{self.dst_ip}:{self.dst_port}"


@dataclass
class CallAlert:
    """Alerta diagnóstico associado a uma chamada."""

    severity: str  # "CRÍTICO" ou "AVISO"
    category: str  # "FALTA_ACK", "ONE_WAY_AUDIO", "IP_PRIVADO_SDP", "FALHA_SIP", "QUALIDADE_DEGRADADA"
    title: str
    description: str


@dataclass
class CallSummary:
    """Resumo completo de diagnóstico de um Call-ID."""

    call_id: str
    start_time: float
    end_time: float
    duration_sec: float
    caller: str
    callee: str
    user_agents: List[str]
    participants: List[str]
    packets: List[SipPacket]
    sdp_endpoints: List[SdpEndpoint]
    rtp_streams: List[RtpStream]
    alerts: List[CallAlert]
    sip_failures: List[str]
    status: str
    min_mos: Optional[float]
    avg_mos: Optional[float]
    mermaid_diagram: str
    has_errors: bool


@dataclass
class ControlSignalingStats:
    """Contadores de sinalização SIP de controle ignorada da lista de chamadas."""

    options_messages: int = 0
    register_messages: int = 0
    options_transactions: int = 0
    register_transactions: int = 0

    @property
    def total_messages(self) -> int:
        return self.options_messages + self.register_messages

    @property
    def total_transactions(self) -> int:
        return self.options_transactions + self.register_transactions


@dataclass
class AuditReport:
    """Resultado consolidado da auditoria do arquivo PCAP."""

    file_path: str
    file_name: str
    analyzed_at: str
    total_calls: int
    calls_with_alerts: int
    total_rtp_streams: int
    average_mos: Optional[float]
    calls: List[CallSummary]
    all_rtp_streams: List[RtpStream]
    unmatched_rtp_streams: List[RtpStream]
    control_signaling: ControlSignalingStats
    warnings: List[str] = field(default_factory=list)

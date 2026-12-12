"""
Motor de extração via tshark, correlação SIP/SDP/RTP, detecção de anomalias,
cálculo de MOS (Modelo E ITU-T G.107) e gerador de diagrama SIP Ladder (Mermaid).
"""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

from .models import (
    AuditReport,
    CallAlert,
    CallSummary,
    ControlSignalingStats,
    InvalidPcapError,
    RtpStream,
    SdpEndpoint,
    SipPacket,
    TsharkNotFoundError,
    VoipAuditorError,
)


# =============================================================================
# Constantes de Telecom / Rede
# =============================================================================

RFC1918_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)

# Parâmetros ITU-T G.113 (Ie = Equipment Impairment, Bpl = Packet Loss Robustness)
CODEC_IMPAIRMENT_PROFILES: Dict[str, Tuple[float, float]] = {
    "g711": (0.0, 10.0),
    "pcmu": (0.0, 10.0),
    "pcma": (0.0, 10.0),
    "g722": (0.0, 10.0),
    "opus": (0.0, 14.0),
    "g729": (11.0, 10.0),
    "g723": (15.0, 10.0),
    "g726": (7.0, 10.0),
    "gsm": (20.0, 8.0),
    "ilbc": (10.0, 12.0),
    "amr": (5.0, 10.0),
}

CONTROL_METHODS: Set[str] = {"OPTIONS", "REGISTER"}
AUTH_CHALLENGE_CODES: Set[int] = {401, 407}

SIP_TSHARK_FIELDS: Tuple[str, ...] = (
    "frame.number",
    "frame.time_relative",
    "ip.src",
    "ipv6.src",
    "ip.dst",
    "ipv6.dst",
    "udp.srcport",
    "tcp.srcport",
    "udp.dstport",
    "tcp.dstport",
    "sip.Call-ID",
    "sip.Method",
    "sip.Status-Code",
    "sip.Status-Line",
    "sip.CSeq.method",
    "sip.CSeq.seq",
    "sip.From",
    "sip.To",
    "sip.User-Agent",
    "sdp.connection_info.address",
    "sdp.media.media",
    "sdp.media.port",
)

# Expressão regular compatível com tshark 3.x e 4.x para a tabela `rtp,streams`
_RTP_LINE_RE = re.compile(
    r"^\s*"
    r"(?:(?P<start_time>-?\d+(?:\.\d+)?)\s+(?P<end_time>-?\d+(?:\.\d+)?)\s+)?"
    r"(?P<src_ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]*:[0-9a-fA-F:]+)\s+"
    r"(?P<src_port>\d+)\s+"
    r"(?P<dst_ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]*:[0-9a-fA-F:]+)\s+"
    r"(?P<dst_port>\d+)\s+"
    r"(?P<ssrc>0x[0-9a-fA-F]+)\s+"
    r"(?P<payload>.+?)\s+"
    r"(?P<packets>\d+)\s+"
    r"(?P<lost>-?\d+)\s*"
    r"\(\s*(?P<loss_pct>-?\d+(?:\.\d+)?)%\s*\)\s+"
    r"(?P<metrics>.+?)\s*$"
)


# =============================================================================
# Utilitários de Rede e MOS (ITU-T G.107)
# =============================================================================


def is_rfc1918_ip(ip_str: str) -> bool:
    """Retorna True se o endereço IP pertencer aos blocos privados RFC1918."""
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv4Address):
        return any(addr in net for net in RFC1918_NETWORKS)
    return False


def is_public_ip(ip_str: str) -> bool:
    """Retorna True se o endereço IP for roteável publicamente na Internet."""
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    return bool(addr.is_global)


def _lookup_codec_profile(payload_name: str) -> Tuple[float, float]:
    """Retorna (Ie, Bpl) aproximados do codec conforme ITU-T G.113."""
    normalized = payload_name.lower().replace(".", "").replace("-", "").replace(" ", "")
    for key, profile in CODEC_IMPAIRMENT_PROFILES.items():
        if key in normalized:
            return profile
    return (0.0, 10.0)


def classify_mos(mos: float) -> str:
    """Classifica o valor de MOS nas faixas padrão de qualidade de voz."""
    if mos >= 4.0:
        return "Excelente"
    if mos >= 3.5:
        return "Aceitável"
    return "Degradada"


def calculate_mos_e_model(
    loss_pct: float,
    mean_jitter_ms: float,
    max_jitter_ms: float = 0.0,
    payload: str = "G.711",
    base_delay_ms: float = 20.0,
) -> Tuple[float, float, str]:
    """
    Estima o fator R e o MOS (1.0 a 4.5) usando o Modelo E (ITU-T G.107).

    Retorna:
        Tupla `(mos, r_factor, quality_label)`.
    """
    r0 = 93.2
    ppl = max(0.0, min(100.0, float(loss_pct)))
    mean_j = max(0.0, float(mean_jitter_ms))
    max_j = max(mean_j, float(max_jitter_ms))

    # Atraso unidirecional efetivo estimado (codec/empacotamento + jitter buffer)
    effective_delay_ms = base_delay_ms + (2.5 * mean_j) + (0.5 * max_j)

    # Fórmula ITU-T G.107 para degradação por atraso (Id)
    h_step = 1.0 if effective_delay_ms > 177.3 else 0.0
    id_impairment = (0.024 * effective_delay_ms) + (
        0.11 * (effective_delay_ms - 177.3) * h_step
    )

    # Degradação por codec e perda de pacotes (Ie-eff)
    ie_base, bpl = _lookup_codec_profile(payload)
    ie_eff = ie_base + (95.0 - ie_base) * (ppl / (ppl + bpl))

    r_factor = max(0.0, min(100.0, r0 - id_impairment - ie_eff))

    if r_factor <= 0.0:
        mos = 1.0
    elif r_factor >= 100.0:
        mos = 4.5
    else:
        mos = (
            1.0
            + (0.035 * r_factor)
            + (r_factor * (r_factor - 60.0) * (100.0 - r_factor) * 7.0e-6)
        )
        mos = max(1.0, min(4.5, mos))

    mos_rounded = round(mos, 2)
    r_rounded = round(r_factor, 2)
    return mos_rounded, r_rounded, classify_mos(mos_rounded)


# =============================================================================
# Localização e Execução do tshark
# =============================================================================


def find_tshark(custom_path: Optional[str] = None) -> str:
    """
    Localiza o binário do tshark no sistema.
    Lança TsharkNotFoundError caso não esteja instalado ou acessível.
    """
    if custom_path:
        resolved = shutil.which(custom_path) or (
            custom_path if os.path.isfile(custom_path) else None
        )
        if resolved:
            return resolved
        raise TsharkNotFoundError(
            f"O executável tshark informado não foi encontrado: '{custom_path}'."
        )

    found = shutil.which("tshark")
    if found:
        return found

    windows_candidates = (
        r"C:\Program Files\Wireshark\tshark.exe",
        r"C:\Program Files (x86)\Wireshark\tshark.exe",
    )
    for candidate in windows_candidates:
        if os.path.isfile(candidate):
            return candidate

    raise TsharkNotFoundError(
        "O utilitário 'tshark' não foi encontrado no PATH do sistema. "
        "Instale o Wireshark/tshark (Linux: 'sudo apt install tshark', "
        "macOS: 'brew install wireshark', Windows: instalador oficial do Wireshark) "
        "e garanta que o comando 'tshark' esteja disponível."
    )


def get_tshark_version(tshark_bin: str) -> str:
    """Retorna a primeira linha de versão do tshark (usado pelo comando `doctor`)."""
    stdout, _, rc = _run_tshark(tshark_bin, ["--version"], timeout_sec=10)
    if rc == 0 and stdout.strip():
        return stdout.strip().splitlines()[0]
    return "versão desconhecida"


def _validate_pcap_file(pcap_path: str) -> Path:
    """Valida existência, tipo e tamanho mínimo do arquivo PCAP/PCAPNG."""
    path = Path(pcap_path)
    if not path.exists():
        raise InvalidPcapError(f"Arquivo PCAP não encontrado: '{pcap_path}'.")
    if not path.is_file():
        raise InvalidPcapError(f"O caminho informado não é um arquivo válido: '{pcap_path}'.")
    size = path.stat().st_size
    if size == 0:
        raise InvalidPcapError(f"O arquivo PCAP está vazio (0 bytes): '{path.name}'.")
    if size < 24:
        raise InvalidPcapError(
            f"O arquivo '{path.name}' ({size} bytes) é pequeno demais para ser um PCAP/PCAPNG válido."
        )
    return path


def _run_tshark(
    tshark_bin: str,
    args: Sequence[str],
    timeout_sec: int = 180,
) -> Tuple[str, str, int]:
    """Executa o tshark via subprocess de forma segura e retorna (stdout, stderr, returncode)."""
    cmd = [tshark_bin, *args]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
            check=False,
        )
    except FileNotFoundError as exc:
        raise TsharkNotFoundError(
            f"Falha ao executar '{tshark_bin}'. Verifique a instalação do tshark."
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise InvalidPcapError(
            f"Tempo limite excedido ({timeout_sec}s) ao processar a captura com tshark."
        ) from exc
    except OSError as exc:
        raise VoipAuditorError(f"Erro de sistema ao invocar tshark: {exc}") from exc

    return proc.stdout, proc.stderr, proc.returncode


def _check_tshark_result(
    stdout: str,
    stderr: str,
    returncode: int,
    file_name: str,
    warnings: List[str],
) -> None:
    """Avalia o código de saída do tshark distinguindo corrupção de truncamento parcial."""
    if returncode == 0:
        return

    err_clean = stderr.strip()
    err_lower = err_clean.lower()

    truncation_markers = (
        "cut short in the middle of a packet",
        "appears to have been cut short",
    )
    if any(marker in err_lower for marker in truncation_markers) and stdout.strip():
        msg = (
            f"Aviso de captura truncada em '{file_name}': "
            "o último pacote parece incompleto, mas os pacotes anteriores foram analisados."
        )
        if msg not in warnings:
            warnings.append(msg)
        return

    fatal_markers = (
        "not a capture file",
        "doesn't appear to be",
        "appears to be damaged",
        "corrupt",
        "no such file",
        "permission denied",
        "could not be opened",
        "format not supported",
    )
    if any(marker in err_lower for marker in fatal_markers) or not stdout.strip():
        detail = err_clean or f"tshark encerrou com código {returncode}."
        raise InvalidPcapError(
            f"Não foi possível ler o arquivo PCAP '{file_name}' (corrompido ou formato inválido): {detail}"
        )


# =============================================================================
# Parsers de Saída do tshark
# =============================================================================


def _first_token(raw: str) -> str:
    """Retorna o primeiro valor não vazio de um campo agregado por vírgula."""
    if not raw:
        return ""
    for part in raw.split(","):
        cleaned = part.strip()
        if cleaned:
            return cleaned
    return ""


def _parse_sdp_endpoints(
    conn_raw: str,
    media_types_raw: str,
    media_ports_raw: str,
) -> List[Tuple[str, int]]:
    """Extrai pares (IP, Porta) de mídia de áudio válidos do corpo SDP."""
    addrs = [a.strip() for a in conn_raw.split(",") if a.strip()]
    media_types = [m.strip().lower() for m in media_types_raw.split(",") if m.strip()]
    ports_raw = [p.strip() for p in media_ports_raw.split(",") if p.strip()]

    if not addrs or not ports_raw:
        return []

    parsed_ports: List[int] = []
    for p_str in ports_raw:
        try:
            parsed_ports.append(int(p_str))
        except ValueError:
            parsed_ports.append(0)

    endpoints: List[Tuple[str, int]] = []
    seen: Set[Tuple[str, int]] = set()
    has_audio = "audio" in media_types

    for idx, port in enumerate(parsed_ports):
        if port <= 0 or port > 65535:
            continue
        if has_audio and idx < len(media_types) and media_types[idx] != "audio":
            continue

        if len(addrs) == 1:
            ip_addr = addrs[0]
        elif len(media_types) > 0 and len(addrs) == len(media_types) + 1 and idx + 1 < len(addrs):
            ip_addr = addrs[idx + 1]
        elif idx < len(addrs):
            ip_addr = addrs[idx]
        else:
            ip_addr = addrs[0]

        if ip_addr in ("0.0.0.0", "::"):
            continue

        pair = (ip_addr, port)
        if pair not in seen:
            seen.add(pair)
            endpoints.append(pair)

    return endpoints


def parse_sip_tshark_output(stdout: str) -> List[SipPacket]:
    """Faz o parsing da saída tabular (`-T fields`) do tshark para pacotes SIP/SDP."""
    packets: List[SipPacket] = []
    expected_cols = len(SIP_TSHARK_FIELDS)

    for line in stdout.splitlines():
        if not line.strip():
            continue
        cols = line.split("\t")
        if len(cols) < expected_cols:
            cols.extend([""] * (expected_cols - len(cols)))

        (
            frame_no_s,
            time_rel_s,
            ip4_src,
            ip6_src,
            ip4_dst,
            ip6_dst,
            udp_sport,
            tcp_sport,
            udp_dport,
            tcp_dport,
            call_id_raw,
            method_raw,
            status_code_raw,
            status_line_raw,
            cseq_method_raw,
            cseq_seq_raw,
            from_raw,
            to_raw,
            ua_raw,
            sdp_addr_raw,
            sdp_media_raw,
            sdp_port_raw,
        ) = cols[:expected_cols]

        call_id = _first_token(call_id_raw)
        if not call_id:
            continue

        try:
            frame_number = int(_first_token(frame_no_s) or 0)
        except ValueError:
            frame_number = 0

        try:
            time_relative = float(_first_token(time_rel_s) or 0.0)
        except ValueError:
            time_relative = 0.0

        src_ip = _first_token(ip4_src) or _first_token(ip6_src) or "desconhecido"
        dst_ip = _first_token(ip4_dst) or _first_token(ip6_dst) or "desconhecido"
        src_port = _first_token(udp_sport) or _first_token(tcp_sport) or ""
        dst_port = _first_token(udp_dport) or _first_token(tcp_dport) or ""

        method = _first_token(method_raw).upper() or None
        status_code_tok = _first_token(status_code_raw)
        status_code: Optional[int] = None
        if status_code_tok:
            try:
                status_code = int(status_code_tok)
            except ValueError:
                status_code = None

        status_line = status_line_raw.strip()
        cseq_method = _first_token(cseq_method_raw).upper() or None
        cseq_seq = _first_token(cseq_seq_raw) or None
        sdp_eps = _parse_sdp_endpoints(sdp_addr_raw, sdp_media_raw, sdp_port_raw)

        packets.append(
            SipPacket(
                frame_number=frame_number,
                time_relative=time_relative,
                src_ip=src_ip,
                src_port=src_port,
                dst_ip=dst_ip,
                dst_port=dst_port,
                call_id=call_id,
                method=method,
                status_code=status_code,
                status_line=status_line,
                cseq_method=cseq_method,
                cseq_seq=cseq_seq,
                from_header=from_raw.strip(),
                to_header=to_raw.strip(),
                user_agent=ua_raw.strip(),
                sdp_endpoints_raw=sdp_eps,
            )
        )

    packets.sort(key=lambda p: (p.time_relative, p.frame_number))
    return packets


def parse_rtp_streams_output(stdout: str) -> List[RtpStream]:
    """
    Faz o parsing da saída de `tshark -q -z rtp,streams`.
    Compatível com os layouts de colunas do Wireshark/tshark 3.x e 4.x.
    """
    streams: List[RtpStream] = []
    header_is_v4 = False

    for line in stdout.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("="):
            continue

        if "Src IP addr" in stripped and "SSRC" in stripped:
            header_lower = stripped.lower()
            if "min delta" in header_lower or "start time" in header_lower:
                header_is_v4 = True
            continue

        match = _RTP_LINE_RE.match(stripped)
        if not match:
            continue

        src_ip = match.group("src_ip")
        src_port = int(match.group("src_port"))
        dst_ip = match.group("dst_ip")
        dst_port = int(match.group("dst_port"))
        ssrc = match.group("ssrc")
        payload = re.sub(r"\s+", " ", match.group("payload").strip())
        packets = int(match.group("packets"))
        lost = int(match.group("lost"))
        loss_pct = float(match.group("loss_pct"))

        metrics_tail = match.group("metrics").strip()
        problems = metrics_tail.endswith("X") or " X" in metrics_tail
        numbers = [float(val) for val in re.findall(r"-?\d+(?:\.\d+)?", metrics_tail)]

        max_delta_ms = 0.0
        max_jitter_ms = 0.0
        mean_jitter_ms = 0.0

        if len(numbers) >= 6 or (header_is_v4 and len(numbers) >= 6):
            max_delta_ms = numbers[2]
            mean_jitter_ms = numbers[4]
            max_jitter_ms = numbers[5]
        elif len(numbers) >= 3:
            max_delta_ms = numbers[0]
            max_jitter_ms = numbers[1]
            mean_jitter_ms = numbers[2]
        elif len(numbers) == 2:
            max_delta_ms = numbers[0]
            mean_jitter_ms = numbers[1]
            max_jitter_ms = numbers[1]

        mos, r_factor, quality_label = calculate_mos_e_model(
            loss_pct=loss_pct,
            mean_jitter_ms=mean_jitter_ms,
            max_jitter_ms=max_jitter_ms,
            payload=payload,
        )

        streams.append(
            RtpStream(
                src_ip=src_ip,
                src_port=src_port,
                dst_ip=dst_ip,
                dst_port=dst_port,
                ssrc=ssrc,
                payload=payload,
                packets=packets,
                lost=lost,
                loss_pct=loss_pct,
                max_delta_ms=round(max_delta_ms, 2),
                max_jitter_ms=round(max_jitter_ms, 2),
                mean_jitter_ms=round(mean_jitter_ms, 2),
                problems=problems,
                mos=mos,
                r_factor=r_factor,
                quality_label=quality_label,
            )
        )

    return streams


# =============================================================================
# Classificação, Correlação e Diagnóstico
# =============================================================================


def _is_successful_control_signaling(packets: List[SipPacket]) -> Tuple[bool, Optional[str]]:
    """Identifica transações saudáveis/isoladas de OPTIONS e REGISTER."""
    methods: Set[str] = set()
    for pkt in packets:
        if pkt.method:
            methods.add(pkt.method)
        if pkt.cseq_method:
            methods.add(pkt.cseq_method)

    if not methods or not methods.issubset(CONTROL_METHODS):
        return False, None

    error_codes = [
        pkt.status_code for pkt in packets if pkt.status_code is not None and pkt.status_code >= 400
    ]
    has_200 = any(pkt.status_code == 200 for pkt in packets)

    if not error_codes:
        primary = "REGISTER" if "REGISTER" in methods else "OPTIONS"
        return True, primary

    if all(code in AUTH_CHALLENGE_CODES for code in error_codes) and has_200:
        primary = "REGISTER" if "REGISTER" in methods else "OPTIONS"
        return True, primary

    return False, None


def _clean_sip_uri(header_value: str) -> str:
    """Remove parâmetros ';tag=...' de cabeçalhos From/To."""
    if not header_value:
        return "-"
    cleaned = header_value.split(";")[0].strip()
    return cleaned or header_value.strip()


def _sanitize_mermaid_text(text: str) -> str:
    """Remove caracteres que quebram a sintaxe do Mermaid sequenceDiagram."""
    cleaned = text.replace("\r", " ").replace("\n", " ").replace(";", ",")
    return re.sub(r"\s+", " ", cleaned).strip()


def generate_mermaid_ladder(
    packets: List[SipPacket],
    alerts: Optional[List[CallAlert]] = None,
) -> str:
    """Gera código `sequenceDiagram` em Mermaid para um Call-ID."""
    if not packets:
        return "sequenceDiagram\n    Note over Sistema: Nenhum pacote SIP registrado"

    participants_order: List[str] = []
    for pkt in packets:
        if pkt.src_ip not in participants_order:
            participants_order.append(pkt.src_ip)
        if pkt.dst_ip not in participants_order:
            participants_order.append(pkt.dst_ip)

    alias_map: Dict[str, str] = {
        ip: f"P{idx}" for idx, ip in enumerate(participants_order, start=1)
    }

    lines: List[str] = ["sequenceDiagram", "    autonumber"]
    for ip, alias in alias_map.items():
        lines.append(f"    participant {alias} as {_sanitize_mermaid_text(ip)}")

    t0 = packets[0].time_relative
    for pkt in packets:
        src_alias = alias_map[pkt.src_ip]
        dst_alias = alias_map[pkt.dst_ip]
        rel = max(0.0, pkt.time_relative - t0)
        arrow = "->>" if pkt.is_request else "-->>"

        label = pkt.summary_label
        if pkt.sdp_endpoints_raw:
            sdp_str = ", ".join(f"{ip}:{port}" for ip, port in pkt.sdp_endpoints_raw)
            label = f"{label} [SDP {sdp_str}]"

        safe_label = _sanitize_mermaid_text(f"[{rel:.3f}s] {label}")
        lines.append(f"    {src_alias}{arrow}{dst_alias}: {safe_label}")

    if alerts and len(participants_order) >= 2:
        first_alias = alias_map[participants_order[0]]
        last_alias = alias_map[participants_order[-1]]
        for alert in alerts:
            if alert.severity == "CRÍTICO":
                note_text = _sanitize_mermaid_text(f"ALERTA - {alert.title}")
                lines.append(f"    Note over {first_alias},{last_alias}: {note_text}")

    return "\n".join(lines)


def _determine_call_status(packets: List[SipPacket], sip_failures: List[str]) -> str:
    """Determina o status resumido de uma chamada SIP."""
    has_invite = any(p.method == "INVITE" for p in packets)
    has_bye = any(p.method == "BYE" for p in packets)
    has_cancel = any(p.method == "CANCEL" for p in packets)
    has_200_invite = any(
        p.status_code == 200 and (p.cseq_method == "INVITE" or (p.cseq_method is None and has_invite))
        for p in packets
    )

    non_auth_failures = [
        p
        for p in packets
        if p.status_code is not None
        and p.status_code >= 400
        and p.status_code not in AUTH_CHALLENGE_CODES
    ]

    if has_200_invite and has_bye:
        return "Estabelecida e Encerrada (BYE)"
    if has_200_invite:
        return "Estabelecida (Sem BYE)"
    if has_cancel:
        return "Cancelada (CANCEL)"
    if non_auth_failures:
        last_err = non_auth_failures[-1]
        return f"Falha SIP ({last_err.status_code})"
    if sip_failures:
        return f"Falha SIP ({sip_failures[-1]})"
    if has_invite:
        return "Sem Resposta / Incompleta"
    first_method = next((p.method for p in packets if p.method), "SIP")
    return f"Transação {first_method}"


def _analyze_call(
    call_id: str,
    packets: List[SipPacket],
    all_rtp_streams: List[RtpStream],
) -> CallSummary:
    """Executa todas as regras de diagnóstico para um único Call-ID."""
    start_time = packets[0].time_relative
    end_time = packets[-1].time_relative
    duration_sec = round(max(0.0, end_time - start_time), 3)

    caller = next((_clean_sip_uri(p.from_header) for p in packets if p.from_header), "-")
    callee = next((_clean_sip_uri(p.to_header) for p in packets if p.to_header), "-")

    user_agents: List[str] = []
    participants: List[str] = []
    for pkt in packets:
        if pkt.user_agent and pkt.user_agent not in user_agents:
            user_agents.append(pkt.user_agent)
        if pkt.src_ip not in participants:
            participants.append(pkt.src_ip)
        if pkt.dst_ip not in participants:
            participants.append(pkt.dst_ip)

    # 1. Extração de endpoints SDP (INVITE, 200 OK e 183 Early Media)
    sdp_endpoints: List[SdpEndpoint] = []
    seen_sdp_keys: Set[Tuple[str, int]] = set()

    for pkt in packets:
        if not pkt.sdp_endpoints_raw:
            continue
        is_relevant_sdp = (
            pkt.method in ("INVITE", "UPDATE", "PRACK")
            or pkt.status_code in (183, 200)
        )
        if not is_relevant_sdp:
            continue

        for ip_addr, port in pkt.sdp_endpoints_raw:
            key = (ip_addr, port)
            if key in seen_sdp_keys:
                continue
            seen_sdp_keys.add(key)
            sdp_endpoints.append(
                SdpEndpoint(
                    ip=ip_addr,
                    port=port,
                    announced_by_ip=pkt.src_ip,
                    source_message=pkt.summary_label,
                    frame_number=pkt.frame_number,
                    is_private_ip=is_rfc1918_ip(ip_addr),
                )
            )

    # 2. Cruzamento SDP <-> RTP
    call_rtp_streams: List[RtpStream] = []
    seen_stream_ids: Set[int] = set()

    for ep in sdp_endpoints:
        for idx, stream in enumerate(all_rtp_streams):
            dst_match = stream.dst_ip == ep.ip and stream.dst_port == ep.port
            src_match = stream.src_ip == ep.ip and stream.src_port == ep.port

            if dst_match and stream.packets > 0:
                ep.rtp_received = True
                if stream.ssrc not in ep.matched_stream_ssrcs:
                    ep.matched_stream_ssrcs.append(stream.ssrc)

            if dst_match or src_match:
                if stream.call_id is None:
                    stream.call_id = call_id
                if idx not in seen_stream_ids:
                    seen_stream_ids.add(idx)
                    call_rtp_streams.append(stream)

    alerts: List[CallAlert] = []
    sip_failures: List[str] = []

    # 3. Verificação de Falta de ACK após 200 OK do INVITE
    has_invite = any(p.method == "INVITE" for p in packets)
    ok_200_invites = [
        p
        for p in packets
        if p.status_code == 200
        and (p.cseq_method == "INVITE" or (p.cseq_method is None and has_invite))
    ]
    ack_packets = [p for p in packets if p.method == "ACK"]

    missing_ack_detected = False
    for ok_pkt in ok_200_invites:
        matched_ack = any(
            ack.frame_number > ok_pkt.frame_number
            and (
                ok_pkt.cseq_seq is None
                or ack.cseq_seq is None
                or ack.cseq_seq == ok_pkt.cseq_seq
            )
            for ack in ack_packets
        )
        if not matched_ack:
            missing_ack_detected = True
            break

    if missing_ack_detected:
        alerts.append(
            CallAlert(
                severity="CRÍTICO",
                category="FALTA_ACK",
                title="Falta de ACK após 200 OK (INVITE)",
                description=(
                    "Foi detectado 200 OK em resposta ao INVITE sem o respectivo pacote ACK. "
                    "Isso causa retransmissões do 200 OK e risco de queda da chamada em ~32 segundos "
                    "(Timer H / RFC 3261), geralmente por falha de NAT, Contact/Record-Route incorreto "
                    "ou roteamento assimétrico."
                ),
            )
        )

    # 4. Verificação de One-way Audio / Bloqueio de Mídia
    has_media_negotiated = (
        bool(ok_200_invites)
        or any(p.status_code == 183 and bool(p.sdp_endpoints_raw) for p in packets)
        or bool(call_rtp_streams)
    )

    if sdp_endpoints and has_media_negotiated:
        missing_rtp_eps = [ep for ep in sdp_endpoints if not ep.rtp_received]
        active_rtp_eps = [ep for ep in sdp_endpoints if ep.rtp_received]

        if missing_rtp_eps and active_rtp_eps:
            missing_str = ", ".join(
                f"{ep.address} ({ep.source_message})" for ep in missing_rtp_eps
            )
            alerts.append(
                CallAlert(
                    severity="CRÍTICO",
                    category="ONE_WAY_AUDIO",
                    title="One-way Audio Detectado (Áudio Unilateral)",
                    description=(
                        f"O(s) endpoint(s) anunciado(s) no SDP {missing_str} não recebeu(ram) "
                        "nenhum pacote RTP, enquanto o sentido inverso possui mídia ativa. "
                        "Verifique firewall UDP, NAT simétrico ou roteamento de mídia."
                    ),
                )
            )
        elif missing_rtp_eps and not active_rtp_eps:
            missing_str = ", ".join(
                f"{ep.address} ({ep.source_message})" for ep in missing_rtp_eps
            )
            alerts.append(
                CallAlert(
                    severity="CRÍTICO",
                    category="ONE_WAY_AUDIO",
                    title="Bloqueio Total de Mídia (No-way Audio)",
                    description=(
                        f"Nenhum pacote RTP foi recebido nos endpoints anunciados no SDP ({missing_str}) "
                        "apesar da negociação de mídia concluída. Verifique liberação das portas RTP "
                        "no firewall, NAT ou se a captura foi feita fora do caminho da mídia."
                    ),
                )
            )

    # 5. Verificação de IP Privado (RFC1918) no SDP em cenários de NAT / SIP ALG
    any_public_ip_in_call = any(is_public_ip(ip) for ip in participants) or any(
        is_public_ip(ep.ip) for ep in sdp_endpoints
    )
    private_sdp_issues: List[str] = []
    for ep in sdp_endpoints:
        if not ep.is_private_ip:
            continue
        mismatch_with_signaling = ep.ip != ep.announced_by_ip
        if (
            any_public_ip_in_call
            or mismatch_with_signaling
            or (has_media_negotiated and not ep.rtp_received)
        ):
            reasons: List[str] = []
            if any_public_ip_in_call:
                reasons.append("tráfego envolve IP público")
            if mismatch_with_signaling:
                reasons.append(f"difere do IP de sinalização ({ep.announced_by_ip})")
            if has_media_negotiated and not ep.rtp_received:
                reasons.append("não recebeu RTP")
            private_sdp_issues.append(
                f"{ep.address} em {ep.source_message} ({'; '.join(reasons)})"
            )

    if private_sdp_issues:
        alerts.append(
            CallAlert(
                severity="AVISO",
                category="IP_PRIVADO_SDP",
                title="IP Privado (RFC1918) Anunciado no SDP",
                description=(
                    "Detectado endereço IP privado RFC1918 no corpo SDP em cenário indicativo de "
                    f"falha de NAT ou SIP ALG ativo: {', '.join(private_sdp_issues)}. "
                    "Recomenda-se desativar SIP ALG no roteador e revisar external_media_address/STUN/SBC."
                ),
            )
        )

    # 6. Verificação de Falhas SIP (4xx, 5xx, 6xx)
    seen_failure_labels: Set[str] = set()
    for pkt in packets:
        if pkt.status_code is not None and 400 <= pkt.status_code <= 699:
            label = pkt.summary_label
            if label not in seen_failure_labels:
                seen_failure_labels.add(label)
                sip_failures.append(label)

    if sip_failures:
        only_auth_challenges = all(
            (pkt.status_code in AUTH_CHALLENGE_CODES)
            for pkt in packets
            if pkt.status_code is not None and 400 <= pkt.status_code <= 699
        )
        if only_auth_challenges and ok_200_invites:
            alerts.append(
                CallAlert(
                    severity="AVISO",
                    category="FALHA_SIP",
                    title="Desafio de Autenticação SIP (401/407) Concluído",
                    description=(
                        f"Códigos detectados no fluxo: {', '.join(sip_failures)}. "
                        "A chamada recebeu 200 OK após a autenticação."
                    ),
                )
            )
        else:
            alerts.append(
                CallAlert(
                    severity="CRÍTICO",
                    category="FALHA_SIP",
                    title=f"Falha de Sinalização SIP ({', '.join(sip_failures)})",
                    description=(
                        f"A chamada registrou resposta(s) de erro SIP 4xx/5xx/6xx: {', '.join(sip_failures)}."
                    ),
                )
            )

    # 7. Verificação de MOS Degradado (< 3.5)
    degraded_streams = [s for s in call_rtp_streams if s.mos < 3.5]
    if degraded_streams:
        details = "; ".join(
            f"{s.src_endpoint} -> {s.dst_endpoint} (MOS {s.mos:.2f}, perda {s.loss_pct:.1f}%, jitter médio {s.mean_jitter_ms:.1f}ms)"
            for s in degraded_streams
        )
        alerts.append(
            CallAlert(
                severity="CRÍTICO",
                category="QUALIDADE_DEGRADADA",
                title="Qualidade de Voz Degradada (MOS < 3.5)",
                description=f"Stream(s) RTP com degradação severa: {details}.",
            )
        )

    min_mos = min((s.mos for s in call_rtp_streams), default=None)
    avg_mos = (
        round(sum(s.mos for s in call_rtp_streams) / len(call_rtp_streams), 2)
        if call_rtp_streams
        else None
    )

    status = _determine_call_status(packets, sip_failures)
    mermaid_diagram = generate_mermaid_ladder(packets, alerts)
    has_errors = bool(alerts) or bool(sip_failures) or (min_mos is not None and min_mos < 3.5)

    return CallSummary(
        call_id=call_id,
        start_time=round(start_time, 3),
        end_time=round(end_time, 3),
        duration_sec=duration_sec,
        caller=caller,
        callee=callee,
        user_agents=user_agents,
        participants=participants,
        packets=packets,
        sdp_endpoints=sdp_endpoints,
        rtp_streams=call_rtp_streams,
        alerts=alerts,
        sip_failures=sip_failures,
        status=status,
        min_mos=min_mos,
        avg_mos=avg_mos,
        mermaid_diagram=mermaid_diagram,
        has_errors=has_errors,
    )


# =============================================================================
# Ponto de Entrada Principal do Motor
# =============================================================================


def analyze_pcap(pcap_path: str, tshark_path: Optional[str] = None) -> AuditReport:
    """Processa um arquivo .pcap ou .pcapng via tshark e retorna o AuditReport completo."""
    path = _validate_pcap_file(pcap_path)
    tshark_bin = find_tshark(tshark_path)
    warnings: List[str] = []

    sip_args: List[str] = [
        "-r",
        str(path),
        "-Y",
        "sip",
        "-T",
        "fields",
        "-E",
        "header=n",
        "-E",
        "separator=\t",
        "-E",
        "occurrence=a",
        "-E",
        "aggregator=,",
    ]
    for fld in SIP_TSHARK_FIELDS:
        sip_args.extend(["-e", fld])

    sip_stdout, sip_stderr, sip_rc = _run_tshark(tshark_bin, sip_args)
    _check_tshark_result(sip_stdout, sip_stderr, sip_rc, path.name, warnings)
    sip_packets = parse_sip_tshark_output(sip_stdout)

    rtp_args = ["-r", str(path), "-q", "-z", "rtp,streams"]
    rtp_stdout, rtp_stderr, rtp_rc = _run_tshark(tshark_bin, rtp_args)
    _check_tshark_result(rtp_stdout, rtp_stderr, rtp_rc, path.name, warnings)
    rtp_streams = parse_rtp_streams_output(rtp_stdout)

    if not sip_packets and not rtp_streams:
        warnings.append(
            "Nenhum pacote SIP ou fluxo RTP foi detectado neste arquivo PCAP. "
            "Verifique se o tráfego usa portas SIP não padrão (ex.: TLS/5061 criptografado) "
            "ou se a captura contém apenas outros protocolos."
        )

    grouped: Dict[str, List[SipPacket]] = {}
    for pkt in sip_packets:
        grouped.setdefault(pkt.call_id, []).append(pkt)

    control_stats = ControlSignalingStats()
    calls: List[CallSummary] = []

    for call_id, pkts in grouped.items():
        is_control, ctrl_type = _is_successful_control_signaling(pkts)
        if is_control:
            if ctrl_type == "REGISTER":
                control_stats.register_messages += len(pkts)
                control_stats.register_transactions += 1
            else:
                control_stats.options_messages += len(pkts)
                control_stats.options_transactions += 1
            continue

        calls.append(_analyze_call(call_id, pkts, rtp_streams))

    calls.sort(key=lambda c: c.start_time)

    unmatched_rtp = [s for s in rtp_streams if s.call_id is None]
    average_mos = (
        round(sum(s.mos for s in rtp_streams) / len(rtp_streams), 2)
        if rtp_streams
        else None
    )
    calls_with_alerts = sum(1 for c in calls if c.has_errors)

    return AuditReport(
        file_path=str(path.resolve()),
        file_name=path.name,
        analyzed_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        total_calls=len(calls),
        calls_with_alerts=calls_with_alerts,
        total_rtp_streams=len(rtp_streams),
        average_mos=average_mos,
        calls=calls,
        all_rtp_streams=rtp_streams,
        unmatched_rtp_streams=unmatched_rtp,
        control_signaling=control_stats,
        warnings=warnings,
    )

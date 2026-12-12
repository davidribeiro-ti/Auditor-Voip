"""
VoIP PCAP Auditor — Painel Web Interativo (Streamlit).

Pode ser iniciado com:
  voip-audit web
ou diretamente via:
  streamlit run src/voip_auditor/web.py
"""

from __future__ import annotations

import hashlib
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import List

# Garante funcionamento mesmo quando executado direto com `streamlit run src/voip_auditor/web.py`
if __package__ in (None, ""):
    _src_dir = str(Path(__file__).resolve().parents[1])
    if _src_dir not in sys.path:
        sys.path.insert(0, _src_dir)

import pandas as pd
import streamlit as st

from voip_auditor.engine import analyze_pcap, classify_mos
from voip_auditor.models import (
    AuditReport,
    CallSummary,
    InvalidPcapError,
    RtpStream,
    TsharkNotFoundError,
    VoipAuditorError,
)
from voip_auditor.reports import generate_html_report, generate_markdown_report


st.set_page_config(
    page_title="VoIP PCAP Auditor",
    page_icon="📞",
    layout="wide",
    initial_sidebar_state="expanded",
)


def _safe_filename(base: str, suffix: str) -> str:
    """Sanitiza o nome de arquivo para download."""
    cleaned = re.sub(r"[^a-zA-Z0-9._-]+", "_", base).strip("_") or "relatorio_voip"
    return f"{cleaned}{suffix}"


def _analyze_uploaded_bytes(file_bytes: bytes, original_name: str) -> AuditReport:
    """
    Grava o conteúdo enviado em arquivo temporário, executa a auditoria
    e garante a remoção imediata do arquivo temporário no bloco finally.
    """
    ext = Path(original_name).suffix.lower()
    if ext not in (".pcap", ".pcapng"):
        ext = ".pcap"

    tmp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix=ext, prefix="voip_auditor_") as tmp:
            tmp.write(file_bytes)
            tmp.flush()
            tmp_path = tmp.name

        report = analyze_pcap(tmp_path)
        report.file_name = original_name
        return report
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _style_mos_column(series: pd.Series) -> List[str]:
    styles: List[str] = []
    for val in series:
        try:
            mos = float(val)
        except (TypeError, ValueError):
            styles.append("")
            continue
        if mos < 3.5:
            styles.append("background-color: #fee2e2; color: #991b1b; font-weight: 700;")
        elif mos < 4.0:
            styles.append("background-color: #fef9c3; color: #854d0e; font-weight: 700;")
        else:
            styles.append("background-color: #dcfce7; color: #166534; font-weight: 600;")
    return styles


def _style_loss_column(series: pd.Series) -> List[str]:
    styles: List[str] = []
    for val in series:
        try:
            loss = float(val)
        except (TypeError, ValueError):
            styles.append("")
            continue
        if loss >= 2.0:
            styles.append("background-color: #fee2e2; color: #991b1b; font-weight: 700;")
        elif loss > 0.0:
            styles.append("background-color: #fef3c7; color: #92400e; font-weight: 600;")
        else:
            styles.append("")
    return styles


def _render_rtp_dataframe(streams: List[RtpStream]) -> None:
    if not streams:
        st.info("Nenhum stream RTP detectado nesta captura.")
        return

    rows = [
        {
            "Origem": s.src_endpoint,
            "Destino": s.dst_endpoint,
            "SSRC": s.ssrc,
            "Codec / Payload": s.payload,
            "Pacotes": s.packets,
            "Perdidos": s.lost,
            "Perda (%)": s.loss_pct,
            "Jitter Médio (ms)": s.mean_jitter_ms,
            "Jitter Máx (ms)": s.max_jitter_ms,
            "MOS": s.mos,
            "Qualidade": s.quality_label,
            "Call-ID": s.call_id or "Não correlacionado",
        }
        for s in streams
    ]
    df = pd.DataFrame(rows)

    styled = (
        df.style.apply(_style_mos_column, subset=["MOS"])
        .apply(_style_loss_column, subset=["Perda (%)"])
        .format(
            {
                "Perda (%)": "{:.2f}%",
                "Jitter Médio (ms)": "{:.2f}",
                "Jitter Máx (ms)": "{:.2f}",
                "MOS": "{:.2f}",
            }
        )
    )
    st.dataframe(styled, use_container_width=True, hide_index=True)


def _render_call_expander(report: AuditReport, call: CallSummary, idx: int) -> None:
    crit_count = sum(1 for a in call.alerts if a.severity == "CRÍTICO")
    warn_count = sum(1 for a in call.alerts if a.severity == "AVISO")

    if crit_count > 0:
        status_icon = "🔴"
    elif warn_count > 0:
        status_icon = "🟡"
    else:
        status_icon = "🟢"

    mos_badge = f"MOS {call.min_mos:.2f}" if call.min_mos is not None else "Sem RTP"
    header_label = (
        f"{status_icon} Call-ID: {call.call_id}  |  {call.status}  |  "
        f"{mos_badge}  |  Alertas: {len(call.alerts)}"
    )

    with st.expander(header_label, expanded=(crit_count > 0 and idx == 0)):
        meta_cols = st.columns(4)
        meta_cols[0].markdown(f"**Origem (From):**\n`{call.caller}`")
        meta_cols[1].markdown(f"**Destino (To):**\n`{call.callee}`")
        meta_cols[2].markdown(f"**Duração da Sinalização:**\n`{call.duration_sec:.3f}s`")
        meta_cols[3].markdown(f"**User-Agent(s):**\n`{', '.join(call.user_agents) or '-'}`")

        st.markdown("#### Alertas Diagnósticos")
        if call.alerts:
            for alert in call.alerts:
                msg = f"**[{alert.severity}] {alert.title}** — {alert.description}"
                if alert.severity == "CRÍTICO":
                    st.error(msg)
                else:
                    st.warning(msg)
        else:
            st.success("Nenhum alerta crítico de sinalização SIP, NAT/SDP, ACK ou mídia RTP detectado.")

        st.markdown("#### Endpoints SDP Negociados vs. Mídia RTP Detectada")
        col_sdp, col_rtp = st.columns(2)

        with col_sdp:
            st.caption("Endpoints anunciados no SDP")
            if call.sdp_endpoints:
                sdp_df = pd.DataFrame(
                    [
                        {
                            "Endpoint SDP": ep.address,
                            "Anunciado por": ep.announced_by_ip,
                            "Mensagem": ep.source_message,
                            "IP Privado": "Sim (RFC1918)" if ep.is_private_ip else "Não",
                            "RTP Recebido": "✅ Sim" if ep.rtp_received else "❌ Não",
                            "SSRCs": ", ".join(ep.matched_stream_ssrcs) or "-",
                        }
                        for ep in call.sdp_endpoints
                    ]
                )
                st.dataframe(sdp_df, use_container_width=True, hide_index=True)
            else:
                st.info("Nenhum endpoint SDP de áudio encontrado nesta chamada.")

        with col_rtp:
            st.caption("Streams RTP correlacionados a esta chamada")
            if call.rtp_streams:
                call_rtp_df = pd.DataFrame(
                    [
                        {
                            "Origem": s.src_endpoint,
                            "Destino": s.dst_endpoint,
                            "Codec": s.payload,
                            "Pacotes": s.packets,
                            "Perda (%)": s.loss_pct,
                            "Jitter Méd. (ms)": s.mean_jitter_ms,
                            "MOS": s.mos,
                            "Qualidade": s.quality_label,
                        }
                        for s in call.rtp_streams
                    ]
                )
                styled_call_rtp = (
                    call_rtp_df.style.apply(_style_mos_column, subset=["MOS"])
                    .apply(_style_loss_column, subset=["Perda (%)"])
                    .format(
                        {
                            "Perda (%)": "{:.2f}%",
                            "Jitter Méd. (ms)": "{:.2f}",
                            "MOS": "{:.2f}",
                        }
                    )
                )
                st.dataframe(styled_call_rtp, use_container_width=True, hide_index=True)
            else:
                st.warning("Nenhum stream RTP correlacionado aos endpoints SDP desta chamada.")

        st.markdown("#### Sinalização SIP Cronológica")
        sip_df = pd.DataFrame(
            [
                {
                    "Frame": p.frame_number,
                    "Tempo Relativo (s)": round(p.time_relative, 3),
                    "IP Origem": f"{p.src_ip}:{p.src_port}" if p.src_port else p.src_ip,
                    "IP Destino": f"{p.dst_ip}:{p.dst_port}" if p.dst_port else p.dst_ip,
                    "Método": p.method or "-",
                    "Status": str(p.status_code) if p.status_code is not None else "-",
                    "Mensagem": p.summary_label,
                    "SDP Anunciado": ", ".join(f"{ip}:{pt}" for ip, pt in p.sdp_endpoints_raw) or "-",
                }
                for p in call.packets
            ]
        )
        st.dataframe(sip_df, use_container_width=True, hide_index=True)

        st.markdown("#### Diagrama SIP Ladder (Mermaid)")
        st.caption(
            "Copie o bloco abaixo para colar diretamente em chamados no Jira, Confluence, GitLab ou GitHub:"
        )
        st.code(call.mermaid_diagram, language="mermaid")

        dl_col1, dl_col2, dl_col3, dl_col4 = st.columns(4)
        base_stem = Path(report.file_name).stem

        call_md = generate_markdown_report(report, call_id_filter=call.call_id)
        call_html = generate_html_report(report, call_id_filter=call.call_id)
        full_md = generate_markdown_report(report, only_errors=False)
        full_html = generate_html_report(report, only_errors=False)

        with dl_col1:
            st.download_button(
                label="⬇️ Baixar esta Chamada (.md)",
                data=call_md.encode("utf-8"),
                file_name=_safe_filename(f"{base_stem}_{call.call_id[:24]}", ".md"),
                mime="text/markdown",
                key=f"dl_call_md_{idx}",
                use_container_width=True,
            )
        with dl_col2:
            st.download_button(
                label="⬇️ Baixar esta Chamada (.html)",
                data=call_html.encode("utf-8"),
                file_name=_safe_filename(f"{base_stem}_{call.call_id[:24]}", ".html"),
                mime="text/html",
                key=f"dl_call_html_{idx}",
                use_container_width=True,
            )
        with dl_col3:
            st.download_button(
                label="📄 Relatório Completo (.md)",
                data=full_md.encode("utf-8"),
                file_name=_safe_filename(f"relatorio_{base_stem}", ".md"),
                mime="text/markdown",
                key=f"dl_full_md_{idx}",
                use_container_width=True,
            )
        with dl_col4:
            st.download_button(
                label="🌐 Relatório Completo (.html)",
                data=full_html.encode("utf-8"),
                file_name=_safe_filename(f"relatorio_{base_stem}", ".html"),
                mime="text/html",
                key=f"dl_full_html_{idx}",
                use_container_width=True,
            )


def render_sidebar() -> str:
    with st.sidebar:
        st.title("📞 VoIP PCAP Auditor")
        st.caption("Diagnóstico automatizado de sinalização SIP, SDP e mídia RTP via tshark.")
        st.divider()

        filter_choice = st.radio(
            "Filtro de Chamadas",
            options=["Todas as chamadas", "Apenas chamadas com problemas"],
            index=0,
        )

        st.divider()
        st.markdown("### Escala MOS (ITU-T G.107)")
        st.markdown(
            "- 🟢 **≥ 4.00**: Excelente\n"
            "- 🟡 **3.50 – 3.99**: Aceitável\n"
            "- 🔴 **< 3.50**: Degradada"
        )

        st.divider()
        st.markdown("### Diagnósticos Automáticos")
        st.markdown(
            "- Falta de `ACK` após `200 OK`\n"
            "- *One-way Audio* / Bloqueio de Mídia\n"
            "- IP Privado RFC1918 no SDP (NAT/ALG)\n"
            "- Erros SIP `4xx` / `5xx` / `6xx`\n"
            "- Degradação RTP (`MOS < 3.5`)"
        )
    return filter_choice


def main() -> None:
    filter_choice = render_sidebar()

    st.title("📞 VoIP PCAP Auditor")
    st.markdown(
        "Faça upload de um arquivo de captura **`.pcap`** ou **`.pcapng`** para auditar "
        "fluxos SIP, correlação SDP ↔ RTP, áudio unilateral e qualidade de voz (MOS)."
    )

    uploaded_file = st.file_uploader(
        "Arraste e solte o arquivo de captura aqui (ou clique para selecionar)",
        type=["pcap", "pcapng"],
        accept_multiple_files=False,
    )

    if uploaded_file is None:
        st.info(
            "Aguardando envio de arquivo `.pcap` ou `.pcapng`. "
            "Os arquivos são processados em diretório temporário e removidos imediatamente após a análise."
        )
        return

    file_bytes = uploaded_file.getvalue()
    if not file_bytes:
        st.error("O arquivo enviado está vazio (0 bytes). Envie uma captura válida.")
        return

    file_hash = hashlib.sha256(file_bytes).hexdigest()
    cache_key = f"{uploaded_file.name}:{file_hash}"

    if st.session_state.get("last_audit_key") != cache_key:
        try:
            with st.spinner("Extraindo pacotes SIP/SDP e estatísticas RTP via tshark..."):
                report = _analyze_uploaded_bytes(file_bytes, uploaded_file.name)
            st.session_state["last_audit_key"] = cache_key
            st.session_state["last_audit_report"] = report
        except TsharkNotFoundError as exc:
            st.error(f"**tshark não encontrado:** {exc}")
            return
        except InvalidPcapError as exc:
            st.error(f"**Arquivo PCAP inválido ou corrompido:** {exc}")
            return
        except VoipAuditorError as exc:
            st.error(f"**Erro durante a auditoria:** {exc}")
            return

    report: AuditReport = st.session_state["last_audit_report"]

    for warn in report.warnings:
        st.warning(warn)

    kpi1, kpi2, kpi3, kpi4 = st.columns(4)
    kpi1.metric(
        label="Total de Chamadas",
        value=report.total_calls,
        help=(
            f"Sinalização de controle ignorada: {report.control_signaling.total_messages} msgs "
            f"(OPTIONS: {report.control_signaling.options_messages}, "
            f"REGISTER: {report.control_signaling.register_messages})"
        ),
    )
    kpi2.metric(
        label="Chamadas com Alerta",
        value=report.calls_with_alerts,
        delta=f"{report.calls_with_alerts} problema(s)" if report.calls_with_alerts else "Sem alertas",
        delta_color="inverse" if report.calls_with_alerts else "normal",
    )
    kpi3.metric(label="Total de Streams RTP", value=report.total_rtp_streams)
    if report.average_mos is not None:
        kpi4.metric(
            label="MOS Médio Geral",
            value=f"{report.average_mos:.2f}",
            delta=classify_mos(report.average_mos),
            delta_color="normal" if report.average_mos >= 3.5 else "inverse",
        )
    else:
        kpi4.metric(label="MOS Médio Geral", value="N/A")

    st.caption(
        f"Sinalização de Controle (mantida separada): **{report.control_signaling.total_messages}** mensagens "
        f"(OPTIONS: {report.control_signaling.options_messages} | REGISTER: {report.control_signaling.register_messages})"
    )

    base_stem = Path(report.file_name).stem
    only_errors_flag = filter_choice == "Apenas chamadas com problemas"
    exp_c1, exp_c2, _ = st.columns([1.4, 1.4, 3.2])
    with exp_c1:
        st.download_button(
            label="📄 Baixar Relatório Completo (.md)",
            data=generate_markdown_report(report, only_errors=only_errors_flag).encode("utf-8"),
            file_name=_safe_filename(f"auditoria_voip_{base_stem}", ".md"),
            mime="text/markdown",
            key="global_dl_md",
            use_container_width=True,
        )
    with exp_c2:
        st.download_button(
            label="🌐 Baixar Relatório Operadora (.html)",
            data=generate_html_report(report, only_errors=only_errors_flag).encode("utf-8"),
            file_name=_safe_filename(f"auditoria_voip_{base_stem}", ".html"),
            mime="text/html",
            key="global_dl_html",
            use_container_width=True,
        )

    st.divider()
    st.subheader("Streams RTP Detectados e Qualidade de Voz (MOS)")
    _render_rtp_dataframe(report.all_rtp_streams)

    st.divider()
    visible_calls = (
        [c for c in report.calls if c.has_errors] if only_errors_flag else report.calls
    )
    st.subheader(f"Análise Detalhada por Chamada ({len(visible_calls)} de {report.total_calls})")

    if not visible_calls:
        if only_errors_flag and report.total_calls > 0:
            st.success("Nenhuma chamada com problemas foi encontrada nesta captura!")
        else:
            st.info("Nenhuma chamada SIP para exibir.")
    else:
        for idx, call in enumerate(visible_calls):
            _render_call_expander(report, call, idx)


if __name__ == "__main__":
    main()

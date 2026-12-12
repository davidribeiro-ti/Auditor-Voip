"""Geradores de relatórios técnicos em Markdown, HTML e JSON."""

from __future__ import annotations

import html
import json
from dataclasses import asdict
from typing import List, Optional, Tuple

from .engine import classify_mos
from .models import AuditReport, CallSummary, RtpStream


def _md_escape(text: str) -> str:
    """Escapa pipes e quebras de linha para células de tabela Markdown."""
    return str(text).replace("|", "\\|").replace("\r", " ").replace("\n", " ").strip()


def _select_scope(
    report: AuditReport,
    only_errors: bool = False,
    call_id_filter: Optional[str] = None,
) -> Tuple[List[CallSummary], List[RtpStream]]:
    """Filtra chamadas e streams RTP conforme o escopo do relatório."""
    calls = report.calls
    if call_id_filter:
        calls = [c for c in calls if c.call_id == call_id_filter]
        streams = [s for s in report.all_rtp_streams if s.call_id == call_id_filter]
        return calls, streams

    if only_errors:
        calls = [c for c in calls if c.has_errors]
        included_ids = {c.call_id for c in calls}
        streams = [
            s
            for s in report.all_rtp_streams
            if s.mos < 3.5 or (s.call_id is not None and s.call_id in included_ids)
        ]
        return calls, streams

    return calls, report.all_rtp_streams


def generate_json_report(
    report: AuditReport,
    only_errors: bool = False,
    call_id_filter: Optional[str] = None,
) -> str:
    """Exporta o diagnóstico completo em JSON estruturado (ideal para scripts e automação)."""
    calls_to_include, rtp_list = _select_scope(report, only_errors, call_id_filter)
    payload = {
        "file_name": report.file_name,
        "file_path": report.file_path,
        "analyzed_at": report.analyzed_at,
        "summary": {
            "total_calls": report.total_calls,
            "calls_with_alerts": report.calls_with_alerts,
            "total_rtp_streams": report.total_rtp_streams,
            "average_mos": report.average_mos,
            "control_signaling": {
                "options_messages": report.control_signaling.options_messages,
                "register_messages": report.control_signaling.register_messages,
                "total_messages": report.control_signaling.total_messages,
            },
        },
        "warnings": report.warnings,
        "rtp_streams": [asdict(s) for s in rtp_list],
        "calls": [asdict(c) for c in calls_to_include],
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)


def generate_markdown_report(
    report: AuditReport,
    only_errors: bool = False,
    call_id_filter: Optional[str] = None,
) -> str:
    """Gera relatório técnico completo em Markdown (incluindo diagramas Mermaid)."""
    calls_to_include, rtp_list = _select_scope(report, only_errors, call_id_filter)

    mos_avg_str = (
        f"{report.average_mos:.2f} ({classify_mos(report.average_mos)})"
        if report.average_mos is not None
        else "N/A"
    )

    lines: List[str] = [
        "# Relatório de Auditoria VoIP (SIP / SDP / RTP)",
        "",
        f"- **Arquivo analisado:** `{report.file_name}`",
        f"- **Data da análise:** {report.analyzed_at}",
        f"- **Total de Chamadas:** {report.total_calls}",
        f"- **Chamadas com Alerta:** {report.calls_with_alerts}",
        f"- **Total de Streams RTP:** {report.total_rtp_streams}",
        f"- **MOS Médio Geral:** {mos_avg_str}",
        (
            f"- **Sinalização de Controle (ignorada da lista):** "
            f"{report.control_signaling.total_messages} mensagens "
            f"(OPTIONS: {report.control_signaling.options_messages}, "
            f"REGISTER: {report.control_signaling.register_messages})"
        ),
        "",
    ]

    if report.warnings:
        lines.append("## Avisos da Captura")
        lines.append("")
        for warn in report.warnings:
            lines.append(f"- ⚠️ {warn}")
        lines.append("")

    lines.append("## Estatísticas de Streams RTP e Qualidade (MOS)")
    lines.append("")
    if rtp_list:
        lines.append(
            "| Origem | Destino | SSRC | Codec / Payload | Pacotes | Perdidos | Perda (%) | Jitter Médio (ms) | Jitter Máx (ms) | MOS | Qualidade | Call-ID |"
        )
        lines.append("| --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |")
        for s in rtp_list:
            lines.append(
                f"| `{s.src_endpoint}` | `{s.dst_endpoint}` | `{s.ssrc}` | {_md_escape(s.payload)} "
                f"| {s.packets} | {s.lost} | {s.loss_pct:.2f}% | {s.mean_jitter_ms:.2f} | {s.max_jitter_ms:.2f} "
                f"| **{s.mos:.2f}** | {s.quality_label} | `{_md_escape(s.call_id or 'Não correlacionado')}` |"
            )
    else:
        lines.append("_Nenhum stream RTP detectado._")
    lines.append("")

    lines.append("## Detalhamento por Chamada (`Call-ID`)")
    lines.append("")
    if not calls_to_include:
        lines.append("_Nenhuma chamada corresponde aos filtros selecionados._")
        return "\n".join(lines)

    for idx, call in enumerate(calls_to_include, start=1):
        lines.append(f"### {idx}. Call-ID: `{call.call_id}`")
        lines.append("")
        lines.append(f"- **Status:** {call.status}")
        lines.append(f"- **Origem (From):** `{_md_escape(call.caller)}`")
        lines.append(f"- **Destino (To):** `{_md_escape(call.callee)}`")
        lines.append(f"- **Duração da Sinalização:** {call.duration_sec:.3f}s")
        if call.user_agents:
            lines.append(f"- **User-Agent(s):** {_md_escape(', '.join(call.user_agents))}")
        if call.min_mos is not None and call.avg_mos is not None:
            lines.append(
                f"- **MOS (Mín / Méd):** {call.min_mos:.2f} / {call.avg_mos:.2f} "
                f"({classify_mos(call.min_mos)})"
            )
        lines.append("")

        lines.append("#### Diagnóstico e Alertas")
        lines.append("")
        if call.alerts:
            for alert in call.alerts:
                icon = "🔴" if alert.severity == "CRÍTICO" else "🟡"
                lines.append(f"- {icon} **[{alert.severity}] {alert.title}:** {alert.description}")
        else:
            lines.append("- ✅ Nenhum alerta crítico ou de mídia detectado para esta chamada.")
        lines.append("")

        lines.append("#### Correlação SDP ↔ RTP")
        lines.append("")
        if call.sdp_endpoints:
            lines.append("| Endpoint SDP | Anunciado por | Mensagem | IP Privado (RFC1918) | RTP Recebido | SSRCs |")
            lines.append("| --- | --- | --- | --- | --- | --- |")
            for ep in call.sdp_endpoints:
                priv_txt = "Sim" if ep.is_private_ip else "Não"
                rtp_txt = "Sim ✅" if ep.rtp_received else "Não ❌"
                ssrcs = ", ".join(ep.matched_stream_ssrcs) if ep.matched_stream_ssrcs else "-"
                lines.append(
                    f"| `{ep.address}` | `{ep.announced_by_ip}` | {_md_escape(ep.source_message)} "
                    f"| {priv_txt} | {rtp_txt} | `{ssrcs}` |"
                )
        else:
            lines.append("_Nenhum atributo SDP de áudio encontrado nesta chamada._")
        lines.append("")

        lines.append("#### Sinalização SIP Cronológica")
        lines.append("")
        lines.append("| Frame | Tempo (s) | Origem | Destino | Mensagem | SDP |")
        lines.append("| ---: | ---: | --- | --- | --- | --- |")
        for pkt in call.packets:
            sdp_txt = (
                ", ".join(f"{ip}:{port}" for ip, port in pkt.sdp_endpoints_raw)
                if pkt.sdp_endpoints_raw
                else "-"
            )
            lines.append(
                f"| {pkt.frame_number} | {pkt.time_relative:.3f} | `{pkt.src_ip}` | `{pkt.dst_ip}` "
                f"| {_md_escape(pkt.summary_label)} | `{sdp_txt}` |"
            )
        lines.append("")

        lines.append("#### Diagrama SIP Ladder (Mermaid)")
        lines.append("")
        lines.append("```mermaid")
        lines.append(call.mermaid_diagram)
        lines.append("```")
        lines.append("")

    return "\n".join(lines)


def generate_html_report(
    report: AuditReport,
    only_errors: bool = False,
    call_id_filter: Optional[str] = None,
) -> str:
    """Gera relatório HTML autossuficiente pronto para envio à operadora."""
    calls_to_include, rtp_list = _select_scope(report, only_errors, call_id_filter)

    def _mos_badge(mos_val: float) -> str:
        label = classify_mos(mos_val)
        cls = "badge-ok" if mos_val >= 4.0 else ("badge-warn" if mos_val >= 3.5 else "badge-err")
        return f'<span class="badge {cls}">{mos_val:.2f} ({label})</span>'

    mos_kpi = (
        f"{report.average_mos:.2f} ({classify_mos(report.average_mos)})"
        if report.average_mos is not None
        else "N/A"
    )

    warnings_html = ""
    if report.warnings:
        items = "".join(f"<li>{html.escape(w)}</li>" for w in report.warnings)
        warnings_html = f'<div class="alert alert-warn"><strong>Avisos da Captura:</strong><ul>{items}</ul></div>'

    rtp_rows = []
    for s in rtp_list:
        loss_cls = "text-err" if s.loss_pct >= 2.0 else ("text-warn" if s.loss_pct > 0 else "")
        rtp_rows.append(
            "<tr>"
            f"<td><code>{html.escape(s.src_endpoint)}</code></td>"
            f"<td><code>{html.escape(s.dst_endpoint)}</code></td>"
            f"<td><code>{html.escape(s.ssrc)}</code></td>"
            f"<td>{html.escape(s.payload)}</td>"
            f"<td class='num'>{s.packets}</td>"
            f"<td class='num {loss_cls}'>{s.lost} ({s.loss_pct:.2f}%)</td>"
            f"<td class='num'>{s.mean_jitter_ms:.2f} ms</td>"
            f"<td class='num'>{s.max_jitter_ms:.2f} ms</td>"
            f"<td>{_mos_badge(s.mos)}</td>"
            f"<td><code>{html.escape(s.call_id or 'Não correlacionado')}</code></td>"
            "</tr>"
        )

    rtp_table_html = (
        """
        <table>
            <thead>
                <tr>
                    <th>Origem</th><th>Destino</th><th>SSRC</th><th>Codec / Payload</th>
                    <th>Pacotes</th><th>Perda</th><th>Jitter Médio</th><th>Jitter Máx</th>
                    <th>MOS</th><th>Call-ID</th>
                </tr>
            </thead>
            <tbody>"""
        + "".join(rtp_rows)
        + "</tbody></table>"
        if rtp_rows
        else "<p class='muted'>Nenhum stream RTP detectado.</p>"
    )

    calls_blocks: List[str] = []
    for idx, call in enumerate(calls_to_include, start=1):
        alerts_html = ""
        if call.alerts:
            for a in call.alerts:
                cls = "alert-err" if a.severity == "CRÍTICO" else "alert-warn"
                alerts_html += (
                    f'<div class="alert {cls}">'
                    f"<strong>[{html.escape(a.severity)}] {html.escape(a.title)}:</strong> "
                    f"{html.escape(a.description)}</div>"
                )
        else:
            alerts_html = '<div class="alert alert-ok">Nenhum alerta crítico ou problema de mídia detectado.</div>'

        sdp_rows = "".join(
            "<tr>"
            f"<td><code>{html.escape(ep.address)}</code></td>"
            f"<td><code>{html.escape(ep.announced_by_ip)}</code></td>"
            f"<td>{html.escape(ep.source_message)}</td>"
            f"<td>{'Sim (RFC1918)' if ep.is_private_ip else 'Não'}</td>"
            f"<td>{'<span class=\"badge badge-ok\">Sim</span>' if ep.rtp_received else '<span class=\"badge badge-err\">Não</span>'}</td>"
            f"<td><code>{html.escape(', '.join(ep.matched_stream_ssrcs) or '-')}</code></td>"
            "</tr>"
            for ep in call.sdp_endpoints
        )
        sdp_section = (
            "<table><thead><tr><th>Endpoint SDP</th><th>Anunciado por</th><th>Mensagem</th>"
            "<th>IP Privado</th><th>RTP Recebido</th><th>SSRCs</th></tr></thead><tbody>"
            + sdp_rows
            + "</tbody></table>"
            if sdp_rows
            else "<p class='muted'>Nenhum endpoint SDP de áudio registrado.</p>"
        )

        sip_rows = "".join(
            "<tr>"
            f"<td class='num'>{p.frame_number}</td>"
            f"<td class='num'>{p.time_relative:.3f}s</td>"
            f"<td><code>{html.escape(p.src_ip)}</code></td>"
            f"<td><code>{html.escape(p.dst_ip)}</code></td>"
            f"<td>{html.escape(p.summary_label)}</td>"
            f"<td><code>{html.escape(', '.join(f'{ip}:{pt}' for ip, pt in p.sdp_endpoints_raw) or '-')}</code></td>"
            "</tr>"
            for p in call.packets
        )

        ua_str = ", ".join(call.user_agents) if call.user_agents else "-"
        call_mos = _mos_badge(call.min_mos) if call.min_mos is not None else "<span class='muted'>N/A</span>"

        calls_blocks.append(
            f"""
            <section class="call-card">
                <h3>{idx}. Call-ID: <code>{html.escape(call.call_id)}</code></h3>
                <div class="meta-grid">
                    <div><strong>Status:</strong> {html.escape(call.status)}</div>
                    <div><strong>Duração:</strong> {call.duration_sec:.3f}s</div>
                    <div><strong>From:</strong> <code>{html.escape(call.caller)}</code></div>
                    <div><strong>To:</strong> <code>{html.escape(call.callee)}</code></div>
                    <div><strong>User-Agent:</strong> {html.escape(ua_str)}</div>
                    <div><strong>MOS Mínimo:</strong> {call_mos}</div>
                </div>
                {alerts_html}
                <h4>Correlação SDP ↔ RTP</h4>
                {sdp_section}
                <h4>Sinalização SIP Cronológica</h4>
                <table>
                    <thead>
                        <tr><th>Frame</th><th>Tempo</th><th>Origem</th><th>Destino</th><th>Mensagem</th><th>SDP</th></tr>
                    </thead>
                    <tbody>{sip_rows}</tbody>
                </table>
                <h4>Diagrama SIP Ladder (Mermaid)</h4>
                <pre class="mermaid">{html.escape(call.mermaid_diagram)}</pre>
                <details>
                    <summary>Código-fonte Mermaid (copiável)</summary>
                    <pre class="code-block">{html.escape(call.mermaid_diagram)}</pre>
                </details>
            </section>
            """
        )

    calls_html = "".join(calls_blocks) if calls_blocks else "<p class='muted'>Nenhuma chamada encontrada.</p>"

    return f"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>VoIP PCAP Auditor - {html.escape(report.file_name)}</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #1f2937; background: #f8fafc; margin: 0; padding: 24px; line-height: 1.5; }}
        .container {{ max-width: 1200px; margin: 0 auto; }}
        header {{ background: #0f172a; color: #f8fafc; padding: 20px 24px; border-radius: 10px; margin-bottom: 20px; }}
        header h1 {{ margin: 0 0 6px 0; font-size: 1.6rem; }}
        header p {{ margin: 0; color: #cbd5e1; font-size: 0.92rem; }}
        .kpi-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 14px; margin-bottom: 20px; }}
        .kpi {{ background: #ffffff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 14px 16px; }}
        .kpi .label {{ font-size: 0.8rem; text-transform: uppercase; color: #64748b; letter-spacing: 0.04em; }}
        .kpi .value {{ font-size: 1.5rem; font-weight: 700; color: #0f172a; margin-top: 4px; }}
        .card, .call-card {{ background: #ffffff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 18px 20px; margin-bottom: 20px; }}
        h2 {{ font-size: 1.25rem; color: #0f172a; margin-top: 0; }}
        h3 {{ font-size: 1.1rem; color: #0f172a; margin-top: 0; word-break: break-all; }}
        h4 {{ font-size: 0.96rem; color: #334155; margin: 16px 0 8px 0; }}
        .meta-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 8px 16px; margin-bottom: 14px; font-size: 0.9rem; }}
        table {{ width: 100%; border-collapse: collapse; font-size: 0.86rem; margin-bottom: 12px; }}
        th, td {{ border: 1px solid #e2e8f0; padding: 7px 10px; text-align: left; vertical-align: top; }}
        th {{ background: #f1f5f9; font-weight: 600; color: #334155; }}
        td.num {{ text-align: right; font-variant-numeric: tabular-nums; }}
        code {{ background: #f1f5f9; padding: 1px 5px; border-radius: 4px; font-size: 0.85em; }}
        .badge {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.8rem; font-weight: 600; }}
        .badge-ok {{ background: #dcfce7; color: #166534; }}
        .badge-warn {{ background: #fef9c3; color: #854d0e; }}
        .badge-err {{ background: #fee2e2; color: #991b1b; }}
        .text-err {{ color: #b91c1c; font-weight: 600; }}
        .text-warn {{ color: #a16207; font-weight: 600; }}
        .alert {{ padding: 10px 14px; border-radius: 6px; margin-bottom: 10px; font-size: 0.9rem; }}
        .alert-err {{ background: #fef2f2; border-left: 4px solid #dc2626; color: #7f1d1d; }}
        .alert-warn {{ background: #fffbeb; border-left: 4px solid #d97706; color: #78350f; }}
        .alert-ok {{ background: #f0fdf4; border-left: 4px solid #16a34a; color: #14532d; }}
        .code-block {{ background: #0f172a; color: #e2e8f0; padding: 12px; border-radius: 6px; overflow-x: auto; font-size: 0.82rem; }}
        .muted {{ color: #64748b; font-style: italic; }}
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>VoIP PCAP Auditor — Relatório Técnico</h1>
            <p>Arquivo: <strong>{html.escape(report.file_name)}</strong> | Gerado em: {html.escape(report.analyzed_at)} | Sinalização de Controle ignorada: {report.control_signaling.total_messages} msgs (OPTIONS: {report.control_signaling.options_messages}, REGISTER: {report.control_signaling.register_messages})</p>
        </header>

        {warnings_html}

        <div class="kpi-grid">
            <div class="kpi"><div class="label">Total de Chamadas</div><div class="value">{report.total_calls}</div></div>
            <div class="kpi"><div class="label">Chamadas com Alerta</div><div class="value">{report.calls_with_alerts}</div></div>
            <div class="kpi"><div class="label">Streams RTP</div><div class="value">{report.total_rtp_streams}</div></div>
            <div class="kpi"><div class="label">MOS Médio Geral</div><div class="value">{html.escape(mos_kpi)}</div></div>
        </div>

        <div class="card">
            <h2>Streams RTP e Qualidade de Voz (MOS)</h2>
            {rtp_table_html}
        </div>

        <h2>Detalhamento por Chamada (Call-ID)</h2>
        {calls_html}
    </div>
    <script type="module">
        import mermaid from 'https://cdn.jsdelivr.net/npm/mermaid@11/dist/mermaid.esm.min.mjs';
        mermaid.initialize({{ startOnLoad: true, theme: 'default' }});
    </script>
</body>
</html>
"""

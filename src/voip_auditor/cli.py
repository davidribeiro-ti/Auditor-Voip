#!/usr/bin/env python3
"""
VoIP PCAP Auditor — Interface de Linha de Comando (CLI) ergonômica.

Comandos disponíveis:
  voip-audit [arquivo_ou_pasta] [opções]   Analisa um PCAP (ou seleciona interativamente)
  voip-audit web [--port 8501]             Inicia o painel web Streamlit
  voip-audit doctor                        Verifica dependências (Python, tshark, libs)
"""

from __future__ import annotations

import argparse
import importlib.util
import re
import subprocess
import sys
from pathlib import Path
from typing import List, Optional

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Prompt
from rich.table import Table
from rich.text import Text

from .engine import analyze_pcap, classify_mos, find_tshark, get_tshark_version
from .models import (
    AuditReport,
    CallSummary,
    InvalidPcapError,
    RtpStream,
    TsharkNotFoundError,
    VoipAuditorError,
)
from .reports import generate_html_report, generate_json_report, generate_markdown_report

_AUTO_PATH = "__AUTO__"
_PCAP_EXTENSIONS = {".pcap", ".pcapng"}


# =============================================================================
# Estilos e Formatação Rich
# =============================================================================


def _mos_style(mos: Optional[float]) -> str:
    if mos is None:
        return "dim"
    if mos >= 4.0:
        return "bold green"
    if mos >= 3.5:
        return "bold yellow"
    return "bold red"


def _loss_style(loss_pct: float) -> str:
    if loss_pct >= 2.0:
        return "bold red"
    if loss_pct > 0.0:
        return "yellow"
    return "green"


def _format_size(num_bytes: int) -> str:
    size = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024.0 or unit == "GB":
            return f"{size:.1f} {unit}" if unit != "B" else f"{int(size)} B"
        size /= 1024.0
    return f"{num_bytes} B"


def _safe_stem(name: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._-]+", "_", Path(name).stem).strip("_") or "relatorio_voip"


def _resolve_export_path(
    raw_value: str,
    pcap_name: str,
    extension: str,
    suffix_tag: str = "",
) -> Path:
    """Resolve caminho automático em `relatorios/<nome>.<ext>` quando omitido."""
    if raw_value != _AUTO_PATH:
        return Path(raw_value)
    stem = _safe_stem(pcap_name)
    tag = f"_{suffix_tag}" if suffix_tag else ""
    return Path("relatorios") / f"{stem}{tag}{extension}"


# =============================================================================
# Descoberta e Seleção de PCAP no Terminal
# =============================================================================


def discover_pcap_files(search_dir: Optional[Path] = None) -> List[Path]:
    """Localiza arquivos .pcap e .pcapng em uma pasta ou no diretório atual + ./pcaps."""
    candidates: List[Path] = []
    seen: set[Path] = set()

    dirs_to_scan: List[Path] = []
    if search_dir is not None:
        dirs_to_scan.append(search_dir)
    else:
        cwd = Path.cwd()
        dirs_to_scan.append(cwd)
        pcaps_sub = cwd / "pcaps"
        if pcaps_sub.is_dir():
            dirs_to_scan.append(pcaps_sub)

    for folder in dirs_to_scan:
        if not folder.is_dir():
            continue
        for entry in sorted(folder.iterdir(), key=lambda p: p.name.lower()):
            if entry.is_file() and entry.suffix.lower() in _PCAP_EXTENSIONS:
                resolved = entry.resolve()
                if resolved not in seen:
                    seen.add(resolved)
                    candidates.append(entry)

    return candidates


def _select_pcap_interactively(console: Console, search_dir: Optional[Path] = None) -> Optional[Path]:
    """Exibe lista numerada de arquivos PCAP encontrados para escolha rápida no terminal."""
    files = discover_pcap_files(search_dir)
    if not files:
        target_desc = f"em '{search_dir}'" if search_dir else "no diretório atual ou em './pcaps/'"
        console.print(
            Panel(
                f"[yellow]Nenhum arquivo .pcap ou .pcapng encontrado {target_desc}.[/]\n\n"
                "[bold]Como usar:[/]\n"
                "  • [cyan]voip-audit caminho/captura.pcap[/]        Análise completa\n"
                "  • [cyan]voip-audit captura.pcap -e -m[/]          Só erros + exporta Markdown\n"
                "  • [cyan]voip-audit captura.pcap -i[/]             Modo explorador interativo\n"
                "  • [cyan]voip-audit web[/]                         Abre o painel visual no navegador\n"
                "  • [cyan]voip-audit doctor[/]                      Verifica tshark e dependências\n\n"
                "[dim]Dica: coloque seus arquivos na pasta './pcaps/' e rode apenas 'voip-audit'.[/]",
                title="[bold cyan]VoIP PCAP Auditor[/]",
                border_style="cyan",
                padding=(1, 2),
            )
        )
        return None

    if len(files) == 1:
        console.print(f"[cyan]Arquivo detectado automaticamente:[/] [bold]{files[0]}[/]")
        return files[0]

    table = Table(
        title="Arquivos PCAP Disponíveis",
        box=box.ROUNDED,
        header_style="bold cyan",
    )
    table.add_column("#", justify="right", style="bold cyan", width=4)
    table.add_column("Arquivo", style="bold white")
    table.add_column("Tamanho", justify="right")
    table.add_column("Localização", style="dim")

    for idx, fpath in enumerate(files, start=1):
        try:
            fsize = _format_size(fpath.stat().st_size)
        except OSError:
            fsize = "-"
        table.add_row(str(idx), fpath.name, fsize, str(fpath.parent))

    console.print(table)
    choices = [str(i) for i in range(1, len(files) + 1)] + ["q"]
    picked = Prompt.ask(
        "Escolha o número do arquivo para auditar (ou 'q' para sair)",
        choices=choices,
        default="1",
    )
    if picked.lower() == "q":
        return None
    return files[int(picked) - 1]


# =============================================================================
# Renderização de Tabelas e Detalhes (Otimizada para Terminal)
# =============================================================================


def _render_header_summary(
    console: Console,
    report: AuditReport,
    only_errors: bool,
    call_filter: Optional[str] = None,
) -> None:
    mos_text = (
        f"[{_mos_style(report.average_mos)}]{report.average_mos:.2f} "
        f"({classify_mos(report.average_mos)})[/]"
        if report.average_mos is not None
        else "[dim]N/A[/]"
    )
    alerts_style = "bold red" if report.calls_with_alerts > 0 else "bold green"

    badges: List[str] = []
    if only_errors:
        badges.append("[bold magenta]Filtro: --only-errors[/]")
    if call_filter:
        badges.append(f"[bold magenta]Busca: '{call_filter}'[/]")
    badge_line = f"  ({' | '.join(badges)})" if badges else ""

    summary_lines = [
        f"[bold cyan]Arquivo:[/] {report.file_name}{badge_line}",
        f"[bold cyan]Data:[/] {report.analyzed_at}",
        "",
        (
            f"[bold]Chamadas:[/] {report.total_calls}   |   "
            f"[bold]Com Alerta:[/] [{alerts_style}]{report.calls_with_alerts}[/]   |   "
            f"[bold]Streams RTP:[/] {report.total_rtp_streams}   |   "
            f"[bold]MOS Médio:[/] {mos_text}"
        ),
        (
            f"[dim]Controle ignorado: {report.control_signaling.total_messages} msgs "
            f"(OPTIONS: {report.control_signaling.options_messages}, "
            f"REGISTER: {report.control_signaling.register_messages})[/]"
        ),
    ]

    console.print(
        Panel(
            "\n".join(summary_lines),
            title="[bold white]VoIP PCAP Auditor — Diagnóstico SIP / SDP / RTP[/]",
            border_style="cyan",
            padding=(0, 2),
        )
    )

    for warn in report.warnings:
        console.print(
            Panel(f"[yellow]{warn}[/]", title="[bold yellow]Aviso da Captura[/]", border_style="yellow")
        )


def _render_calls_table(console: Console, calls: List[CallSummary]) -> None:
    table = Table(
        title="Resumo de Chamadas SIP (por Call-ID)",
        box=box.ROUNDED,
        header_style="bold cyan",
        show_lines=True,
    )
    table.add_column("#", justify="right", style="bold cyan", width=3)
    table.add_column("Call-ID", style="white", overflow="fold", max_width=28)
    table.add_column("Origem → Destino", overflow="fold", max_width=32)
    table.add_column("Status", overflow="fold")
    table.add_column("Dur. / RTP", justify="right", no_wrap=True)
    table.add_column("MOS Mín.", justify="right", no_wrap=True)
    table.add_column("Alertas", justify="center", no_wrap=True)

    if not calls:
        console.print("[dim]Nenhuma chamada corresponde aos filtros atuais.[/]\n")
        return

    for idx, call in enumerate(calls, start=1):
        mos_cell = (
            Text(f"{call.min_mos:.2f}", style=_mos_style(call.min_mos))
            if call.min_mos is not None
            else Text("N/A", style="dim")
        )
        crit_count = sum(1 for a in call.alerts if a.severity == "CRÍTICO")
        warn_count = sum(1 for a in call.alerts if a.severity == "AVISO")
        if crit_count > 0:
            lbl = f"{crit_count} CRÍT" + (f" / {warn_count} AV" if warn_count else "")
            alert_cell = Text(lbl, style="bold red")
        elif warn_count > 0:
            alert_cell = Text(f"{warn_count} AVISO", style="bold yellow")
        else:
            alert_cell = Text("OK", style="bold green")

        status_style = (
            "red"
            if call.sip_failures
            else ("green" if "Estabelecida" in call.status else "yellow")
        )

        table.add_row(
            str(idx),
            call.call_id,
            f"{call.caller}\n[dim]→[/] {call.callee}",
            Text(call.status, style=status_style),
            f"{call.duration_sec:.1f}s\n[dim]{len(call.rtp_streams)} RTP[/]",
            mos_cell,
            alert_cell,
        )

    console.print(table)
    console.print()


def _render_alerts_detail(console: Console, calls: List[CallSummary]) -> None:
    calls_with_issues = [c for c in calls if c.alerts]
    if not calls_with_issues:
        console.print(
            Panel(
                "[bold green]Nenhum alerta de sinalização SIP, NAT/SDP, ACK ou degradação de mídia detectado.[/]",
                title="[bold green]Diagnóstico de Alertas[/]",
                border_style="green",
            )
        )
        console.print()
        return

    console.rule("[bold red]Alertas Diagnósticos[/]", style="red")
    for call in calls_with_issues:
        body_lines: List[str] = [
            f"[bold]From:[/] {call.caller}   [bold]To:[/] {call.callee}",
            f"[bold]Status:[/] {call.status}   [bold]User-Agent:[/] {', '.join(call.user_agents) or '-'}",
            "",
        ]
        for alert in call.alerts:
            if alert.severity == "CRÍTICO":
                body_lines.append(f"[bold red]✖ [{alert.severity}] {alert.title}[/]")
            else:
                body_lines.append(f"[bold yellow]▲ [{alert.severity}] {alert.title}[/]")
            body_lines.append(f"  {alert.description}")

        if call.sdp_endpoints:
            body_lines.append("")
            body_lines.append("[bold cyan]Correlação SDP ↔ RTP:[/]")
            for ep in call.sdp_endpoints:
                rtp_flag = "[green]RTP OK[/]" if ep.rtp_received else "[bold red]SEM RTP[/]"
                priv_flag = " [yellow](RFC1918)[/]" if ep.is_private_ip else ""
                body_lines.append(
                    f"  • {ep.address}{priv_flag} em {ep.source_message} "
                    f"(por {ep.announced_by_ip}) → {rtp_flag}"
                )

        border = "red" if any(a.severity == "CRÍTICO" for a in call.alerts) else "yellow"
        console.print(
            Panel(
                "\n".join(body_lines),
                title=f"[bold]Call-ID: {call.call_id}[/]",
                border_style=border,
                padding=(0, 2),
            )
        )
    console.print()


def _render_rtp_table(console: Console, streams: List[RtpStream]) -> None:
    """Tabela enxuta de 7 colunas projetada para leitura limpa mesmo em terminais estreitos."""
    table = Table(
        title="Streams RTP e Qualidade de Voz (MOS — ITU-T G.107)",
        box=box.ROUNDED,
        header_style="bold cyan",
        show_lines=True,
    )
    table.add_column("Fluxo (Origem → Destino)", style="white", overflow="fold")
    table.add_column("Codec / SSRC", overflow="fold")
    table.add_column("Pkts", justify="right", no_wrap=True)
    table.add_column("Perda", justify="right", no_wrap=True)
    table.add_column("Jitter (Méd/Máx)", justify="right", no_wrap=True)
    table.add_column("MOS", justify="center", no_wrap=True)
    table.add_column("Call-ID", overflow="fold", max_width=22)

    if not streams:
        console.print("[dim]Nenhum stream RTP detectado para exibição.[/]\n")
        return

    for s in streams:
        mos_st = _mos_style(s.mos)
        loss_st = _loss_style(s.loss_pct)
        jitter_st = (
            "bold red"
            if s.mean_jitter_ms >= 30.0
            else ("yellow" if s.mean_jitter_ms >= 15.0 else "green")
        )

        table.add_row(
            f"{s.src_endpoint}\n[dim]→[/] {s.dst_endpoint}",
            f"{s.payload}\n[dim]{s.ssrc}[/]",
            str(s.packets),
            Text(f"{s.lost}\n({s.loss_pct:.1f}%)", style=loss_st),
            Text(f"{s.mean_jitter_ms:.1f}ms\n/ {s.max_jitter_ms:.1f}ms", style=jitter_st),
            Text(f"{s.mos:.2f}\n{s.quality_label}", style=mos_st),
            s.call_id or "[dim]Sem Call-ID[/]",
        )

    console.print(table)
    console.print()


def _render_call_deep_dive(console: Console, call: CallSummary, show_mermaid: bool = True) -> None:
    """Exibe inspeção completa de uma chamada: metadados, alertas, SDP↔RTP, SIP cronológico e Mermaid."""
    console.rule(f"[bold cyan]Detalhes da Chamada: {call.call_id}[/]", style="cyan")

    meta_lines = [
        f"[bold]Status:[/] {call.status}   |   [bold]Duração:[/] {call.duration_sec:.3f}s",
        f"[bold]From:[/] {call.caller}",
        f"[bold]To:[/]   {call.callee}",
        f"[bold]User-Agent(s):[/] {', '.join(call.user_agents) or '-'}",
    ]
    if call.min_mos is not None and call.avg_mos is not None:
        meta_lines.append(
            f"[bold]MOS (Mín / Méd):[/] [{_mos_style(call.min_mos)}]{call.min_mos:.2f}[/] / "
            f"{call.avg_mos:.2f} ({classify_mos(call.min_mos)})"
        )
    console.print(Panel("\n".join(meta_lines), border_style="cyan", padding=(0, 2)))

    if call.alerts:
        for alert in call.alerts:
            st = "red" if alert.severity == "CRÍTICO" else "yellow"
            console.print(f"[bold {st}]• [{alert.severity}] {alert.title}:[/] {alert.description}")
        console.print()
    else:
        console.print("[bold green]✔ Nenhum alerta detectado nesta chamada.[/]\n")

    if call.sdp_endpoints:
        sdp_table = Table(title="Endpoints SDP Negociados vs. RTP", box=box.SIMPLE_HEAD, header_style="bold cyan")
        sdp_table.add_column("Endpoint SDP")
        sdp_table.add_column("Anunciado por")
        sdp_table.add_column("Mensagem")
        sdp_table.add_column("RFC1918", justify="center")
        sdp_table.add_column("RTP Recebido", justify="center")
        for ep in call.sdp_endpoints:
            sdp_table.add_row(
                ep.address,
                ep.announced_by_ip,
                ep.source_message,
                "[yellow]Sim[/]" if ep.is_private_ip else "Não",
                "[bold green]Sim[/]" if ep.rtp_received else "[bold red]Não[/]",
            )
        console.print(sdp_table)
        console.print()

    sip_table = Table(title="Sinalização SIP Cronológica", box=box.ROUNDED, header_style="bold cyan")
    sip_table.add_column("Frame", justify="right", style="dim")
    sip_table.add_column("Tempo", justify="right")
    sip_table.add_column("Origem → Destino")
    sip_table.add_column("Mensagem SIP")
    sip_table.add_column("SDP")

    t0 = call.packets[0].time_relative if call.packets else 0.0
    for pkt in call.packets:
        rel = max(0.0, pkt.time_relative - t0)
        msg_style = "white"
        if pkt.status_code is not None and pkt.status_code >= 400:
            msg_style = "bold red"
        elif pkt.status_code == 200:
            msg_style = "bold green"
        elif pkt.method == "INVITE":
            msg_style = "bold cyan"

        sdp_str = ", ".join(f"{ip}:{pt}" for ip, pt in pkt.sdp_endpoints_raw) if pkt.sdp_endpoints_raw else "-"
        sip_table.add_row(
            str(pkt.frame_number),
            f"+{rel:.3f}s",
            f"{pkt.src_ip} → {pkt.dst_ip}",
            Text(pkt.summary_label, style=msg_style),
            sdp_str,
        )
    console.print(sip_table)
    console.print()

    if show_mermaid:
        console.print(
            Panel(
                call.mermaid_diagram,
                title="[bold magenta]Diagrama SIP Ladder (Mermaid — copie e cole no Jira/GitLab)[/]",
                border_style="magenta",
                padding=(1, 2),
            )
        )
        console.print()


# =============================================================================
# Modo Explorador Interativo (-i)
# =============================================================================


def _interactive_explorer(console: Console, report: AuditReport, only_errors: bool) -> None:
    """Menu interativo leve no terminal para navegar por chamadas e exportar relatórios."""
    show_only_errors = only_errors

    while True:
        visible = [c for c in report.calls if c.has_errors] if show_only_errors else report.calls
        console.print(
            "[bold cyan]Ações:[/] "
            f"[bold]1-{len(visible)}[/] inspecionar chamada  |  "
            f"[bold]e[/] alternar erros ({'ON' if show_only_errors else 'OFF'})  |  "
            "[bold]m[/] exportar .md  |  "
            "[bold]h[/] exportar .html  |  "
            "[bold]q[/] sair"
        )
        try:
            action = Prompt.ask("Comando", default="q").strip().lower()
        except (EOFError, KeyboardInterrupt):
            console.print()
            break

        if action in ("q", "sair", "exit"):
            break

        if action == "e":
            show_only_errors = not show_only_errors
            visible = [c for c in report.calls if c.has_errors] if show_only_errors else report.calls
            _render_calls_table(console, visible)
            continue

        if action == "m":
            out = _resolve_export_path(_AUTO_PATH, report.file_name, ".md")
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(
                generate_markdown_report(report, only_errors=show_only_errors),
                encoding="utf-8",
            )
            console.print(f"[bold green]✔ Markdown salvo em:[/] {out.resolve()}\n")
            continue

        if action == "h":
            out = _resolve_export_path(_AUTO_PATH, report.file_name, ".html")
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(
                generate_html_report(report, only_errors=show_only_errors),
                encoding="utf-8",
            )
            console.print(f"[bold green]✔ HTML salvo em:[/] {out.resolve()}\n")
            continue

        if action.isdigit():
            idx = int(action)
            if 1 <= idx <= len(visible):
                selected = visible[idx - 1]
                _render_call_deep_dive(console, selected, show_mermaid=True)
            else:
                console.print(f"[yellow]Número inválido. Escolha entre 1 e {len(visible)}.[/]\n")
            continue

        console.print("[yellow]Comando não reconhecido. Use o número da chamada, e, m, h ou q.[/]\n")


# =============================================================================
# Subcomandos Utilitários (`doctor` e `web`)
# =============================================================================


def _cmd_doctor(console: Console, argv: List[str]) -> int:
    """Verifica prontidão do ambiente (Python, tshark e dependências Python)."""
    parser = argparse.ArgumentParser(
        prog="voip-audit doctor",
        description="Verifica se Python, tshark e bibliotecas necessárias estão instaladas.",
    )
    parser.add_argument("--tshark-path", default=None, help="Caminho customizado do tshark.")
    args = parser.parse_args(argv)

    table = Table(
        title="VoIP PCAP Auditor — Verificação de Ambiente (doctor)",
        box=box.ROUNDED,
        header_style="bold cyan",
    )
    table.add_column("Componente", style="bold white")
    table.add_column("Status", justify="center")
    table.add_column("Detalhes")

    all_ok = True

    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    py_ok = sys.version_info >= (3, 10)
    if not py_ok:
        all_ok = False
    table.add_row(
        "Python (>= 3.10)",
        "[bold green]OK[/]" if py_ok else "[bold red]ATUALIZAR[/]",
        f"{py_ver} ({sys.executable})",
    )

    try:
        tshark_bin = find_tshark(args.tshark_path)
        tshark_ver = get_tshark_version(tshark_bin)
        table.add_row("tshark (Wireshark CLI)", "[bold green]OK[/]", f"{tshark_ver}\n[dim]{tshark_bin}[/]")
    except TsharkNotFoundError as exc:
        all_ok = False
        table.add_row("tshark (Wireshark CLI)", "[bold red]AUSENTE[/]", str(exc))

    for pkg, role in (
        ("rich", "Interface de terminal colorida (CLI)"),
        ("pandas", "Tabelas interativas no painel web"),
        ("streamlit", "Painel web interativo (`voip-audit web`)"),
    ):
        installed = importlib.util.find_spec(pkg) is not None
        if not installed:
            all_ok = False
        table.add_row(
            f"Pacote '{pkg}'",
            "[bold green]OK[/]" if installed else "[bold yellow]FALTANDO[/]",
            role if installed else f"Instale com: pip install {pkg}",
        )

    console.print(table)
    if all_ok:
        console.print("\n[bold green]✔ Ambiente pronto para uso via CLI e Painel Web.[/]")
        return 0

    console.print(
        "\n[bold yellow]⚠ Existem dependências pendentes.[/] "
        "Execute [cyan]pip install -r requirements.txt[/] e instale o [cyan]tshark[/] se necessário."
    )
    return 1


def _cmd_web(console: Console, argv: List[str]) -> int:
    """Inicia o painel web Streamlit diretamente via `voip-audit web`."""
    parser = argparse.ArgumentParser(
        prog="voip-audit web",
        description="Inicia o painel visual interativo em Streamlit.",
    )
    parser.add_argument("-p", "--port", type=int, default=8501, help="Porta HTTP (padrão: 8501).")
    parser.add_argument("--host", default="0.0.0.0", help="Endereço de bind (padrão: 0.0.0.0).")
    args = parser.parse_args(argv)

    if importlib.util.find_spec("streamlit") is None:
        console.print(
            Panel(
                "[bold red]O pacote 'streamlit' não está instalado neste ambiente Python.[/]\n"
                "Instale com: [cyan]pip install -r requirements.txt[/]",
                title="[bold red]Dependência Ausente[/]",
                border_style="red",
            )
        )
        return 1

    web_script = Path(__file__).resolve().parent / "web.py"
    cmd = [
        sys.executable,
        "-m",
        "streamlit",
        "run",
        str(web_script),
        f"--server.port={args.port}",
        f"--server.address={args.host}",
    ]
    console.print(
        f"[bold cyan]Iniciando VoIP PCAP Auditor Web em[/] [bold]http://localhost:{args.port}[/] "
        "[dim](Ctrl+C para encerrar)[/]"
    )
    try:
        return subprocess.call(cmd)
    except KeyboardInterrupt:
        console.print("\n[yellow]Servidor web encerrado.[/]")
        return 0


# =============================================================================
# Parser Principal de Auditoria
# =============================================================================


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="voip-audit",
        formatter_class=argparse.RawTextHelpFormatter,
        description=(
            "VoIP PCAP Auditor — Diagnóstico rápido de sinalização SIP, SDP/RTP e MOS.\n\n"
            "Subcomandos úteis:\n"
            "  voip-audit web         Inicia o painel visual Streamlit no navegador\n"
            "  voip-audit doctor      Verifica instalação do tshark e pacotes Python"
        ),
        epilog=(
            "Exemplos rápidos:\n"
            "  voip-audit                              Lista e seleciona PCAPs locais/./pcaps\n"
            "  voip-audit captura.pcap                 Análise completa no terminal\n"
            "  voip-audit captura.pcap -e              Exibe apenas chamadas com problemas\n"
            "  voip-audit captura.pcap -i              Abre modo explorador interativo\n"
            "  voip-audit captura.pcap -c abc123       Detalha Call-ID específico + Mermaid\n"
            "  voip-audit captura.pcap -m              Salva Markdown automático em relatorios/\n"
            "  voip-audit captura.pcap -m saida.md -H  Salva Markdown customizado e HTML"
        ),
    )
    parser.add_argument(
        "target",
        nargs="?",
        default=None,
        help="Arquivo .pcap/.pcapng ou pasta com capturas (omitir abre seletor automático).",
    )
    parser.add_argument(
        "-e",
        "--only-errors",
        action="store_true",
        help="Exibe apenas chamadas com falhas SIP, alertas de áudio/NAT/ACK ou MOS < 3.5.",
    )
    parser.add_argument(
        "-c",
        "--call",
        metavar="FILTRO",
        default=None,
        help="Filtra e detalha chamadas cujo Call-ID, From ou To contenha este texto.",
    )
    parser.add_argument(
        "-i",
        "--interactive",
        action="store_true",
        help="Abre menu interativo após o resumo para inspecionar chamadas e exportar relatórios.",
    )
    parser.add_argument(
        "-m",
        "--export-md",
        nargs="?",
        const=_AUTO_PATH,
        default=None,
        metavar="ARQUIVO.md",
        help="Exporta relatório Markdown (omitir caminho salva em relatorios/<pcap>.md).",
    )
    parser.add_argument(
        "-H",
        "--export-html",
        nargs="?",
        const=_AUTO_PATH,
        default=None,
        metavar="ARQUIVO.html",
        help="Exporta relatório HTML para operadora (omitir caminho salva em relatorios/<pcap>.html).",
    )
    parser.add_argument(
        "--mermaid",
        action="store_true",
        help="Imprime os diagramas SIP Ladder (Mermaid) diretamente no terminal.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="output_json",
        help="Imprime o resultado estruturado em JSON (ideal para scripts e automação).",
    )
    parser.add_argument(
        "--tshark-path",
        metavar="CAMINHO",
        default=None,
        help="Caminho customizado para o executável tshark (opcional).",
    )
    return parser


def _fix_optional_export_collision(args: argparse.Namespace) -> None:
    """
    Evita a armadilha clássica de `voip-audit -m captura.pcap` onde o argparse
    consumiria `captura.pcap` como argumento opcional de `-m` ou `-H`.
    """
    if args.target is not None:
        return
    for attr in ("export_md", "export_html"):
        val = getattr(args, attr)
        if val and val != _AUTO_PATH and Path(val).suffix.lower() in _PCAP_EXTENSIONS:
            args.target = val
            setattr(args, attr, _AUTO_PATH)
            return


def _filter_calls(
    report: AuditReport,
    only_errors: bool,
    call_filter: Optional[str],
) -> List[CallSummary]:
    calls = [c for c in report.calls if c.has_errors] if only_errors else list(report.calls)
    if call_filter:
        needle = call_filter.lower()
        calls = [
            c
            for c in calls
            if needle in c.call_id.lower()
            or needle in c.caller.lower()
            or needle in c.callee.lower()
        ]
    return calls


def main(argv: Optional[List[str]] = None) -> int:
    """Ponto de entrada unificado da CLI."""
    raw_args = list(sys.argv[1:] if argv is None else argv)
    console = Console()

    # Despacho direto para subcomandos utilitários
    if raw_args and raw_args[0] == "doctor":
        return _cmd_doctor(console, raw_args[1:])
    if raw_args and raw_args[0] == "web":
        return _cmd_web(console, raw_args[1:])

    parser = build_arg_parser()
    args = parser.parse_args(raw_args)
    _fix_optional_export_collision(args)

    # Resolução do arquivo alvo (direto, diretório ou seletor automático)
    pcap_path: Optional[Path]
    if args.target is None:
        pcap_path = _select_pcap_interactively(console)
        if pcap_path is None:
            return 0
    else:
        candidate = Path(args.target)
        if candidate.is_dir():
            pcap_path = _select_pcap_interactively(console, search_dir=candidate)
            if pcap_path is None:
                return 0
        else:
            pcap_path = candidate

    try:
        if args.output_json:
            report = analyze_pcap(str(pcap_path), tshark_path=args.tshark_path)
        else:
            with console.status(f"[bold cyan]Analisando '{pcap_path.name}' via tshark...[/]"):
                report = analyze_pcap(str(pcap_path), tshark_path=args.tshark_path)
    except TsharkNotFoundError as exc:
        console.print(
            Panel(
                f"[bold red]{exc}[/]\n\n[dim]Execute 'voip-audit doctor' para verificar o ambiente.[/]",
                title="[bold red]Dependência Ausente (tshark)[/]",
                border_style="red",
            )
        )
        return 1
    except InvalidPcapError as exc:
        console.print(
            Panel(f"[bold red]{exc}[/]", title="[bold red]Erro no Arquivo PCAP[/]", border_style="red")
        )
        return 1
    except VoipAuditorError as exc:
        console.print(
            Panel(f"[bold red]{exc}[/]", title="[bold red]Erro de Auditoria[/]", border_style="red")
        )
        return 1
    except KeyboardInterrupt:
        console.print("\n[yellow]Execução interrompida pelo usuário.[/]")
        return 130

    filtered_calls = _filter_calls(report, args.only_errors, args.call)

    # Modo JSON puro para scripts/automação
    if args.output_json:
        exact_id = filtered_calls[0].call_id if (args.call and len(filtered_calls) == 1) else None
        print(generate_json_report(report, only_errors=args.only_errors, call_id_filter=exact_id))
        return 0

    if args.only_errors or args.call:
        filtered_ids = {c.call_id for c in filtered_calls}
        filtered_rtp = [
            s
            for s in report.all_rtp_streams
            if (not args.call and s.mos < 3.5) or (s.call_id is not None and s.call_id in filtered_ids)
        ]
    else:
        filtered_rtp = report.all_rtp_streams

    _render_header_summary(console, report, only_errors=args.only_errors, call_filter=args.call)
    _render_calls_table(console, filtered_calls)

    # Se o usuário filtrou por chamada específica (--call), exibe o deep-dive completo
    if args.call:
        for call in filtered_calls:
            _render_call_deep_dive(console, call, show_mermaid=True)
    else:
        _render_alerts_detail(console, filtered_calls)
        _render_rtp_table(console, filtered_rtp)
        if args.mermaid:
            for call in filtered_calls:
                console.print(
                    Panel(
                        call.mermaid_diagram,
                        title=f"[bold magenta]Mermaid — Call-ID: {call.call_id}[/]",
                        border_style="magenta",
                    )
                )

    # Exportação Markdown (-m / --export-md)
    if args.export_md:
        md_path = _resolve_export_path(
            args.export_md,
            report.file_name,
            ".md",
            suffix_tag="erros" if args.only_errors else "",
        )
        try:
            md_path.parent.mkdir(parents=True, exist_ok=True)
            exact_id = filtered_calls[0].call_id if (args.call and len(filtered_calls) == 1) else None
            md_content = generate_markdown_report(
                report, only_errors=args.only_errors, call_id_filter=exact_id
            )
            md_path.write_text(md_content, encoding="utf-8")
            console.print(f"[bold green]✔ Relatório Markdown salvo:[/] {md_path.resolve()}")
        except OSError as exc:
            console.print(f"[bold red]✖ Erro ao salvar Markdown '{md_path}':[/] {exc}")
            return 1

    # Exportação HTML (-H / --export-html)
    if args.export_html:
        html_path = _resolve_export_path(
            args.export_html,
            report.file_name,
            ".html",
            suffix_tag="erros" if args.only_errors else "",
        )
        try:
            html_path.parent.mkdir(parents=True, exist_ok=True)
            exact_id = filtered_calls[0].call_id if (args.call and len(filtered_calls) == 1) else None
            html_content = generate_html_report(
                report, only_errors=args.only_errors, call_id_filter=exact_id
            )
            html_path.write_text(html_content, encoding="utf-8")
            console.print(f"[bold green]✔ Relatório HTML salvo:[/] {html_path.resolve()}")
        except OSError as exc:
            console.print(f"[bold red]✖ Erro ao salvar HTML '{html_path}':[/] {exc}")
            return 1

    # Modo explorador interativo (-i)
    if args.interactive and report.calls:
        console.print()
        _interactive_explorer(console, report, only_errors=args.only_errors)
    elif not args.call and report.calls:
        console.print(
            "[dim]Dicas: use [bold]-i[/bold] para explorar chamadas interativamente, "
            "[bold]-c <id>[/bold] para ver SIP+Mermaid de uma chamada, "
            "[bold]-e[/bold] para só erros ou [bold]-m[/bold] / [bold]-H[/bold] para exportar.[/]"
        )

    return 0


if __name__ == "__main__":
    sys.exit(main())

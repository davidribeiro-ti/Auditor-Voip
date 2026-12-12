"""
VoIP PCAP Auditor — Diagnóstico automatizado de sinalização SIP, SDP e mídia RTP.
"""

from .engine import analyze_pcap, calculate_mos_e_model, classify_mos, find_tshark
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
from .reports import generate_html_report, generate_json_report, generate_markdown_report

__version__ = "1.0.0"

__all__ = [
    "__version__",
    "AuditReport",
    "CallAlert",
    "CallSummary",
    "ControlSignalingStats",
    "InvalidPcapError",
    "RtpStream",
    "SdpEndpoint",
    "SipPacket",
    "TsharkNotFoundError",
    "VoipAuditorError",
    "analyze_pcap",
    "calculate_mos_e_model",
    "classify_mos",
    "find_tshark",
    "generate_html_report",
    "generate_json_report",
    "generate_markdown_report",
]

"""Suíte de testes automatizados para o VoIP PCAP Auditor."""

from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import MagicMock, patch

ROOT_DIR = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from voip_auditor import cli, engine, models, reports  # noqa: E402


def _make_sip_row(
    frame: int,
    t: float,
    src_ip: str,
    dst_ip: str,
    call_id: str,
    method: str = "",
    status: str = "",
    status_line: str = "",
    cseq_method: str = "",
    cseq_seq: str = "1",
    from_hdr: str = "<sip:1000@pbx.local>;tag=abc",
    to_hdr: str = "<sip:2000@carrier.net>",
    ua: str = "Asterisk PBX 20.5",
    sdp_ip: str = "",
    sdp_media: str = "",
    sdp_port: str = "",
) -> str:
    cols = [
        str(frame),
        f"{t:.6f}",
        src_ip,
        "",
        dst_ip,
        "",
        "5060",
        "",
        "5060",
        "",
        call_id,
        method,
        status,
        status_line,
        cseq_method,
        cseq_seq,
        from_hdr,
        to_hdr,
        ua,
        sdp_ip,
        sdp_media,
        sdp_port,
    ]
    assert len(cols) == len(engine.SIP_TSHARK_FIELDS)
    return "\t".join(cols)


MOCK_SIP_STDOUT = "\n".join(
    [
        # Controle saudável: OPTIONS + 200 OK
        _make_sip_row(1, 0.000, "10.0.0.10", "10.0.0.1", "opt-001", method="OPTIONS", cseq_method="OPTIONS"),
        _make_sip_row(2, 0.012, "10.0.0.1", "10.0.0.10", "opt-001", status="200", status_line="SIP/2.0 200 OK", cseq_method="OPTIONS"),
        # Controle saudável: REGISTER -> 401 -> REGISTER -> 200 OK
        _make_sip_row(3, 0.100, "10.0.0.10", "10.0.0.1", "reg-001", method="REGISTER", cseq_method="REGISTER", cseq_seq="1"),
        _make_sip_row(4, 0.110, "10.0.0.1", "10.0.0.10", "reg-001", status="401", status_line="SIP/2.0 401 Unauthorized", cseq_method="REGISTER", cseq_seq="1"),
        _make_sip_row(5, 0.120, "10.0.0.10", "10.0.0.1", "reg-001", method="REGISTER", cseq_method="REGISTER", cseq_seq="2"),
        _make_sip_row(6, 0.130, "10.0.0.1", "10.0.0.10", "reg-001", status="200", status_line="SIP/2.0 200 OK", cseq_method="REGISTER", cseq_seq="2"),
        # Chamada saudável completa
        _make_sip_row(10, 1.000, "198.51.100.10", "203.0.113.20", "call-healthy", method="INVITE", cseq_method="INVITE", sdp_ip="198.51.100.10", sdp_media="audio", sdp_port="10000"),
        _make_sip_row(11, 1.020, "203.0.113.20", "198.51.100.10", "call-healthy", status="100", status_line="SIP/2.0 100 Trying", cseq_method="INVITE"),
        _make_sip_row(12, 1.500, "203.0.113.20", "198.51.100.10", "call-healthy", status="180", status_line="SIP/2.0 180 Ringing", cseq_method="INVITE"),
        _make_sip_row(13, 3.000, "203.0.113.20", "198.51.100.10", "call-healthy", status="200", status_line="SIP/2.0 200 OK", cseq_method="INVITE", sdp_ip="203.0.113.20", sdp_media="audio", sdp_port="20000"),
        _make_sip_row(14, 3.015, "198.51.100.10", "203.0.113.20", "call-healthy", method="ACK", cseq_method="ACK"),
        _make_sip_row(15, 33.000, "198.51.100.10", "203.0.113.20", "call-healthy", method="BYE", cseq_method="BYE", cseq_seq="2"),
        _make_sip_row(16, 33.025, "203.0.113.20", "198.51.100.10", "call-healthy", status="200", status_line="SIP/2.0 200 OK", cseq_method="BYE", cseq_seq="2"),
        # Chamada problemática: Falta de ACK + One-way Audio + IP Privado RFC1918 no SDP
        _make_sip_row(20, 40.000, "198.51.100.55", "203.0.113.20", "call-nat-oneway-noack", method="INVITE", cseq_method="INVITE", sdp_ip="192.168.1.50", sdp_media="audio", sdp_port="12000"),
        _make_sip_row(21, 41.200, "203.0.113.20", "198.51.100.55", "call-nat-oneway-noack", status="200", status_line="SIP/2.0 200 OK", cseq_method="INVITE", sdp_ip="203.0.113.20", sdp_media="audio", sdp_port="22000"),
        # Chamada problemática: Falha SIP 503 (sem falso positivo de One-way Audio)
        _make_sip_row(30, 50.000, "198.51.100.10", "203.0.113.20", "call-sip-503", method="INVITE", cseq_method="INVITE", sdp_ip="198.51.100.10", sdp_media="audio", sdp_port="14000"),
        _make_sip_row(31, 50.080, "203.0.113.20", "198.51.100.10", "call-sip-503", status="503", status_line="SIP/2.0 503 Service Unavailable", cseq_method="INVITE"),
        _make_sip_row(32, 50.095, "198.51.100.10", "203.0.113.20", "call-sip-503", method="ACK", cseq_method="ACK"),
        # Chamada problemática: MOS degradado (< 3.5)
        _make_sip_row(40, 60.000, "198.51.100.10", "203.0.113.20", "call-bad-mos", method="INVITE", cseq_method="INVITE", sdp_ip="198.51.100.10", sdp_media="audio", sdp_port="16000"),
        _make_sip_row(41, 61.000, "203.0.113.20", "198.51.100.10", "call-bad-mos", status="200", status_line="SIP/2.0 200 OK", cseq_method="INVITE", sdp_ip="203.0.113.20", sdp_media="audio", sdp_port="26000"),
        _make_sip_row(42, 61.010, "198.51.100.10", "203.0.113.20", "call-bad-mos", method="ACK", cseq_method="ACK"),
    ]
)

MOCK_RTP_STDOUT_V4 = """========================= RTP Streams ========================
Start time      End time        Src IP addr  Port    Dest IP addr  Port       SSRC          Payload  Pkts         Lost   Min Delta(ms)  Mean Delta(ms)  Max Delta(ms)  Min Jitter(ms) Mean Jitter(ms)  Max Jitter(ms) Problems?
3.050000        33.000000       198.51.100.10 10000  203.0.113.20 20000      0x1111AAAA    ITU-T G.711 PCMU 1500  0 (0.0%) 19.50 20.00 22.10 0.10 0.85 2.10
3.060000        33.010000       203.0.113.20 20000   198.51.100.10 10000     0x2222BBBB    ITU-T G.711 PCMU 1500  1 (0.1%) 19.20 20.01 24.50 0.20 1.20 3.40
41.250000       71.250000       198.51.100.55 12000  203.0.113.20 22000      0x3333CCCC    g711A    1200          0 (0.0%) 19.80 20.00 21.50 0.15 1.10 2.80
61.050000       91.050000       198.51.100.10 16000  203.0.113.20 26000      0x4444DDDD    g729     1000          85 (8.5%) 18.00 22.50 95.00 2.00 38.50 92.40 X
61.060000       91.060000       203.0.113.20 26000   198.51.100.10 16000     0x5555EEEE    g729     1000          2 (0.2%) 19.50 20.00 26.00 0.50 3.10 8.20
==============================================================
"""

MOCK_RTP_STDOUT_V3 = """========================= RTP Streams ========================
    Src IP addr  Port    Dest IP addr  Port       SSRC          Payload  Pkts         Lost   Max Delta(ms)  MaxJitter(ms) MeanJitter(ms) Problems?
   10.1.1.10    10000     10.1.1.20   20000  0xABCDEF01   ITU-T G.711 PCMA  500   -2 (-0.4%)          25.40           5.60           1.80
==============================================================
"""


class TestVoipAuditor(unittest.TestCase):
    def _create_dummy_pcap(self) -> str:
        tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".pcap")
        tmp.write(b"\xd4\xc3\xb2\xa1" + b"\x00" * 64)
        tmp.close()
        self.addCleanup(lambda: os.path.exists(tmp.name) and os.unlink(tmp.name))
        return tmp.name

    @staticmethod
    def _fake_tshark(_bin, args, timeout_sec=180):
        if "-z" in args:
            return MOCK_RTP_STDOUT_V4, "", 0
        return MOCK_SIP_STDOUT, "", 0

    def test_mos_e_model_classification(self) -> None:
        mos_exc, _, lbl_exc = engine.calculate_mos_e_model(0.0, 1.0, 3.0, "G.711 PCMU")
        self.assertGreaterEqual(mos_exc, 4.0)
        self.assertEqual(lbl_exc, "Excelente")

        mos_acc, _, lbl_acc = engine.calculate_mos_e_model(2.5, 20.0, 40.0, "G.711 PCMU")
        self.assertGreaterEqual(mos_acc, 3.5)
        self.assertLess(mos_acc, 4.0)
        self.assertEqual(lbl_acc, "Aceitável")

        mos_deg, _, lbl_deg = engine.calculate_mos_e_model(8.5, 38.5, 92.4, "G.729")
        self.assertLess(mos_deg, 3.5)
        self.assertEqual(lbl_deg, "Degradada")

    def test_rtp_parser_v3_and_v4(self) -> None:
        v3 = engine.parse_rtp_streams_output(MOCK_RTP_STDOUT_V3)
        self.assertEqual(len(v3), 1)
        self.assertEqual(v3[0].payload, "ITU-T G.711 PCMA")
        self.assertEqual(v3[0].mean_jitter_ms, 1.8)
        self.assertEqual(v3[0].max_jitter_ms, 5.6)
        self.assertGreaterEqual(v3[0].mos, 4.0)

        v4 = engine.parse_rtp_streams_output(MOCK_RTP_STDOUT_V4)
        self.assertEqual(len(v4), 5)
        self.assertTrue(v4[3].problems)
        self.assertLess(v4[3].mos, 3.5)

    def test_correlation_alerts_and_reports(self) -> None:
        pcap_path = self._create_dummy_pcap()
        with patch.object(engine, "find_tshark", return_value="/usr/bin/tshark"), \
             patch.object(engine, "_run_tshark", side_effect=self._fake_tshark):
            report = engine.analyze_pcap(pcap_path)

        self.assertEqual(report.control_signaling.options_messages, 2)
        self.assertEqual(report.control_signaling.register_messages, 4)
        self.assertEqual(report.total_calls, 4)
        self.assertEqual(report.calls_with_alerts, 3)
        self.assertEqual(report.total_rtp_streams, 5)

        by_id = {c.call_id: c for c in report.calls}
        self.assertFalse(by_id["call-healthy"].has_errors)

        nat_cats = {a.category for a in by_id["call-nat-oneway-noack"].alerts}
        self.assertEqual(nat_cats, {"FALTA_ACK", "ONE_WAY_AUDIO", "IP_PRIVADO_SDP"})

        fail_cats = {a.category for a in by_id["call-sip-503"].alerts}
        self.assertIn("FALHA_SIP", fail_cats)
        self.assertNotIn("ONE_WAY_AUDIO", fail_cats)

        mos_cats = {a.category for a in by_id["call-bad-mos"].alerts}
        self.assertIn("QUALIDADE_DEGRADADA", mos_cats)

        md_err = reports.generate_markdown_report(report, only_errors=True)
        self.assertIn("```mermaid", md_err)
        self.assertIn("call-nat-oneway-noack", md_err)
        self.assertNotIn("call-healthy", md_err)

        html_err = reports.generate_html_report(report, only_errors=True)
        self.assertIn("<!DOCTYPE html>", html_err)
        self.assertNotIn("call-healthy", html_err)

        json_data = json.loads(reports.generate_json_report(report, only_errors=True))
        self.assertEqual(len(json_data["calls"]), 3)

    def test_cli_ergonomic_flags_and_json_output(self) -> None:
        pcap_path = self._create_dummy_pcap()
        md_out = pcap_path + ".md"
        html_out = pcap_path + ".html"
        self.addCleanup(lambda: os.path.exists(md_out) and os.unlink(md_out))
        self.addCleanup(lambda: os.path.exists(html_out) and os.unlink(html_out))

        with patch.object(engine, "find_tshark", return_value="/usr/bin/tshark"), \
             patch.object(engine, "_run_tshark", side_effect=self._fake_tshark):
            # Testa atalhos curtos -e, -m, -H e -c
            rc = cli.main([pcap_path, "-e", "-m", md_out, "-H", html_out])
            self.assertEqual(rc, 0)
            self.assertTrue(Path(md_out).exists())
            self.assertTrue(Path(html_out).exists())

            # Testa filtro por Call-ID específico (-c)
            rc_call = cli.main([pcap_path, "-c", "nat-oneway"])
            self.assertEqual(rc_call, 0)

            # Testa saída JSON (--json)
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_json = cli.main([pcap_path, "-e", "--json"])
            self.assertEqual(rc_json, 0)
            parsed = json.loads(buf.getvalue())
            self.assertEqual(parsed["summary"]["calls_with_alerts"], 3)

            # Testa prevenção de colisão `voip-audit -m captura.pcap`
            parser = cli.build_arg_parser()
            parsed_args = parser.parse_args(["-m", pcap_path])
            cli._fix_optional_export_collision(parsed_args)
            self.assertEqual(parsed_args.target, pcap_path)
            self.assertEqual(parsed_args.export_md, cli._AUTO_PATH)

    def test_error_handling_and_temp_cleanup(self) -> None:
        with self.assertRaises(models.InvalidPcapError):
            engine.analyze_pcap(str(ROOT_DIR / "nao_existe_9999.pcap"))

        empty = tempfile.NamedTemporaryFile(delete=False, suffix=".pcap")
        empty.close()
        self.addCleanup(lambda: os.path.exists(empty.name) and os.unlink(empty.name))
        with self.assertRaises(models.InvalidPcapError):
            engine.analyze_pcap(empty.name)

        with patch("shutil.which", return_value=None), patch("os.path.isfile", return_value=False):
            with self.assertRaises(models.TsharkNotFoundError):
                engine.find_tshark()

        # Garante remoção do arquivo temporário no módulo web mesmo em caso de erro
        with patch.dict(sys.modules, {"streamlit": MagicMock()}):
            from voip_auditor import web

            created: list[str] = []
            orig_ntf = tempfile.NamedTemporaryFile

            def spy_ntf(*args, **kwargs):
                f = orig_ntf(*args, **kwargs)
                created.append(f.name)
                return f

            with patch.object(web.tempfile, "NamedTemporaryFile", side_effect=spy_ntf), \
                 patch.object(web, "analyze_pcap", side_effect=models.InvalidPcapError("corrompido")):
                with self.assertRaises(models.InvalidPcapError):
                    web._analyze_uploaded_bytes(b"\x00" * 40, "broken.pcap")

            self.assertEqual(len(created), 1)
            self.assertFalse(os.path.exists(created[0]))


if __name__ == "__main__":
    unittest.main()

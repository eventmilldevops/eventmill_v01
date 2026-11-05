"""IPv4/TCP header anomaly engine: scapy, dpkt and Zeek paths agree.

Every test pcap is struct-packed here, byte by byte, so the expected option
bytes are known exactly. The racer-style packets mirror the CVE PoC: a SYN
from spoofed 127.0.0.1 with a 40-byte option block (SEC type 130, length 38,
a 4-byte big-endian token, 0x41 fill, EOL EOL).
"""

from __future__ import annotations

import json
import socket
import struct
from pathlib import Path

import pytest

from plugins.network_forensics.pcap_metadata_summary.header_anomalies import (
    HeaderAnomalyEngine,
    count_line,
    find_ipv4_offset,
)
from plugins.network_forensics.pcap_metadata_summary.tool import (
    parse_pcap_file,
    parse_pcap_file_dpkt,
)
from plugins.network_forensics.pcap_metadata_summary.zeek_loader import (
    parse_zeek_logs,
)
from plugins.network_forensics.pcap_threat_hunter.tool import PcapThreatHunter

FIN, SYN, RST, PSH, ACK, URG = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20
FRAGMENT_RULES = {"tiny_fragment", "overlapping_fragment"}


# ---------------------------------------------------------------------------
# Packet builders
# ---------------------------------------------------------------------------

def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def ipv4(src: str, dst: str, proto: int, payload: bytes, *, options: bytes = b"",
         ident: int = 1, flags_frag: int = 0, ttl: int = 64) -> bytes:
    assert len(options) % 4 == 0
    ihl = 5 + len(options) // 4
    hdr = struct.pack(
        "!BBHHHBBH4s4s", 0x40 | ihl, 0, ihl * 4 + len(payload), ident,
        flags_frag, ttl, proto, 0, socket.inet_aton(src), socket.inet_aton(dst),
    ) + options
    hdr = hdr[:10] + struct.pack("!H", _checksum(hdr)) + hdr[12:]
    return hdr + payload


def tcp(sport: int, dport: int, flags: int, *, data: bytes = b"",
        options: bytes = b"", seq: int = 1000, ack: int = 0) -> bytes:
    doff = 5 + len(options) // 4
    return struct.pack("!HHIIBBHHH", sport, dport, seq, ack, doff << 4, flags,
                       65535, 0, 0) + options + data


def eth(ip: bytes) -> bytes:
    return b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00" + ip


def sec_option(token: int) -> bytes:
    """The racer.py option block: SEC len 38, BE token, 0x41 fill, EOL EOL."""
    opt = bytes([130, 38]) + struct.pack("!I", token) + b"\x41" * 32 + b"\x00\x00"
    assert len(opt) == 40
    return opt


def write_pcap(path: Path, frames: list[tuple[float, bytes]]) -> Path:
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for ts, frame in frames:
            sec = int(ts)
            usec = int(round((ts - sec) * 1_000_000))
            fh.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
            fh.write(frame)
    return path


T0 = 1_760_000_000.0
KERNEL_PTR = 0xFFFF888012345678


def racer_frames() -> list[tuple[float, bytes]]:
    """A capture covering every per-packet and correlated rule."""
    frames: list[tuple[float, bytes]] = []

    def add(ip: bytes) -> None:
        frames.append((round(T0 + len(frames) * 0.010, 6), eth(ip)))

    srv = "10.0.0.5"
    # 1-3: racer SYNs from 3 workers (sport 40000 + wid*4), tokens 1..3
    for wid, token in ((0, 1), (1, 2), (2, 3)):
        add(ipv4("127.0.0.1", srv, 6, tcp(40000 + wid * 4, 80, SYN),
                 options=sec_option(token), ident=100 + wid))
    # 4: worker 0 retries its SYN (repeated_syn_with_options)
    add(ipv4("127.0.0.1", srv, 6, tcp(40000, 80, SYN), options=sec_option(1),
             ident=103))
    # 5: SYN-ACK to worker 1 carrying worker 0's token -> cross-flow reuse
    add(ipv4(srv, "127.0.0.1", 6, tcp(80, 40004, SYN | ACK, ack=1001),
             options=sec_option(1), ident=200))
    # 6: SYN-ACK to worker 2 with an unseen token -> mismatch
    add(ipv4(srv, "127.0.0.1", 6, tcp(80, 40008, SYN | ACK, ack=1001),
             options=sec_option(4), ident=201))
    # 7: loose source route (LSRR len 7, ptr 4, one hop) + NOP
    lsrr = bytes([131, 7, 4]) + socket.inet_aton("192.0.2.1") + b"\x01"
    add(ipv4("10.0.0.1", "10.0.0.2", 6, tcp(50000, 443, ACK), options=lsrr))
    # 8: record route whose slot holds a little-endian kernel pointer
    rr = bytes([7, 11, 4]) + KERNEL_PTR.to_bytes(8, "little") + b"\x01"
    add(ipv4("10.0.0.1", "10.0.0.2", 6, tcp(50001, 443, ACK), options=rr))
    # 9-11: XMAS, NULL, SYN+FIN
    add(ipv4("10.0.0.9", "10.0.0.2", 6, tcp(1234, 22, FIN | PSH | URG)))
    add(ipv4("10.0.0.9", "10.0.0.2", 6, tcp(1235, 22, 0)))
    add(ipv4("10.0.0.9", "10.0.0.2", 6, tcp(1236, 22, SYN | FIN)))
    # 12: SYN carrying data
    add(ipv4("10.0.0.9", "10.0.0.2", 6, tcp(1237, 22, SYN, data=b"hello")))
    # 13: LAND
    add(ipv4("10.0.0.7", "10.0.0.7", 6, tcp(139, 139, SYN)))
    # 14: timestamp option with a bad pointer (malformed, still parseable)
    ts_opt = bytes([68, 8, 2, 0]) + b"\x00\x00\x00\x00"
    add(ipv4("10.0.0.1", "10.0.0.2", 6, tcp(50002, 443, ACK), options=ts_opt))
    # 15: an ordinary packet with TCP timestamps — must produce nothing
    tcp_ts = b"\x01\x01\x08\x0a" + struct.pack("!II", 0x12345678, 0xFFFF88FF)
    add(ipv4("10.0.0.1", "10.0.0.2", 6, tcp(50003, 443, ACK, options=tcp_ts)))
    return frames


def fragment_frames() -> list[tuple[float, bytes]]:
    """Tiny first fragment, offset-1 fragment, and an overlapping rewrite."""
    seg = tcp(4444, 80, SYN)
    src, dst = "10.0.0.66", "10.0.0.2"
    frames = [
        (T0 + 1.0, eth(ipv4(src, dst, 6, seg[:8], ident=777, flags_frag=0x2000))),
        (T0 + 1.1, eth(ipv4(src, dst, 6, seg[8:], ident=777, flags_frag=1))),
        # rewrites bytes 0-24 of the same datagram with a different header
        (T0 + 1.2, eth(ipv4(src, dst, 6, tcp(4444, 8080, ACK) + b"ABCD",
                            ident=777, flags_frag=0x2000))),
    ]
    return frames


# ---------------------------------------------------------------------------
# Zeek: emulate the eventmill-ipv4hdr script's selection and log rows
# ---------------------------------------------------------------------------

def zeek_selected(frame: bytes) -> bool:
    """Python mirror of selected() in eventmill-ipv4hdr/scripts/main.zeek."""
    ip = frame[14:]
    ihl = (ip[0] & 0x0F) * 4
    total_len = struct.unpack("!H", ip[2:4])[0]
    frag = struct.unpack("!H", ip[6:8])[0]
    src, dst = ip[12:16], ip[16:20]
    if ihl > 20 or src == dst or src[0] in (0, 127) or src[0] >= 224:
        return True
    if ip[9] == 6 and frag & 0x1FFF == 0:
        t = ip[ihl:]
        f = t[13] & 63
        doff = (t[12] >> 4) * 4
        dl = total_len - ihl - doff
        sport, dport = struct.unpack("!HH", t[:4])
        if (f == 0 or f & 41 == 41 or f & 3 == 3 or f & 6 == 6 or f & 5 == 5
                or (f & 18 == 2 and dl > 0) or doff < 20 or 0 in (sport, dport)):
            return True
    return False


def write_zeek_dir(path: Path, frames: list[tuple[float, bytes]],
                   weird_rows: list[dict] | None = None) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    rows = []
    for ts, frame in frames:
        if not zeek_selected(frame):
            continue
        ip = frame[14:]
        rows.append({
            "ts": ts, "kind": "pkt",
            "src": socket.inet_ntoa(ip[12:16]), "dst": socket.inet_ntoa(ip[16:20]),
            "proto": ip[9], "ihl": (ip[0] & 0x0F) * 4, "caplen": len(frame),
            "pkt_hex": frame.hex(),
        })
    rows.append({"ts": frames[-1][0], "kind": "summary",
                 "packets_seen": len(frames), "packets_logged": len(rows)})
    (path / "ipv4_header.log").write_text(
        "\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    if weird_rows is not None:
        (path / "weird.log").write_text(
            "\n".join(json.dumps(r) for r in weird_rows) + "\n", encoding="utf-8")
    return path


def key(findings: list[dict]) -> list[tuple]:
    return sorted(
        (f["rule"], f["ts"], f["src"], f["dst"], f["sport"], f["dport"],
         f["ip_option_hex"], f["detail"])
        for f in findings
    )


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

@pytest.fixture
def racer_pcap(tmp_path: Path) -> Path:
    return write_pcap(tmp_path / "racer.pcap", racer_frames())


class TestEveryRuleFires:
    def test_rules_on_the_racer_capture(self, racer_pcap: Path) -> None:
        session = parse_pcap_file(str(racer_pcap))
        rules = {f["rule"] for f in session.header_anomalies}
        assert rules == {
            "ip_options_present", "ip_security_option", "martian_source",
            "repeated_syn_with_options", "syn_options_spray",
            "cross_flow_option_reuse", "synack_option_mismatch",
            "ip_lsrr", "ip_record_route", "kernel_pointer_in_options",
            "tcp_xmas", "tcp_null", "tcp_syn_fin", "tcp_syn_with_data", "land",
            "ip_timestamp_option", "ip_options_malformed",
        }
        assert session.header_anomaly_status == {"racer.pcap": "inspected"}
        assert session.header_packets_inspected == len(racer_frames())

    def test_exact_bytes_addresses_ports_and_times(self, racer_pcap: Path) -> None:
        session = parse_pcap_file(str(racer_pcap))
        (reuse,) = [f for f in session.header_anomalies
                    if f["rule"] == "cross_flow_option_reuse"]
        assert reuse["severity"] == "critical"
        assert (reuse["src"], reuse["sport"]) == ("10.0.0.5", 80)
        assert (reuse["dst"], reuse["dport"]) == ("127.0.0.1", 40004)
        assert reuse["ts"] == round(T0 + 4 * 0.010, 6)
        assert reuse["ip_option_hex"] == sec_option(1).hex()
        assert reuse["related"][0]["sport"] == 40000
        assert reuse["related"][0]["syn_ts"] == [T0, round(T0 + 0.030, 6)]

        (ptr,) = [f for f in session.header_anomalies
                  if f["rule"] == "kernel_pointer_in_options"]
        assert ptr["pointer"]["value"] == f"0x{KERNEL_PTR:016x}"
        assert ptr["pointer"]["region"] == "direct map"

        (mismatch,) = [f for f in session.header_anomalies
                       if f["rule"] == "synack_option_mismatch"]
        assert "00000004" in mismatch["detail"] and "00000003" in mismatch["detail"]

    def test_no_sampling_every_racer_syn_is_reported(self, tmp_path: Path) -> None:
        """500 racer SYNs -> 500 security-option findings, none dropped."""
        frames = [
            (T0 + i * 0.01, eth(ipv4("127.0.0.1", "10.0.0.5", 6,
                                     tcp(40000 + (i % 8) * 4, 80, SYN),
                                     options=sec_option(i), ident=i)))
            for i in range(500)
        ]
        session = parse_pcap_file(str(write_pcap(tmp_path / "many.pcap", frames)))
        sec = [f for f in session.header_anomalies if f["rule"] == "ip_security_option"]
        assert len(sec) == 500

    def test_ordinary_traffic_is_silent(self) -> None:
        engine = HeaderAnomalyEngine()
        tcp_ts = b"\x01\x01\x08\x0a" + struct.pack("!II", 1, 0xFFFF88FF)
        engine.inspect_ipv4(ipv4("10.0.0.1", "10.0.0.2", 6,
                                 tcp(5000, 443, ACK, options=tcp_ts)), T0)
        engine.inspect_ipv4(ipv4("0.0.0.0", "255.255.255.255", 17,
                                 struct.pack("!HHHH", 68, 67, 8, 0)), T0)
        assert engine.finalize() == []

    def test_fragments(self, tmp_path: Path) -> None:
        session = parse_pcap_file(str(write_pcap(tmp_path / "f.pcap",
                                                 fragment_frames())))
        rules = sorted(f["rule"] for f in session.header_anomalies)
        assert rules == ["overlapping_fragment", "tiny_fragment", "tiny_fragment"]

    def test_byte_identical_duplicate_fragment_is_not_overlap(self) -> None:
        engine = HeaderAnomalyEngine()
        frag = ipv4("10.0.0.1", "10.0.0.2", 17, b"A" * 64, ident=5,
                    flags_frag=0x2000)
        engine.inspect_ipv4(frag, T0)
        engine.inspect_ipv4(frag, T0 + 0.001)
        assert engine.finalize() == []


class TestAllPathsAgree:
    def test_scapy_equals_dpkt(self, racer_pcap: Path, tmp_path: Path) -> None:
        for pcap in (racer_pcap,
                     write_pcap(tmp_path / "f.pcap", fragment_frames())):
            a = parse_pcap_file(str(pcap)).header_anomalies
            b = parse_pcap_file_dpkt(str(pcap)).header_anomalies
            assert a and key(a) == key(b)

    def test_zeek_rows_equal_pcap_parsers(self, racer_pcap: Path,
                                          tmp_path: Path) -> None:
        frames = racer_frames()
        zdir = write_zeek_dir(tmp_path / "zeek-run", frames)
        zeek = parse_zeek_logs(zdir)
        scapy = parse_pcap_file(str(racer_pcap))
        # Every packet with a header anomaly is selected by the Zeek script,
        # so the findings are identical, correlated rules included.
        assert key(zeek.header_anomalies) == key(scapy.header_anomalies)
        assert zeek.header_anomaly_status == {"zeek:zeek-run": "inspected"}

    def test_zeek_covers_every_non_fragment_rule(self) -> None:
        """The Zeek pre-filter must select every packet the engine flags."""
        frames = racer_frames()
        for ts, frame in frames:
            engine = HeaderAnomalyEngine()
            engine.inspect_frame(frame, ts, socket.inet_ntoa(frame[26:30]),
                                 socket.inet_ntoa(frame[30:34]))
            if engine.findings:
                assert zeek_selected(frame), engine.findings[0]["rule"]

    def test_l3_offset_found_for_vlan_and_raw(self) -> None:
        ip = ipv4("10.1.1.1", "10.2.2.2", 6, tcp(1, 2, ACK))
        src, dst = socket.inet_aton("10.1.1.1"), socket.inet_aton("10.2.2.2")
        vlan = b"\x00" * 12 + b"\x81\x00\x00\x0a\x08\x00" + ip
        assert find_ipv4_offset(vlan, src, dst) == 18
        assert find_ipv4_offset(ip, src, dst) == 0


class TestZeekObservability:
    def test_missing_log_is_not_observable_not_clean(self, tmp_path: Path) -> None:
        zdir = tmp_path / "zeek-old"
        zdir.mkdir()
        weird = [
            {"ts": T0 + i, "uid": f"C{i}", "id.orig_h": "10.0.0.1",
             "id.orig_p": 1000 + i, "id.resp_h": "10.0.0.2", "id.resp_p": 80,
             "name": "bad_IP_checksum", "addl": "", "notice": False,
             "peer": "zeek", "source": "IP"}
            for i in range(120)
        ]
        (zdir / "weird.log").write_text(
            "\n".join(json.dumps(w) for w in weird) + "\n", encoding="utf-8")
        session = parse_zeek_logs(zdir)
        assert session.header_anomalies == []
        assert session.header_anomaly_status == {"zeek:zeek-old": "not_observable"}
        assert "NOT observable for: zeek:zeek-old" in count_line(
            session.header_anomalies, session.header_anomaly_status)

        text = PcapThreatHunter().run_hunt(session, {"hunt": "headers"}).result[
            "summary_text"]
        assert "NOT a clean result" in text
        assert "120 entries (all shown)" in text
        for i in range(120):
            assert f"uid=C{i} " in text
        assert "source=IP" in text and "peer=zeek" in text

    def test_missing_summary_row_is_partial(self, tmp_path: Path) -> None:
        zdir = write_zeek_dir(tmp_path / "z", racer_frames())
        log = zdir / "ipv4_header.log"
        rows = [ln for ln in log.read_text().splitlines() if '"summary"' not in ln]
        log.write_text("\n".join(rows) + "\n")
        status = parse_zeek_logs(zdir).header_anomaly_status
        assert status["zeek:z"].startswith("partial")


class TestReporting:
    def test_merge_keeps_every_finding(self, racer_pcap: Path, tmp_path: Path) -> None:
        a = parse_pcap_file(str(racer_pcap))
        n = len(a.header_anomalies)
        b = parse_zeek_logs(write_zeek_dir(tmp_path / "zz", racer_frames()))
        a.merge_into(b)
        assert len(a.header_anomalies) == 2 * n
        assert set(a.header_anomaly_status) == {"racer.pcap", "zeek:zz"}

    def test_hunt_lists_every_finding_and_focus_filter(self, racer_pcap: Path) -> None:
        from plugins.network_forensics.pcap_ai_analyzer.tool import PcapAiAnalyzer

        session = parse_pcap_file(str(racer_pcap))
        res = PcapThreatHunter().run_hunt(session, {"hunt": "headers"})
        assert res.ok and res.result["severity"] == "critical"
        text = res.result["summary_text"]
        assert text.count("\n[") + text.startswith("[") >= len(session.header_anomalies)
        assert sec_option(1).hex() in text
        # summarize_for_llm does not truncate the headers hunt
        assert PcapThreatHunter().summarize_for_llm(res) == text

        focused = PcapAiAnalyzer._filter_session_by_ips(session, {"10.0.0.9"})
        assert {f["src"] for f in focused.header_anomalies} == {"10.0.0.9"}
        assert len(session.header_anomalies) > len(focused.header_anomalies)

        header = PcapAiAnalyzer._build_pcap_header(session)
        assert "IPv4/TCP header anomalies: " in header
        static = PcapAiAnalyzer._get_static_output(focused, "hunt_headers", {})
        assert "10.0.0.9" in static and "127.0.0.1" not in static

    def test_every_mode_family_sends_the_section_and_asks_for_it(
        self, racer_pcap: Path
    ) -> None:
        from plugins.network_forensics.pcap_ai_analyzer import tool as analyzer

        session = parse_pcap_file(str(racer_pcap))
        A = analyzer.PcapAiAnalyzer
        for static in (
            A._get_static_output(session, "triage_summary", {}),
            A._get_ot_static_output(session),
            A._get_netops_static_output(session),
        ):
            assert "IPv4/TCP HEADER ANOMALIES" in static
            assert "cross_flow_option_reuse" in static
        for identity in (analyzer.PCAP_SYSTEM_IDENTITY,
                         analyzer.PCAP_OT_SYSTEM_IDENTITY,
                         analyzer.PCAP_NETOPS_SYSTEM_IDENTITY):
            assert '"Header Anomalies" subsection' in identity

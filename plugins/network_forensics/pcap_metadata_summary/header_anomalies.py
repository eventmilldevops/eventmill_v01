"""IPv4/TCP header anomaly engine shared by every PCAP parser.

The scapy parser, the dpkt parser and the Zeek loader all hand raw IPv4 bytes
to one ``HeaderAnomalyEngine`` so the three paths apply the same rules.
Nothing is sampled or capped: every matching packet produces a finding with
its exact addresses, ports, timestamp and option bytes in hex.

Findings are indicators, not proof. An IP-options packet may be an exploit
attempt or a misbehaving stack; a SYN-ACK echoing another flow's option bytes
is consistent with a kernel memory reuse bug but still needs host evidence.
"""

from __future__ import annotations

import hashlib
import socket
import struct
from collections import defaultdict
from typing import Any

# Kernel virtual address ranges (x86-64, end exclusive). An 8-byte option
# window that decodes little-endian into one of these looks like a leaked
# kernel pointer.
KERNEL_POINTER_RANGES: tuple[tuple[int, int, str], ...] = (
    (0xFFFFFFFF80000000, 0xFFFFFFFFC0000000, "kernel text"),
    (0xFFFF888000000000, 0xFFFFC88000000000, "direct map"),
    (0xFFFFC90000000000, 0xFFFFE90000000000, "vmalloc"),
    (0xFFFFEA0000000000, 0xFFFFEB0000000000, "vmemmap"),
)

IP_OPTION_NAMES: dict[int, str] = {
    0: "EOL",
    1: "NOP",
    7: "RR",
    68: "TS",
    130: "SEC",
    131: "LSRR",
    133: "E-SEC",
    134: "CIPSO",
    136: "SID",
    137: "SSRR",
    148: "RTRALT",
}

SECURITY_OPTION_TYPES = frozenset({130, 133, 134})

RULE_SEVERITY: dict[str, str] = {
    "ip_options_present": "medium",
    "ip_lsrr": "high",
    "ip_ssrr": "high",
    "ip_record_route": "low",
    "ip_timestamp_option": "low",
    "ip_security_option": "medium",
    "ip_options_malformed": "high",
    "kernel_pointer_in_options": "critical",
    "tiny_fragment": "high",
    "overlapping_fragment": "high",
    "tcp_null": "medium",
    "tcp_xmas": "medium",
    "tcp_syn_fin": "medium",
    "tcp_syn_rst": "medium",
    "tcp_fin_rst": "medium",
    "tcp_syn_with_data": "low",
    "tcp_port_zero": "medium",
    "tcp_bad_data_offset": "high",
    "land": "high",
    "martian_source": "medium",
    "ip_reserved_flag": "low",
    "repeated_syn_with_options": "high",
    "syn_options_spray": "high",
    "synack_option_mismatch": "high",
    "cross_flow_option_reuse": "critical",
}

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")

# Fragments of one datagram older than this are treated as a new datagram
# (Linux ipfrag_time default), so IP ID reuse is not reported as overlap.
FRAGMENT_REASSEMBLY_SECONDS = 30.0

_FIN, _SYN, _RST, _PSH, _ACK, _URG = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20

# EOL, NOP, MSS, window scale, SACK-permitted, SACK, timestamps
_TCP_COUNTER_OPTIONS = frozenset({0, 1, 2, 3, 4, 5, 8})

# Common L2 header lengths tried before a full scan: Ethernet, 802.1Q,
# QinQ, raw IP, Linux SLL, BSD loopback, Linux SLL2.
_COMMON_L3_OFFSETS = (14, 18, 22, 0, 16, 4, 20)
_MAX_L3_SCAN = 128


def find_ipv4_offset(frame: bytes, src: bytes, dst: bytes) -> int | None:
    """Return the offset of the IPv4 header in *frame* whose addresses match.

    The parser already knows the packet's source and destination, so the
    header is the first place a version-4 byte is followed by those two
    addresses at +12 and +16. This works for any link type without a
    per-link-type table.
    """
    n = len(frame)
    for off in _COMMON_L3_OFFSETS:
        if off + 20 <= n and frame[off] >> 4 == 4 and (
            frame[off + 12 : off + 16] == src and frame[off + 16 : off + 20] == dst
        ):
            return off
    for off in range(0, min(n - 19, _MAX_L3_SCAN)):
        if frame[off] >> 4 == 4 and (
            frame[off + 12 : off + 16] == src and frame[off + 16 : off + 20] == dst
        ):
            return off
    return None


def _is_martian_source(src: bytes, proto: int, sport: int, dport: int) -> bool:
    first = src[0]
    if first == 0:
        # 0.0.0.0 -> DHCP DISCOVER/REQUEST is legitimate
        return not (src == b"\x00\x00\x00\x00" and proto == 17 and sport == 68
                    and dport == 67)
    return first == 127 or first >= 224


def parse_options(raw: bytes) -> tuple[list[dict[str, Any]], list[str]]:
    """Parse an IP or TCP option block into type/len/hex records.

    Returns (options, errors). Options after a parse error are not trusted,
    so parsing stops at the first error.
    """
    options: list[dict[str, Any]] = []
    errors: list[str] = []
    i = 0
    n = len(raw)
    while i < n:
        kind = raw[i]
        if kind == 0:
            options.append({"offset": i, "type": 0, "len": 1, "hex": "00"})
            if any(raw[i + 1 :]):
                errors.append(f"non-zero bytes after EOL at offset {i}")
            break
        if kind == 1:
            options.append({"offset": i, "type": 1, "len": 1, "hex": "01"})
            i += 1
            continue
        if i + 1 >= n:
            errors.append(f"option {kind} at offset {i} has no length byte")
            options.append({"offset": i, "type": kind, "len": None,
                            "hex": raw[i:].hex()})
            break
        length = raw[i + 1]
        if length < 2:
            errors.append(f"option {kind} at offset {i} has length {length} < 2")
            options.append({"offset": i, "type": kind, "len": length,
                            "hex": raw[i:].hex()})
            break
        if i + length > n:
            errors.append(
                f"option {kind} at offset {i} length {length} overruns the "
                f"{n}-byte option block"
            )
            options.append({"offset": i, "type": kind, "len": length,
                            "hex": raw[i:].hex()})
            break
        options.append({"offset": i, "type": kind, "len": length,
                        "hex": raw[i : i + length].hex()})
        i += length
    return options, errors


def _ip_option_errors(options: list[dict[str, Any]]) -> list[str]:
    """Option-specific length/pointer checks (RFC 791)."""
    errors: list[str] = []
    for opt in options:
        kind, length = opt["type"], opt["len"]
        if length is None or kind in (0, 1):
            continue
        body = bytes.fromhex(opt["hex"])
        if kind in (7, 131, 137):
            if length < 3 or (length - 3) % 4:
                errors.append(f"{IP_OPTION_NAMES[kind]} length {length} is not 3+4n")
            elif len(body) >= 3 and body[2] < 4:
                errors.append(f"{IP_OPTION_NAMES[kind]} pointer {body[2]} < 4")
        elif kind == 68:
            if length < 4:
                errors.append(f"TS length {length} < 4")
            elif len(body) >= 3 and body[2] < 5:
                errors.append(f"TS pointer {body[2]} < 5")
        elif kind == 130 and length < 3:
            errors.append(f"SEC length {length} < 3")
    return errors


def _kernel_pointers(raw: bytes) -> list[dict[str, Any]]:
    """Every 8-byte little-endian window that lands in a kernel range."""
    hits: list[dict[str, Any]] = []
    for off in range(0, len(raw) - 7):
        value = int.from_bytes(raw[off : off + 8], "little")
        if value < 0xFFFF800000000000:
            continue
        for lo, hi, region in KERNEL_POINTER_RANGES:
            if lo <= value < hi:
                hits.append({"offset": off, "value": f"0x{value:016x}",
                             "region": region})
                break
    return hits


def _sec_token(options: list[dict[str, Any]]) -> str | None:
    """The 4 bytes after a security option's type/length, as hex."""
    for opt in options:
        if opt["type"] in SECURITY_OPTION_TYPES and opt["len"] and opt["len"] >= 6:
            return opt["hex"][4:12]
    return None


def _flag_str(flags: int) -> str:
    names = ((_FIN, "F"), (_SYN, "S"), (_RST, "R"), (_PSH, "P"), (_ACK, "A"),
             (_URG, "U"), (0x40, "E"), (0x80, "C"))
    return "".join(n for bit, n in names if flags & bit) or "-"


class HeaderAnomalyEngine:
    """Stateful per-capture rule engine. Feed packets, then call finalize()."""

    def __init__(self) -> None:
        self.findings: list[dict[str, Any]] = []
        self.packets_inspected = 0
        self._fragments: dict[tuple, list[tuple[float, int, int, str]]] = {}
        # flow (src, sport, dst, dport) -> [(ts, ip_opt_hex, token)]
        self._syns: dict[tuple, list[tuple[float, str, str | None]]] = defaultdict(list)
        # (ts, flow-of-the-SYN, ip_opt_hex, token, src, dst, sport, dport)
        self._synacks: list[tuple] = []
        self._finalized = False

    # -- entry points ------------------------------------------------------

    def inspect_frame(self, frame: bytes, ts: float, src: str, dst: str) -> None:
        """Locate the IPv4 header for *src*/*dst* inside *frame* and inspect it."""
        try:
            src_b, dst_b = socket.inet_aton(src), socket.inet_aton(dst)
        except OSError:
            return
        off = find_ipv4_offset(frame, src_b, dst_b)
        if off is not None:
            self.inspect_ipv4(frame[off:], ts)

    def inspect_ipv4(self, ip: bytes, ts: float) -> None:
        """Run every per-packet rule against one IPv4 packet (header first)."""
        if len(ip) < 20 or ip[0] >> 4 != 4:
            return
        self.packets_inspected += 1
        ts = round(float(ts), 6)
        ihl = (ip[0] & 0x0F) * 4
        total_len, ip_id, frag_word = struct.unpack("!HHH", ip[2:8])
        proto = ip[9]
        src = socket.inet_ntoa(ip[12:16])
        dst = socket.inet_ntoa(ip[16:20])
        frag_off = (frag_word & 0x1FFF) * 8
        mf = bool(frag_word & 0x2000)
        rf = bool(frag_word & 0x8000)

        base: dict[str, Any] = {
            "ts": ts, "src": src, "dst": dst, "sport": None, "dport": None,
            "proto": proto, "ip_id": ip_id, "ihl": ihl, "tcp_flags": None,
            "options": [], "ip_option_hex": "", "tcp_option_hex": "",
        }

        malformed: list[str] = []
        if ihl < 20:
            malformed.append(f"IHL {ihl // 4} < 5")
        elif ihl > len(ip):
            malformed.append(f"IHL {ihl} bytes exceeds the {len(ip)} captured")
        if total_len < max(ihl, 20):
            malformed.append(f"total length {total_len} < header length {ihl}")

        opt_raw = ip[20:ihl] if ihl > 20 else b""
        ip_opts: list[dict[str, Any]] = []
        if opt_raw:
            ip_opts, opt_errors = parse_options(opt_raw)
            malformed.extend(opt_errors)
            malformed.extend(_ip_option_errors(ip_opts))
            for opt in ip_opts:
                opt["name"] = IP_OPTION_NAMES.get(opt["type"], f"type{opt['type']}")
        base["options"] = ip_opts
        base["ip_option_hex"] = opt_raw.hex()

        # Transport header (first fragment only)
        hdr_ok = 20 <= ihl <= len(ip)
        l4 = ip[ihl:] if hdr_ok else b""
        tcp_flags: int | None = None
        doff = 0
        tcp_opt_raw = b""
        payload_len = 0
        if frag_off == 0 and proto in (6, 17) and len(l4) >= 4:
            base["sport"], base["dport"] = struct.unpack("!HH", l4[:4])
        if frag_off == 0 and proto == 6 and len(l4) >= 14:
            doff = (l4[12] >> 4) * 4
            tcp_flags = l4[13]
            base["tcp_flags"] = _flag_str(tcp_flags)
            if doff > 20:
                tcp_opt_raw = l4[20:doff]
                base["tcp_option_hex"] = tcp_opt_raw.hex()
            payload_len = total_len - ihl - doff

        sport, dport = base["sport"], base["dport"]

        def add(rule: str, detail: str, **extra: Any) -> None:
            finding = {"rule": rule, "severity": RULE_SEVERITY[rule], **base,
                       "detail": detail, "related": []}
            finding.update(extra)
            self.findings.append(finding)

        # --- IP options ---
        if ihl > 20:
            names = ", ".join(o["name"] for o in ip_opts) or "none parsed"
            add("ip_options_present", f"IHL {ihl // 4} ({ihl - 20} option bytes): {names}")
        for opt in ip_opts:
            kind = opt["type"]
            if kind == 131:
                add("ip_lsrr", f"loose source route {opt['hex']}")
            elif kind == 137:
                add("ip_ssrr", f"strict source route {opt['hex']}")
            elif kind == 7:
                add("ip_record_route", f"record route {opt['hex']}")
            elif kind == 68:
                add("ip_timestamp_option", f"timestamp {opt['hex']}")
            elif kind in SECURITY_OPTION_TYPES:
                token = opt["hex"][4:12] if opt["len"] and opt["len"] >= 6 else ""
                add("ip_security_option",
                    f"{opt['name']} length {opt['len']}"
                    + (f" token {token}" if token else ""))
        if malformed:
            add("ip_options_malformed", "; ".join(malformed))

        for hit in _kernel_pointers(opt_raw):
            add("kernel_pointer_in_options",
                f"ip option offset {hit['offset']}: {hit['value']} "
                f"({hit['region']})", pointer=hit)
        # TCP options: skip kinds whose bytes are counters or sequence
        # numbers (MSS, WS, SACK, timestamps), which would match by chance.
        if tcp_opt_raw and not (len(tcp_opt_raw) == 12
                                and tcp_opt_raw[:4] == b"\x01\x01\x08\x0a"):
            tcp_opts, _ = parse_options(tcp_opt_raw)
            for opt in tcp_opts:
                if opt["type"] in _TCP_COUNTER_OPTIONS:
                    continue
                for hit in _kernel_pointers(bytes.fromhex(opt["hex"])):
                    add("kernel_pointer_in_options",
                        f"tcp option {opt['type']} at offset "
                        f"{opt['offset'] + hit['offset']}: {hit['value']} "
                        f"({hit['region']})", pointer=hit)

        if rf:
            add("ip_reserved_flag", "IP reserved (evil) bit set")

        if _is_martian_source(ip[12:16], proto, sport or 0, dport or 0):
            add("martian_source", f"source {src} is not a valid unicast source")

        if src == dst and proto in (6, 17) and sport is not None and sport == dport:
            add("land", f"source and destination are both {src}:{sport}")

        # --- Fragments ---
        if mf or frag_off:
            frag_len = max(total_len - ihl, 0)
            if proto == 6 and frag_off == 0 and mf and frag_len < 20:
                add("tiny_fragment",
                    f"first fragment carries {frag_len} bytes, less than a TCP header")
            elif proto == 6 and frag_off == 8:
                add("tiny_fragment", "fragment offset 1 (8 bytes) can rewrite TCP flags")
            self._check_overlap(add, (src, dst, proto, ip_id), ts, frag_off,
                                frag_off + frag_len, ip[ihl:total_len] if hdr_ok else b"")

        # --- TCP ---
        if tcp_flags is not None:
            core = tcp_flags & 0x3F
            if core == 0:
                add("tcp_null", "no TCP flags set")
            if core & (_FIN | _PSH | _URG) == (_FIN | _PSH | _URG):
                add("tcp_xmas", f"FIN+PSH+URG ({_flag_str(tcp_flags)})")
            if core & (_SYN | _FIN) == (_SYN | _FIN):
                add("tcp_syn_fin", "SYN and FIN both set")
            if core & (_SYN | _RST) == (_SYN | _RST):
                add("tcp_syn_rst", "SYN and RST both set")
            if core & (_FIN | _RST) == (_FIN | _RST):
                add("tcp_fin_rst", "FIN and RST both set")
            if core & _SYN and not core & _ACK and payload_len > 0:
                add("tcp_syn_with_data", f"SYN carries {payload_len} payload bytes")
            if sport == 0 or dport == 0:
                add("tcp_port_zero", f"TCP port 0 ({sport} -> {dport})")
            if doff < 20 or (total_len >= ihl and doff > total_len - ihl):
                add("tcp_bad_data_offset",
                    f"TCP data offset {doff} bytes (segment {total_len - ihl} bytes)")

            # Correlation state: SYNs and SYN-ACKs carrying IP options
            if ihl > 20 and core & _SYN and not core & _RST:
                token = _sec_token(ip_opts)
                if core & _ACK:
                    self._synacks.append((ts, (dst, dport, src, sport),
                                          opt_raw.hex(), token, src, dst, sport,
                                          dport, ip_id))
                else:
                    self._syns[(src, sport, dst, dport)].append(
                        (ts, opt_raw.hex(), token))

    def _check_overlap(self, add: Any, key: tuple, ts: float, start: int, end: int,
                       data: bytes) -> None:
        digest = hashlib.sha1(data).hexdigest()
        seen = self._fragments.get(key)
        if seen and ts - seen[-1][0] > FRAGMENT_REASSEMBLY_SECONDS:
            seen = None
        if not seen:
            self._fragments[key] = [(ts, start, end, digest)]
            return
        for prev_ts, p_start, p_end, p_digest in seen:
            if start < p_end and p_start < end:
                if (start, end, digest) == (p_start, p_end, p_digest):
                    continue  # byte-identical duplicate (e.g. SPAN double copy)
                add("overlapping_fragment",
                    f"bytes {start}-{end} overlap bytes {p_start}-{p_end} "
                    f"seen at {prev_ts}")
                break
        seen.append((ts, start, end, digest))

    # -- correlation -------------------------------------------------------

    def finalize(self) -> list[dict[str, Any]]:
        """Add the cross-packet findings. Safe to call more than once."""
        if self._finalized:
            return self.findings
        self._finalized = True

        def flow_finding(rule: str, flow: tuple, ts: float, detail: str,
                         related: list, ip_opt_hex: str = "") -> dict[str, Any]:
            src, sport, dst, dport = flow
            return {
                "rule": rule, "severity": RULE_SEVERITY[rule], "ts": ts,
                "src": src, "dst": dst, "sport": sport, "dport": dport,
                "proto": 6, "ip_id": None, "ihl": None, "tcp_flags": None,
                "options": [], "ip_option_hex": ip_opt_hex, "tcp_option_hex": "",
                "detail": detail, "related": related,
            }

        for flow, syns in sorted(self._syns.items(), key=lambda kv: kv[1][0][0]):
            if len(syns) >= 2:
                self.findings.append(flow_finding(
                    "repeated_syn_with_options", flow, syns[0][0],
                    f"{len(syns)} SYNs with IP options on one flow",
                    [{"ts": t, "ip_option_hex": h, "token": tok} for t, h, tok in syns],
                    syns[0][1],
                ))

        spray: dict[tuple, list[tuple[float, int]]] = defaultdict(list)
        for (src, sport, dst, dport), syns in self._syns.items():
            spray[(src, dst, dport)].append((syns[0][0], sport))
        for (src, dst, dport), entries in sorted(spray.items(),
                                                 key=lambda kv: min(kv[1])[0]):
            if len(entries) >= 3:
                entries.sort()
                self.findings.append(flow_finding(
                    "syn_options_spray", (src, None, dst, dport), entries[0][0],
                    f"SYNs with IP options from {len(entries)} source ports",
                    [{"ts": t, "sport": p} for t, p in entries],
                ))

        by_opts: dict[str, set[tuple]] = defaultdict(set)
        by_token: dict[str, set[tuple]] = defaultdict(set)
        for flow, syns in self._syns.items():
            for _, opt_hex, token in syns:
                by_opts[opt_hex].add(flow)
                if token:
                    by_token[token].add(flow)

        for ts, flow, opt_hex, token, src, dst, sport, dport, ip_id in self._synacks:
            own = self._syns.get(flow, [])
            own_opts = {h for _, h, _ in own}
            own_tokens = {t for _, _, t in own if t}
            others = set()
            if opt_hex not in own_opts:
                others |= by_opts.get(opt_hex, set()) - {flow}
            if token and token not in own_tokens:
                others |= by_token.get(token, set()) - {flow}
            base = {
                "ts": ts, "src": src, "dst": dst, "sport": sport, "dport": dport,
                "proto": 6, "ip_id": ip_id, "ihl": None, "tcp_flags": "SA",
                "options": [], "ip_option_hex": opt_hex, "tcp_option_hex": "",
            }
            if others:
                related = [
                    {"src": f[0], "sport": f[1], "dst": f[2], "dport": f[3],
                     "syn_ts": [t for t, _, _ in self._syns[f]]}
                    for f in sorted(others, key=lambda f: self._syns[f][0][0])
                ]
                note = "" if own else " (this flow's own SYN was not captured)"
                self.findings.append({
                    "rule": "cross_flow_option_reuse",
                    "severity": RULE_SEVERITY["cross_flow_option_reuse"]
                    if own else "high",
                    **base,
                    "detail": (
                        f"SYN-ACK option bytes{' / token ' + token if token else ''} "
                        f"match {len(others)} other flow(s)' SYN{note}"
                    ),
                    "related": related,
                })
            elif own and token and own_tokens and token not in own_tokens:
                self.findings.append({
                    "rule": "synack_option_mismatch",
                    "severity": RULE_SEVERITY["synack_option_mismatch"],
                    **base,
                    "detail": (
                        f"SYN-ACK token {token} differs from this flow's SYN "
                        f"token(s) {', '.join(sorted(own_tokens))}"
                    ),
                    "related": [{"syn_ts": t, "token": tok} for t, _, tok in own],
                })
        return self.findings


def format_finding(f: dict[str, Any]) -> str:
    """One line per finding with exact addresses, ports, time and bytes."""
    src = f["src"] + (f":{f['sport']}" if f.get("sport") is not None else "")
    dst = f["dst"] + (f":{f['dport']}" if f.get("dport") is not None else "")
    parts = [f"[{f['severity'].upper()}] {f['rule']} ts={f['ts']:.6f} {src} -> {dst}"]
    if f.get("ip_id") is not None:
        parts.append(f"id={f['ip_id']}")
    if f.get("tcp_flags"):
        parts.append(f"flags={f['tcp_flags']}")
    parts.append(f"| {f['detail']}")
    line = " ".join(parts)
    if f.get("ip_option_hex"):
        line += f"\n      ip_options={f['ip_option_hex']}"
    if f.get("tcp_option_hex"):
        line += f"\n      tcp_options={f['tcp_option_hex']}"
    for rel in f.get("related") or []:
        line += "\n      related: " + ", ".join(f"{k}={v}" for k, v in rel.items())
    return line


def count_line(findings: list[dict[str, Any]], status: dict[str, str]) -> str:
    """The one-line header count shown at load time and in reports."""
    if not status:
        return "IPv4/TCP header anomalies: not inspected"
    by_sev = defaultdict(int)
    for f in findings:
        by_sev[f["severity"]] += 1
    sev = ", ".join(f"{s} {by_sev[s]}" for s in SEVERITY_ORDER if by_sev[s])
    gaps = sorted(k for k, v in status.items() if v != "inspected")
    line = f"IPv4/TCP header anomalies: {len(findings)}"
    if sev:
        line += f" ({sev})"
    if gaps:
        line += f" | NOT observable for: {', '.join(gaps)}"
    return line

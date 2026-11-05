# Change Log — IPv4/TCP header anomaly detection and LLM token gate

**Date:** 2026-11-05
**Primary Files Modified:** `plugins/network_forensics/pcap_metadata_summary/header_anomalies.py` (new),
`plugins/network_forensics/pcap_metadata_summary/tool.py`,
`plugins/network_forensics/pcap_metadata_summary/zeek_loader.py`,
`plugins/network_forensics/pcap_threat_hunter/tool.py`,
`plugins/network_forensics/pcap_ai_analyzer/tool.py`,
`framework/plugins/token_gate.py` (new), `framework/cli/shell.py`,
`framework/cli/api_server.py`
**Supporting Files:** `plugins/network_forensics/pcap_metadata_summary/zeek/eventmill-ipv4hdr/` (new Zeek package),
`framework/cloud/gcp/zeek.py`, `cloud_install/cloudbuild-zeek.yaml`, analyzer/hunter schemas and manifest,
READMEs, `tests/plugins/test_header_anomalies.py`, `tests/plugins/test_pcap_token_gate.py`,
`tests/framework/test_zeek_ipv4hdr_install.py` (new)

---

## Overview

IPv4 option abuse (e.g. the CVE-2026-98432 SEC-option race, where a SYN-ACK
echoes another flow's option bytes) was invisible: no parser looked at IP
options or illegal header combinations. Separately, the PCAP analyzer sent
any prompt size to the LLM without asking.

## Changes

### Header anomaly engine (`header_anomalies.py`)

- One `HeaderAnomalyEngine` used by scapy (`pkt.original`), dpkt (`buf`) and
  Zeek (`ipv4_header.log` hex). The IPv4 header is located by matching the
  known src/dst bytes, so any link type works.
- Per-packet and correlated rules as listed in the
  `pcap_metadata_summary` README. Kernel-pointer ranges (x86-64 text, direct
  map, vmalloc, vmemmap) are module constants.
- No caps or sampling. `PcapSession.header_anomalies` is exempt from merge
  caps; `header_anomaly_status` records per source `inspected` /
  `not_observable`.

### Zeek

- Script-only zkg package `eventmill-ipv4hdr` writes `ipv4_header.log`
  with frame bytes (first 512) of pre-selected packets and a `summary` row
  at `zeek_done`.
- Installed in both Zeek job builders: `cloudbuild-zeek.yaml` and the inline
  build in `framework/cloud/gcp/zeek.py` (base64, loaded on the zeek
  command line). A test fails if either copy drifts from the package file.
- Missing log → source marked not observable. `weird.log` now keeps every
  field (uid, ports, notice, peer, source) and is reported in full.

### Threat hunter / analyzer

- New hunt `headers` and public `run_hunt(session, payload)`.
- New analyzer mode `hunt_headers`; triage/report include the full section;
  one-line count in the PCAP header and at load time.
- `focus_ips` added to the schema; it now also filters header anomalies,
  weird.log and every hunt (hunts previously ran on the unfiltered global
  session).
- System prompt: header findings are indicators, not proof of compromise; a
  source without the Zeek log is not clean.

### Token gate (`framework/plugins/token_gate.py`)

- `INTERACTIVE_TOKEN_CONFIRM_THRESHOLD = 100_000`,
  `HEADLESS_TOKEN_LIMIT = 1_000_000`, passed via
  `ExecutionContext.limits["llm_input_token_limit"]`.
- Analyzer checks after the token estimate, before `query_text`. Above the
  limit it returns `ok=True`, `status: token_limit_exceeded`, static output
  included, no LLM call.
- Shell: prompts `Send ~N estimated input tokens? [y/N]`, re-runs with
  `allow_large_prompt` on `y`; without a TTY prints the override.
- API: `AnalyzeRequest.allow_large_prompt`; a gated run returns status
  `token_limit_exceeded` instead of HTTP 500.

### Pre-existing fix

- `zeek_loader` imported `_infer_networks_from_evidence`, which `tool.py`
  never defined, so every Zeek load failed. The import is now guarded.

## Not tested

- The Zeek script has not been run (no Zeek available locally). The Zeek
  path is tested with synthetic `ipv4_header.log` rows only.
- The API token-gate test is skipped without `fastapi`.

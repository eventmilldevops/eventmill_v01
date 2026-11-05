"""The eventmill-ipv4hdr Zeek package is installed wherever Zeek jobs run.

Two places build Zeek jobs: cloud_install/cloudbuild-zeek.yaml (manual
submission) and framework/cloud/gcp/zeek.py (the shell's 'zeek' command).
Both embed the package script base64-encoded; these tests fail if either
copy drifts from the package file or stops loading it.
"""

from __future__ import annotations

import base64
import re
from pathlib import Path

from framework.cloud.gcp.zeek import (
    IPV4HDR_REMOTE_PATH,
    IPV4HDR_SCRIPT,
    ipv4hdr_script_b64,
    zeek_run_command,
)

ROOT = Path(__file__).resolve().parents[2]
PACKAGE = ROOT / "plugins/network_forensics/pcap_metadata_summary/zeek/eventmill-ipv4hdr"


def _script_bytes() -> bytes:
    return IPV4HDR_SCRIPT.read_bytes().replace(b"\r\n", b"\n")


def test_package_layout() -> None:
    assert (PACKAGE / "zkg.meta").is_file()
    assert "script_dir = scripts" in (PACKAGE / "zkg.meta").read_text()
    assert (PACKAGE / "scripts/__load__.zeek").read_text().strip() == "@load ./main"
    assert IPV4HDR_SCRIPT == PACKAGE / "scripts/main.zeek"
    text = _script_bytes().decode()
    assert '$path="ipv4_header"' in text
    assert 'kind="summary"' in text  # zeek_done row proves observability


def test_cloudbuild_yaml_embeds_the_current_script() -> None:
    yaml_text = (ROOT / "cloud_install/cloudbuild-zeek.yaml").read_text(encoding="utf-8")
    m = re.search(r"<<'EVENTMILL_IPV4HDR'\n(.*?)\n\s*EVENTMILL_IPV4HDR\n", yaml_text, re.S)
    assert m, "heredoc block missing from cloudbuild-zeek.yaml"
    embedded = base64.b64decode("".join(m.group(1).split()))
    assert embedded == _script_bytes(), (
        "cloudbuild-zeek.yaml is out of date: re-encode main.zeek with "
        "framework.cloud.gcp.zeek.ipv4hdr_script_b64()"
    )
    assert "/workspace/eventmill-ipv4hdr/main.zeek \\" in yaml_text


def test_inline_build_embeds_and_loads_the_script() -> None:
    b64 = ipv4hdr_script_b64()
    assert base64.b64decode(b64) == _script_bytes()
    cmd = zeek_run_command(b64)
    assert f'echo "{b64}" | base64 -d > {IPV4HDR_REMOTE_PATH}' in cmd
    assert f"local {IPV4HDR_REMOTE_PATH} " in cmd
    assert "$" not in b64

"""Token gate before the pcap_ai_analyzer LLM call, tested with a fake LLM."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from framework.plugins.token_gate import (
    HEADLESS_TOKEN_LIMIT,
    INPUT_TOKEN_LIMIT_KEY,
    INTERACTIVE_TOKEN_CONFIRM_THRESHOLD,
    TOKEN_LIMIT_EXCEEDED,
)
from plugins.network_forensics.pcap_ai_analyzer.tool import PcapAiAnalyzer


class FakeLLM:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def query_text(self, **kwargs: Any) -> Any:
        self.calls.append(kwargs)
        return SimpleNamespace(ok=True, text="fake analysis", error=None,
                               token_usage=None)


def chars_for_tokens(tokens: int) -> int:
    """Static-output length whose estimate lands just above *tokens*.

    The analyzer estimates data at 3 chars/token with a 1.4x factor.
    """
    return int(tokens / 1.4 * 3) + 3000


@pytest.fixture
def run(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.setenv("EVENTMILL_WORKSPACE", str(tmp_path))
    import plugins.network_forensics.pcap_metadata_summary.tool as meta

    monkeypatch.setattr(meta, "get_pcap_session", lambda: SimpleNamespace())

    def _run(static_chars: int, limits: dict | None, **payload: Any):
        monkeypatch.setattr(PcapAiAnalyzer, "_get_static_output",
                            staticmethod(lambda s, m, p: "x" * static_chars))
        llm = FakeLLM()
        context = SimpleNamespace(llm_query=llm, config={}, limits=limits or {},
                                  artifacts=[],
                                  register_artifact=lambda **kw: None)
        result = PcapAiAnalyzer().execute({"mode": "hunt_headers", **payload},
                                          context)
        return result, llm

    return _run


class TestInteractiveLimit:
    def test_above_threshold_does_not_call_the_llm(self, run) -> None:
        result, llm = run(chars_for_tokens(INTERACTIVE_TOKEN_CONFIRM_THRESHOLD),
                          {INPUT_TOKEN_LIMIT_KEY: INTERACTIVE_TOKEN_CONFIRM_THRESHOLD})
        assert llm.calls == []
        assert result.ok
        assert result.result["status"] == TOKEN_LIMIT_EXCEEDED
        assert result.result["estimated_input_tokens"] > INTERACTIVE_TOKEN_CONFIRM_THRESHOLD
        assert result.result["static_output"]
        assert "--allow_large_prompt true" in result.message

    def test_below_threshold_calls_the_llm(self, run) -> None:
        result, llm = run(1000, {INPUT_TOKEN_LIMIT_KEY: INTERACTIVE_TOKEN_CONFIRM_THRESHOLD})
        assert len(llm.calls) == 1
        assert result.result["ai_analysis"] == "fake analysis"

    def test_override_flag_skips_the_gate(self, run) -> None:
        result, llm = run(chars_for_tokens(INTERACTIVE_TOKEN_CONFIRM_THRESHOLD),
                          {INPUT_TOKEN_LIMIT_KEY: INTERACTIVE_TOKEN_CONFIRM_THRESHOLD},
                          allow_large_prompt=True)
        assert len(llm.calls) == 1
        assert "status" not in result.result


class TestHeadlessLimit:
    def test_default_is_the_headless_limit(self, run) -> None:
        result, llm = run(chars_for_tokens(INTERACTIVE_TOKEN_CONFIRM_THRESHOLD), None)
        assert len(llm.calls) == 1

    def test_above_headless_limit_is_a_non_error_result(self, run) -> None:
        result, llm = run(chars_for_tokens(HEADLESS_TOKEN_LIMIT), None)
        assert llm.calls == []
        assert result.ok
        assert result.result["status"] == TOKEN_LIMIT_EXCEEDED
        assert result.result["token_limit"] == HEADLESS_TOKEN_LIMIT


class TestShellPrompt:
    @pytest.fixture
    def shell(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
        monkeypatch.delenv("K_SERVICE", raising=False)
        from framework.cli.shell import EventMillShell

        return EventMillShell(workspace_path=tmp_path)

    @staticmethod
    def gated() -> Any:
        return SimpleNamespace(
            ok=True, message="LLM call skipped: too big",
            result={"status": TOKEN_LIMIT_EXCEEDED, "estimated_input_tokens": 123456},
        )

    def test_yes_reruns_with_the_override(self, shell, monkeypatch, capsys) -> None:
        reruns: list[tuple[str, bool]] = []
        monkeypatch.setattr("sys.stdin.isatty", lambda: True)
        monkeypatch.setattr("builtins.input", lambda prompt: (print(prompt), "y")[1])
        monkeypatch.setattr(shell, "do_run",
                            lambda arg: reruns.append((arg, shell._force_large_prompt)))
        shell._handle_token_gate("pcap_ai_analyzer --mode report", self.gated())
        assert reruns == [("pcap_ai_analyzer --mode report", True)]
        assert "Send ~123,456 estimated input tokens? [y/N]" in capsys.readouterr().out
        assert shell._force_large_prompt is False

    def test_no_does_not_rerun(self, shell, monkeypatch) -> None:
        reruns: list[str] = []
        monkeypatch.setattr("sys.stdin.isatty", lambda: True)
        monkeypatch.setattr("builtins.input", lambda prompt: "")
        monkeypatch.setattr(shell, "do_run", reruns.append)
        shell._handle_token_gate("pcap_ai_analyzer --mode report", self.gated())
        assert reruns == []

    def test_no_tty_prints_the_override_hint(self, shell, monkeypatch, capsys) -> None:
        monkeypatch.setattr("sys.stdin.isatty", lambda: False)

        def _no_prompt(prompt: str) -> str:
            raise AssertionError("must not prompt without a TTY")

        monkeypatch.setattr("builtins.input", _no_prompt)
        shell._handle_token_gate("pcap_ai_analyzer --mode report", self.gated())
        out = capsys.readouterr().out
        assert "run pcap_ai_analyzer --mode report --allow_large_prompt true" in out

    def test_flag_is_in_the_schema_for_tab_completion(self, shell) -> None:
        plugin = shell.plugin_loader.get("pcap_ai_analyzer")
        if plugin is None:
            pytest.skip("pcap_ai_analyzer not loaded")
        line = "run pcap_ai_analyzer --allow"
        got = shell.complete_run("--allow", line, len(line) - 7, len(line))
        assert got == ["--allow_large_prompt"]
        line = "run pcap_ai_analyzer --mode hunt_h"
        assert shell.complete_run("hunt_h", line, len(line) - 6, len(line)) == [
            "hunt_headers"]


def test_api_request_model_has_the_override() -> None:
    pytest.importorskip("fastapi")
    from framework.cli.api_server import AnalyzeRequest

    req = AnalyzeRequest(pcap_uri="gs://b/x.pcap", sensor_id="s1",
                         allow_large_prompt=True)
    assert req.allow_large_prompt is True

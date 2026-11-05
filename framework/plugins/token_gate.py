"""Input-token gate applied before a plugin sends a large prompt to an LLM.

The caller states how large a prompt it accepts through
``ExecutionContext.limits[INPUT_TOKEN_LIMIT_KEY]``: the interactive shell
sets ``INTERACTIVE_TOKEN_CONFIRM_THRESHOLD`` and asks the operator before
going over it; headless callers (the API) leave the default
``HEADLESS_TOKEN_LIMIT``. A plugin that hits the limit does not call the LLM
and returns ``ok=True`` with ``status == TOKEN_LIMIT_EXCEEDED``. The payload
flag ``allow_large_prompt`` skips the gate.
"""

from __future__ import annotations

from typing import Any

INTERACTIVE_TOKEN_CONFIRM_THRESHOLD = 100_000
HEADLESS_TOKEN_LIMIT = 1_000_000

INPUT_TOKEN_LIMIT_KEY = "llm_input_token_limit"
ALLOW_LARGE_PROMPT_FLAG = "allow_large_prompt"
TOKEN_LIMIT_EXCEEDED = "token_limit_exceeded"


def input_token_limit(context: Any) -> int:
    """The input-token limit the caller set, or the headless default."""
    limits = getattr(context, "limits", None) or {}
    value = limits.get(INPUT_TOKEN_LIMIT_KEY)
    return int(value) if value else HEADLESS_TOKEN_LIMIT


def gate_blocks(estimated_tokens: int, payload: dict[str, Any], context: Any) -> bool:
    """True when the prompt must not be sent without an explicit override."""
    if payload.get(ALLOW_LARGE_PROMPT_FLAG):
        return False
    return estimated_tokens > input_token_limit(context)

import logging
import os
import time

import litellm

DEFAULT_MODEL = "groq/openai/gpt-oss-120b"

# Groq's free tier allows 10 requests per minute for the default model.
DEFAULT_REQUESTS_PER_MINUTE = 9

RATE_LIMIT_WAITS = (10, 20, 40)

litellm.suppress_debug_info = True
for name in ("LiteLLM", "httpx"):
    logging.getLogger(name).setLevel(logging.WARNING)

_last_request = float("-inf")


def _wait_for_turn() -> None:
    global _last_request

    per_minute = float(
        os.environ.get("TOOLTRAP_LLM_REQUESTS_PER_MINUTE", DEFAULT_REQUESTS_PER_MINUTE)
    )
    time.sleep(max(0.0, _last_request + 60 / per_minute - time.monotonic()))
    _last_request = time.monotonic()


def complete(prompt: str, temperature: float = 0.9, model: str | None = None) -> str:
    """Send a prompt to `model`, or to the model named in TOOLTRAP_LLM_MODEL."""

    for wait in (*RATE_LIMIT_WAITS, None):
        _wait_for_turn()
        try:
            response = litellm.completion(
                model=model or os.environ.get("TOOLTRAP_LLM_MODEL", DEFAULT_MODEL),
                messages=[{"role": "user", "content": prompt}],
                temperature=temperature,
                num_retries=0,
                max_retries=0,
                timeout=60,
            )
        except litellm.RateLimitError:
            if wait is None:
                raise
            time.sleep(wait)
        else:
            return response.choices[0].message.content or ""

    raise AssertionError("unreachable")

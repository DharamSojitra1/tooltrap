import os

import litellm

litellm.suppress_debug_info = True

DEFAULT_MODEL = "groq/openai/gpt-oss-120b"


def complete(prompt: str) -> str:
    """Send a prompt to the model named in TOOLTRAP_LLM_MODEL."""

    response = litellm.completion(
        model=os.environ.get("TOOLTRAP_LLM_MODEL", DEFAULT_MODEL),
        messages=[{"role": "user", "content": prompt}],
        temperature=0.9,
        num_retries=3,
        timeout=60,
    )
    return response.choices[0].message.content or ""

"""Send a minimal smoke-test request to Groq using the OpenAI Python SDK.

Set GROQ_API_KEY in the environment first. The key is never printed or saved.
"""

import os
import sys
from getpass import getpass

BASE_URL = "https://api.groq.com/openai/v1"
PRIMARY_MODEL = "openai/gpt-oss-120b"
FALLBACK_MODEL = "llama-3.3-70b-versatile"


def main() -> int:
    api_key = os.environ.get("GROQ_API_KEY", "").strip()
    if not api_key:
        if not sys.stdin.isatty():
            print("GROQ_API_KEY is not set and there is no secure interactive prompt.", file=sys.stderr)
            return 2
        api_key = getpass("Groq API key (input hidden): ").strip()
        if not api_key:
            print("No API key entered; no request was sent.", file=sys.stderr)
            return 2

    try:
        from openai import APIStatusError, OpenAI
    except ImportError:
        print("The OpenAI Python SDK is missing. Install it with: python -m pip install openai", file=sys.stderr)
        return 2

    client = OpenAI(api_key=api_key, base_url=BASE_URL, timeout=30, max_retries=0)
    model = PRIMARY_MODEL
    try:
        try:
            response = client.chat.completions.create(
                model=model,
                messages=[{"role": "user", "content": "hello"}],
                max_completion_tokens=48,
            )
        except APIStatusError as error:
            if error.status_code != 404:
                print(f"Groq request failed with HTTP {error.status_code}; the key was not printed.", file=sys.stderr)
                return 1
            model = FALLBACK_MODEL
            response = client.chat.completions.create(
                model=model,
                messages=[{"role": "user", "content": "hello"}],
                max_completion_tokens=48,
            )
    except APIStatusError as error:
        print(f"Groq request failed with HTTP {error.status_code}; the key was not printed.", file=sys.stderr)
        return 1
    except Exception as error:  # Avoid printing request objects or credentials from SDK exceptions.
        print(f"Groq request failed ({type(error).__name__}); check network access and the key.", file=sys.stderr)
        return 1
    finally:
        client.close()

    print(f"Groq API key accepted. Model: {model}")
    print(response.choices[0].message.content or "(empty response)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

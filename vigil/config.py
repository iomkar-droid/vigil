"""Provider configuration. Every provider speaks the OpenAI chat-completions
format, so the fallback chain is just a list. Model ids and caps are
placeholders: free tiers change often, override with env vars:
  VIGIL_<NAME>_MODEL, VIGIL_<NAME>_BASE_URL, VIGIL_<NAME>_CAP
"""
from __future__ import annotations
import os
import urllib.request
from dataclasses import dataclass


@dataclass
class Provider:
    name: str
    base_url: str
    key_env: str | None
    model: str
    daily_cap: int            # our own self-imposed request cap per day
    trains_on_data: bool = False   # free tier may train on prompts -> not for private code
    local: bool = False
    tpm: int = 0              # tokens-per-minute allowance (0 = don't pace); override VIGIL_<NAME>_TPM

    @property
    def key(self):
        return os.environ.get(self.key_env) if self.key_env else None

    @property
    def available(self) -> bool:
        if not self.model:
            return False
        if self.local:
            return _ollama_up(self.base_url)
        return bool(self.key)


def _ollama_up(base_url: str) -> bool:
    try:
        root = base_url.rsplit("/v1", 1)[0]
        urllib.request.urlopen(root + "/api/tags", timeout=0.6).read(1)
        return True
    except Exception:
        return False


_DEFAULTS = [
    Provider("ollama", "http://localhost:11434/v1", None, "qwen2.5-coder:7b", 100000, local=True),
    Provider("groq", "https://api.groq.com/openai/v1", "GROQ_API_KEY", "openai/gpt-oss-120b", 900, tpm=6000),
    Provider("cerebras", "https://api.cerebras.ai/v1", "CEREBRAS_API_KEY", "llama-3.3-70b", 900),
    Provider("openrouter", "https://openrouter.ai/api/v1", "OPENROUTER_API_KEY",
             "", 45),   # free model names change often: set VIGIL_OPENROUTER_MODEL
    Provider("gemini", "https://generativelanguage.googleapis.com/v1beta/openai",
             "GEMINI_API_KEY", "gemini-flash-latest", 1000, trains_on_data=True),
]


def load_providers(private: bool = False, only: list[str] | None = None) -> list[Provider]:
    out = []
    for p in _DEFAULTS:
        up = p.name.upper()
        p = Provider(**{**p.__dict__})
        p.model = os.environ.get(f"VIGIL_{up}_MODEL", p.model)
        p.base_url = os.environ.get(f"VIGIL_{up}_BASE_URL", p.base_url)
        p.daily_cap = int(os.environ.get(f"VIGIL_{up}_CAP", p.daily_cap))
        p.tpm = int(os.environ.get(f"VIGIL_{up}_TPM", p.tpm))
        if only and p.name not in only:
            continue
        if private and p.trains_on_data:
            continue
        if p.available:
            out.append(p)
    return out

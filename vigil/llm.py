"""LLM client: stacks free tiers behind one interface.

- picks the least-used provider first so daily quotas are spread
- falls back on 429 / 5xx / empty-200 responses (an error hidden inside a
  200 is treated as a failure, not a success)
- caches by prompt, counts calls against an optional budget
- `avoid=` lets the verifier use a different provider than the finder
"""
from __future__ import annotations
import hashlib
import json
import os
import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass

from . import __version__


class LLMError(Exception):
    pass


class BudgetExhausted(LLMError):
    pass


class AllProvidersExhausted(LLMError):
    pass


@dataclass
class LLMResult:
    text: str
    provider: str
    model: str
    tin: int = 0
    tout: int = 0
    cached: bool = False


class HTTPFail(Exception):
    def __init__(self, status, retry_after=None, body=""):
        super().__init__(f"HTTP {status}")
        self.status, self.retry_after, self.body = status, retry_after, body


def _open(req, timeout):
    """urlopen with a macOS/Linux CA-bundle fallback (python.org builds on Mac ship without certs)."""
    try:
        return urllib.request.urlopen(req, timeout=timeout)
    except urllib.error.URLError as e:
        if isinstance(getattr(e, "reason", None), ssl.SSLCertVerificationError):
            for cf in ("/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt"):
                if os.path.exists(cf):
                    return urllib.request.urlopen(req, timeout=timeout,
                                                  context=ssl.create_default_context(cafile=cf))
        raise


_CA_CANDIDATES = ["/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt",
                  "/opt/homebrew/etc/openssl@3/cert.pem", "/usr/local/etc/openssl@3/cert.pem"]
TLS_HELP = ("TLS certificate verification failed and no trusted CA bundle worked. Fix one of: "
            "macOS python.org install -> run '/Applications/Python 3.x/Install Certificates.command'; "
            "or 'pip install certifi'; or set VIGIL_CA_BUNDLE=/path/to/ca-bundle.pem. "
            "Vigil never disables certificate verification.")


def _contexts():
    yield ssl.create_default_context()
    extra = [os.environ.get("VIGIL_CA_BUNDLE")]
    try:
        import certifi
        extra.append(certifi.where())
    except ImportError:
        pass
    extra += _CA_CANDIDATES
    for f in extra:
        if f and os.path.exists(f):
            try:
                yield ssl.create_default_context(cafile=f)
            except (ssl.SSLError, OSError):
                pass


def _open(req, timeout):
    """urlopen with a certificate fallback chain (verification is never turned off)."""
    tls_failed = False
    for ctx in _contexts():
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
                return json.loads(r.read().decode())
        except urllib.error.HTTPError as e:
            ra = e.headers.get("Retry-After") if e.headers else None
            raise HTTPFail(e.code, float(ra) if ra and ra.replace(".", "").isdigit() else None,
                           e.read().decode(errors="replace")[:400])
        except urllib.error.URLError as e:
            if isinstance(e.reason, ssl.SSLCertVerificationError):
                tls_failed = True
                continue
            raise HTTPFail(0, None, str(e.reason))
        except Exception as e:  # timeout, bad json, connection reset
            raise HTTPFail(0, None, str(e))
    raise HTTPFail(0, None, TLS_HELP if tls_failed else "no usable TLS context")


def _request(url, key, data=None):
    req = urllib.request.Request(url, data=data, method="POST" if data is not None else "GET")
    # Some providers sit behind Cloudflare, which blocks Python's default 'Python-urllib' agent (error 1010).
    req.add_header("User-Agent", f"vigil-audit/{__version__} (+open-source security audit tool)")
    req.add_header("Accept", "application/json")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if key:
        req.add_header("Authorization", f"Bearer {key}")
    return req


def http_post(url, key, payload, timeout=90):
    return _open(_request(url, key, json.dumps(payload).encode()), timeout)


def http_get(url, key=None, timeout=30):
    return _open(_request(url, key), timeout)


class LLM:
    """Free tiers throttle per minute, so we wait out short limits instead of giving up,
    and pace requests against each provider's tokens-per-minute (tpm) allowance."""

    def __init__(self, providers, store=None, budget=None, transport=http_post, sleep=time.sleep,
                 clock=time.time, max_wait=90, on_wait=None):
        self.providers = providers
        self.store, self.budget = store, budget
        self.calls = 0
        self.transport, self.sleep, self.clock = transport, sleep, clock
        self.max_wait, self.on_wait = max_wait, on_wait
        self.cooldown: dict[str, float] = {}      # 429 rate limits: worth waiting for
        self.bad_until: dict[str, float] = {}     # other errors: skip provider for a while, don't wait
        self.window: dict[str, list] = {}
        self.dead: set[str] = set()
        self.last_provider = None
        self.errors: list[str] = []
        self.failures: dict[str, list] = {}       # provider -> [count, last message]
        self._noted: dict[str, float] = {}

    def _notify(self, msg):
        if self.on_wait:
            self.on_wait(msg)

    # ---- selection -------------------------------------------------
    def _used(self, p):
        return self.store.used_today(p.name) if self.store else 0

    def _usable(self):
        return [p for p in self.providers if p.name not in self.dead and self._used(p) < p.daily_cap]

    def _candidates(self, avoid):
        now = self.clock()
        ok = [p for p in self._usable()
              if self.cooldown.get(p.name, 0) <= now and self.bad_until.get(p.name, 0) <= now]
        ok.sort(key=lambda p: self._used(p) / max(p.daily_cap, 1))
        if avoid:
            pref = [p for p in ok if p.name != avoid]
            if pref:
                return pref
        return ok

    def has_independent(self, name):
        return any(p.name != name for p in self.providers if p.name not in self.dead)

    def _wait_needed(self, p, est):
        if not p.tpm:
            return 0.0
        now = self.clock()
        w = [(t, k) for t, k in self.window.get(p.name, []) if now - t < 60]
        if not w or sum(k for _, k in w) + est <= p.tpm:
            return 0.0
        return 60 - (now - w[0][0]) + 0.5

    def _est(self, p, system, user, max_tokens):
        eff = max(max_tokens, 1500) if (p.name == "groq" and "gpt-oss" in p.model) else max_tokens
        return (len(system) + len(user)) // 4 + eff

    def _pace(self, p, est):
        if not p.tpm:
            return
        while True:
            now = self.clock()
            w = [(t, k) for t, k in self.window.get(p.name, []) if now - t < 60]
            self.window[p.name] = w
            if not w or sum(k for _, k in w) + est <= p.tpm:
                return
            wait = 60 - (now - w[0][0]) + 0.5
            self._notify(f"{p.name}: pacing for its tokens-per-minute limit, waiting {wait:.0f}s")
            self.sleep(wait)

    # ---- main call -------------------------------------------------
    def chat(self, system: str, user: str, *, avoid: str | None = None,
             temperature: float = 0.1, max_tokens: int = 900) -> LLMResult:
        ck = hashlib.sha256(f"{avoid}|{temperature}|{system}|{user}".encode()).hexdigest()
        if self.store:
            hit = self.store.cache_get(ck)
            if hit:
                return LLMResult(**{**json.loads(hit), "cached": True})
        if self.budget is not None and self.calls >= self.budget:
            raise BudgetExhausted(f"call budget {self.budget} used")
        errors = []
        for _round in range(8):                # wait out SHORT rate limits (never daily ones)
            cands = self._candidates(avoid)
            if not cands:
                now = self.clock()
                waitable = [p for p in self._usable() if self.bad_until.get(p.name, 0) <= now]
                if not waitable:
                    break
                wait = min(self.cooldown.get(p.name, 0) for p in waitable) - now
                if wait > self.max_wait:
                    break
                self._notify(f"all providers rate-limited, waiting {max(wait, 1):.0f}s then continuing")
                self.sleep(max(wait, 1) + 1)
                continue
            # try providers that can answer right now first; only sleep when every one is throttled
            cands = sorted(cands, key=lambda q: self._wait_needed(q, self._est(q, system, user, max_tokens)) > 0)
            for p in cands:
                eff_max = max_tokens
                payload = {"model": p.model, "temperature": temperature,
                           "messages": [{"role": "system", "content": system},
                                        {"role": "user", "content": user}]}
                if p.name == "groq" and "gpt-oss" in p.model:
                    # reasoning models spend max_tokens on hidden thinking; keep it short and leave room
                    payload["reasoning_effort"] = "low"
                    eff_max = max(max_tokens, 1500)
                payload["max_tokens"] = eff_max
                est = (len(system) + len(user)) // 4 + eff_max
                self._pace(p, est)
                try:
                    data = self.transport(p.base_url.rstrip("/") + "/chat/completions", p.key, payload)
                    text = (data.get("choices") or [{}])[0].get("message", {}).get("content") or ""
                    if not text.strip():
                        raise HTTPFail(200, None, "empty content / error hidden in 200")
                except HTTPFail as e:
                    msg = f"{p.name}: HTTP {e.status} {(e.body or '').strip()[:400]}"
                    errors.append(msg)
                    self.errors.append(msg)
                    f = self.failures.setdefault(p.name, [0, ""])
                    f[0] += 1
                    f[1] = msg
                    if self.clock() - self._noted.get(p.name, -999) > 60:      # tell the user, but don't spam
                        self._noted[p.name] = self.clock()
                        self._notify(f"{p.name} failed (HTTP {e.status}): {(e.body or '').strip()[:110]} - using another provider")
                    if e.status == 429:
                        self.cooldown[p.name] = self.clock() + (e.retry_after or 20)
                    elif e.status in (401, 403):
                        self.dead.add(p.name)
                    else:
                        self.bad_until[p.name] = self.clock() + 30
                    continue
                usage = data.get("usage") or {}
                tin = int(usage.get("prompt_tokens", len(system + user) // 4))
                tout = int(usage.get("completion_tokens", len(text) // 4))
                self.calls += 1
                self.last_provider = p.name
                self.window.setdefault(p.name, []).append((self.clock(), max(tin + tout, est)))
                if self.store:
                    self.store.add_call(p.name, tin, tout)
                res = LLMResult(text, p.name, p.model, tin, tout)
                if self.store:
                    self.store.cache_put(ck, json.dumps({k: getattr(res, k) for k in
                                                         ("text", "provider", "model", "tin", "tout")}))
                return res
        detail = errors or (["still rate-limited or failing: " + " | ".join(self.errors[-3:])]
                            if self.errors else ["no provider configured or all at their daily cap"])
        raise AllProvidersExhausted("no provider could answer: " + "; ".join(detail))


def parse_json(text: str):
    """Pull the first balanced JSON object/array out of model output."""
    if not text:
        return None
    t = text.strip()
    if t.startswith("```"):
        t = t.split("\n", 1)[1] if "\n" in t else t
        t = t.rsplit("```", 1)[0]
    for i, ch in enumerate(t):
        if ch in "{[":
            close, depth, in_s, esc = "}" if ch == "{" else "]", 0, False, False
            for j in range(i, len(t)):
                c = t[j]
                if in_s:
                    if esc:
                        esc = False
                    elif c == "\\":
                        esc = True
                    elif c == '"':
                        in_s = False
                    continue
                if c == '"':
                    in_s = True
                elif c == ch:
                    depth += 1
                elif c == close:
                    depth -= 1
                    if depth == 0:
                        try:
                            return json.loads(t[i:j + 1])
                        except Exception:
                            break
            break
    return None

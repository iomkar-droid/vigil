"""Look up known vulnerabilities for a library version in OSV (osv.dev, free, no key).
Only package NAME + VERSION leave the machine - never your code. Disabled by --private / --no-osv."""
from __future__ import annotations
from .llm import http_post


def osv_vulns(name, version, eco, post=http_post, store=None):
    key = f"osv:{eco}:{name}:{version}"
    if store is not None:
        hit = store.get_meta(key)
        if hit is not None:
            return hit
    try:
        d = post("https://api.osv.dev/v1/query", None,
                 {"version": version, "package": {"name": name, "ecosystem": eco}}, timeout=15)
    except Exception:
        return []                                   # lookup is best-effort; never cached on failure
    out = [{"id": v.get("id", "?"), "summary": (v.get("summary") or v.get("details") or "")[:140].replace("\n", " ")}
           for v in (d.get("vulns") or [])[:4]]
    if store is not None:
        store.set_meta(key, out)
    return out

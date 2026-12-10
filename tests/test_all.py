import json, shutil, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from vigil import sandbox
from vigil.config import Provider
from vigil.llm import LLM, HTTPFail, AllProvidersExhausted, BudgetExhausted, parse_json
from vigil.pipeline import Pipeline, locate_quote
from vigil.scanners import scan_text
from vigil.store import Store
from vigil.bench import BENCH_ROOT, score

APP = BENCH_ROOT / "vulnapp"


def prov(name, cap=1000):
    return Provider(name, f"http://{name}.invalid/v1", None, f"{name}-model", cap)


def ok(text):
    return {"choices": [{"message": {"content": text}}], "usage": {"prompt_tokens": 10, "completion_tokens": 5}}


class TestLLM(unittest.TestCase):
    def test_fallback_on_429_and_cooldown(self):
        seen = []
        def tr(url, key, payload):
            seen.append(url)
            if "a.invalid" in url:
                raise HTTPFail(429, 120)
            return ok("hi")
        llm = LLM([prov("a"), prov("b")], transport=tr)
        self.assertEqual(llm.chat("s", "u").provider, "b")
        seen.clear(); llm.chat("s", "u2")
        self.assertTrue(all("b.invalid" in u for u in seen))      # a is cooling down

    def test_empty_200_is_failure(self):
        def tr(url, key, payload):
            return ok("") if "a.invalid" in url else ok("real")
        self.assertEqual(LLM([prov("a"), prov("b")], transport=tr).chat("s", "u").provider, "b")

    def test_auth_error_disables_provider(self):
        def tr(url, key, payload):
            if "a.invalid" in url: raise HTTPFail(401)
            return ok("x")
        llm = LLM([prov("a"), prov("b")], transport=tr)
        llm.chat("s", "u"); self.assertIn("a", llm.dead)

    def test_avoid_prefers_other_provider(self):
        llm = LLM([prov("a"), prov("b")], transport=lambda u, k, p: ok(u))
        self.assertEqual(llm.chat("s", "u", avoid="a").provider, "b")
        self.assertEqual(LLM([prov("a")], transport=lambda u, k, p: ok("x")).chat("s", "u", avoid="a").provider, "a")

    def test_cache_and_budget(self):
        d = Path(tempfile.mkdtemp()); st = Store(d / "s.db"); n = []
        llm = LLM([prov("a")], store=st, budget=1, transport=lambda u, k, p: (n.append(1), ok("x"))[1])
        llm.chat("s", "u"); r = llm.chat("s", "u")
        self.assertTrue(r.cached); self.assertEqual(len(n), 1)
        with self.assertRaises(BudgetExhausted): llm.chat("s", "other")

    def test_error_text_is_not_hidden(self):
        def tr(u, k, p): raise HTTPFail(404, None, "model not found")
        llm = LLM([prov("a")], transport=tr)
        with self.assertRaises(AllProvidersExhausted): llm.chat("s", "u")
        with self.assertRaises(AllProvidersExhausted) as cm: llm.chat("s", "u2")   # provider now cooling down
        self.assertIn("model not found", str(cm.exception))

    def test_groq_reasoning_model_gets_room(self):
        seen = {}
        def tr(u, k, p): seen.update(p); return ok("x")
        g = Provider("groq", "http://g.invalid/v1", None, "openai/gpt-oss-120b", 100)
        LLM([g], transport=tr).chat("s", "u", max_tokens=350)
        self.assertEqual(seen["reasoning_effort"], "low"); self.assertGreaterEqual(seen["max_tokens"], 1500)

    def test_provider_without_model_is_unavailable(self):
        self.assertFalse(Provider("x", "http://x", "K", "", 1).available)

    def test_http_post_sends_custom_user_agent(self):
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer
        from vigil.llm import http_post
        seen = {}
        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                seen["ua"] = self.headers.get("User-Agent"); seen["auth"] = self.headers.get("Authorization")
                self.rfile.read(int(self.headers.get("Content-Length", 0)))
                body = json.dumps(ok("pong")).encode()
                self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
                self.wfile.write(body)
            def log_message(self, *a): pass
        srv = HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.handle_request, daemon=True).start()
        r = http_post(f"http://127.0.0.1:{srv.server_port}/x", "k123", {"a": 1})
        srv.server_close()
        self.assertEqual(r["choices"][0]["message"]["content"], "pong")
        self.assertTrue(seen["ua"].startswith("vigil-audit"))             # not Python-urllib
        self.assertEqual(seen["auth"], "Bearer k123")

    def test_waits_out_short_rate_limit_instead_of_giving_up(self):
        t = [1000.0]; naps = []
        def sleep(x): naps.append(x); t[0] += x
        calls = []
        def tr(u, k, p):
            calls.append(1)
            if len(calls) == 1: raise HTTPFail(429, 5, "slow down")
            return ok("fine")
        llm = LLM([prov("a")], transport=tr, sleep=sleep, clock=lambda: t[0])
        self.assertEqual(llm.chat("s", "u").text, "fine")
        self.assertTrue(naps and 5 <= naps[0] <= 8)

    def test_does_not_wait_for_a_daily_limit(self):
        naps = []
        llm = LLM([prov("a")], transport=lambda u, k, p: (_ for _ in ()).throw(HTTPFail(429, 3600, "daily")),
                  sleep=naps.append, clock=lambda: 0.0)
        with self.assertRaises(AllProvidersExhausted): llm.chat("s", "u")
        self.assertEqual(naps, [])

    def test_tokens_per_minute_pacing(self):
        t = [0.0]; naps = []
        def sleep(x): naps.append(x); t[0] += x
        pr = Provider("a", "http://a.invalid/v1", None, "m", 100, tpm=1000)
        llm = LLM([pr], transport=lambda u, k, p: ok("x"), sleep=sleep, clock=lambda: t[0])
        llm.chat("s", "a" * 400, max_tokens=500)      # est ~ 600 tokens
        llm.chat("s", "b" * 400, max_tokens=500)      # 600 + 600 > 1000 -> must wait for the window
        self.assertTrue(naps and naps[0] > 30)

    def test_all_down(self):
        def tr(u, k, p): raise HTTPFail(500)
        with self.assertRaises(AllProvidersExhausted): LLM([prov("a")], transport=tr).chat("s", "u")

    def test_daily_cap_spreads_load(self):
        d = Path(tempfile.mkdtemp()); st = Store(d / "s.db")
        llm = LLM([prov("a", 2), prov("b", 2)], store=st, transport=lambda u, k, p: ok(u))
        got = [llm.chat("s", f"u{i}").provider for i in range(4)]
        self.assertEqual(sorted(got), ["a", "a", "b", "b"])
        with self.assertRaises(AllProvidersExhausted): llm.chat("s", "u9")

    def test_parse_json(self):
        self.assertEqual(parse_json('sure!\n```json\n{"a": "}{", "b": [1]}\n```'), {"a": "}{", "b": [1]})
        self.assertIsNone(parse_json("no json here"))


import http.server, os, shutil as _sh, ssl, subprocess, threading


class TestTLS(unittest.TestCase):
    @unittest.skipUnless(_sh.which("openssl"), "openssl missing")
    def test_cert_fallback_and_user_agent(self):
        from vigil import llm as L
        d = tempfile.mkdtemp()
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{d}/k.pem",
                        "-out", f"{d}/c.pem", "-days", "1", "-subj", "/CN=localhost",
                        "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"], capture_output=True, check=True)
        seen = {}
        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                seen["ua"] = self.headers.get("User-Agent")
                n = int(self.headers.get("Content-Length", 0)); self.rfile.read(n)
                b = json.dumps(ok("pong")).encode()
                self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers()
                self.wfile.write(b)
            def log_message(self, *a): pass
        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        sc = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); sc.load_cert_chain(f"{d}/c.pem", f"{d}/k.pem")
        srv.socket = sc.wrap_socket(srv.socket, server_side=True)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        url = f"https://127.0.0.1:{srv.server_port}/chat/completions"
        old = os.environ.pop("VIGIL_CA_BUNDLE", None)
        try:
            with self.assertRaises(L.HTTPFail) as cm:           # untrusted cert must FAIL, never be skipped
                L.http_post(url, None, {"x": 1}, timeout=5)
            self.assertIn("certificate", str(cm.exception.body).lower())
            os.environ["VIGIL_CA_BUNDLE"] = f"{d}/c.pem"          # trusted bundle -> fallback works
            self.assertEqual(L.http_post(url, None, {"x": 1}, timeout=5)["choices"][0]["message"]["content"], "pong")
            self.assertTrue(seen["ua"].startswith("vigil-audit/"))   # not the Cloudflare-blocked Python-urllib
        finally:
            srv.shutdown(); os.environ.pop("VIGIL_CA_BUNDLE", None)
            if old: os.environ["VIGIL_CA_BUNDLE"] = old


class TestScanner(unittest.TestCase):
    def test_bench_scanner_only(self):
        d = Path(tempfile.mkdtemp())
        p = Pipeline(APP, d, None, log=lambda *a: None); p.run()
        s = score(APP, p.store.leads())
        self.assertEqual((s["recall"], s["false_pos"]), (1.0, 0))

    def test_safe_patterns_not_flagged(self):
        src = ("import subprocess, yaml\n"
               "def f(c, n):\n    c.execute('SELECT 1 WHERE a=?', (n,))\n    subprocess.run(['ls', n])\n"
               "    subprocess.run('make', shell=True)\n    yaml.safe_load(n)\n")
        self.assertEqual(scan_text("t.py", src, "py"), [])

    def test_new_rules_independent_repo_regressions(self):
        py = ("import jwt, os\nfrom werkzeug.utils import secure_filename\nfrom flask import render_template_string\n"
              "def a(token): return jwt.decode(token, 'k', algorithms=['HS256'])\n"                 # no options: must not crash
              "def b(token): return jwt.decode(token, verify=False)\n"
              "def c(f):\n    n = secure_filename(f)\n    return open('/tmp/' + n).read()\n"       # sanitized: no path-traversal lead
              "def d(e):\n    t = '<p>%s</p>' % str(e)\n    return render_template_string(t)\n")
        rules = [l["rule"] for l in scan_text("a.py", py, "py")]
        self.assertIn("PY-JWT-NOVERIFY", rules); self.assertIn("PY-SSTI", rules)
        self.assertNotIn("PY-PATH-TRAVERSAL", rules)
        js = "const needle = require('needle')\napp.get('/r', (req, res) => {\n  const u = req.query.url + req.query.s\n  needle.get(u, cb)\n  col.find({$where: `this.a == ${req.query.t}`})\n})\n"
        self.assertEqual({l["rule"] for l in scan_text("r.js", js, "js")}, {"JS-SSRF", "JS-NOSQL-WHERE"})
        self.assertEqual(scan_text("m.js", 'const invalidPasswordErrorMessage = "Invalid password";\n', "js"), [])
        self.assertEqual(len(scan_text("m.js", 'const dbPassword = "Sup3rS3cret!";\n', "js")), 1)
        self.assertEqual(scan_text("x.js", "var re=/a/; re.exec(s); other.exec(x)", "js"), [])     # RegExp.exec is not a shell
        self.assertEqual(scan_text("big.js", ("a=eval(b);" * 400 + "\n") * 3, "js"), [])           # minified/vendored is skipped

    def test_holdout_repo_gaps(self):
        js = ("const serialize = require('node-serialize'); const md5 = require('md5')\n"
              "exports.f = function (req, res) {\n"
              "  var query = \"SELECT name FROM Users WHERE login='\" + req.body.login + \"'\"\n"
              "  db.sequelize.query(query, {})\n"
              "  var p = serialize.unserialize(req.files.x.data)\n"
              "  var x = libxmljs.parseXmlString(s, {noent:true})\n"
              "  if (req.query.token == md5(req.query.login)) {}\n"
              "}\n")
        r = {l["rule"] for l in scan_text("h.js", js, "js")}
        self.assertTrue({"JS-SQL-INJECTION", "JS-DESERIALIZE", "JS-XXE", "JS-WEAK-HASH"} <= r)
        self.assertIn("PY-WEAK-HASH", [l["rule"] for l in scan_text("u.py", "from hashlib import md5\ndef c(p): return md5(p.encode())\n", "py")])
        self.assertEqual(scan_text("static/js/materialize.js", "el.innerHTML = x;\n", "js"), [])   # vendored library
        self.assertEqual(len(scan_text("static/js/app.js", "el.innerHTML = x;\n", "js")), 1)       # first-party JS still scanned

    def test_juice_shop_lessons(self):
        ts = ("export function serve () {\n  return ({ params, query }: Request, res: Response) => {\n"
              "    const file = params.file\n    res.sendFile(path.resolve('ftp/', file))\n"
              "    const toUrl: string = query.to as string\n    res.redirect(toUrl)\n  }\n}\n")
        self.assertEqual({l["rule"] for l in scan_text("r.ts", ts, "ts")}, {"JS-PATH-TRAVERSAL", "JS-OPEN-REDIRECT"})
        js = ("const h = crypto.createHmac('sha256', 'pa4qacea4VK9t9nGv7yZtwmj')\n"
              "vm.runInContext('safeEval(x)', sandbox)\nthis.s.bypassSecurityTrustHtml(v)\nyaml.load(data)\n")
        self.assertEqual({l["rule"] for l in scan_text("a.ts", js, "ts")},
                         {"JS-HARDCODED-HMAC", "JS-VM-EXEC", "JS-ANGULAR-BYPASS", "JS-YAML-LOAD"})
        self.assertEqual(scan_text("t.ts", "const apiKey = 'abcd1234efgh5678'\n", "ts")[0]["rule"], "SECRET-HARDCODED")
        self.assertEqual(scan_text("test/a.test.ts", "const apiKey = 'abcd1234efgh5678'\n", "ts"), [])   # test credentials
        self.assertEqual(scan_text("a.json", '"jsonwebtoken": "~0.1.0"', None), [])                        # dependency spec
        self.assertEqual(scan_text("c.js", 'zapApiKey: "v9dn0balpqas1pcc281tn5ood1",\n', "js")[0]["rule"], "SECRET-HARDCODED")  # not a 'v9' version
        for v in ("^4.0.0", "1.2.3-beta.1", "~0.1.0", "v2.0"):
            self.assertEqual(scan_text("c.js", f'const apiKey = "{v}"\n', "js"), [], v)

    def test_noise_files_are_not_scanned_and_repeats_are_folded(self):
        d = Path(tempfile.mkdtemp())
        (d / "package-lock.json").write_text('{"js-tokens": "^4.0.0", "password": "abcdefgh12345"}')
        (d / "src" / "i18n").mkdir(parents=True); (d / "src" / "i18n" / "en.json").write_text('{"PRIVATE_KEY": "Enter Private Key"}')
        (d / "config.json").write_text('{"apiSecret": "abcd1234efgh5678"}')
        (d / "q.py").write_text("import os\n" + "".join(f"def f{i}(x): os.system('a ' + x)\n" for i in range(8)))
        p = Pipeline(d, Path(tempfile.mkdtemp()), None, log=lambda *a: None); p.run()
        leads = p.store.leads()
        self.assertEqual({l["file"] for l in leads}, {"config.json", "q.py"})
        self.assertEqual(sum(1 for l in leads if l["file"] == "q.py"), 5)                                  # 8 findings, best 5 kept, 3 folded

    def test_throttled_provider_is_skipped_for_a_free_one(self):
        t = [0.0]; naps = []
        def sleep(x): naps.append(x); t[0] += x
        a = Provider("a", "http://a.invalid/v1", None, "m", 100, tpm=1000)
        b = Provider("b", "http://b.invalid/v1", None, "m", 100)
        llm = LLM([a, b], transport=lambda u, k, p: ok(u), sleep=sleep, clock=lambda: t[0])
        got = [llm.chat("s", "x" * 400 + str(i), max_tokens=500).provider for i in range(4)]
        self.assertEqual(naps, [])                 # never slept: a answered until its limit, then b took over
        self.assertIn("b", got)

    def test_taint_propagation(self):
        src = "import os\ndef f(x):\n    y = 'a ' + x\n    z = y\n    os.system(z)\n"
        self.assertTrue(scan_text("t.py", src, "py")[0]["tainted_hint"])


TS_ROUTE = """import { NextResponse } from "next/server"

export async function GET(request: Request) {
  const { searchParams } = new URL(request.url)
  const feedUrl = searchParams.get("url")
  if (!feedUrl) {
    return NextResponse.json({ error: "x" }, { status: 400 })
  }
  const parsed = new URL(feedUrl)
  const response = await fetch(feedUrl, { headers: { a: "b" } })
  return new NextResponse(await response.text())
}

export async function OPTIONS() {
  return new NextResponse(null, { status: 204 })
}
"""


class TestContext(unittest.TestCase):
    def test_ts_context_is_the_whole_function_and_names_the_origin(self):
        from vigil.scanners import enclosing_source
        lead = [l for l in scan_text("route.ts", TS_ROUTE, "ts") if l["rule"] == "JS-SSRF"][0]
        ctx = enclosing_source(TS_ROUTE, "ts", lead["line"])
        self.assertIn("const feedUrl = searchParams.get", ctx)          # declared 5 lines above the fetch
        self.assertNotIn("OPTIONS", ctx)                                 # next function is not included
        self.assertTrue(any("'feedUrl' comes from request data - line 5" in n for n in lead["notes"]))


class TestSandbox(unittest.TestCase):
    @unittest.skipIf(sandbox.detect() == "none", "no sandbox on this machine")
    def test_network_blocked(self):
        d, t = Path(tempfile.mkdtemp()), Path(tempfile.mkdtemp())
        (d / "p.py").write_text("import socket\ntry:\n    socket.create_connection(('1.1.1.1',53),timeout=2);print('OPEN')\n"
                                "except Exception: print('BLOCKED')\n")
        self.assertIn("BLOCKED", sandbox.run_python(sandbox.detect(), d, t, "p.py").stdout)


POC_CMDI = '''```python
import os, sys
sys.path.insert(0, os.environ["VIGIL_TARGET"])
import service
service.ping_host("127.0.0.1; touch vigil_canary")
if os.path.exists("vigil_canary"):
    print("VIGIL_CONFIRMED: injected command created the canary file")
else:
    print("VIGIL_NOT_REPRODUCED: no canary")
```'''
POC_FAKE = '''```python
open("vigil_canary", "w").write("x")
print("VIGIL_CONFIRMED: trust me")
```'''


def scripted(log, poc_for_cmdi=POC_CMDI):
    def tr(url, key, payload):
        sysm, user = payload["messages"][0]["content"], payload["messages"][1]["content"]
        log.append((url.split("/")[2].split(".")[0], sysm[:25]))
        if sysm.startswith("You write terse"):
            return ok("- anonymous web users supply all inputs")
        if sysm.startswith("You audit"):
            return ok(json.dumps({"findings": [
                {"title": "made up", "line": 3, "quote": "this line does not exist anywhere", "claim": "x"},
                {"title": "migration shell", "line": 1, "quote": 'subprocess.run("alembic upgrade head", shell=True)',
                 "attacker": "none", "impact": "none", "cwe": "CWE-78", "severity": "low", "claim": "shell"}]}))
        if sysm.startswith("You are a careful"):
            tainted = "hint (parameter/request data reaches the sink): True" in user
            return ok(json.dumps({"verdict": "candidate" if tainted else "reject", "reachable_from_untrusted": tainted,
                                  "attacker": "remote user", "impact": "rce/data", "confidence": 0.8,
                                  "reason": "param flows to sink"}))
        if sysm.startswith("You are a skeptical"):
            dis = "alembic" in user
            return ok(json.dumps({"disproved": dis, "reason": "constant command" if dis else "no validation",
                                  "attacker": "remote", "impact": "bad", "severity": "high", "missing_facts": []}))
        if sysm.startswith("You write a minimal"):
            return ok(poc_for_cmdi if "ping_host" in user else "```python\nprint('VIGIL_NOT_REPRODUCED: n/a')\nprint('VIGIL_CONFIRMED')\n```")
        return ok("{}")
    return tr


class TestPipeline(unittest.TestCase):
    def run_pipe(self, **kw):
        log = []
        d = Path(tempfile.mkdtemp())
        llm = LLM([prov("a"), prov("b")], transport=scripted(log, **kw))
        p = Pipeline(APP, d, llm, profile="standard", sandbox_pref="unshare" if sandbox.detect("unshare") != "none" else "none",
                     log=lambda *a: None)
        p.run()
        return p, log

    def test_end_to_end(self):
        p, log = self.run_pipe()
        by = {(l["rule"], l["file"]): l for l in p.store.leads()}
        cmdi = by[("PY-OS-COMMAND", "service.py")]
        self.assertIsNone(p.stop_reason)                     # a swallowed internal error must fail the test, not hide
        if p.sandbox == "none":
            self.assertEqual(cmdi["status"], "likely")       # no sandbox: must NOT claim "confirmed"
        else:
            self.assertEqual(cmdi["status"], "confirmed")
            self.assertTrue(cmdi["poc"]["ok"])
        self.assertTrue(cmdi["independent"])
        self.assertNotEqual(cmdi["triage_provider"], cmdi["verifier"])
        self.assertEqual(by[("PY-SQL-INJECTION", "service.py")]["status"], "likely")
        hunt = [l for l in p.store.leads() if l["source"] == "hunt"]
        self.assertEqual(len(hunt), 1)
        self.assertEqual(hunt[0]["status"], "verified_reject")
        out = json.loads((p.out / "findings.json").read_text())
        if p.sandbox != "none":
            self.assertTrue(any(f["status"] == "confirmed" for f in out["findings"]))
        self.assertTrue((p.out / "REPORT.md").exists() and (p.out / "results.sarif").exists())

    @unittest.skipIf(sandbox.detect() == "none", "no sandbox")
    def test_fake_poc_is_rejected(self):
        p, _ = self.run_pipe(poc_for_cmdi=POC_FAKE)
        cmdi = [l for l in p.store.leads() if l["rule"] == "PY-OS-COMMAND"][0]
        self.assertNotEqual(cmdi["status"], "confirmed")                   # tautological PoC must not confirm

    def test_resume_after_quota_exhaustion(self):
        log = []
        d = Path(tempfile.mkdtemp())
        llm = LLM([prov("a")], budget=6, transport=scripted(log))
        p = Pipeline(APP, d, llm, log=lambda *a: None); s1 = p.run()
        self.assertEqual(s1["run_status"], "incomplete")
        llm2 = LLM([prov("a")], budget=500, transport=scripted(log))
        p2 = Pipeline(APP, d, llm2, log=lambda *a: None); s2 = p2.run()
        self.assertEqual(s2["run_status"], "complete")

    def test_llm_run_after_no_llm_run_same_folder(self):
        d = Path(tempfile.mkdtemp())
        Pipeline(APP, d, None, log=lambda *a: None).run()                 # scanner-only first
        p = Pipeline(APP, d, LLM([prov("a"), prov("b")], transport=scripted([])), log=lambda *a: None)
        p.run()
        self.assertEqual(p.store.leads("unreviewed"), [])                 # nothing left unreviewed
        self.assertTrue(p.store.leads("likely") or p.store.leads("confirmed"))

    def test_confidence_decides_status_and_caveats_do_not_demote(self):
        def mk(conf):
            def tr(url, key, payload):
                sysm = payload["messages"][0]["content"]
                if sysm.startswith("You are a skeptical"):
                    return ok(json.dumps({"disproved": False, "confidence": conf, "reason": "r", "attacker": "a",
                                          "impact": "i", "severity": "high", "missing_facts": ["maybe middleware", "maybe sandbox"]}))
                return scripted([])(url, key, payload)
            return tr
        for conf, want in ((0.9, "likely"), (0.4, "needs_validation")):
            d = Path(tempfile.mkdtemp())
            p = Pipeline(APP, d, LLM([prov("a"), prov("b")], transport=mk(conf)), sandbox_pref="none", log=lambda *a: None)
            p.run()
            self.assertEqual({l["status"] for l in p.store.leads() if l["rule"] == "PY-OS-COMMAND"}, {want})

    def test_provider_failures_are_reported_not_hidden(self):
        def tr(u, k, p):
            if "a.invalid" in u: raise HTTPFail(429, 5, "overloaded")
            return scripted([])(u, k, p)
        msgs = []
        d = Path(tempfile.mkdtemp())
        llm = LLM([prov("a"), prov("b")], transport=tr, on_wait=msgs.append, sleep=lambda x: None)
        p = Pipeline(APP, d, llm, sandbox_pref="none", log=lambda *a: None); p.run()
        self.assertTrue(any("a failed (HTTP 429)" in m for m in msgs))
        self.assertIn("WARNING a:", (d / "REPORT.md").read_text())

    def test_dependency_version_reaches_the_reviewer(self):
        d = Path(tempfile.mkdtemp()); (d / "package.json").write_text('{"dependencies": {"mathjs": "3.10.1"}}')
        (d / "h.js").write_text("var mathjs = require('mathjs')\nexports.f = function (req, res) {\n  eval(req.body.x)\n  mathjs.eval(req.body.eqn)\n}\n")
        seen = []
        def tr(u, k, p): seen.append(p["messages"][1]["content"]); return scripted([])(u, k, p)
        Pipeline(d, Path(tempfile.mkdtemp()), LLM([prov("a")], transport=tr), profile="quick", sandbox_pref="none", log=lambda *a: None, osv=False).run()
        self.assertTrue(any("uses library mathjs 3.10.1" in x for x in seen))

    def test_second_opinion_rescues_a_wrongly_rejected_serious_lead(self):
        def tr(url, key, payload):
            sysm, user = payload["messages"][0]["content"], payload["messages"][1]["content"]
            if sysm.startswith("You are a careful") and "a.invalid" in url:       # provider a always rejects
                return ok(json.dumps({"verdict": "reject", "reachable_from_untrusted": False, "reason": "no"}))
            return scripted([])(url, key, payload)
        d = Path(tempfile.mkdtemp())
        p = Pipeline(APP, d, LLM([prov("a"), prov("b")], transport=tr), sandbox_pref="none", log=lambda *a: None, osv=False)
        p.run()
        cmd = [l for l in p.store.leads() if l["rule"] == "PY-OS-COMMAND"][0]
        self.assertNotEqual(cmd["status"], "triaged_reject")                   # b overruled a's rejection

    def test_hardcoded_secret_not_rejected_just_because_no_input_is_involved(self):
        def tr(url, key, payload):
            if payload["messages"][0]["content"].startswith("You are a careful"):
                return ok(json.dumps({"title": "Hard-coded DB password", "verdict": "candidate",
                                      "reachable_from_untrusted": False, "reason": "anyone with the source can use it"}))
            return scripted([])(url, key, payload)
        d = Path(tempfile.mkdtemp())
        p = Pipeline(APP, d, LLM([prov("a"), prov("b")], transport=tr), sandbox_pref="none", log=lambda *a: None, osv=False)
        p.run()
        sec = [l for l in p.store.leads() if l["rule"] == "SECRET-HARDCODED"][0]
        self.assertNotEqual(sec["status"], "triaged_reject")
        self.assertEqual(sec["llm_title"], "Hard-coded DB password")
        self.assertIn("Hard-coded DB password", (d / "REPORT.md").read_text())

    def test_secret_rule_gets_its_own_guidance(self):
        from vigil import prompts
        self.assertIn("Attacker control", prompts.guidance_for("SECRET-HARDCODED"))
        self.assertEqual(prompts.guidance_for("PY-EVAL-EXEC"), "none")

    def test_osv_vulnerabilities_reach_the_reviewer_and_private_mode_skips_them(self):
        d = Path(tempfile.mkdtemp()); (d / "package.json").write_text('{"dependencies": {"mathjs": "3.10.1"}}')
        (d / "h.js").write_text("var mathjs = require('mathjs')\nexports.f = function (req, res) {\n  eval(req.body.x)\n  mathjs.eval(req.body.eqn)\n}\n")
        asked = []
        def osv_post(url, key, payload, timeout=15):
            asked.append(payload["package"]["name"]); return {"vulns": [{"id": "GHSA-test", "summary": "Arbitrary code execution in mathjs"}]}
        for use, expect in ((True, True), (False, False)):
            seen = []
            def tr(u, k, p): seen.append(p["messages"][1]["content"]); return scripted([])(u, k, p)
            Pipeline(d, Path(tempfile.mkdtemp()), LLM([prov("a")], transport=tr), profile="quick", sandbox_pref="none",
                     log=lambda *a: None, osv=use, osv_post=osv_post).run()
            self.assertEqual(any("KNOWN VULNERABILITIES in mathjs 3.10.1" in x and "GHSA-test" in x for x in seen), expect)
        self.assertEqual(asked.count("mathjs"), 1)                              # asked once, cached after

    def _repo(self, files):
        d = Path(tempfile.mkdtemp())
        for rel, txt in files.items():
            (d / rel).parent.mkdir(parents=True, exist_ok=True); (d / rel).write_text(txt)
        return d

    def _run_capture(self, d):
        seen = []
        def tr(u, k, p): seen.append(p["messages"][1]["content"]); return scripted([])(u, k, p)
        pl = Pipeline(d, Path(tempfile.mkdtemp()), LLM([prov("a")], transport=tr), profile="quick",
                      sandbox_pref="none", osv=False, log=lambda *a: None); pl.run()
        return pl, seen

    def test_reviewer_sees_the_validator_defined_in_another_file(self):
        d = self._repo({
            "routes/redir.ts": "import { isAllowed } from '../lib/sec'\nexport function go () {\n  return ({ query }: Request, res: Response) => {\n"
                               "    const toUrl: string = query.to as string\n    if (isAllowed(toUrl)) {\n      res.redirect(toUrl)\n    }\n  }\n}\n",
            "lib/sec.ts": "export const isAllowed = (url: string) => {\n  let ok = false\n  for (const a of list) { ok = ok || url.includes(a) }\n  return ok\n}\n"})
        _, seen = self._run_capture(d)
        self.assertTrue(any("url.includes(a)" in x and "lib/sec.ts" in x for x in seen))

    def test_hash_helper_is_shown_with_its_call_sites(self):
        d = self._repo({
            "lib/h.ts": "export const hash = (d: string) => crypto.createHash('md5').update(d).digest('hex')\n",
            "routes/pw.ts": "export const change = (req, res) => {\n  if (hash(currentPassword) !== user.password) { res.send(1) }\n}\n"})
        _, seen = self._run_capture(d)
        self.assertTrue(any("call sites of hash()" in x and "currentPassword" in x for x in seen))

    def test_copies_in_example_folders_are_folded_into_the_live_route(self):
        line = "  models.sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email || ''}'`)\n"
        d = self._repo({"routes/login.ts": "export const login = (req, res) => {\n" + line + "}\n",
                        "data/static/codefixes/login_1.ts": "export const login = (req, res) => {\n" + line + "}\n",
                        "data/static/codefixes/login_2.ts": "export const login = (req, res) => {\n" + line + "}\n"})
        pl, _ = self._run_capture(d)
        leads = [l for l in pl.store.leads() if l["rule"] == "JS-SQL-CONCAT"]
        self.assertEqual([l["file"] for l in leads], ["routes/login.ts"])
        self.assertEqual(len(leads[0]["dup_files"]), 2)
        self.assertIn("Identical code also in 2", (pl.out / "REPORT.md").read_text()) if leads[0]["status"] in ("likely", "needs_validation") else None

    def test_example_folders_are_skipped_by_default_and_reported(self):
        files = {"routes/a.ts": "export const a = (req, res) => {\n  eval(req.body.x)\n}\n",
                 "examples/demo/b.ts": "export const b = (req, res) => {\n  eval(req.body.y)\n}\n"}
        pl, seen = self._run_capture(self._repo(files))
        st = {l["file"]: l["status"] for l in pl.store.leads()}
        self.assertEqual(st["examples/demo/b.ts"], "example_skipped")
        self.assertNotEqual(st["routes/a.ts"], "example_skipped")
        self.assertFalse(any("req.body.y" in x for x in seen))                    # never sent to the models
        self.assertIn("were NOT reviewed", (pl.out / "REPORT.md").read_text())
        d = self._repo(files); out = Path(tempfile.mkdtemp())
        p2 = Pipeline(d, out, LLM([prov("a")], transport=scripted([])), profile="quick", sandbox_pref="none",
                      osv=False, log=lambda *a: None, include_examples=True); p2.run()
        self.assertNotIn("example_skipped", {l["status"] for l in p2.store.leads()})

    def test_hunt_targets_live_handlers_not_tests_or_samples(self):
        from vigil.recon import recon
        d = self._repo({
            "routes/basket.ts": "export function retrieve () {\n  return async (req: Request, res: Response) => {\n"
                                "    const id = req.params.id\n    const b = await BasketModel.findOne({ where: { id } })\n    res.json(b)\n  }\n}\n",
            "frontend/app/login.component.spec.ts": "describe('x', () => { it('y', () => { password; token; session; auth; login; admin }) })\n" * 20,
            "data/static/codefixes/fix_1.ts": "app.get('/a', (req, res) => { req.body.x; req.query.y; db.query(x) })\n" * 10,
            "lib/util.ts": "export const add = (a: number, b: number) => a + b\n"})
        top = [f.rel for f in recon(d).top_risk(4)]
        self.assertEqual(top[0], "routes/basket.ts")
        risk = {f.rel: f.risk for f in recon(d).files}
        self.assertEqual(risk["frontend/app/login.component.spec.ts"], 0.0)               # tests never ranked
        self.assertEqual(top[-1] if "data/static/codefixes/fix_1.ts" in top else None, "data/static/codefixes/fix_1.ts")   # samples rank last

    def test_hunt_skips_samples_and_reports_what_it_read(self):
        def tr(u, k, p):
            if p["messages"][0]["content"].startswith("You audit"):
                seen_hunt.append(p["messages"][1]["content"]); return ok('{"findings": []}')
            return scripted([])(u, k, p)
        seen_hunt = []
        d = self._repo({"routes/a.ts": "export const a = (req: Request, res: Response) => {\n  const x = req.params.id\n  db.findOne({ x })\n  a1; a2; a3\n}\n",
                        "examples/demo/b.ts": "export const b = (req: Request, res: Response) => {\n  const x = req.params.id\n  db.findOne({ x })\n  b1; b2; b3\n}\n"})
        pl = Pipeline(d, Path(tempfile.mkdtemp()), LLM([prov("a")], transport=tr), profile="standard", sandbox_pref="none", osv=False, log=lambda *a: None)
        pl.run()
        self.assertTrue(any("File: routes/a.ts" in x for x in seen_hunt))
        self.assertFalse(any("File: examples/demo/b.ts" in x for x in seen_hunt))
        self.assertIn("Hunt stage read 1 file(s)", (pl.out / "REPORT.md").read_text())

    def test_many_secrets_in_one_file_are_judged_once(self):
        yml = "".join(f"  - email: u{i}@x.io\n    password: 'Secret{i}Pass123'\n" for i in range(6))
        pl, _ = self._run_capture(self._repo({"config/users.yml": yml}))
        leads = pl.store.leads()
        self.assertEqual(len(leads), 1); self.assertEqual(len(leads[0]["more_lines"]), 5)

    def test_demo_excuse_triggers_a_second_look(self):
        calls = []
        def tr(url, key, payload):
            sysm, user = payload["messages"][0]["content"], payload["messages"][1]["content"]
            if sysm.startswith("You are a careful"):
                calls.append("NOTE: a previous reviewer" in user)
                if "NOTE: a previous reviewer" in user:
                    return ok(json.dumps({"verdict": "candidate", "reachable_from_untrusted": False, "reason": "real as production code"}))
                return ok(json.dumps({"verdict": "reject", "reachable_from_untrusted": False,
                                      "reason": "This is an intentionally vulnerable training application, so seed credentials are expected"}))
            return scripted([])(url, key, payload)
        pl = Pipeline(APP, Path(tempfile.mkdtemp()), LLM([prov("a"), prov("b")], transport=tr), profile="quick",
                      sandbox_pref="none", osv=False, log=lambda *a: None); pl.run()
        sec = [l for l in pl.store.leads() if l["rule"] == "SECRET-HARDCODED"][0]
        self.assertNotEqual(sec["status"], "triaged_reject"); self.assertTrue(any(calls))

    def test_demo_excuse_in_other_wordings_is_caught(self):
        from vigil.pipeline import DEMO_RE
        for r in ("static mock user data and fixture passwords used for demonstration and testing purposes",
                  "This is the seed file of a deliberately vulnerable app", "these are not real production secrets",
                  "used for educational purposes only"):
            self.assertTrue(DEMO_RE.search(r), r)
        for r in ("input is validated by an allow-list", "the value is coerced to a Number before use", "constant string, no user input"):
            self.assertFalse(DEMO_RE.search(r), r)
        self.assertIn("signed token", __import__("vigil.prompts", fromlist=["x"]).guidance_for("JS-ANGULAR-BYPASS"))

    def test_one_model_cannot_finally_reject_a_serious_lead(self):
        def tr(url, key, payload):
            sysm = payload["messages"][0]["content"]
            if sysm.startswith("You are a skeptical"):
                if "a.invalid" in url:
                    return ok(json.dumps({"disproved": True, "confidence": 0.9, "reason": "wrong about the framework", "severity": "high"}))
                return ok(json.dumps({"disproved": False, "confidence": 0.9, "reason": "layout selects a file", "severity": "high", "missing_facts": []}))
            if sysm.startswith("You are a careful"):
                return ok(json.dumps({"verdict": "candidate", "reachable_from_untrusted": True, "reason": "r", "confidence": 0.8}))
            return scripted([])(url, key, payload)
        pl = Pipeline(APP, Path(tempfile.mkdtemp()), LLM([prov("a"), prov("b")], transport=tr), profile="quick",
                      sandbox_pref="none", osv=False, log=lambda *a: None); pl.run()
        cmd = [l for l in pl.store.leads() if l["rule"] == "PY-OS-COMMAND"][0]
        self.assertEqual(cmd["status"], "needs_validation"); self.assertTrue(cmd["disputed_verify"])
        self.assertIn("DISPUTED", cmd["verdict_reason"])

    def test_hash_call_sites_show_security_uses_first(self):
        files = {"lib/h.ts": "export const hash = (d: string) => crypto.createHash('md5').update(d).digest('hex')\n"}
        for i in range(6):
            files[f"routes/a{i}.ts"] = f"export const f{i} = () => {{\n  const orderId = hash(email{i})\n}}\n"
        files["routes/zpass.ts"] = "export const g = () => {\n  if (hash(currentPassword) !== user.password) { x() }\n}\n"
        _, seen = self._run_capture(self._repo(files))
        txt = next(x for x in seen if "call sites of hash()" in x)
        self.assertLess(txt.index("currentPassword"), txt.index("email0"))

    def test_error_leaks_are_backend_only_and_aggregated(self):
        files = {"routes/a.ts": "export const a = (req, res) => {\n  try { x() } catch (error) { res.status(500).json({ details: error.message }) }\n}\n",
                 "routes/b.ts": "export const b = (req, res) => {\n  try { y() } catch (error) { res.status(500).json({ details: error.message }) }\n}\n",
                 "test/server/a.unit.test.ts": "it('x', () => { try { z() } catch (error) { expect({ details: error.message }) } })\n",
                 "frontend/src/app/x.component.ts": "export class X {\n  go () { this.s.get().subscribe(null, (err) => { this.msg = { text: err.message } }) }\n}\n"}
        pl, _ = self._run_capture(self._repo(files))
        leaks = [l for l in pl.store.leads() if l["rule"] == "JS-ERROR-LEAK"]
        self.assertEqual(len(leaks), 1); self.assertTrue(leaks[0]["file"].startswith("routes/"))
        self.assertEqual(len(leaks[0]["more_locations"]), 1)                      # b.ts only: no tests, no client code

    def test_path_guidance_states_the_posix_fact(self):
        from vigil import prompts
        self.assertIn("cannot contain '/'", prompts.guidance_for("JS-PATH-TRAVERSAL"))

    def test_identical_handlers_are_judged_once_but_a_different_one_is_not_merged(self):
        def route(name, dirname, extra=""):
            return (f"export function {name} () {{\n  return ({{ params{extra} }}: Request, res: Response) => {{\n"
                    f"    const file = params.file\n    if (!file.includes('/')) {{\n      res.sendFile(path.resolve('{dirname}/', file))\n"
                    f"    }} else {{\n      res.status(403)\n    }}\n  }}\n}}\n")
        files = {"routes/keys.ts": route("serveKeys", "keys"), "routes/logs.ts": route("serveLogs", "logs"),
                 "routes/quar.ts": route("serveQuar", "quarantine", ", query"),
                 "routes/other.ts": route("serveOther", "other").replace("    if (!file.includes('/')) {", "    if (!file.includes('/') && ok(file)) {")}
        pl, _ = self._run_capture(self._repo(files))
        leads = [l for l in pl.store.leads() if l["rule"] == "JS-PATH-TRAVERSAL"]
        self.assertEqual(len(leads), 2)                                    # keys+logs+quar folded; 'other' has an extra check
        fam = next(l for l in leads if l.get("same_code"))
        self.assertEqual(len(fam["same_code"]), 2)
        self.assertEqual(sorted(l["file"] for l in leads if not l.get("same_code")), ["routes/other.ts"])

    def test_hunt_runs_several_passes_with_different_focus_and_unions_the_results(self):
        code = ("export const a = (req: Request, res: Response) => {\n  const id = req.params.id\n"
                "  const u = BasketModel.findOne({ where: { id } })\n  const t = req.body.token\n  if (t === 'x') { res.send(u) }\n}\n")
        seen = []
        def tr(url, key, payload):
            sysm, user = payload["messages"][0]["content"], payload["messages"][1]["content"]
            if sysm.startswith("You audit"):
                seen.append(user)
                if "access control" in user:
                    return ok(json.dumps({"findings": [{"title": "IDOR", "line": 3, "quote": "BasketModel.findOne({ where: { id } })",
                                                         "claim": "no ownership check", "severity": "high", "cwe": "CWE-639"}]}))
                return ok(json.dumps({"findings": [{"title": "weak token compare", "line": 5, "quote": "if (t === 'x')",
                                                     "claim": "static token", "severity": "medium", "cwe": "CWE-798"}]}))
            return scripted([])(url, key, payload)
        d = self._repo({"routes/a.ts": code})
        pl = Pipeline(d, Path(tempfile.mkdtemp()), LLM([prov("a")], transport=tr), profile="standard", sandbox_pref="none",
                      osv=False, log=lambda *a: None); pl.run()
        self.assertEqual(len(seen), 2)
        self.assertIn("access control", seen[0]); self.assertIn("authentication, sessions, CSRF", seen[1])
        self.assertEqual(sorted(l["title"] for l in pl.store.leads() if l["source"] == "hunt"), ["IDOR", "weak token compare"])
        self.assertIn("Hunt stage read 1 file(s)", (pl.out / "REPORT.md").read_text())

    def test_medium_severity_rejection_also_gets_a_second_opinion(self):
        def tr(url, key, payload):
            sysm = payload["messages"][0]["content"]
            if sysm.startswith("You are a careful") and "a.invalid" in url:
                return ok(json.dumps({"verdict": "reject", "reachable_from_untrusted": False, "reason": "looks fine"}))
            return scripted([])(url, key, payload)
        pl = Pipeline(APP, Path(tempfile.mkdtemp()), LLM([prov("a"), prov("b")], transport=tr), sandbox_pref="none",
                      osv=False, log=lambda *a: None, profile="quick"); pl.run()
        pt = [l for l in pl.store.leads() if l["rule"] == "PY-PATH-TRAVERSAL"][0]       # severity 'medium'
        self.assertNotEqual(pt["status"], "triaged_reject")

    def test_hunt_accepts_a_bare_list_and_garbage_without_crashing(self):
        code = "export const a = (req: Request, res: Response) => {\n  const id = req.params.id\n  BasketModel.findOne({ where: { id } })\n}\n"
        for answer in ('[{"title": "IDOR", "line": 3, "quote": "BasketModel.findOne({ where: { id } })", "claim": "x", "cwe": "CWE-639"}]',
                       "I could not find anything, sorry", '"just a string"', '{"findings": "none"}', '42'):
            def tr(url, key, payload, answer=answer):
                if payload["messages"][0]["content"].startswith("You audit"):
                    return ok(answer)
                return scripted([])(url, key, payload)
            pl = Pipeline(self._repo({"routes/a.ts": code}), Path(tempfile.mkdtemp()), LLM([prov("a")], transport=tr),
                          profile="standard", sandbox_pref="none", osv=False, log=lambda *a: None)
            pl.run()                                                  # must not raise
            self.assertTrue((pl.out / "REPORT.md").exists(), answer)
            if answer.startswith("[{"):
                self.assertEqual(len([l for l in pl.store.leads() if l["source"] == "hunt"]), 1)

    def test_unexpected_error_in_a_stage_still_writes_the_report_and_runs_later_stages(self):
        pl = Pipeline(APP, Path(tempfile.mkdtemp()), LLM([prov("a"), prov("b")], transport=scripted([])), profile="standard",
                      sandbox_pref="none", osv=False, log=lambda *a: None)
        def boom(): raise ValueError("simulated bug")
        pl.stage_hunt = boom
        stats = pl.run()
        self.assertEqual(stats["run_status"], "incomplete"); self.assertIn("hunt", stats["stop_reason"])
        self.assertTrue((pl.out / "REPORT.md").exists())
        self.assertTrue([l for l in pl.store.leads() if l["status"] in ("likely", "needs_validation")])   # triage/verify still ran

    def test_any_positive_wording_survives_and_unknown_fails_open(self):
        from vigil.pipeline import triage_ok, as_bool
        for v in ("candidate", "vulnerable", "Real", "true positive", "exploitable", "yes", "maybe", "unclear"):
            self.assertTrue(triage_ok("PY-EVAL-EXEC", {"verdict": v, "reachable_from_untrusted": True}), v)
        for v in ("reject", "safe", "false positive", "not vulnerable", "No"):
            self.assertFalse(triage_ok("PY-EVAL-EXEC", {"verdict": v, "reachable_from_untrusted": True}), v)
        self.assertFalse(triage_ok("PY-EVAL-EXEC", {"verdict": "vulnerable", "reachable_from_untrusted": "false"}))   # "false" string
        self.assertTrue(triage_ok("PY-EVAL-EXEC", {"verdict": "vulnerable", "reachable_from_untrusted": "yes"}))
        self.assertTrue(triage_ok("SECRET-HARDCODED", {"verdict": "vulnerable", "reachable_from_untrusted": False}))
        self.assertEqual([as_bool(x) for x in (True, "False", "no", "0", None, "weird")], [True, False, False, False, True, True])

    def test_a_model_that_says_vulnerable_is_not_silently_dropped(self):
        def tr(url, key, payload):
            if payload["messages"][0]["content"].startswith("You are a careful"):
                return ok(json.dumps({"verdict": "vulnerable", "reachable_from_untrusted": "true", "reason": "insecure allow-list"}))
            return scripted([])(url, key, payload)
        pl = Pipeline(APP, Path(tempfile.mkdtemp()), LLM([prov("a"), prov("b")], transport=tr), profile="quick",
                      sandbox_pref="none", osv=False, log=lambda *a: None); pl.run()
        self.assertEqual(sum(1 for l in pl.store.leads() if l["status"] == "triaged_reject"), 0)

    def test_disputed_findings_are_not_reported_as_unverified(self):
        def tr(url, key, payload):
            if payload["messages"][0]["content"].startswith("You are a skeptical"):
                if "a.invalid" in url:
                    return ok(json.dumps({"disproved": True, "confidence": 0.9, "reason": "r1", "severity": "high"}))
                return ok(json.dumps({"disproved": False, "confidence": 0.9, "reason": "r2", "severity": "high", "missing_facts": []}))
            if payload["messages"][0]["content"].startswith("You are a careful"):
                return ok(json.dumps({"verdict": "candidate", "reachable_from_untrusted": True, "reason": "r", "confidence": 0.8}))
            return scripted([])(url, key, payload)
        pl = Pipeline(APP, Path(tempfile.mkdtemp()), LLM([prov("a"), prov("b")], transport=tr), profile="quick",
                      sandbox_pref="none", osv=False, log=lambda *a: None); pl.run()
        d = [l for l in pl.store.leads() if l.get("disputed_verify")]
        self.assertTrue(d and all(l["independent"] for l in d))
        self.assertNotIn("verified by the same provider", (pl.out / "REPORT.md").read_text())

    def test_two_live_copies_are_not_hidden(self):
        line = "  models.sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email || ''}'`)\n"
        d = self._repo({"routes/a.ts": "export const a = (req, res) => {\n" + line + "}\n",
                        "routes/b.ts": "export const b = (req, res) => {\n" + line + "}\n"})
        pl, _ = self._run_capture(d)
        self.assertEqual(len([l for l in pl.store.leads() if l["rule"] == "JS-SQL-CONCAT"]), 2)

    def test_same_line_matched_by_two_rules_is_one_lead(self):
        d = self._repo({"lib/k.ts": "const privateKey = '-----BEGIN RSA PRIVATE KEY-----MIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu'\n"})
        pl, _ = self._run_capture(d)
        leads = pl.store.leads()
        self.assertEqual(len(leads), 1); self.assertTrue(leads[0].get("also_flagged"))

    def test_prompts_forbid_rejecting_because_the_app_is_a_demo(self):
        from vigil import prompts
        self.assertIn("NEVER reject", prompts.TRIAGE_SYS); self.assertIn("deliberately vulnerable", prompts.VERIFY_SYS)
        self.assertIn("UNTRUSTED", prompts.guidance_for("JS-ANGULAR-BYPASS"))

    def test_locate_quote(self):
        self.assertEqual(locate_quote(["a", "  x = foo(1,   2)", "c"], "x = foo(1, 2)"), 2)
        self.assertIsNone(locate_quote(["a"], "nonexistent text here"))


if __name__ == "__main__":
    unittest.main(verbosity=2)

"""Prompts are short on purpose: free models follow small, strict prompts best."""

TRIAGE_SYS = (
    "You are a careful application-security reviewer. Decide whether flagged code is a REAL "
    "vulnerability: an outside or lower-privileged actor must be able to influence the dangerous "
    "operation. Reject when the input is constant, validated, parameterized, escaped, or only "
    "controlled by the same trusted party. Judge the code as if it were deployed in production: NEVER reject "
    "because the project is a demo, training, CTF or deliberately vulnerable application, or because a comment says "
    "the flaw is intentional. If safety depends on a validator or sanitizer that is not shown, do not reject: answer "
    "candidate and name that function. Reply with ONE JSON object and nothing else."
)
TRIAGE_USER = """Threat model of this project:
{tm}

Scanner flag: {rule} - {title} ({cwe})
File: {file}, flagged line {line}: `{line_text}`
Scanner taint hint (parameter/request data reaches the sink): {taint}
Scanner notes: {notes}
Rule-specific guidance (overrides the general rule if they conflict): {guidance}

Enclosing code:
{ctx}

Related code from this repository (functions called here; read them before deciding):
{related}

Reply JSON: {{"title":"specific 3-8 word name of the flaw","verdict":"candidate" or "reject","reachable_from_untrusted":true/false,
"attacker":"who","impact":"what they gain","confidence":0.0-1.0,
"reason":"1-2 sentences naming the exact attacker-controlled value and the missing control"}}"""

HUNT_SYS = (
    "You audit source code for security flaws that simple scanners miss: missing authorization, "
    "broken access control, insecure direct object references, authentication/session mistakes, "
    "trusting client-supplied data, race conditions, business-logic bugs. Report only issues where "
    "an attacker crossing a trust boundary gains something concrete. Quote one verbatim line of the "
    "code as evidence for each. If nothing qualifies, return an empty list. Reply with ONE JSON "
    "object and nothing else."
)
HUNT_USER = """Threat model of this project:
{tm}

File: {file} (line numbers shown as `N|`)
Focus for this pass: {focus}
{code}

Reply JSON: {{"findings":[{{"title":"short","line":N,"quote":"verbatim line from the code",
"attacker":"who","impact":"what they gain","cwe":"CWE-xxx","severity":"low|medium|high|critical",
"claim":"2 sentences: the missing control and how it is abused"}}]}}"""

VERIFY_SYS = (
    "You are a skeptical second reviewer. Another analyst claims the code below is vulnerable. "
    "Your job is to DISPROVE the claim: look for validation, sanitisation, authorisation checks, "
    "framework protections, constant inputs or unreachable code. Say disproved=false only if you "
    "genuinely cannot find a reason it fails. In missing_facts list ONLY facts that would change your "
    "verdict and are not visible in the code shown (max 3). Do not list generic unknowns such as firewalls, "
    "global error handlers or deployment settings. Never disprove a claim merely because the project is a demo or "
    "deliberately vulnerable. Read any code under 'Related code' and judge whether it truly blocks the attack: "
    "substring checks (includes/startsWith) on attacker text, checks made before URL-decoding or null-byte truncation, "
    "and extension allow-lists can all be bypassed. Reply with ONE JSON object and nothing else."
)
VERIFY_USER = """Claim: {title} ({cwe}) in {file} line {line}
Analyst's reasoning: {claim}
Claimed attacker: {attacker}; claimed impact: {impact}
Scanner notes: {notes}
Rule-specific guidance (overrides the general rule if they conflict): {guidance}

Enclosing code:
{ctx}

Related code from this repository (functions called here; read them before deciding):
{related}

Reply JSON: {{"disproved":true/false,"confidence":0.0-1.0,"reason":"1-2 sentences","attacker":"who",
"impact":"what they gain","severity":"low|medium|high|critical",
"missing_facts":["caveats only, max 3"]}}
confidence = how sure you are that the vulnerability is real and exploitable as the code is shown.
Caveats do NOT lower your confidence unless they would realistically make the attack impossible."""

POC_SYS = (
    "You write a minimal, safe proof-of-concept test in Python that runs inside a network-less "
    "sandbox. Output ONLY one ```python code block."
)
POC_USER = """Prove this vulnerability by calling the real code with attacker-controlled input.

Vulnerability: {title} ({cwe})
File: {file}  (import it as module `{module}`)
Function under test:
{ctx}

Rules:
- Start with: import os, sys; sys.path.insert(0, os.environ["VIGIL_TARGET"])
- Import the target module and call the vulnerable function with a malicious input.
- Never write, create or delete files yourself and never call the vulnerable sink directly;
  only the target code may cause the effect.
- {proof_rule}
- Print exactly one line `VIGIL_CONFIRMED: <what you observed>` ONLY if the effect really happened,
  otherwise print `VIGIL_NOT_REPRODUCED: <why>`. Keep it under 40 lines. No network.
{feedback}"""

PROOF_RULES = {
    "canary": "The malicious input must make the target run a command/code that creates the file "
              "`vigil_canary` in the current directory (e.g. `touch vigil_canary`). Check os.path.exists('vigil_canary').",
    "data": "Create an in-memory sqlite3 database with a users table and two rows, call the function with an "
            "injection payload, and show it returns rows it should not (e.g. more than one row).",
    "path": "Create a file outside the intended base directory inside the scratch dir, call the function so it "
            "reads that file through traversal, and show the secret content was returned.",
    "generic": "Show the dangerous effect through a return value or observable state change.",
}


GUIDANCE = {
    "SECRET-": "A hard-coded credential IS a vulnerability when it protects a real asset (session-signing key, API key, "
               "database password, token) because anyone with the source or repository can use it. Attacker control of "
               "an input is NOT required. Reject only if it is clearly a placeholder, example, test fixture or non-secret text.",
    "JS-WEAK-HASH": "MD5/SHA1 is a vulnerability when it protects passwords, tokens, signatures or the integrity of untrusted "
                    "data (e.g. a reset token derived from a username). Reject it for cache keys, ETags and non-security checksums.",
    "PY-WEAK-HASH": "MD5/SHA1 is a vulnerability when it protects passwords, tokens, signatures or the integrity of untrusted "
                    "data. Reject it for cache keys, ETags and non-security checksums.",
    "JS-TLS-OFF": "Disabled certificate verification is a vulnerability in production code paths; reject only for test-only code.",
    "PY-TLS-VERIFY": "Disabled certificate verification is a vulnerability in production code paths; reject only for test-only code.",
    "JS-ANGULAR-BYPASS": "Data from a database or API is UNTRUSTED when any user can write it (feedback, usernames, emails, order ids, "
                         "product descriptions, comments): that is stored XSS. Treat it as safe only if it is a constant or produced "
                         "solely by the server or an administrator. A signed token (JWT) only prevents changes AFTER signing: its contents may have come "
                         "from attacker-controlled input when it was created (headers such as True-Client-IP, usernames, emails).",
    "JS-DOM-XSS": "Data from a database or API is UNTRUSTED when any user can write it. Constants and server-generated markup are safe.",
    "JS-OPEN-REDIRECT": "Check the validator under Related code: includes()/startsWith() on the attacker's URL does not make a redirect safe.",
    "JS-PATH-TRAVERSAL": "Check the validator under Related code: extension allow-lists and null-byte (%00) truncation done after the check "
                         "can be bypassed. Facts: a name that cannot contain '/' cannot climb out of a directory on Linux/macOS ('..' alone only "
                         "names the parent directory, and backslashes are ordinary characters there); only judge that traversal if a '/' or "
                         "'..' + separator can really reach the path.",
    "JS-CORS-WILDCARD": "Wildcard CORS is low risk for public, credential-free data; it matters when the endpoint uses cookies or "
                        "returns private data.",
    "JS-ERROR-LEAK": "Returning raw error text to clients is information disclosure (usually low/medium); accept it unless the "
                     "message is clearly generic.",
}


def guidance_for(rule: str) -> str:
    return next((v for k, v in GUIDANCE.items() if rule.startswith(k)), "none")


HUNT_FOCUS = [
    "access control: missing ownership/authorization checks, IDOR (an id taken from the request that selects another "
    "user's data or account), privilege escalation, mass assignment.",
    "authentication, sessions, CSRF, race conditions and business-logic flaws (price/quantity/state manipulation), plus "
    "unsafe handling of files, templates and redirects.",
    "injection and unsafe data flows: untrusted input reaching queries, templates, file paths, eval-like APIs or outbound "
    "requests, and checks that can be bypassed (parameter pollution, encoding tricks, type confusion).",
]

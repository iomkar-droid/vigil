# Vigil

**Vigil** is a free-first, scanner-led security auditing tool. Deterministic rules identify candidate issues; optional LLM providers help investigate logic bugs, triage findings and independently review candidates; supported proof-of-concept checks run in an isolated sandbox when one is available.

Vigil is designed to make security review more useful and auditable—not to claim that an automated scan proves a repository is secure.

**Current version:** `0.15.2`  
**Python:** 3.10+  
**Runtime dependencies:** Python standard library only  
**License:** MIT

## How it works

```text
recon
  → deterministic scanners
  → optional LLM hunt for logic issues
  → triage
  → independent verification (when another provider is available)
  → sandboxed proof-of-concept (for supported classes)
  → Markdown / JSON / SARIF report
```

Vigil keeps rejected candidates as an audit trail. Its report distinguishes:

- **confirmed** — a supported proof-of-concept reproduced the effect in the selected sandbox.
- **likely** — review stages support the finding, but it was not reproduced.
- **needs_validation** — a decision depends on context that the source scan cannot establish.
- **rejected** — a candidate was rejected during review.

A verifier using a different provider is not automatically independent in every meaningful sense: providers may share model families or training data. Read the report's verification notes.

## Features

- Deterministic, scanner-led security checks.
- Optional LLM-assisted hunt for logic flaws that simple pattern rules may miss.
- Provider fallback across configured OpenAI-compatible APIs and local Ollama.
- Least-used-first provider selection, request caching, daily caps, rate-limit handling and optional call budgets.
- A `--private` mode that excludes providers configured as potentially training on prompts.
- Optional OSV dependency-version lookups.
- Sandboxed proof-of-concept execution for supported Python vulnerability classes.
- Persistent SQLite state so scans can resume.
- Markdown, JSON and SARIF outputs.
- Quick, standard and deep scan profiles.
- A bundled toy vulnerable application for benchmarking scanner behaviour.

## Requirements

- macOS or Linux
- Python 3.10 or newer
- No third-party Python packages are required to run Vigil itself.
- Optional: Docker, bubblewrap (`bwrap`) or Linux `unshare` + `prlimit` for PoC sandboxing.
- Optional: API keys for supported hosted LLM providers, or a local Ollama installation.

## Install

Clone the repository and enter it:

```bash
git clone https://github.com/YOUR_GITHUB_USERNAME/vigil.git
cd vigil
```

Create a virtual environment (recommended):

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install the local package:

```bash
python -m pip install --upgrade pip
python -m pip install -e .
```

Vigil has no runtime third-party dependencies. Editable installation registers the `vigil` command.

Check the installed version and available commands:

```bash
vigil --version
vigil --help
```

You can also run it without installing the console script:

```bash
python -m vigil.cli --help
```

## First scan: scanner-only

The safest way to try Vigil is scanner-only mode. It requires no API keys and makes no LLM requests:

```bash
vigil scan /path/to/target-repository --no-llm
```

For example, to scan a repository in a sibling folder:

```bash
vigil scan ../your-project --no-llm
```

The default output directory is:

```text
vigil-out/<target-folder>/
├── REPORT.md
├── findings.json
├── results.sarif
└── vigil.db
```

The output directory is local scan data and is ignored by Git.

## Enable LLM-assisted analysis

Vigil can use configured hosted providers and local Ollama. Set only the keys for providers you intend to use. Example for a shell session:

```bash
export GROQ_API_KEY="your-groq-api-key"
export GEMINI_API_KEY="your-gemini-api-key"
export OPENROUTER_API_KEY="your-openrouter-api-key"
export CEREBRAS_API_KEY="your-cerebras-api-key"
```

Then see which providers are available:

```bash
vigil providers
```

Check provider connectivity with a small request:

```bash
vigil check
```

Run a standard scan:

```bash
vigil scan /path/to/target-repository
```

To restrict a scan to selected providers:

```bash
vigil scan /path/to/target-repository --providers groq,gemini
```

Provider model IDs and quota limits can change. Override model IDs using environment variables such as:

```bash
export VIGIL_GROQ_MODEL="your-current-model-id"
export VIGIL_GEMINI_MODEL="your-current-model-id"
export VIGIL_OPENROUTER_MODEL="your-current-free-model-id"
```

The provider defaults in `vigil/config.py` are configuration starting points, not a promise that a provider's model or free tier will remain available.

### Privacy mode

Use `--private` to exclude providers marked in the code as potentially training on prompts:

```bash
vigil scan /path/to/target-repository --private
```

This is a provider-selection safeguard, not a guarantee that no information leaves your machine. Private mode can still use other configured remote providers. For a fully local scan, configure Ollama and explicitly select it:

```bash
ollama serve
ollama pull qwen2.5-coder:7b
vigil scan /path/to/target-repository --providers ollama
```

Review the selected provider's current data-handling terms before sending proprietary source code. Scanner-only mode (`--no-llm`) avoids sending source to an LLM provider.

## Scan profiles and options

| Option | Behaviour |
|---|---|
| `--profile quick` | Smaller triage pass; no LLM hunt or PoC stage |
| `--profile standard` | Default balanced profile |
| `--profile deep` | Larger triage and hunt pass |
| `--budget N` | Cap LLM calls for this invocation |
| `--no-llm` | Deterministic scanner-only mode |
| `--private` | Exclude providers marked as potentially training on prompts |
| `--providers a,b` | Use only the named providers |
| `--sandbox auto` | Prefer Docker, then bubblewrap, then `unshare` when supported |
| `--sandbox docker` | Require Docker sandbox |
| `--sandbox bwrap` | Require bubblewrap sandbox |
| `--sandbox unshare` | Require Linux unshare sandbox |
| `--sandbox none` | Do not run PoCs |
| `--include-examples` | Also review leads under example/sample/fixture paths |
| `--no-osv` | Disable OSV dependency lookups |
| `--out DIR` | Choose the report and database output directory |

Examples:

```bash
# Quick scan with a limited LLM budget
vigil scan ../your-project --profile quick --budget 40

# Deep scan
vigil scan ../your-project --profile deep --budget 300

# Fully local provider
vigil scan ../your-project --providers ollama

# Keep output in a custom directory
vigil scan ../your-project --no-llm --out ./audit-output

# Do not execute proof-of-concept scripts
vigil scan ../your-project --sandbox none
```

## Sandbox safety

Vigil only accepts a PoC as reproduced when its effect is observed in the sandbox. The automatic sandbox preference is Docker, then bubblewrap, then `unshare`, if available.

**Important:** the `unshare` tier isolates network and process namespaces and applies resource limits, but it does not make the host filesystem read-only. Treat it as a weaker isolation tier and use it only on a disposable machine/container. Prefer Docker or bubblewrap where available. If no supported sandbox is detected, PoCs are not executed and findings remain unconfirmed.

Do not run scans or generated PoCs against systems you do not own or have explicit permission to test. Review PoC scripts and reports before sharing them.

## Benchmark

Run the bundled benchmark against Vigil's intentionally vulnerable toy application:

```bash
vigil bench --no-llm
```

With configured LLM providers:

```bash
vigil bench --profile standard --budget 100
```

The benchmark prints expected/reported findings, true positives, false positives, recall and precision for the bundled benchmark fixture. These are measurements on this small, self-authored fixture—not independent evidence of real-world accuracy. Do not present them as general detection rates.

## Tests and development

Run the test suite:

```bash
python -m unittest tests.test_all
```

The project uses the Python standard library; no test framework installation is needed for this command.

## GitHub Actions

A sample workflow is included at `.github/workflows/vigil.yml`. It runs scanner-only mode on pull requests and uploads the SARIF result to GitHub's Security tab. It does not require LLM secrets.

Review repository permissions and GitHub Advanced Security/SARIF availability for your account and repository before relying on the workflow.

## Project layout

```text
vigil/
├── vigil/                 # Scanner, pipeline, LLM, sandbox, reporting and storage
├── tests/                 # Automated tests
├── bench/
│   └── vulnapp/           # Intentionally vulnerable benchmark fixture
├── .github/workflows/     # Example pull-request workflow
├── pyproject.toml         # Package metadata and CLI entry point
├── LICENSE                # MIT license
└── README.md
```

## Limitations

- A clean report is not proof that a target is secure. Rules, models and one scan pass can miss vulnerabilities.
- LLM output can be wrong. Verify important findings manually and inspect the evidence and source lines.
- The verifier may not be independent if only one provider is configured; the report records this limitation.
- PoC generation/execution is limited to supported classes and Python in the current implementation.
- Other languages rely on scanner rules and do not have equivalent cross-language taint analysis.
- The bundled benchmark is small and cannot establish production precision or recall.
- Provider models, free quotas and data policies change; check provider documentation and configure current model IDs.
- OSV lookups send dependency names and versions, not source code, according to the implementation's documented behaviour.

## Responsible use

Vigil is intended for authorized defensive security work, code review and education. Only scan repositories and systems you own or are explicitly authorized to assess. Treat findings as leads that require validation, protect scan output because it may contain sensitive source context, and do not publish reports containing secrets or private data.

## License

Vigil is released under the MIT License. See [LICENSE](LICENSE).

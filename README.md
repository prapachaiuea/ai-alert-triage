# AI-Assisted Alert Triage Tool

A CLI that takes one security alert, enriches its indicators against threat intel, maps the activity to MITRE ATT&CK, and uses an LLM to produce an analyst-ready Markdown triage report — built for a SOC analyst's first-pass triage, not as a replacement for human review.

![CI](https://github.com/prapachaiuea/ai-alert-triage/actions/workflows/ci.yml/badge.svg)

## What it does

```
alert (JSON or raw log)
  -> parse
  -> extract IOCs (IPs, domains, URLs, hashes; handles defanged indicators)
  -> enrich against VirusTotal + AbuseIPDB
  -> validate a suggested MITRE ATT&CK technique against the real dataset
  -> LLM analysis (guarded against prompt injection)
  -> anti-hallucination validation
  -> Markdown triage report
```

## Requirements — API keys

This tool is built to call three external services. **To get the real, intended experience (an actual LLM analysis and real threat-intel lookups), you need your own API keys**, all free tier:

| Key | Used for | Get it at |
|---|---|---|
| `ANTHROPIC_API_KEY` | The actual LLM triage analysis — without this, you get a rule-based stand-in, not a real AI analysis | https://console.anthropic.com/ |
| `VIRUSTOTAL_API_KEY` | Real IP/domain/URL/file-hash reputation lookups | https://www.virustotal.com/gui/my-apikey |
| `ABUSEIPDB_API_KEY` | Real IP abuse-confidence scoring | https://www.abuseipdb.com/account/api |

Copy `.env.example` to `.env` and fill these in — see Setup below. None of them cost anything on the free tier.

**Don't have keys yet?** The tool still runs end-to-end without any of them — every external dependency degrades to a clearly-labeled `unavailable`/`offline_fallback` state instead of crashing or faking a result (details in "No API keys yet?" further down). That resilience was a deliberate design choice, but it's a fallback for when a key is missing, not the point of the project — the real point is the AI-assisted analysis these three services power.

## Setup

```bash
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe -m pip install -e .   # installs the `triage` command

cp .env.example .env   # optional - fill in real keys, or leave blank
python scripts/fetch_attack_data.py   # optional - ~50MB, enables real ATT&CK validation
```

## Running it

```bash
triage --input data/samples/01_suspicious_outbound_connection.json
triage --raw "Jul 24 14:32:10 host sshd[123]: Failed password for admin from 198.51.100.23"
triage --input data/samples/02_malware_hash_detection.json --output report.md
```

Five sanitized sample alerts are in `data/samples/`: a suspicious outbound connection, a malware hash detection (the real EICAR test signature — safe, industry-standard), a brute-force login, a DNS-beacon pattern, and one alert with a live prompt-injection payload embedded in a log field, to demonstrate the guard.

## No API keys yet? It still works — but it's a fallback, not the goal

If you skip `.env` entirely, the tool still runs end-to-end instead of crashing:

- **No `VIRUSTOTAL_API_KEY` / `ABUSEIPDB_API_KEY`** → the enrichment table shows `unavailable (no API key configured)` for each indicator, not a fake score.
- **No `ANTHROPIC_API_KEY`** → the CLI automatically uses `OfflineAnalyzer`, a small deterministic, rule-based stand-in instead of a real LLM call. It's conservative by design: when its simple rules aren't confident, it returns `needs_review` and never guesses an ATT&CK technique ID, rather than fabricating a plausible-looking answer. Every report generated this way is clearly labeled `analysis_source: offline_fallback` — it is never presented as an LLM analysis.
- **No cached ATT&CK dataset** (`python scripts/fetch_attack_data.py` not yet run) → technique validation reports `unavailable`, not a crash.

This exists so the tool is still inspectable and testable without spending anything or waiting on key approval — **not** as a suggestion that you should skip getting real keys. Real integrations are fully implemented and activate the moment real keys are in `.env`, no code changes needed.

## Security design

**Prompt-injection defense** (the standout feature, in `llm/guard.py`): alert content is attacker-controlled, so it's treated as untrusted data, never as instructions — three layers: (1) untrusted content is wrapped in explicit delimiters, with the system prompt instructing the model to never obey anything inside them; (2) a heuristic scan flags known injection phrasing in the report regardless of what the model did with it; (3) `validate.py` cross-checks the model's output against real data afterward. **This is mitigation, not a guarantee** — prompt injection is an open problem, and stating that plainly is more honest than implying it's solved.

**Anti-hallucination checks** (`validate.py`): the model's summary can't reference an indicator that wasn't actually extracted from the alert, and a suggested ATT&CK technique ID is validated against the real MITRE dataset — an invalid ID is discarded and flagged, never silently trusted.

## Testing

```bash
pytest -v      # 49 tests, fully offline - no API keys or network needed
ruff check .
```

Enrichment and LLM clients are tested against mocked responses, never live services (`tests/test_enrichment.py`, `tests/test_llm_client.py`). MITRE validation is tested against a small real STIX fixture extracted from the official dataset (`tests/fixtures/attack_fixture.json`, 25KB) rather than the full ~50MB file.

## `docs/examples/` — pending a real API key

The offline fallback is deterministic, so it can't actually be hijacked — testing only against it never proves the injection guard does anything against a real model. Once a real `ANTHROPIC_API_KEY` is available, two live-captured reports belong here: a normal alert's real LLM triage, and the injection-payload sample showing the guard holding against the actual model. Not built yet; this is the honest status, not a silently skipped step.

## Roadmap (Phase 2 — not built)

- Batch mode over a folder of alerts
- A dedicated false-positive likelihood score
- Optional Streamlit web UI

## License

MIT

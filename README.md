# ZombieKey-Sniffer

**Stop hunting strings, start finding threats.**

`ZombieKey-Sniffer` is a local-first secret detection tool for developers and security teams who need more than regex alone. It scans source files for high-entropy credentials, validates them against official provider APIs, and tells you whether the “zombies” are still alive (`Active`) or already dead (`Revoked`).

## Why ZombieKey-Sniffer

- **Active validation**: goes beyond pattern matching by checking real provider endpoints to confirm whether exposed keys are still usable.
- **High precision**: focuses on high-signal secrets like AWS, Google Cloud, OpenAI, and Anthropic keys to reduce alert fatigue from low-value matches.
- **Line-by-line reporting**: shows the exact `directory/file:line` location so remediation is immediate.
- **Local-only workflow**: scans your machine locally and only contacts official API providers for validation.
- **Readable triage output**: highlights `Location` first, adds risk scoring, and summarizes overall exposure at the end.

## Features

- Recursive local directory scanning with `pathlib`
- Line-by-line inspection using `enumerate(file, 1)`
- Masked secret display in terminal output
- Live validation against official provider APIs only
- Progress indicators for scan and validation phases
- Safe handling of unreadable, binary-like, or permission-restricted files

## Supported providers

- OpenAI
- Anthropic
- Google Cloud API keys
- AWS access key IDs

## Installation

```bash
git clone https://github.com/vikrant-pune/ZombieKey-Sniffer.git
cd ZombieKey-Sniffer
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Usage

```bash
python3 zombiekey_sniffer.py /path/to/project
```

Optional admin metadata enrichment:

```bash
export ZKS_OPENAI_ADMIN_KEY="..."
export ZKS_ANTHROPIC_ADMIN_KEY="..."
```

## Example output

```text
Phase 1/2: Scanning 128 files
Phase 2/2: Validating 6 discovered keys

                   ZombieKey-Sniffer — sample-project
┏━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━┓
┃ Location             ┃ Provider     ┃ Key (Masked) ┃ Status                   ┃ Risk Score                   ┃ Last Used ┃
┡━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━┩
│ app/.env:12          │ OpenAI       │ sk-proj...9x │ Active                   │ CRITICAL (High Exposure)     │ 2026-05-01│
│ config/dev.json:48   │ Google Cloud │ AIza...Q7XZ  │ Revoked                  │ SECURE                       │ N/A       │
│ scripts/test.sh:9    │ AWS          │ AKIA...4MNP  │ Unverified (ID Only)     │ LOW (Review Required)        │ N/A       │
└──────────────────────┴──────────────┴──────────────┴──────────────────────────┴──────────────────────────────┴───────────┘

Security Posture Summary
Total Secrets Found: 3
Active Threats: 1
Files Impacted: 3
```

## How it works

`ZombieKey-Sniffer` uses a two-stage pipeline:

1. **Pattern detection**
   - Recursively walks the target directory
   - Reads candidate files line by line
   - Applies provider-specific regex patterns for high-entropy secrets
   - Captures exact file and line number for each match

2. **API validation**
   - Sends lightweight validation requests only to official provider APIs
   - Classifies findings as `Active`, `Revoked`, or `Unverified`
   - Adds optional metadata such as `Last Used` when admin credentials are available

This approach helps separate real exposure from dead strings left behind in old code, configs, or test files.

## Validation model

- **OpenAI**: validates against `GET /v1/models`
- **Anthropic**: validates against `GET /v1/models`
- **Google Cloud**: validates against the Identity Toolkit configuration endpoint
- **AWS**: marks access key IDs as `Unverified (ID Only)` unless a future validator adds safe secret-backed verification

## Legal disclaimer

This tool is intended **only for authorized security testing, internal auditing, and defensive analysis** on systems, repositories, and accounts you own or are explicitly permitted to assess. Do not use `ZombieKey-Sniffer` against third-party infrastructure, source code, or credentials without clear written authorization. The maintainers and contributors are not responsible for misuse, unauthorized scanning, or any legal or operational consequences resulting from improper use.

## Contributing

Contributions are welcome, especially new **Provider Validators**, safer validation strategies, and false-positive reduction improvements. If you want to add support for another provider, open an issue or submit a pull request with:

- the detection regex or matching strategy
- the official low-risk validation endpoint
- expected status mapping
- any rate-limit or safety considerations

## License

Released under the MIT License. See `LICENSE`.

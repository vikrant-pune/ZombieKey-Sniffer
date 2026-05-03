# ZombieKey-Sniffer

`ZombieKey-Sniffer` is a lightweight, local-only Python diagnostic tool that scans a directory for likely API keys, validates them only against official provider endpoints, and prints a terminal table with masked results.

## What it scans

- OpenAI keys
- Anthropic keys
- AWS access keys (best when the matching secret is present in the same file)
- Google Cloud API keys

## Safety rules built in

- Scans only local files via `pathlib`
- Sends data only to official provider endpoints
- Masks every key in terminal output
- Uses non-generative metadata or identity checks only
- Retries `429` responses with backoff

## Provider notes

- OpenAI: validates with `GET /v1/models`; if `ZKS_OPENAI_ADMIN_KEY` is set, it also enriches `last_used` from the Admin API.
- Anthropic: validates with `GET /v1/models`; if `ZKS_ANTHROPIC_ADMIN_KEY` is set, it can derive `last_used` from the Usage Admin API.
- AWS: validates with STS `GetCallerIdentity`; if a secret is present, it also queries IAM `GetAccessKeyLastUsed`.
- Google Cloud: `AIza...` keys need `ZKS_GCP_OAUTH_TOKEN` for `keys.lookupKey`, because API keys cannot introspect themselves.

## Important limitation

Current provider metadata APIs do not expose exact per-key monthly spend for every provider from the raw key alone. The tool keeps the required `Monthly Spend` column and reports `N/A` where the provider does not expose a precise per-key cost path without broader billing context.

## Install

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Run

```bash
python3 zombiekey_sniffer.py /path/to/scan
```

Optional environment variables:

```bash
export ZKS_OPENAI_ADMIN_KEY="..."
export ZKS_ANTHROPIC_ADMIN_KEY="..."
export ZKS_GCP_OAUTH_TOKEN="..."
```

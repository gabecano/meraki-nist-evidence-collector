# meraki-nist-evidence-collector
Collection of tools used to automate security and compliance tasks for Meraki products

## Run locally

Run the offline demonstration with no API key or network access:

```powershell
python -m src --mock-mode
```

The sanitized, API-shaped fixtures are in `examples/`.

For live collection, copy `.env.example` to `.env`, set `MERAKI_API_KEY` and
`MERAKI_ORG_ID`, then run:

```powershell
python -m src
```

Keep `.env` and raw exports local; both are excluded from Git.

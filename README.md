# Transaction Pattern Analysis — API Anomaly Detection

A Python data pipeline that collects responses from REST API endpoints, applies statistical anomaly detection techniques (IQR, z-score, frequency analysis), and surfaces data-exposure, behavioural, and structural anomalies across 120+ endpoints.

## What it detects

| Anomaly Type | Technique | Severity |
|---|---|---|
| Sensitive field exposure | Pattern matching | HIGH |
| Response time outliers | IQR (1.5×) | MEDIUM |
| Excessive data volume | IQR (3×) | MEDIUM |
| Server error leakage | Status code analysis | HIGH |
| Over-fetching / verbose responses | Z-score on field count | LOW |

## Usage

```bash
pip install -r requirements.txt

python pipeline.py \
  --config endpoints.example.json \
  --base-url https://api.target.com \
  --token <bearer_token> \
  --output reports/
```

## Output

- `reports/raw_records_<ts>.csv` — full response metadata for all endpoints
- `reports/findings_<ts>.json` — structured anomaly findings with evidence
- `reports/findings_<ts>.csv` — findings as flat CSV for Excel pivot analysis

## Endpoint config format

```json
{
  "endpoints": [
    { "path": "/api/users/me",       "method": "GET" },
    { "path": "/api/transactions",   "method": "GET" },
    { "path": "/api/payments",       "method": "POST", "body": {"amount": 0} }
  ]
}
```

## Example output

```
[*] Collecting from 10 endpoints...
  [200] GET  /api/users/me          (143ms, 892B) *** SENSITIVE ***
  [200] GET  /api/transactions      (89ms,  2341B)
  [500] GET  /api/admin/users       (201ms, 412B)

[*] Running anomaly detection on 10 records...
============================================================
  10 endpoints scanned | 3 anomalies found
  HIGH    : 2
  MEDIUM  : 1
  LOW     : 0
============================================================
```

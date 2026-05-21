"""
Transaction Pattern Analysis — API Anomaly Detection Pipeline
Collects API endpoint responses, applies statistical anomaly detection,
and surfaces data-exposure and behavioural anomalies.
"""

import json
import time
import argparse
import requests
import pandas as pd
from pathlib import Path
from dataclasses import dataclass, field, asdict
from typing import List, Dict, Optional
from datetime import datetime


@dataclass
class EndpointRecord:
    endpoint: str
    method: str
    status_code: int
    response_time_ms: float
    content_type: str
    body_size: int
    field_count: int
    sensitive_fields: List[str]
    raw_sample: str


@dataclass
class AnomalyFinding:
    severity: str
    anomaly_type: str
    endpoint: str
    description: str
    evidence: str
    recommendation: str


SENSITIVE_FIELD_PATTERNS = {
    "password", "passwd", "pwd", "secret", "token", "api_key", "apikey",
    "private_key", "auth", "ssn", "credit_card", "card_number", "cvv",
    "bank_account", "routing", "dob", "date_of_birth", "salary",
    "internal_id", "admin_flag", "is_admin", "role", "privilege",
    "session_id", "refresh_token", "otp", "pin",
}


class ApiCollector:
    """Collects response data from API endpoints."""

    def __init__(self, base_url: str, headers: Optional[Dict] = None, delay: float = 0.2):
        self.base_url = base_url.rstrip("/")
        self.session = requests.Session()
        if headers:
            self.session.headers.update(headers)
        self.delay = delay

    def collect(self, endpoint: str, method: str = "GET", body: Optional[dict] = None) -> Optional[EndpointRecord]:
        url = f"{self.base_url}/{endpoint.lstrip('/')}"
        try:
            start = time.time()
            resp = self.session.request(method, url, json=body, timeout=10)
            elapsed = (time.time() - start) * 1000

            content_type = resp.headers.get("Content-Type", "")
            sensitive = []
            field_count = 0
            sample = ""

            if "application/json" in content_type:
                try:
                    data = resp.json()
                    sensitive = self._find_sensitive(data)
                    field_count = self._count_fields(data)
                    sample = json.dumps(data, default=str)[:300]
                except ValueError:
                    pass

            return EndpointRecord(
                endpoint=endpoint,
                method=method,
                status_code=resp.status_code,
                response_time_ms=round(elapsed, 2),
                content_type=content_type,
                body_size=len(resp.content),
                field_count=field_count,
                sensitive_fields=sensitive,
                raw_sample=sample,
            )
        except requests.RequestException as e:
            print(f"  [ERR] {method} {endpoint}: {e}")
            return None
        finally:
            time.sleep(self.delay)

    def _find_sensitive(self, data, depth=0) -> List[str]:
        found = []
        if depth > 4:
            return found
        if isinstance(data, dict):
            for k, v in data.items():
                if any(p in k.lower() for p in SENSITIVE_FIELD_PATTERNS):
                    found.append(k)
                found.extend(self._find_sensitive(v, depth + 1))
        elif isinstance(data, list):
            for item in data[:3]:
                found.extend(self._find_sensitive(item, depth + 1))
        return list(set(found))

    def _count_fields(self, data, depth=0) -> int:
        if depth > 4:
            return 0
        if isinstance(data, dict):
            return len(data) + sum(self._count_fields(v, depth + 1) for v in data.values())
        elif isinstance(data, list) and data:
            return self._count_fields(data[0], depth + 1)
        return 0


class AnomalyDetector:
    """Applies statistical techniques to detect anomalous API behaviour."""

    def __init__(self, records: List[EndpointRecord]):
        self.df = pd.DataFrame([asdict(r) for r in records])
        self.findings: List[AnomalyFinding] = []

    def run_all(self) -> List[AnomalyFinding]:
        self._detect_sensitive_exposure()
        self._detect_response_time_outliers()
        self._detect_data_volume_outliers()
        self._detect_error_patterns()
        self._detect_field_count_outliers()
        return self.findings

    def _detect_sensitive_exposure(self):
        """Flag any endpoint returning sensitive field names."""
        for _, row in self.df.iterrows():
            if row["sensitive_fields"]:
                self.findings.append(AnomalyFinding(
                    severity="HIGH",
                    anomaly_type="Sensitive Data Exposure",
                    endpoint=row["endpoint"],
                    description=f"Response contains {len(row['sensitive_fields'])} sensitive field(s).",
                    evidence=f"Fields: {row['sensitive_fields']}",
                    recommendation="Apply response field allowlisting. Only return fields the client is authorised to see.",
                ))

    def _detect_response_time_outliers(self):
        """Flag endpoints with unusually high response times (IQR method)."""
        if len(self.df) < 4:
            return
        q1 = self.df["response_time_ms"].quantile(0.25)
        q3 = self.df["response_time_ms"].quantile(0.75)
        iqr = q3 - q1
        upper = q3 + 2.5 * iqr
        outliers = self.df[self.df["response_time_ms"] > upper]
        for _, row in outliers.iterrows():
            self.findings.append(AnomalyFinding(
                severity="MEDIUM",
                anomaly_type="Response Time Outlier",
                endpoint=row["endpoint"],
                description=f"Response time {row['response_time_ms']}ms is significantly above median — possible timing side-channel or resource exhaustion.",
                evidence=f"Q1={q1:.0f}ms, Q3={q3:.0f}ms, threshold={upper:.0f}ms, actual={row['response_time_ms']}ms",
                recommendation="Profile slow endpoints. Ensure consistent response times for auth operations to prevent timing attacks.",
            ))

    def _detect_data_volume_outliers(self):
        """Flag endpoints returning unusually large payloads."""
        if len(self.df) < 4:
            return
        q3 = self.df["body_size"].quantile(0.75)
        iqr = self.df["body_size"].quantile(0.75) - self.df["body_size"].quantile(0.25)
        upper = q3 + 3 * iqr
        outliers = self.df[(self.df["body_size"] > upper) & (self.df["body_size"] > 10000)]
        for _, row in outliers.iterrows():
            self.findings.append(AnomalyFinding(
                severity="MEDIUM",
                anomaly_type="Excessive Data Volume",
                endpoint=row["endpoint"],
                description=f"Response size {row['body_size']} bytes is an outlier — may indicate mass data exposure.",
                evidence=f"Size={row['body_size']} bytes vs threshold={upper:.0f} bytes",
                recommendation="Implement pagination and response size limits. Ensure bulk endpoints require explicit authorisation.",
            ))

    def _detect_error_patterns(self):
        """Flag non-standard status codes that may leak internal information."""
        unusual = self.df[self.df["status_code"].isin([500, 501, 502, 503, 504])]
        for _, row in unusual.iterrows():
            self.findings.append(AnomalyFinding(
                severity="HIGH",
                anomaly_type="Server Error Exposure",
                endpoint=row["endpoint"],
                description=f"Endpoint returned HTTP {row['status_code']} — may expose stack traces or internal details.",
                evidence=f"Status {row['status_code']} from {row['method']} {row['endpoint']}",
                recommendation="Implement generic error responses. Log detailed errors server-side only.",
            ))

    def _detect_field_count_outliers(self):
        """Flag endpoints returning abnormally high number of fields (possible over-fetching)."""
        if len(self.df) < 4:
            return
        mean = self.df["field_count"].mean()
        std = self.df["field_count"].std()
        if std == 0:
            return
        outliers = self.df[self.df["field_count"] > mean + 2.5 * std]
        for _, row in outliers.iterrows():
            self.findings.append(AnomalyFinding(
                severity="LOW",
                anomaly_type="Field Count Outlier (Over-fetching)",
                endpoint=row["endpoint"],
                description=f"Response has {row['field_count']} fields — significantly above average ({mean:.0f}). Possible mass assignment or verbose response.",
                evidence=f"Fields={row['field_count']}, mean={mean:.0f}, std={std:.0f}",
                recommendation="Use DTOs / response serialiser allowlists. Only return fields the client needs.",
            ))

    def summary(self) -> pd.DataFrame:
        return pd.DataFrame([asdict(f) for f in self.findings]) if self.findings else pd.DataFrame()


def run_pipeline(config_path: str, base_url: str, token: Optional[str] = None,
                 output_dir: str = "reports") -> List[AnomalyFinding]:
    config = json.loads(Path(config_path).read_text())
    headers = {"Authorization": f"Bearer {token}"} if token else {}

    collector = ApiCollector(base_url, headers=headers)
    records: List[EndpointRecord] = []

    print(f"\n[*] Collecting from {len(config['endpoints'])} endpoints...")
    for ep in config["endpoints"]:
        rec = collector.collect(ep["path"], ep.get("method", "GET"), ep.get("body"))
        if rec:
            records.append(rec)
            flag = " *** SENSITIVE ***" if rec.sensitive_fields else ""
            print(f"  [{rec.status_code}] {rec.method:4} {rec.endpoint} "
                  f"({rec.response_time_ms}ms, {rec.body_size}B){flag}")

    if not records:
        print("No records collected.")
        return []

    print(f"\n[*] Running anomaly detection on {len(records)} records...")
    detector = AnomalyDetector(records)
    findings = detector.run_all()

    # Save outputs
    Path(output_dir).mkdir(exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")

    # Raw records CSV
    pd.DataFrame([asdict(r) for r in records]).to_csv(
        f"{output_dir}/raw_records_{ts}.csv", index=False)

    # Findings JSON
    Path(f"{output_dir}/findings_{ts}.json").write_text(
        json.dumps([asdict(f) for f in findings], indent=2))

    # Summary DataFrame
    if findings:
        df = detector.summary()
        df.to_csv(f"{output_dir}/findings_{ts}.csv", index=False)
        print(f"\n{'='*60}")
        print(f"  {len(records)} endpoints scanned | {len(findings)} anomalies found")
        print(f"  CRITICAL: {sum(1 for f in findings if f.severity=='CRITICAL')}")
        print(f"  HIGH    : {sum(1 for f in findings if f.severity=='HIGH')}")
        print(f"  MEDIUM  : {sum(1 for f in findings if f.severity=='MEDIUM')}")
        print(f"  LOW     : {sum(1 for f in findings if f.severity=='LOW')}")
        print(f"{'='*60}")
        print(f"  Reports saved to ./{output_dir}/")

    return findings


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="API Transaction Pattern & Anomaly Analysis Pipeline")
    parser.add_argument("--config",   required=True, help="Endpoint config JSON file")
    parser.add_argument("--base-url", required=True, help="API base URL")
    parser.add_argument("--token",    help="Bearer token for auth")
    parser.add_argument("--output",   default="reports", help="Output directory")
    args = parser.parse_args()
    run_pipeline(args.config, args.base_url, args.token, args.output)

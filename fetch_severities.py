#!/usr/bin/env python3
"""
fetch_severities.py

Validates Prisma Cloud CVE severity ratings against vendor-reported severities.
Reads data.csv, fetches the severity from each VULN_LINK, compares it against
the SEVERITY column, and reports every row where they differ.

Dependencies:
    pip install httpx[http2] beautifulsoup4 lxml cvss

Usage:
    python fetch_severities.py [--input data.csv] [--cache-ttl 24]
                               [--nvd-key KEY] [--github-token TOKEN]

Environment variables (alternative to flags):
    NVD_API_KEY      NVD API key (free at nvd.nist.gov/developers/request-an-api-key)
    GITHUB_TOKEN     GitHub personal access token

Output:
    mismatches.csv   Rows where Prisma severity != vendor severity
    unresolved.csv   Rows where vendor severity could not be determined
"""

import argparse
import asyncio
import csv
import os
import re
import sqlite3
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

import httpx
from bs4 import BeautifulSoup
from cvss import CVSS3


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

# Minimum seconds between requests per domain.
# NVD values are overridden at runtime depending on whether an API key is present.
_DOMAIN_DELAYS: dict[str, float] = {
    "nvd.nist.gov":                  6.0,   # 5 req / 30s without key
    "security-tracker.debian.org":   1.0,
    "pkg.go.dev":                    0.5,
    "access.redhat.com":             0.5,
    "ubuntu.com":                    0.5,
    "github.com":                    1.0,   # 60 req/hr without token
    "api.github.com":                1.0,
    "alas.aws.amazon.com":           1.0,
    "api.osv.dev":                   0.2,
    "osv.dev":                       0.5,
    "linux.oracle.com":              1.0,
    "www.suse.com":                  1.0,
    "errata.almalinux.org":          1.0,
    "www.cve.org":                   1.0,
}

# Domains that are not vulnerability databases — skip and log as unresolved
_SKIP_DOMAINS = {"logging.apache.org", "discuss.kubernetes.io"}

# Max simultaneous open connections across all domains
_GLOBAL_CONCURRENCY = 30


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass
class Row:
    id: str
    repo_id: str
    cve_id: str
    prisma_severity: str
    vuln_link: str


@dataclass
class VendorResult:
    severity: Optional[str]      # normalised: critical / high / medium / low
    cvss_score: Optional[float]
    source: str
    raw: str
    error: Optional[str] = None


# ---------------------------------------------------------------------------
# Severity normalisation
# ---------------------------------------------------------------------------

_LABEL_MAP = {
    "critical":    "critical",
    "high":        "high",
    "important":   "high",      # Red Hat label
    "medium":      "medium",
    "moderate":    "medium",    # Red Hat label
    "low":         "low",
    "negligible":  "low",       # Ubuntu label
    # Intentionally excluded from this map:
    #   "unimportant" — Debian package-maintenance status, not a severity rating
    #   "none"        — means "no security impact" / unclassified, not "low"
}

_SEVERITY_ORDER = ["critical", "high", "medium", "low"]


def normalise_label(raw: str) -> Optional[str]:
    return _LABEL_MAP.get(raw.strip().lower())


def normalise_cvss(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


def parse_cvss_vector(vector: str) -> Optional[float]:
    """Return the base score from a CVSS v3 vector string, or None."""
    try:
        return float(CVSS3(vector).base_score)
    except Exception:
        return None


# ---------------------------------------------------------------------------
# SQLite cache
# ---------------------------------------------------------------------------

_SCHEMA = """
CREATE TABLE IF NOT EXISTS cache (
    url         TEXT PRIMARY KEY,
    severity    TEXT,
    cvss_score  REAL,
    source      TEXT,
    raw         TEXT,
    error       TEXT,
    fetched_at  INTEGER NOT NULL
);
"""


class Cache:
    """
    Stores vendor fetch results keyed by URL.
    Only the vendor HTTP response is cached — no row-level data.
    Every row is still evaluated individually against the cached result.
    """

    def __init__(self, path: Path, ttl_hours: int = 24):
        self.ttl = ttl_hours * 3600
        self.conn = sqlite3.connect(str(path), check_same_thread=False)
        self.conn.execute(_SCHEMA)
        self.conn.commit()

    def get(self, url: str) -> Optional[VendorResult]:
        now = int(datetime.now(timezone.utc).timestamp())
        row = self.conn.execute(
            "SELECT severity, cvss_score, source, raw, error, fetched_at "
            "FROM cache WHERE url = ?",
            (url,),
        ).fetchone()
        if row is None:
            return None
        severity, cvss_score, source, raw, error, fetched_at = row
        if now - fetched_at > self.ttl:
            return None
        return VendorResult(
            severity=severity,
            cvss_score=cvss_score,
            source=source,
            raw=raw or "",
            error=error,
        )

    def set(self, url: str, result: VendorResult) -> None:
        now = int(datetime.now(timezone.utc).timestamp())
        self.conn.execute(
            "INSERT OR REPLACE INTO cache "
            "(url, severity, cvss_score, source, raw, error, fetched_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (url, result.severity, result.cvss_score, result.source,
             result.raw, result.error, now),
        )
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()


# ---------------------------------------------------------------------------
# Per-domain rate limiter
# ---------------------------------------------------------------------------

class _Limiter:
    """Enforces a minimum delay between requests to a single domain."""

    def __init__(self, delay: float):
        self.delay = delay
        self._lock = asyncio.Lock()
        self._last = 0.0

    async def wait(self) -> None:
        async with self._lock:
            now = asyncio.get_running_loop().time()
            gap = self.delay - (now - self._last)
            wake_at = now + (gap if gap > 0 else 0)
            # Reserve the slot before releasing the lock so the next waiter
            # sees the updated timestamp and queues itself correctly.
            self._last = wake_at
        if gap > 0:
            await asyncio.sleep(gap)


class RateLimiter:
    def __init__(self, delays: dict[str, float]):
        self._limiters: dict[str, _Limiter] = {
            domain: _Limiter(delay) for domain, delay in delays.items()
        }
        self._default_delay = 1.0

    async def wait(self, domain: str) -> None:
        if domain not in self._limiters:
            self._limiters[domain] = _Limiter(self._default_delay)
        await self._limiters[domain].wait()


# ---------------------------------------------------------------------------
# HTTP helpers
# ---------------------------------------------------------------------------

_CVE_RE = re.compile(r"(CVE-\d{4}-\d+)", re.IGNORECASE)


def cve_from(url: str, fallback: str) -> str:
    """Extract a CVE ID from a URL, falling back to the row's CVE_ID."""
    m = _CVE_RE.search(url)
    return m.group(1).upper() if m else fallback.upper()


async def _get(
    client: httpx.AsyncClient,
    rl: RateLimiter,
    url: str,
    retries: int = 3,
    headers: Optional[dict] = None,
) -> httpx.Response:
    domain = urlparse(url).netloc
    for attempt in range(retries):
        await rl.wait(domain)
        try:
            resp = await client.get(url, headers=headers or {}, timeout=30)
            if resp.status_code == 429:
                wait = int(resp.headers.get("Retry-After", 10 * (attempt + 1)))
                await asyncio.sleep(wait)
                continue
            if resp.status_code >= 500:
                await asyncio.sleep(2 ** attempt)
                continue
            return resp
        except httpx.TimeoutException:
            if attempt == retries - 1:
                raise
            await asyncio.sleep(2 ** attempt)
    raise RuntimeError(f"GET {url} failed after {retries} attempts")


async def _post(
    client: httpx.AsyncClient,
    rl: RateLimiter,
    url: str,
    body: dict,
    retries: int = 3,
) -> httpx.Response:
    domain = urlparse(url).netloc
    for attempt in range(retries):
        await rl.wait(domain)
        try:
            resp = await client.post(url, json=body, timeout=30)
            if resp.status_code == 429:
                wait = int(resp.headers.get("Retry-After", 10 * (attempt + 1)))
                await asyncio.sleep(wait)
                continue
            return resp
        except httpx.TimeoutException:
            if attempt == retries - 1:
                raise
            await asyncio.sleep(2 ** attempt)
    raise RuntimeError(f"POST {url} failed after {retries} attempts")


# ---------------------------------------------------------------------------
# Fetchers — one per vendor
# ---------------------------------------------------------------------------

async def fetch_nvd(
    client: httpx.AsyncClient, rl: RateLimiter,
    url: str, cve_id: str, nvd_key: Optional[str] = None,
) -> VendorResult:
    cve = cve_from(url, cve_id)
    api = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve}"
    hdrs = {"apiKey": nvd_key} if nvd_key else {}
    try:
        resp = await _get(client, rl, api, headers=hdrs)
        if resp.status_code == 404:
            return VendorResult(None, None, "nvd.nist.gov", "", "not found")
        resp.raise_for_status()
        data = resp.json()
        vulns = data.get("vulnerabilities", [])
        if not vulns:
            return VendorResult(None, None, "nvd.nist.gov", "", "no vulnerability data")
        metrics = vulns[0]["cve"].get("metrics", {})
        for key in ("cvssMetricV31", "cvssMetricV30"):
            if key in metrics:
                entries = metrics[key]
                # NVD's own analysis is type="Primary"; CNAs submit type="Secondary".
                # The array order is not guaranteed, so prefer Primary explicitly.
                entry = next((e for e in entries if e.get("type") == "Primary"), entries[0])
                d = entry["cvssData"]
                score = float(d["baseScore"])
                label = d.get("baseSeverity", "")
                severity = normalise_label(label) or normalise_cvss(score)
                return VendorResult(severity, score, "nvd.nist.gov", f"{label} ({score})")
        if "cvssMetricV2" in metrics:
            entries = metrics["cvssMetricV2"]
            entry = next((e for e in entries if e.get("type") == "Primary"), entries[0])
            d = entry["cvssData"]
            score = float(d["baseScore"])
            return VendorResult(normalise_cvss(score), score, "nvd.nist.gov", f"CVSSv2 ({score})")
        return VendorResult(None, None, "nvd.nist.gov", "", "no CVSS metrics")
    except Exception as e:
        return VendorResult(None, None, "nvd.nist.gov", "", str(e))


_GO_ID_RE   = re.compile(r"(GO-\d{4}-\d+)", re.IGNORECASE)
_GHSA_ID_RE = re.compile(r"(GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})", re.IGNORECASE)


def _osv_id_from(url: str, cve_id: str) -> str:
    """
    Extract the most specific advisory ID available from the URL so we query
    OSV for exactly the record the link points to:
      - pkg.go.dev/vuln/GO-*   → use GO advisory ID
      - osv.dev/*/GHSA-*       → use GHSA ID (GitHub-reviewed record)
      - anything else          → fall back to the row's CVE ID
    """
    m = _GO_ID_RE.search(url)
    if m:
        return m.group(1).upper()
    m = _GHSA_ID_RE.search(url)
    if m:
        return m.group(1)  # preserve case — OSV API requires lowercase hex segments
    return cve_from(url, cve_id)


def _parse_osv_vuln(vuln: dict, source: str) -> Optional[VendorResult]:
    """Extract a normalised severity from an OSV vulnerability record."""
    # Prefer database_specific.severity (plain label — most common in Go DB)
    db = vuln.get("database_specific", {})
    if "severity" in db:
        raw = db["severity"]
        s = normalise_label(raw)
        if s:
            return VendorResult(s, None, source, raw)
    # Fall back to CVSS v3 vector in severity array
    for sev in vuln.get("severity", []):
        if sev.get("type", "").startswith("CVSS_V3"):
            score = parse_cvss_vector(sev["score"])
            if score is not None:
                return VendorResult(normalise_cvss(score), score, source, sev["score"])
    return None


async def fetch_osv(
    client: httpx.AsyncClient, rl: RateLimiter,
    url: str, cve_id: str,
) -> VendorResult:
    osv_id = _osv_id_from(url, cve_id)
    source = "osv.dev"
    try:
        # Use the direct lookup endpoint — works for both GO-* and CVE-* IDs
        resp = await _get(client, rl, f"https://api.osv.dev/v1/vulns/{osv_id}")
        if resp.status_code == 404:
            return VendorResult(None, None, source, "", "not found")
        resp.raise_for_status()
        vuln = resp.json()
        result = _parse_osv_vuln(vuln, source)
        if result:
            return result
        return VendorResult(None, None, source, "", "no parseable severity")
    except Exception as e:
        return VendorResult(None, None, source, "", str(e))


async def fetch_redhat(
    client: httpx.AsyncClient, rl: RateLimiter,
    url: str, cve_id: str,
) -> VendorResult:
    # Errata URLs (RHSA-*/RHBA-*/RHEA-*) carry the advisory severity on the
    # page itself — scrape it directly rather than querying the CVE API, which
    # won't have entries for many errata-linked CVEs.
    if re.search(r'/errata/RH[SBE]A-', url, re.IGNORECASE):
        return await _scrape_redhat_errata(client, rl, url)

    cve = cve_from(url, cve_id)
    api = f"https://access.redhat.com/labs/securitydataapi/cve/{cve}.json"
    try:
        resp = await _get(client, rl, api)
        if resp.status_code == 404:
            return VendorResult(None, None, "access.redhat.com", "", "not found")
        resp.raise_for_status()
        data = resp.json()
        if "cvss3_score" in data:
            score = float(data["cvss3_score"])
            label = data.get("cvss3_severity") or data.get("threat_severity", "")
            severity = normalise_label(label) or normalise_cvss(score)
            return VendorResult(severity, score, "access.redhat.com", f"{label} ({score})")
        if "threat_severity" in data:
            raw = data["threat_severity"]
            s = normalise_label(raw)
            if s:
                return VendorResult(s, None, "access.redhat.com", raw)
        return VendorResult(None, None, "access.redhat.com", "", "no severity data")
    except Exception as e:
        return VendorResult(None, None, "access.redhat.com", "", str(e))


async def _scrape_redhat_errata(
    client: httpx.AsyncClient, rl: RateLimiter, url: str,
) -> VendorResult:
    try:
        resp = await _get(client, rl, url)
        resp.raise_for_status()
        soup = BeautifulSoup(resp.text, "lxml")
        text = soup.get_text(" ", strip=True)
        # Errata pages state severity as e.g. "Security Advisory: Moderate"
        # or "security impact of Important"
        for pattern in (
            r'Security Advisory:\s*(Critical|Important|Moderate|Low)',
            r'security impact of\s+(Critical|Important|Moderate|Low)',
            r'Synopsis\s+(Critical|Important|Moderate|Low):',
        ):
            m = re.search(pattern, text, re.IGNORECASE)
            if m:
                raw = m.group(1)
                s = normalise_label(raw)
                if s:
                    return VendorResult(s, None, "access.redhat.com", raw)
        return VendorResult(None, None, "access.redhat.com", "", "severity not found on errata page")
    except Exception as e:
        return VendorResult(None, None, "access.redhat.com", "", str(e))


async def fetch_ubuntu(
    client: httpx.AsyncClient, rl: RateLimiter,
    url: str, cve_id: str,
) -> VendorResult:
    cve = cve_from(url, cve_id)
    api = f"https://ubuntu.com/security/cves/{cve}.json"
    try:
        resp = await _get(client, rl, api)
        if resp.status_code == 404:
            return VendorResult(None, None, "ubuntu.com", "", "not found")
        resp.raise_for_status()
        data = resp.json()
        if "priority" in data:
            raw = data["priority"]
            s = normalise_label(raw)
            if s:
                return VendorResult(s, None, "ubuntu.com", raw)
        cvss3 = data.get("cvss3") or {}
        if cvss3.get("base_score"):
            score = float(cvss3["base_score"])
            return VendorResult(normalise_cvss(score), score, "ubuntu.com", str(score))
        return VendorResult(None, None, "ubuntu.com", "", "no severity data")
    except Exception as e:
        return VendorResult(None, None, "ubuntu.com", "", str(e))


async def fetch_github(
    client: httpx.AsyncClient, rl: RateLimiter,
    url: str, cve_id: str, token: Optional[str] = None,
) -> VendorResult:
    hdrs = {"Authorization": f"Bearer {token}"} if token else {}
    try:
        # Prefer GHSA ID from the URL — advisory URLs contain it directly and
        # some GHSA advisories have no CVE ID, so querying by CVE would miss them.
        ghsa_m = _GHSA_ID_RE.search(url)
        if ghsa_m:
            ghsa_id = ghsa_m.group(1).upper()
            api_url = f"https://api.github.com/advisories/{ghsa_id}"
            resp = await _get(client, rl, api_url, headers=hdrs)
            if resp.status_code == 404:
                return VendorResult(None, None, "github.com", "", "not found")
            resp.raise_for_status()
            advisory = resp.json()
            advisories = [advisory]
        else:
            # Commit / code URLs — fall back to CVE ID lookup
            cve = cve_from(url, cve_id)
            resp = await _get(
                client, rl,
                f"https://api.github.com/advisories?cve_id={cve}",
                headers=hdrs,
            )
            resp.raise_for_status()
            advisories = resp.json()
            if not advisories:
                return VendorResult(None, None, "github.com", "", "not found")

        adv = advisories[0]
        raw = adv.get("severity", "")
        s = normalise_label(raw)
        if s:
            return VendorResult(s, None, "github.com", raw)
        cvss = adv.get("cvss") or {}
        if cvss.get("score"):
            score = float(cvss["score"])
            return VendorResult(normalise_cvss(score), score, "github.com", str(score))
        return VendorResult(None, None, "github.com", "", "no severity in advisory")
    except Exception as e:
        return VendorResult(None, None, "github.com", "", str(e))


# --- HTML scrapers ---

async def scrape_debian(
    client: httpx.AsyncClient, rl: RateLimiter,
    url: str, cve_id: str,
) -> VendorResult:
    cve = cve_from(url, cve_id)
    page = f"https://security-tracker.debian.org/tracker/{cve}"
    try:
        resp = await _get(client, rl, page)
        resp.raise_for_status()
        soup = BeautifulSoup(resp.text, "lxml")

        # The Debian tracker renders two tables:
        #   1. Source Package | Release | Version | Status
        #   2. Package | Type | Release | Fixed Version | Urgency | Origin | Debian Bugs
        # We target the second table and read the Urgency column by index.
        urgencies = []
        for table in soup.find_all("table"):
            headers = [th.get_text(strip=True).lower() for th in table.find_all("th")]
            if "urgency" not in headers:
                continue
            urgency_idx = headers.index("urgency")
            for tr in table.find_all("tr"):
                cells = tr.find_all("td")
                if len(cells) > urgency_idx:
                    val = cells[urgency_idx].get_text(strip=True).lower()
                    if val and val in _LABEL_MAP:
                        urgencies.append(val)

        if urgencies:
            best = min(urgencies, key=lambda x: _SEVERITY_ORDER.index(normalise_label(x) or "low"))
            return VendorResult(normalise_label(best), None,
                                "security-tracker.debian.org", best)
        return VendorResult(None, None, "security-tracker.debian.org", "", "urgency not assigned")
    except Exception as e:
        return VendorResult(None, None, "security-tracker.debian.org", "", str(e))


async def scrape_aws_alas(
    client: httpx.AsyncClient, rl: RateLimiter,
    url: str, cve_id: str,
) -> VendorResult:
    try:
        resp = await _get(client, rl, url)
        resp.raise_for_status()
        soup = BeautifulSoup(resp.text, "lxml")
        text = soup.get_text(" ", strip=True)
        m = re.search(r"\bSeverity\s*[:\s]+(\w+)", text, re.IGNORECASE)
        if m:
            raw = m.group(1)
            s = normalise_label(raw)
            if s:
                return VendorResult(s, None, "alas.aws.amazon.com", raw)
        return VendorResult(None, None, "alas.aws.amazon.com", "", "severity not found")
    except Exception as e:
        return VendorResult(None, None, "alas.aws.amazon.com", "", str(e))


async def scrape_suse(
    client: httpx.AsyncClient, rl: RateLimiter,
    url: str, cve_id: str,
) -> VendorResult:
    try:
        resp = await _get(client, rl, url)
        resp.raise_for_status()
        soup = BeautifulSoup(resp.text, "lxml")
        text = soup.get_text(" ", strip=True)

        # SUSE's pages show a three-column CVSS table: CNA | NVD | SUSE
        # and also carry an explicit text label for SUSE's own assessment.
        # Use the text label first — it reflects SUSE's column, not NVD's.
        # SUSE severity vocabulary: Low, Moderate, Important, Critical
        m = re.search(r'rated as having\s+(\w+)\s+severity', text, re.IGNORECASE)
        if m:
            raw = m.group(1)
            s = normalise_label(raw)
            if s:
                return VendorResult(s, None, "www.suse.com", raw)

        # Fall back to the CVSS score table.  The three scores appear in page
        # order as: <CNA_score> <NVD_score> <SUSE_score>.  Use the last one.
        scores = re.findall(r'\b(\d+\.\d)\b', text[text.find("Base Score"):text.find("Base Score") + 40]) \
            if "Base Score" in text else []
        if not scores:
            # Wider search: grab all scores after the "Base Score" label
            m2 = re.search(r'Base Score\s+([\d. ]+)', text, re.IGNORECASE)
            if m2:
                scores = re.findall(r'[\d.]+', m2.group(1))
        if scores:
            score = float(scores[-1])   # SUSE's column is last
            return VendorResult(normalise_cvss(score), score, "www.suse.com", str(score))

        return VendorResult(None, None, "www.suse.com", "", "CVSS score not found")
    except Exception as e:
        return VendorResult(None, None, "www.suse.com", "", str(e))


async def scrape_oracle(
    client: httpx.AsyncClient, rl: RateLimiter,
    url: str, cve_id: str,
) -> VendorResult:
    try:
        resp = await _get(client, rl, url)
        resp.raise_for_status()
        soup = BeautifulSoup(resp.text, "lxml")
        text = soup.get_text(" ", strip=True)
        # Oracle pages label it "CVSS 3.1 Score" or just list a bare score
        # after a heading; try progressively looser patterns.
        for pattern in (
            r'CVSS\s+(?:v?3[.\d]*)?\s*(?:Base\s+)?Score[:\s]+([\d.]+)',
            r'Base\s+Score[:\s]+([\d.]+)',
            r'Score[:\s]+([\d]+\.\d)',
        ):
            m = re.search(pattern, text, re.IGNORECASE)
            if m:
                score = float(m.group(1))
                if 0 <= score <= 10:  # 0.0 is a valid "None" CVSS score
                    return VendorResult(normalise_cvss(score), score, "linux.oracle.com", str(score))
        return VendorResult(None, None, "linux.oracle.com", "", "score not found")
    except Exception as e:
        return VendorResult(None, None, "linux.oracle.com", "", str(e))


async def scrape_almalinux(
    client: httpx.AsyncClient, rl: RateLimiter,
    url: str, cve_id: str,
) -> VendorResult:
    try:
        resp = await _get(client, rl, url)
        resp.raise_for_status()
        soup = BeautifulSoup(resp.text, "lxml")
        text = soup.get_text(" ", strip=True)
        m = re.search(r"\bSeverity\s*[:\s]+(\w+)", text, re.IGNORECASE)
        if m:
            raw = m.group(1)
            s = normalise_label(raw)
            if s:
                return VendorResult(s, None, "errata.almalinux.org", raw)
        return VendorResult(None, None, "errata.almalinux.org", "", "severity not found")
    except Exception as e:
        return VendorResult(None, None, "errata.almalinux.org", "", str(e))


async def scrape_cve_org(
    client: httpx.AsyncClient, rl: RateLimiter,
    url: str, cve_id: str, nvd_key: Optional[str] = None,
) -> VendorResult:
    # cve.org mirrors NVD data — use the NVD API for reliability
    return await fetch_nvd(client, rl, url, cve_id, nvd_key)


# ---------------------------------------------------------------------------
# Dispatcher
# ---------------------------------------------------------------------------

async def resolve(
    client: httpx.AsyncClient,
    rl: RateLimiter,
    cache: Cache,
    url: str,
    cve_id: str,
    nvd_key: Optional[str] = None,
    github_token: Optional[str] = None,
) -> VendorResult:
    cached = cache.get(url)
    if cached is not None:
        return cached

    domain = urlparse(url).netloc

    if domain in _SKIP_DOMAINS:
        result = VendorResult(None, None, domain, "", "unsupported domain")
    elif domain == "nvd.nist.gov":
        result = await fetch_nvd(client, rl, url, cve_id, nvd_key)
    elif domain == "security-tracker.debian.org":
        result = await scrape_debian(client, rl, url, cve_id)
    elif domain == "pkg.go.dev":
        # Go advisories carry no severity scores — log as unresolved
        result = await fetch_osv(client, rl, url, cve_id)
    elif domain == "access.redhat.com":
        result = await fetch_redhat(client, rl, url, cve_id)
    elif domain == "ubuntu.com":
        result = await fetch_ubuntu(client, rl, url, cve_id)
    elif domain == "github.com":
        result = await fetch_github(client, rl, url, cve_id, github_token)
    elif domain == "alas.aws.amazon.com":
        result = await scrape_aws_alas(client, rl, url, cve_id)
    elif domain == "osv.dev":
        result = await fetch_osv(client, rl, url, cve_id)
    elif domain == "linux.oracle.com":
        result = await scrape_oracle(client, rl, url, cve_id)
    elif domain == "www.suse.com":
        result = await scrape_suse(client, rl, url, cve_id)
    elif domain == "errata.almalinux.org":
        result = await scrape_almalinux(client, rl, url, cve_id)
    elif domain == "www.cve.org":
        result = await scrape_cve_org(client, rl, url, cve_id, nvd_key)
    else:
        result = VendorResult(None, None, domain, "", f"unsupported domain: {domain}")

    cache.set(url, result)
    return result


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

async def run(args: argparse.Namespace) -> None:
    base = Path(__file__).parent
    input_path = base / args.input

    if not input_path.exists():
        sys.exit(f"Input file not found: {input_path}")

    nvd_key = args.nvd_key or os.environ.get("NVD_API_KEY")
    github_token = args.github_token or os.environ.get("GITHUB_TOKEN")

    delays = dict(_DOMAIN_DELAYS)
    if nvd_key:
        delays["nvd.nist.gov"] = 0.6   # 50 req / 30s with key
        print("NVD API key present     — 50 req/30s")
    else:
        print("No NVD API key          — 5 req/30s (slow; get a free key at nvd.nist.gov)")
    if github_token:
        delays["github.com"] = 0.72    # ~5000 req/hr with token
        delays["api.github.com"] = 0.72
        print("GitHub token present    — 5000 req/hr")
    else:
        print("No GitHub token         — 60 req/hr")

    # Load rows
    rows: list[Row] = []
    with input_path.open(newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if row["SEVERITY"] == "SEVERITY":
                continue  # stray header row
            rows.append(Row(
                id=row["ID"],
                repo_id=row["REPO_ID"],
                cve_id=row["CVE_ID"],
                prisma_severity=row["SEVERITY"].strip().lower(),
                vuln_link=row["VULN_LINK"].strip(),
            ))

    rows_with_link = [r for r in rows if r.vuln_link]
    rows_no_link   = [r for r in rows if not r.vuln_link]

    print(f"\nLoaded {len(rows):,} rows")
    print(f"  With vendor link : {len(rows_with_link):,}")
    print(f"  Without link     : {len(rows_no_link):,}  (→ unresolved)\n")

    cache = Cache(base / "cve_cache.db", ttl_hours=args.cache_ttl)
    rl = RateLimiter(delays)
    sem = asyncio.Semaphore(_GLOBAL_CONCURRENCY)

    mismatch_fields   = ["ID", "REPO_ID", "CVE_ID", "PRISMA_SEVERITY",
                         "VENDOR_SEVERITY", "VENDOR_CVSS_SCORE", "VENDOR_SOURCE", "VULN_LINK"]
    unresolved_fields = ["ID", "REPO_ID", "CVE_ID", "PRISMA_SEVERITY", "VULN_LINK", "REASON"]

    counts = {"match": 0, "mismatch": 0, "unresolved": 0}

    async def process(row: Row) -> tuple[Row, VendorResult]:
        async with sem:
            result = await resolve(
                client, rl, cache,
                row.vuln_link, row.cve_id,
                nvd_key=nvd_key, github_token=github_token,
            )
        return row, result

    headers = {"User-Agent": "CVE-Severity-Validator/1.0"}

    async with httpx.AsyncClient(follow_redirects=True, headers=headers) as client:
        with (
            open(base / "mismatches.csv",  "w", newline="", encoding="utf-8") as mf,
            open(base / "unresolved.csv",  "w", newline="", encoding="utf-8") as uf,
        ):
            mwriter = csv.DictWriter(mf, fieldnames=mismatch_fields)
            uwriter = csv.DictWriter(uf, fieldnames=unresolved_fields)
            mwriter.writeheader()
            uwriter.writeheader()

            # Rows with no link go straight to unresolved
            for row in rows_no_link:
                uwriter.writerow({
                    "ID": row.id, "REPO_ID": row.repo_id, "CVE_ID": row.cve_id,
                    "PRISMA_SEVERITY": row.prisma_severity,
                    "VULN_LINK": "", "REASON": "no vendor link",
                })
                counts["unresolved"] += 1

            # Launch all tasks; semaphore limits live connections to _GLOBAL_CONCURRENCY.
            # as_completed lets us report progress and write output as results arrive.
            tasks = [asyncio.ensure_future(process(r)) for r in rows_with_link]
            done = 0

            for coro in asyncio.as_completed(tasks):
                row, result = await coro
                done += 1

                if result.error or result.severity is None:
                    uwriter.writerow({
                        "ID": row.id, "REPO_ID": row.repo_id, "CVE_ID": row.cve_id,
                        "PRISMA_SEVERITY": row.prisma_severity,
                        "VULN_LINK": row.vuln_link,
                        "REASON": result.error or "no severity returned",
                    })
                    counts["unresolved"] += 1
                elif result.severity != row.prisma_severity:
                    mwriter.writerow({
                        "ID": row.id, "REPO_ID": row.repo_id, "CVE_ID": row.cve_id,
                        "PRISMA_SEVERITY": row.prisma_severity,
                        "VENDOR_SEVERITY": result.severity,
                        "VENDOR_CVSS_SCORE": result.cvss_score if result.cvss_score is not None else "",
                        "VENDOR_SOURCE": result.source,
                        "VULN_LINK": row.vuln_link,
                    })
                    counts["mismatch"] += 1
                else:
                    counts["match"] += 1

                if done % 500 == 0 or done == len(rows_with_link):
                    pct = done / len(rows_with_link) * 100
                    print(
                        f"\r  {done:>6,}/{len(rows_with_link):,} ({pct:5.1f}%)  "
                        f"match={counts['match']:,}  "
                        f"mismatch={counts['mismatch']:,}  "
                        f"unresolved={counts['unresolved']:,}",
                        end="", flush=True,
                    )

    cache.close()
    total = sum(counts.values())
    print(f"\n\nDone. {total:,} rows processed.\n")
    print(f"  Match       : {counts['match']:,}")
    print(f"  Mismatch    : {counts['mismatch']:,}  → mismatches.csv")
    print(f"  Unresolved  : {counts['unresolved']:,}  → unresolved.csv")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Validate Prisma Cloud CVE severities against vendor sources"
    )
    parser.add_argument("--input",         default="data.csv",
                        help="Input CSV (default: data.csv)")
    parser.add_argument("--cache-ttl",     type=int, default=24,
                        help="Cache TTL in hours (default: 24)")
    parser.add_argument("--nvd-key",       default=None,
                        help="NVD API key (or set NVD_API_KEY env var)")
    parser.add_argument("--github-token",  default=None,
                        help="GitHub token (or set GITHUB_TOKEN env var)")
    asyncio.run(run(parser.parse_args()))


if __name__ == "__main__":
    main()

"""
PHANTOM-X Storage Layer
SQLite-backed persistent storage for scan results and history
"""
import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from loguru import logger

from config.settings import DB_PATH, OUTPUT_DIR
from core.models import (
    Endpoint, JSFinding, ScanResult, ScanStatus,
    Severity, Subdomain, Technology, Vulnerability
)


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS scans (
    scan_id     TEXT PRIMARY KEY,
    target      TEXT NOT NULL,
    url         TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'pending',
    risk_score  REAL DEFAULT 0.0,
    started_at  TEXT,
    completed_at TEXT,
    error       TEXT,
    stats       TEXT,
    created_at  TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS subdomains (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id       TEXT NOT NULL,
    domain        TEXT NOT NULL,
    parent_domain TEXT NOT NULL,
    ip_addresses  TEXT,
    cname         TEXT,
    source        TEXT,
    is_alive      INTEGER DEFAULT 0,
    http_status   INTEGER,
    https_status  INTEGER,
    discovered_at TEXT,
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id)
);

CREATE TABLE IF NOT EXISTS endpoints (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id       TEXT NOT NULL,
    url           TEXT NOT NULL,
    method        TEXT DEFAULT 'GET',
    endpoint_type TEXT,
    parameters    TEXT,
    source_url    TEXT,
    status_code   INTEGER,
    content_type  TEXT,
    discovered_at TEXT,
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id)
);

CREATE TABLE IF NOT EXISTS technologies (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id    TEXT NOT NULL,
    name       TEXT NOT NULL,
    version    TEXT,
    category   TEXT,
    confidence REAL,
    evidence   TEXT,
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id)
);

CREATE TABLE IF NOT EXISTS vulnerabilities (
    id           TEXT PRIMARY KEY,
    scan_id      TEXT NOT NULL,
    title        TEXT NOT NULL,
    description  TEXT,
    severity     TEXT NOT NULL,
    cvss_score   REAL DEFAULT 0.0,
    cve_id       TEXT,
    url          TEXT,
    parameter    TEXT,
    evidence     TEXT,
    remediation  TEXT,
    ref_links    TEXT,
    tags         TEXT,
    source       TEXT,
    template_id  TEXT,
    discovered_at TEXT,
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id)
);

CREATE TABLE IF NOT EXISTS js_findings (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id      TEXT NOT NULL,
    url          TEXT NOT NULL,
    finding_type TEXT NOT NULL,
    value        TEXT,
    context      TEXT,
    severity     TEXT,
    source_file  TEXT,
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id)
);

CREATE TABLE IF NOT EXISTS screenshots (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id    TEXT NOT NULL,
    url        TEXT NOT NULL,
    file_path  TEXT NOT NULL,
    taken_at   TEXT,
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id)
);

CREATE INDEX IF NOT EXISTS idx_subdomains_scan   ON subdomains(scan_id);
CREATE INDEX IF NOT EXISTS idx_endpoints_scan    ON endpoints(scan_id);
CREATE INDEX IF NOT EXISTS idx_vulns_scan        ON vulnerabilities(scan_id);
CREATE INDEX IF NOT EXISTS idx_vulns_severity    ON vulnerabilities(severity);
CREATE INDEX IF NOT EXISTS idx_js_findings_scan  ON js_findings(scan_id);
"""


class StorageManager:
    """
    SQLite storage manager for PHANTOM-X scan results.

    Handles persistence, history, and cross-scan comparison.
    """

    def __init__(self, db_path: Optional[str] = None):
        self.db_path = Path(db_path or DB_PATH)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _init_db(self):
        """Initialize database schema."""
        with self._conn() as conn:
            conn.executescript(SCHEMA_SQL)
        logger.debug(f"Database initialized at {self.db_path}")

    @contextmanager
    def _conn(self):
        """Context manager for database connections."""
        conn = sqlite3.connect(str(self.db_path), timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    # ─── Scan Operations ───────────────────────────────────────────────────

    def create_scan(self, result: ScanResult) -> None:
        """Create a new scan record."""
        with self._conn() as conn:
            conn.execute(
                """INSERT OR REPLACE INTO scans
                   (scan_id, target, url, status, started_at, created_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (
                    result.scan_id,
                    result.target.domain,
                    result.target.url,
                    result.status.value,
                    result.started_at.isoformat() if result.started_at else None,
                    datetime.utcnow().isoformat(),
                ),
            )

    def update_scan_status(self, scan_id: str, status: ScanStatus, error: str = None) -> None:
        with self._conn() as conn:
            conn.execute(
                "UPDATE scans SET status=?, error=? WHERE scan_id=?",
                (status.value, error, scan_id),
            )

    def complete_scan(self, result: ScanResult) -> None:
        """Mark scan as completed and store final stats."""
        with self._conn() as conn:
            conn.execute(
                """UPDATE scans SET
                   status=?, completed_at=?, risk_score=?, stats=?
                   WHERE scan_id=?""",
                (
                    result.status.value,
                    result.completed_at.isoformat() if result.completed_at else None,
                    result.risk_score,
                    json.dumps(result.stats),
                    result.scan_id,
                ),
            )

    def get_scan(self, scan_id: str) -> Optional[Dict]:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM scans WHERE scan_id=?", (scan_id,)
            ).fetchone()
            return dict(row) if row else None

    def list_scans(self, limit: int = 50) -> List[Dict]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM scans ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]

    # ─── Asset Persistence ─────────────────────────────────────────────────

    def save_subdomains(self, scan_id: str, subdomains: List[Subdomain]) -> None:
        with self._conn() as conn:
            conn.executemany(
                """INSERT INTO subdomains
                   (scan_id, domain, parent_domain, ip_addresses, cname,
                    source, is_alive, http_status, https_status, discovered_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?)""",
                [
                    (
                        scan_id, s.domain, s.parent_domain,
                        json.dumps(s.ip_addresses), s.cname,
                        s.source, int(s.is_alive),
                        s.http_status, s.https_status,
                        s.discovered_at.isoformat(),
                    )
                    for s in subdomains
                ],
            )

    def save_endpoints(self, scan_id: str, endpoints: List[Endpoint]) -> None:
        with self._conn() as conn:
            conn.executemany(
                """INSERT INTO endpoints
                   (scan_id, url, method, endpoint_type, parameters,
                    source_url, status_code, content_type, discovered_at)
                   VALUES (?,?,?,?,?,?,?,?,?)""",
                [
                    (
                        scan_id, e.url, e.method,
                        e.endpoint_type.value,
                        json.dumps(e.parameters),
                        e.source_url, e.status_code, e.content_type,
                        e.discovered_at.isoformat(),
                    )
                    for e in endpoints
                ],
            )

    def save_technologies(self, scan_id: str, techs: List[Technology]) -> None:
        with self._conn() as conn:
            conn.executemany(
                """INSERT INTO technologies
                   (scan_id, name, version, category, confidence, evidence)
                   VALUES (?,?,?,?,?,?)""",
                [
                    (
                        scan_id, t.name, t.version,
                        t.category, t.confidence,
                        json.dumps(t.evidence),
                    )
                    for t in techs
                ],
            )

    def save_vulnerabilities(self, scan_id: str, vulns: List[Vulnerability]) -> None:
        with self._conn() as conn:
            conn.executemany(
                """INSERT OR REPLACE INTO vulnerabilities
                   (id, scan_id, title, description, severity, cvss_score,
                    cve_id, url, parameter, evidence, remediation,
                    ref_links, tags, source, template_id, discovered_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                [
                    (
                        v.id, scan_id, v.title, v.description,
                        v.severity.value, v.cvss_score, v.cve_id,
                        v.url, v.parameter, v.evidence, v.remediation,
                        json.dumps(v.references), json.dumps(v.tags),
                        v.source, v.template_id,
                        v.discovered_at.isoformat(),
                    )
                    for v in vulns
                ],
            )

    def save_js_findings(self, scan_id: str, findings: List[JSFinding]) -> None:
        with self._conn() as conn:
            conn.executemany(
                """INSERT INTO js_findings
                   (scan_id, url, finding_type, value, context, severity, source_file)
                   VALUES (?,?,?,?,?,?,?)""",
                [
                    (
                        scan_id, f.url, f.finding_type,
                        f.value, f.context, f.severity.value,
                        f.source_file,
                    )
                    for f in findings
                ],
            )

    def save_screenshot(self, scan_id: str, url: str, file_path: str) -> None:
        with self._conn() as conn:
            conn.execute(
                """INSERT INTO screenshots (scan_id, url, file_path, taken_at)
                   VALUES (?, ?, ?, ?)""",
                (scan_id, url, file_path, datetime.utcnow().isoformat()),
            )

    # ─── Query Operations ──────────────────────────────────────────────────

    def get_vulnerabilities(self, scan_id: str, severity: Optional[str] = None) -> List[Dict]:
        with self._conn() as conn:
            if severity:
                rows = conn.execute(
                    "SELECT * FROM vulnerabilities WHERE scan_id=? AND severity=?",
                    (scan_id, severity),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM vulnerabilities WHERE scan_id=?", (scan_id,)
                ).fetchall()
            return [dict(r) for r in rows]

    def get_subdomains(self, scan_id: str) -> List[Dict]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM subdomains WHERE scan_id=?", (scan_id,)
            ).fetchall()
            return [dict(r) for r in rows]

    def compare_scans(self, scan_id_a: str, scan_id_b: str) -> Dict:
        """Compare two scans and return diff."""
        a_vulns = {v["title"] for v in self.get_vulnerabilities(scan_id_a)}
        b_vulns = {v["title"] for v in self.get_vulnerabilities(scan_id_b)}
        a_subs = {s["domain"] for s in self.get_subdomains(scan_id_a)}
        b_subs = {s["domain"] for s in self.get_subdomains(scan_id_b)}

        return {
            "new_vulnerabilities": list(b_vulns - a_vulns),
            "resolved_vulnerabilities": list(a_vulns - b_vulns),
            "common_vulnerabilities": list(a_vulns & b_vulns),
            "new_subdomains": list(b_subs - a_subs),
            "removed_subdomains": list(a_subs - b_subs),
        }

    def save_full_result(self, result: ScanResult) -> None:
        """Persist a complete scan result to the database."""
        self.complete_scan(result)
        if result.subdomains:
            self.save_subdomains(result.scan_id, result.subdomains)
        if result.endpoints:
            self.save_endpoints(result.scan_id, result.endpoints)
        if result.technologies:
            self.save_technologies(result.scan_id, result.technologies)
        if result.vulnerabilities:
            self.save_vulnerabilities(result.scan_id, result.vulnerabilities)
        if result.js_findings:
            self.save_js_findings(result.scan_id, result.js_findings)
        logger.info(f"Scan {result.scan_id} saved to database")

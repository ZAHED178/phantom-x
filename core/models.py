"""
PHANTOM-X Core Data Models
Shared data structures used across all modules
"""
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Set
import uuid


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    UNKNOWN = "unknown"


class ScanStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class EndpointType(str, Enum):
    URL = "url"
    API = "api"
    GRAPHQL = "graphql"
    WEBSOCKET = "websocket"
    FORM_ACTION = "form_action"
    JS_ROUTE = "js_route"
    REDIRECT = "redirect"


SEVERITY_SCORES = {
    Severity.CRITICAL: 10.0,
    Severity.HIGH: 7.5,
    Severity.MEDIUM: 5.0,
    Severity.LOW: 2.5,
    Severity.INFO: 0.5,
    Severity.UNKNOWN: 0.0,
}


@dataclass
class Target:
    domain: str
    url: str
    ip: Optional[str] = None
    port: Optional[int] = None
    protocol: str = "https"
    scan_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    created_at: datetime = field(default_factory=datetime.utcnow)

    def __post_init__(self):
        if not self.url.startswith(("http://", "https://")):
            self.url = f"{self.protocol}://{self.domain}"


@dataclass
class Subdomain:
    domain: str
    parent_domain: str
    ip_addresses: List[str] = field(default_factory=list)
    cname: Optional[str] = None
    mx_records: List[str] = field(default_factory=list)
    ns_records: List[str] = field(default_factory=list)
    txt_records: List[str] = field(default_factory=list)
    source: str = "unknown"
    is_alive: bool = False
    http_status: Optional[int] = None
    https_status: Optional[int] = None
    discovered_at: datetime = field(default_factory=datetime.utcnow)

    def to_dict(self) -> dict:
        return {
            "domain": self.domain,
            "parent_domain": self.parent_domain,
            "ip_addresses": self.ip_addresses,
            "cname": self.cname,
            "source": self.source,
            "is_alive": self.is_alive,
            "http_status": self.http_status,
            "https_status": self.https_status,
        }


@dataclass
class HTTPResponse:
    url: str
    status_code: int
    headers: Dict[str, str] = field(default_factory=dict)
    body: str = ""
    content_type: Optional[str] = None
    server: Optional[str] = None
    redirect_url: Optional[str] = None
    response_time: float = 0.0
    timestamp: datetime = field(default_factory=datetime.utcnow)

    @property
    def is_success(self) -> bool:
        return 200 <= self.status_code < 300

    @property
    def is_redirect(self) -> bool:
        return 300 <= self.status_code < 400

    @property
    def content_length(self) -> int:
        return len(self.body.encode("utf-8", errors="ignore"))


@dataclass
class Endpoint:
    url: str
    method: str = "GET"
    endpoint_type: EndpointType = EndpointType.URL
    parameters: List[str] = field(default_factory=list)
    headers: Dict[str, str] = field(default_factory=dict)
    source_url: Optional[str] = None
    source_file: Optional[str] = None
    status_code: Optional[int] = None
    content_type: Optional[str] = None
    discovered_at: datetime = field(default_factory=datetime.utcnow)

    def __hash__(self):
        return hash((self.url, self.method))

    def __eq__(self, other):
        return isinstance(other, Endpoint) and self.url == other.url and self.method == other.method

    def to_dict(self) -> dict:
        return {
            "url": self.url,
            "method": self.method,
            "type": self.endpoint_type.value,
            "parameters": self.parameters,
            "source_url": self.source_url,
            "status_code": self.status_code,
        }


@dataclass
class Technology:
    name: str
    version: Optional[str] = None
    category: str = "unknown"
    confidence: float = 0.0
    evidence: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "version": self.version,
            "category": self.category,
            "confidence": self.confidence,
        }


@dataclass
class SecurityHeader:
    name: str
    value: Optional[str]
    present: bool
    recommendation: str = ""
    severity: Severity = Severity.INFO


@dataclass
class Vulnerability:
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    title: str = ""
    description: str = ""
    severity: Severity = Severity.INFO
    cvss_score: float = 0.0
    cve_id: Optional[str] = None
    url: str = ""
    parameter: Optional[str] = None
    evidence: str = ""
    remediation: str = ""
    references: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    source: str = "custom"
    template_id: Optional[str] = None
    discovered_at: datetime = field(default_factory=datetime.utcnow)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "cvss_score": self.cvss_score,
            "cve_id": self.cve_id,
            "url": self.url,
            "parameter": self.parameter,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "references": self.references,
            "tags": self.tags,
            "source": self.source,
            "discovered_at": self.discovered_at.isoformat(),
        }


@dataclass
class JSFinding:
    url: str
    finding_type: str
    value: str
    context: str = ""
    severity: Severity = Severity.INFO
    source_file: Optional[str] = None
    line_number: Optional[int] = None

    def to_dict(self) -> dict:
        return {
            "url": self.url,
            "type": self.finding_type,
            "value": self.value,
            "severity": self.severity.value,
            "source_file": self.source_file,
        }


@dataclass
class ScanResult:
    scan_id: str
    target: Target
    status: ScanStatus = ScanStatus.PENDING
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None

    # Discovered assets
    subdomains: List[Subdomain] = field(default_factory=list)
    endpoints: List[Endpoint] = field(default_factory=list)
    technologies: List[Technology] = field(default_factory=list)
    vulnerabilities: List[Vulnerability] = field(default_factory=list)
    js_findings: List[JSFinding] = field(default_factory=list)
    security_headers: List[SecurityHeader] = field(default_factory=list)
    screenshots: List[str] = field(default_factory=list)

    # Metadata
    error: Optional[str] = None
    stats: Dict[str, Any] = field(default_factory=dict)

    @property
    def duration(self) -> Optional[float]:
        if self.started_at and self.completed_at:
            return (self.completed_at - self.started_at).total_seconds()
        return None

    @property
    def risk_score(self) -> float:
        if not self.vulnerabilities:
            return 0.0
        total = sum(SEVERITY_SCORES.get(v.severity, 0) for v in self.vulnerabilities)
        return min(10.0, total / max(len(self.vulnerabilities), 1))

    def get_vulns_by_severity(self, severity: Severity) -> List[Vulnerability]:
        return [v for v in self.vulnerabilities if v.severity == severity]

    def to_summary(self) -> dict:
        return {
            "scan_id": self.scan_id,
            "target": self.target.domain,
            "status": self.status.value,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "duration_seconds": self.duration,
            "risk_score": round(self.risk_score, 2),
            "stats": {
                "subdomains": len(self.subdomains),
                "endpoints": len(self.endpoints),
                "technologies": len(self.technologies),
                "vulnerabilities": len(self.vulnerabilities),
                "js_findings": len(self.js_findings),
                "screenshots": len(self.screenshots),
            },
            "vulnerabilities_by_severity": {
                sev.value: len(self.get_vulns_by_severity(sev))
                for sev in Severity
            },
        }

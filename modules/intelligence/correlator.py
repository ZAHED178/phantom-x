"""
PHANTOM-X Intelligence Layer
Correlates findings, removes duplicates, prioritizes risks, generates scoring
"""
from collections import defaultdict
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

import networkx as nx
from loguru import logger

from core.models import (
    Endpoint, JSFinding, ScanResult, Severity,
    Technology, Vulnerability, SEVERITY_SCORES
)


class IntelligenceEngine:
    """
    Cross-domain intelligence correlation engine.

    Capabilities:
    - Finding deduplication and normalization
    - Risk score calculation
    - Attack path analysis
    - Technology risk correlation
    - Endpoint relationship mapping
    - Priority ranking
    """

    def __init__(self, result: ScanResult):
        self.result = result
        self.graph = nx.DiGraph()
        self._attack_paths: List[List[str]] = []

    def analyze(self) -> ScanResult:
        """Run all intelligence analysis on the scan result."""
        logger.info("Running intelligence correlation...")

        # Deduplicate everything
        self.result.vulnerabilities = self._deduplicate_vulns(self.result.vulnerabilities)
        self.result.endpoints = self._deduplicate_endpoints(self.result.endpoints)
        self.result.technologies = self._deduplicate_technologies(self.result.technologies)

        # Correlate JS findings with vulnerabilities
        self._correlate_js_findings()

        # Enrich vulnerabilities with CVSS scoring
        self._enrich_severity_scores()

        # Build attack surface graph
        self._build_attack_graph()

        # Sort vulnerabilities by severity
        sev_order = {
            Severity.CRITICAL: 0,
            Severity.HIGH: 1,
            Severity.MEDIUM: 2,
            Severity.LOW: 3,
            Severity.INFO: 4,
            Severity.UNKNOWN: 5,
        }
        self.result.vulnerabilities.sort(
            key=lambda v: (sev_order.get(v.severity, 5), -v.cvss_score)
        )

        # Compute stats
        self.result.stats = self._compute_stats()

        logger.info(
            f"Intelligence complete: {len(self.result.vulnerabilities)} vulns, "
            f"risk score: {self.result.risk_score:.1f}"
        )
        return self.result

    def _deduplicate_vulns(self, vulns: List[Vulnerability]) -> List[Vulnerability]:
        """Deduplicate vulnerabilities by title+url fingerprint."""
        seen: Dict[str, Vulnerability] = {}
        for v in vulns:
            key = f"{v.title.lower()}:{urlparse(v.url).path}"
            if key not in seen:
                seen[key] = v
            else:
                # Keep the one with higher severity
                existing = seen[key]
                if SEVERITY_SCORES.get(v.severity, 0) > SEVERITY_SCORES.get(existing.severity, 0):
                    seen[key] = v
        return list(seen.values())

    def _deduplicate_endpoints(self, endpoints: List[Endpoint]) -> List[Endpoint]:
        """Deduplicate endpoints by URL + method."""
        seen: Set[Tuple[str, str]] = set()
        unique: List[Endpoint] = []
        for e in endpoints:
            key = (self._normalize_url(e.url), e.method.upper())
            if key not in seen:
                seen.add(key)
                unique.append(e)
        return unique

    def _deduplicate_technologies(self, techs: List[Technology]) -> List[Technology]:
        """Deduplicate technologies, keeping highest confidence."""
        seen: Dict[str, Technology] = {}
        for t in techs:
            key = t.name.lower()
            if key not in seen or t.confidence > seen[key].confidence:
                seen[key] = t
        return list(seen.values())

    def _normalize_url(self, url: str) -> str:
        """Normalize URL for deduplication."""
        parsed = urlparse(url)
        path = parsed.path.rstrip("/") or "/"
        return f"{parsed.scheme}://{parsed.netloc}{path}"

    def _correlate_js_findings(self) -> None:
        """Convert high-severity JS findings into vulnerabilities."""
        js_to_vuln_map = {
            "AWS Access Key": ("Exposed AWS Access Key", Severity.CRITICAL, 9.8,
                               "Rotate the AWS access key immediately and audit usage logs."),
            "AWS Secret Key": ("Exposed AWS Secret Key", Severity.CRITICAL, 9.8,
                               "Rotate the AWS secret key immediately and audit usage logs."),
            "Firebase Config": ("Firebase Configuration Exposed", Severity.HIGH, 7.5,
                                "Review Firebase security rules. Restrict access by domain/IP."),
            "JWT Token": ("Hardcoded JWT Token in JavaScript", Severity.HIGH, 7.0,
                          "Remove hardcoded tokens from client-side code. Use short-lived tokens."),
            "Private Key": ("Private Key Exposed in JavaScript", Severity.CRITICAL, 10.0,
                            "Immediately revoke and rotate the private key. Never store keys in client code."),
            "Stripe Key": ("Stripe API Key Exposed", Severity.CRITICAL, 9.5,
                           "Revoke the Stripe key immediately. Only use server-side for live keys."),
            "GitHub Token": ("GitHub Token Exposed", Severity.CRITICAL, 9.0,
                             "Revoke the GitHub token immediately. Rotate all credentials."),
            "Database Connection": ("Database Connection String Exposed", Severity.CRITICAL, 9.8,
                                    "Remove database credentials from client code. Use environment variables server-side."),
            "Password in Code": ("Hardcoded Credentials in JavaScript", Severity.HIGH, 7.5,
                                 "Remove hardcoded credentials. Use secure credential management."),
        }

        existing_titles = {v.title for v in self.result.vulnerabilities}

        for finding in self.result.js_findings:
            if finding.finding_type in js_to_vuln_map:
                title, severity, cvss, remediation = js_to_vuln_map[finding.finding_type]
                full_title = f"{title}: {finding.finding_type}"
                if full_title not in existing_titles:
                    self.result.vulnerabilities.append(Vulnerability(
                        title=full_title,
                        description=f"Sensitive data found in JavaScript: {finding.finding_type}",
                        severity=severity,
                        cvss_score=cvss,
                        url=finding.source_file or finding.url,
                        evidence=f"Found at line ~{finding.line_number}: {finding.value[:100]}",
                        remediation=remediation,
                        tags=["secrets", "js-exposure", finding.finding_type.lower().replace(" ", "-")],
                        source="js-analysis",
                    ))
                    existing_titles.add(full_title)

    def _enrich_severity_scores(self) -> None:
        """Assign CVSS scores to vulns that don't have them."""
        default_scores = {
            Severity.CRITICAL: 9.0,
            Severity.HIGH: 7.0,
            Severity.MEDIUM: 5.0,
            Severity.LOW: 2.5,
            Severity.INFO: 0.5,
        }
        for vuln in self.result.vulnerabilities:
            if vuln.cvss_score == 0.0:
                vuln.cvss_score = default_scores.get(vuln.severity, 0.0)

    def _build_attack_graph(self) -> None:
        """Build a NetworkX graph of the attack surface."""
        target = self.result.target.domain
        self.graph.add_node(target, type="domain", label=target)

        # Add subdomains
        for sub in self.result.subdomains:
            self.graph.add_node(sub.domain, type="subdomain", alive=sub.is_alive)
            self.graph.add_edge(target, sub.domain, relation="subdomain")

        # Add endpoints (group by path prefix)
        path_prefixes: Dict[str, int] = defaultdict(int)
        for ep in self.result.endpoints[:200]:
            parsed = urlparse(ep.url)
            parts = parsed.path.strip("/").split("/")
            prefix = parts[0] if parts else "root"
            path_prefixes[prefix] += 1

        for prefix, count in path_prefixes.items():
            if count > 0:
                node = f"/{prefix}"
                self.graph.add_node(node, type="path", count=count)
                self.graph.add_edge(target, node, relation="endpoint")

        # Add technologies as nodes
        for tech in self.result.technologies:
            self.graph.add_node(tech.name, type="technology", category=tech.category)
            self.graph.add_edge(target, tech.name, relation="uses")

        # Add high-severity vulnerability nodes
        for vuln in self.result.vulnerabilities:
            if vuln.severity in [Severity.CRITICAL, Severity.HIGH]:
                vnode = f"VULN:{vuln.title[:30]}"
                self.graph.add_node(vnode, type="vulnerability", severity=vuln.severity.value)
                url_node = urlparse(vuln.url).netloc or target
                self.graph.add_edge(url_node, vnode, relation="vulnerable")

    def _compute_stats(self) -> Dict:
        """Compute summary statistics for the scan."""
        vuln_counts = defaultdict(int)
        for v in self.result.vulnerabilities:
            vuln_counts[v.severity.value] += 1

        tech_categories = defaultdict(list)
        for t in self.result.technologies:
            tech_categories[t.category].append(t.name)

        endpoint_types = defaultdict(int)
        for e in self.result.endpoints:
            endpoint_types[e.endpoint_type.value] += 1

        alive_subdomains = sum(1 for s in self.result.subdomains if s.is_alive)

        return {
            "total_vulnerabilities": len(self.result.vulnerabilities),
            "vulnerabilities_by_severity": dict(vuln_counts),
            "total_endpoints": len(self.result.endpoints),
            "endpoints_by_type": dict(endpoint_types),
            "total_subdomains": len(self.result.subdomains),
            "alive_subdomains": alive_subdomains,
            "technologies": dict(tech_categories),
            "js_findings": len(self.result.js_findings),
            "risk_score": round(self.result.risk_score, 2),
            "attack_surface_nodes": self.graph.number_of_nodes(),
            "attack_surface_edges": self.graph.number_of_edges(),
        }

    def get_attack_graph_data(self) -> Dict:
        """Export graph data for visualization."""
        nodes = []
        edges = []

        for node, data in self.graph.nodes(data=True):
            node_type = data.get("type", "unknown")
            color_map = {
                "domain": "#ef4444",
                "subdomain": "#f97316",
                "technology": "#3b82f6",
                "path": "#10b981",
                "vulnerability": "#dc2626",
            }
            nodes.append({
                "id": node,
                "label": node,
                "type": node_type,
                "color": color_map.get(node_type, "#6b7280"),
                **data,
            })

        for src, dst, data in self.graph.edges(data=True):
            edges.append({
                "source": src,
                "target": dst,
                "relation": data.get("relation", ""),
            })

        return {"nodes": nodes, "edges": edges}

    def get_priority_findings(self, limit: int = 10) -> List[Vulnerability]:
        """Get top priority vulnerabilities for executive summary."""
        return self.result.vulnerabilities[:limit]

    def get_remediation_plan(self) -> List[Dict]:
        """Generate a prioritized remediation plan."""
        plan = []
        for i, vuln in enumerate(self.result.vulnerabilities, 1):
            plan.append({
                "priority": i,
                "title": vuln.title,
                "severity": vuln.severity.value,
                "cvss": vuln.cvss_score,
                "url": vuln.url,
                "remediation": vuln.remediation,
                "effort": self._estimate_effort(vuln),
            })
        return plan[:25]

    def _estimate_effort(self, vuln: Vulnerability) -> str:
        """Estimate remediation effort."""
        low_effort = ["headers", "clickjacking", "disclosure", "cors"]
        high_effort = ["sqli", "rce", "ssrf", "injection", "auth"]
        tags_lower = [t.lower() for t in vuln.tags]

        if any(t in " ".join(tags_lower) for t in low_effort):
            return "Low (< 1 day)"
        elif any(t in " ".join(tags_lower) for t in high_effort):
            return "High (3-5 days)"
        else:
            return "Medium (1-2 days)"

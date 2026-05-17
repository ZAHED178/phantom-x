"""
PHANTOM-X Configuration Settings
Advanced Attack Surface Discovery & Security Intelligence Framework
"""
from pathlib import Path
from typing import Optional
import yaml
import os

BASE_DIR = Path(__file__).parent.parent
OUTPUT_DIR = BASE_DIR / "output"
REPORTS_DIR = OUTPUT_DIR / "reports"
SCREENSHOTS_DIR = OUTPUT_DIR / "screenshots"
LOGS_DIR = OUTPUT_DIR / "logs"
DB_PATH = OUTPUT_DIR / "phantom_x.db"

DEFAULT_CONFIG = {
    "general": {
        "threads": 50,
        "timeout": 30,
        "rate_limit": 100,
        "user_agent": "PHANTOM-X/1.0 Security Assessment Framework (authorized testing only)",
        "max_redirects": 10,
        "verify_ssl": False,
    },
    "recon": {
        "subdomain_tools": ["subfinder", "amass"],
        "dns_resolvers": ["8.8.8.8", "1.1.1.1", "9.9.9.9"],
        "wordlist": "config/wordlists/subdomains.txt",
        "enable_brute": False,
        "ports": [80, 443, 8080, 8443, 8000, 8888, 3000, 5000],
        "http_probe": True,
    },
    "crawler": {
        "max_depth": 5,
        "max_pages": 1000,
        "js_rendering": True,
        "screenshot": True,
        "follow_robots": False,
        "extract_js": True,
        "extract_forms": True,
        "playwright_timeout": 30000,
    },
    "analysis": {
        "js_analysis": True,
        "param_discovery": True,
        "tech_fingerprint": True,
        "header_analysis": True,
    },
    "vuln": {
        "nuclei_enabled": True,
        "nikto_enabled": False,
        "custom_checks": True,
        "nuclei_templates": ["cves", "exposures", "misconfiguration", "technologies"],
        "severity": ["critical", "high", "medium", "low", "info"],
    },
    "reporting": {
        "formats": ["html", "json", "markdown"],
        "include_screenshots": True,
        "include_graph": True,
    },
    "storage": {
        "db_path": str(DB_PATH),
        "keep_history": True,
    },
}


class Config:
    """Global configuration manager."""

    _instance: Optional["Config"] = None
    _config: dict = {}

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._config = DEFAULT_CONFIG.copy()
        return cls._instance

    def load_file(self, path: str) -> None:
        """Load configuration from YAML file."""
        with open(path, "r") as f:
            user_config = yaml.safe_load(f)
        self._deep_merge(self._config, user_config)

    def _deep_merge(self, base: dict, override: dict) -> dict:
        for key, value in override.items():
            if key in base and isinstance(base[key], dict) and isinstance(value, dict):
                self._deep_merge(base[key], value)
            else:
                base[key] = value
        return base

    def get(self, *keys, default=None):
        """Get nested config value using dot-notation keys."""
        current = self._config
        for key in keys:
            if isinstance(current, dict):
                current = current.get(key, default)
            else:
                return default
        return current

    def set(self, value, *keys):
        """Set nested config value."""
        current = self._config
        for key in keys[:-1]:
            current = current.setdefault(key, {})
        current[keys[-1]] = value

    def as_dict(self) -> dict:
        return self._config.copy()


config = Config()

#!/usr/bin/env python3
"""
PHANTOM-X — Advanced Attack Surface Discovery & Security Intelligence Framework
Main CLI entry point
"""
import asyncio
import sys
from pathlib import Path
from typing import List, Optional

import typer
from rich.console import Console
from rich import print as rprint

# Ensure repo root is on path
sys.path.insert(0, str(Path(__file__).parent))

from config.settings import config
from core.logging_config import setup_logging
from engine.scan_engine import PhantomEngine
from storage.database import StorageManager
from ui.terminal import (
    console, print_banner, print_error, print_result_summary,
    print_scan_header,
)

app = typer.Typer(
    name="phantom-x",
    help="PHANTOM-X — Advanced Attack Surface Discovery & Security Intelligence Framework",
    no_args_is_help=True,
    rich_markup_mode="rich",
)

history_app = typer.Typer(help="Manage scan history")
app.add_typer(history_app, name="history")


# ─── Main Scan Command ────────────────────────────────────────────────────────

@app.command(name="scan")
def scan(
    target: str = typer.Argument(..., help="Target domain or URL (e.g. example.com)"),

    # Module selection
    modules: Optional[str] = typer.Option(
        "recon,crawl,js,vuln,report",
        "--modules", "-m",
        help="Comma-separated modules: recon,crawl,js,vuln,report",
    ),

    # Output
    output: Optional[str] = typer.Option(
        None, "--output", "-o",
        help="Output directory (default: output/reports/)",
    ),
    formats: Optional[str] = typer.Option(
        "html,json,markdown",
        "--formats", "-f",
        help="Report formats: html,json,markdown",
    ),

    # Recon options
    no_brute: bool = typer.Option(False, "--no-brute", help="Disable DNS brute force"),
    no_screenshot: bool = typer.Option(False, "--no-screenshot", help="Disable screenshots"),

    # Scan tuning
    threads: int = typer.Option(50, "--threads", "-t", help="Concurrent request threads"),
    timeout: int = typer.Option(30, "--timeout", help="Request timeout (seconds)"),
    rate_limit: int = typer.Option(100, "--rate-limit", "-r", help="Requests per second limit"),
    depth: int = typer.Option(4, "--depth", "-d", help="Crawl depth"),
    max_pages: int = typer.Option(500, "--max-pages", help="Maximum pages to crawl"),

    # Nuclei
    no_nuclei: bool = typer.Option(False, "--no-nuclei", help="Disable nuclei scan"),

    # Config
    config_file: Optional[str] = typer.Option(
        None, "--config", "-c",
        help="Path to YAML config file",
    ),

    # Verbosity
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Verbose output"),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Suppress banner"),
):
    """
    [bold green]Run a full security assessment against a target.[/bold green]

    [bold]Examples:[/bold]
      phantom-x scan example.com
      phantom-x scan https://example.com --modules recon,crawl,vuln
      phantom-x scan target.com --no-nuclei --depth 3 --threads 30
    """
    if not quiet:
        print_banner()

    # Load config
    if config_file:
        config.load_file(config_file)

    # Apply CLI overrides to config
    config.set(threads, "general", "threads")
    config.set(timeout, "general", "timeout")
    config.set(rate_limit, "general", "rate_limit")
    config.set(not no_brute, "recon", "enable_brute")
    config.set(not no_screenshot, "crawler", "screenshot")
    config.set(depth, "crawler", "max_depth")
    config.set(max_pages, "crawler", "max_pages")
    config.set(not no_nuclei, "vuln", "nuclei_enabled")

    module_list = [m.strip() for m in modules.split(",") if m.strip()]
    format_list = [f.strip() for f in formats.split(",") if f.strip()]

    # Normalize target
    if not target.startswith("http"):
        target = f"https://{target}"

    setup_logging("DEBUG" if verbose else "INFO")

    print_scan_header(
        target=target,
        scan_id="(generating...)",
        modules=module_list,
    )

    try:
        engine = PhantomEngine(
            target=target,
            modules=module_list,
            output_formats=format_list,
            config_file=config_file,
        )

        result = asyncio.run(engine.run())
        print_result_summary(result)

        # Exit code based on risk
        if result.risk_score >= 8.0:
            raise typer.Exit(code=2)  # Critical risk
        elif result.risk_score >= 5.0:
            raise typer.Exit(code=1)  # High risk

    except KeyboardInterrupt:
        print_error("Scan interrupted by user")
        raise typer.Exit(code=130)
    except Exception as e:
        print_error(str(e))
        if verbose:
            import traceback
            traceback.print_exc()
        raise typer.Exit(code=1)


# ─── History Commands ─────────────────────────────────────────────────────────

@history_app.command("list")
def history_list(
    limit: int = typer.Option(20, "--limit", "-n", help="Number of scans to show"),
):
    """List recent scans."""
    db = StorageManager()
    scans = db.list_scans(limit=limit)

    if not scans:
        rprint("[yellow]No scans found in history.[/]")
        return

    from rich.table import Table
    from rich import box

    table = Table(box=box.SIMPLE, show_header=True)
    table.add_column("ID", style="dim", width=10)
    table.add_column("Target", style="bold green")
    table.add_column("Status", justify="center")
    table.add_column("Risk", justify="center")
    table.add_column("Vulns", justify="right")
    table.add_column("Date", style="dim")

    status_styles = {
        "completed": "bold green",
        "failed": "bold red",
        "running": "bold yellow",
        "cancelled": "dim",
    }

    for scan in scans:
        stats = {}
        try:
            import json
            stats = json.loads(scan.get("stats") or "{}")
        except Exception:
            pass

        status = scan.get("status", "unknown")
        risk = scan.get("risk_score", 0.0)

        if risk >= 8:
            risk_str = f"[bold red]{risk:.1f}[/]"
        elif risk >= 5:
            risk_str = f"[bold orange1]{risk:.1f}[/]"
        else:
            risk_str = f"[green]{risk:.1f}[/]"

        table.add_row(
            scan["scan_id"][:8],
            scan["target"],
            f"[{status_styles.get(status, 'white')}]{status}[/]",
            risk_str,
            str(stats.get("total_vulnerabilities", "?")),
            scan.get("created_at", "")[:16],
        )

    console.print(table)


@history_app.command("show")
def history_show(scan_id: str = typer.Argument(..., help="Scan ID to show")):
    """Show details of a specific scan."""
    db = StorageManager()
    scan = db.get_scan(scan_id)

    if not scan:
        # Try partial match
        all_scans = db.list_scans(limit=100)
        matches = [s for s in all_scans if s["scan_id"].startswith(scan_id)]
        if matches:
            scan = matches[0]
        else:
            print_error(f"Scan not found: {scan_id}")
            raise typer.Exit(1)

    import json
    console.print_json(json.dumps(scan, indent=2, default=str))


@history_app.command("compare")
def history_compare(
    scan_a: str = typer.Argument(..., help="First scan ID"),
    scan_b: str = typer.Argument(..., help="Second scan ID"),
):
    """Compare two scans and show diff."""
    db = StorageManager()
    diff = db.compare_scans(scan_a, scan_b)

    console.print("\n[bold cyan]◈ SCAN COMPARISON[/]")
    console.print(f"  [dim]{scan_a[:8]}[/] vs [dim]{scan_b[:8]}[/]\n")

    if diff["new_vulnerabilities"]:
        console.print(f"[bold red]NEW Vulnerabilities ({len(diff['new_vulnerabilities'])}):[/]")
        for v in diff["new_vulnerabilities"]:
            console.print(f"  [red]+ {v}[/]")

    if diff["resolved_vulnerabilities"]:
        console.print(f"\n[bold green]RESOLVED Vulnerabilities ({len(diff['resolved_vulnerabilities'])}):[/]")
        for v in diff["resolved_vulnerabilities"]:
            console.print(f"  [green]- {v}[/]")

    if diff["new_subdomains"]:
        console.print(f"\n[bold yellow]NEW Subdomains ({len(diff['new_subdomains'])}):[/]")
        for s in diff["new_subdomains"][:10]:
            console.print(f"  [yellow]+ {s}[/]")


# ─── Quick Scan Shortcut ──────────────────────────────────────────────────────

@app.command(name="quick")
def quick_scan(
    target: str = typer.Argument(..., help="Target domain"),
    verbose: bool = typer.Option(False, "--verbose", "-v"),
):
    """[bold]Quick scan[/bold] — recon + crawl only, no vulnerability checks."""
    scan(
        target=target,
        modules="recon,crawl,js,report",
        output=None,
        formats="html,json,markdown",
        no_brute=True,
        no_screenshot=True,
        threads=30,
        timeout=20,
        rate_limit=50,
        depth=3,
        max_pages=200,
        no_nuclei=True,
        config_file=None,
        verbose=verbose,
        quiet=False,
    )


# ─── Utility Commands ─────────────────────────────────────────────────────────

@app.command(name="version")
def version():
    """Show PHANTOM-X version."""
    console.print("[bold green]PHANTOM-X[/] v1.0.0")
    console.print("[dim]Advanced Attack Surface Discovery & Security Intelligence Framework[/]")
    console.print("[dim]Python 3.12+ | asyncio | aiohttp | httpx | playwright | rich[/]")


@app.command(name="check-tools")
def check_tools():
    """Check if external tools (subfinder, amass, nuclei) are installed."""
    import subprocess

    tools = ["subfinder", "amass", "nuclei", "nikto", "naabu"]
    console.print("\n[bold cyan]◈ EXTERNAL TOOL CHECK[/]\n")

    for tool in tools:
        try:
            result = subprocess.run(
                ["which", tool],
                capture_output=True, text=True,
            )
            if result.returncode == 0:
                console.print(f"  [bold green]✓[/] {tool:15} [dim]{result.stdout.strip()}[/]")
            else:
                console.print(f"  [bold red]✗[/] {tool:15} [dim]not found (optional)[/]")
        except Exception:
            console.print(f"  [bold red]✗[/] {tool:15} [dim]not found[/]")

    console.print()
    console.print("[dim]Note: External tools are optional. PHANTOM-X works without them.[/]\n")


if __name__ == "__main__":
    app()

"""
PHANTOM-X Terminal UI
Hacker-style terminal interface with Rich
"""
from datetime import datetime
from typing import Optional

from rich import box
from rich.align import Align
from rich.console import Console
from rich.live import Live
from rich.panel import Panel
from rich.progress import (
    BarColumn, MofNCompleteColumn, Progress,
    SpinnerColumn, TaskProgressColumn, TextColumn, TimeElapsedColumn,
)
from rich.table import Table
from rich.text import Text
from rich.columns import Columns

from core.models import ScanResult, Severity

console = Console()

BANNER = r"""
██████╗ ██╗  ██╗ █████╗ ███╗   ██╗████████╗ ██████╗ ███╗   ███╗      ██╗  ██╗
██╔══██╗██║  ██║██╔══██╗████╗  ██║╚══██╔══╝██╔═══██╗████╗ ████║      ╚██╗██╔╝
██████╔╝███████║███████║██╔██╗ ██║   ██║   ██║   ██║██╔████╔██║       ╚███╔╝
██╔═══╝ ██╔══██║██╔══██║██║╚██╗██║   ██║   ██║   ██║██║╚██╔╝██║       ██╔██╗
██║     ██║  ██║██║  ██║██║ ╚████║   ██║   ╚██████╔╝██║ ╚═╝ ██║      ██╔╝ ██╗
╚═╝     ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝   ╚═╝    ╚═════╝ ╚═╝     ╚═╝      ╚═╝  ╚═╝
"""


def print_banner():
    """Print PHANTOM-X ASCII banner."""
    console.print(BANNER, style="bold green")
    console.print(
        Align.center(
            "[bold cyan]Advanced Attack Surface Discovery & Security Intelligence Framework[/]"
        )
    )
    console.print(
        Align.center(
            "[dim]For authorized penetration testing · Bug bounty · Security research[/]"
        )
    )
    console.print()


def print_scan_header(target: str, scan_id: str, modules: list):
    """Print scan configuration panel."""
    table = Table.grid(padding=(0, 2))
    table.add_column(style="dim cyan", no_wrap=True)
    table.add_column(style="bold white")

    table.add_row("TARGET", f"[bold green]{target}[/]")
    table.add_row("SCAN ID", f"[dim]{scan_id}[/]")
    table.add_row("MODULES", f"[yellow]{' · '.join(m.upper() for m in modules)}[/]")
    table.add_row("STARTED", f"[dim]{datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}[/]")

    console.print(Panel(
        table,
        title="[bold green]◈ PHANTOM-X SCAN INITIALIZED[/]",
        border_style="green",
        box=box.DOUBLE_EDGE,
    ))
    console.print()


def create_scan_progress() -> Progress:
    """Create a styled progress bar for scan stages."""
    return Progress(
        SpinnerColumn(spinner_name="dots", style="green"),
        TextColumn("[bold cyan]{task.description}[/]"),
        BarColumn(bar_width=35, style="green", complete_style="bright_green"),
        TaskProgressColumn(),
        TimeElapsedColumn(),
        console=console,
        transient=False,
    )


def print_result_summary(result: ScanResult):
    """Print a rich summary table after scan completion."""
    console.print()

    # ── Risk Score Panel ──
    risk = result.risk_score
    if risk >= 8:
        risk_color = "bold red"
        risk_label = "CRITICAL RISK"
    elif risk >= 6:
        risk_color = "bold orange1"
        risk_label = "HIGH RISK"
    elif risk >= 4:
        risk_color = "bold yellow"
        risk_label = "MEDIUM RISK"
    elif risk >= 2:
        risk_color = "bold blue"
        risk_label = "LOW RISK"
    else:
        risk_color = "bold dim"
        risk_label = "MINIMAL RISK"

    risk_text = Text()
    risk_text.append(f"\n  {risk:.1f}", style=f"{risk_color} bold")
    risk_text.append(" / 10\n", style="dim")
    risk_text.append(f"  {risk_label}\n", style=risk_color)

    # ── Stats Table ──
    stats_table = Table(box=box.SIMPLE, show_header=False, padding=(0, 2))
    stats_table.add_column("Metric", style="dim cyan")
    stats_table.add_column("Value", style="bold white", justify="right")

    stats_table.add_row("Subdomains", str(len(result.subdomains)))
    stats_table.add_row("Alive Subs", str(sum(1 for s in result.subdomains if s.is_alive)))
    stats_table.add_row("Endpoints", str(len(result.endpoints)))
    stats_table.add_row("Technologies", str(len(result.technologies)))
    stats_table.add_row("JS Findings", str(len(result.js_findings)))
    stats_table.add_row("Screenshots", str(len(result.screenshots)))
    duration = f"{result.duration:.0f}s" if result.duration else "N/A"
    stats_table.add_row("Duration", duration)

    # ── Vulns Table ──
    vuln_table = Table(box=box.SIMPLE, show_header=True, padding=(0, 2))
    vuln_table.add_column("Severity", style="bold")
    vuln_table.add_column("Count", justify="right")

    sev_styles = {
        "critical": "bold red",
        "high": "bold orange1",
        "medium": "bold yellow",
        "low": "bold blue",
        "info": "dim",
    }

    vuln_counts = {}
    for v in result.vulnerabilities:
        vuln_counts[v.severity.value] = vuln_counts.get(v.severity.value, 0) + 1

    for sev, style in sev_styles.items():
        count = vuln_counts.get(sev, 0)
        if count > 0:
            vuln_table.add_row(
                Text(sev.upper(), style=style),
                Text(str(count), style=style),
            )

    total = len(result.vulnerabilities)
    vuln_table.add_row(Text("TOTAL", style="bold white"), Text(str(total), style="bold white"))

    console.print(Panel(
        Columns([risk_text, stats_table, vuln_table], equal=False, padding=(0, 4)),
        title=f"[bold green]◈ SCAN COMPLETE — {result.target.domain}[/]",
        border_style="green",
        box=box.DOUBLE_EDGE,
    ))

    # ── Top Findings ──
    if result.vulnerabilities:
        console.print()
        console.print("[bold cyan]◈ TOP FINDINGS[/]", style="bold")
        console.print()

        top = [v for v in result.vulnerabilities if v.severity in [Severity.CRITICAL, Severity.HIGH]][:5]
        for i, v in enumerate(top, 1):
            sev_color = {"critical": "red", "high": "orange1"}.get(v.severity.value, "yellow")
            console.print(
                f"  [{i}] [{sev_color}]{v.severity.value.upper():8}[/] {v.title}"
            )
            console.print(f"       [dim]{v.url[:80]}[/]")
            console.print()

    # ── Report Paths ──
    if result.stats.get("report_paths"):
        console.print("[bold cyan]◈ REPORTS GENERATED[/]")
        for fmt, path in result.stats["report_paths"].items():
            console.print(f"  [dim]{fmt.upper():10}[/] {path}")
        console.print()


def print_error(message: str):
    console.print(f"\n[bold red]✗ ERROR:[/] {message}\n")


def print_warning(message: str):
    console.print(f"[yellow]⚠  {message}[/]")


def print_info(message: str):
    console.print(f"[dim cyan]  ◦ {message}[/]")


def print_stage(stage: str, description: str):
    console.print(f"\n[bold green]◈[/] [bold cyan]{stage}[/] [dim]—[/] {description}")


SEV_COLORS = {
    "critical": "bold red",
    "high": "bold orange1",
    "medium": "bold yellow",
    "low": "bold blue",
    "info": "dim",
}

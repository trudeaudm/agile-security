"""Report writing: Markdown and JSON, built from structured findings only."""

from .render import ReportData, number_findings, render_markdown, write_report

__all__ = ["ReportData", "number_findings", "render_markdown", "write_report"]

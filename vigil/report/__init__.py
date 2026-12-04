"""Markdown and HTML reports (`vigil report`)."""

from vigil.report.html import render_html
from vigil.report.markdown import render_markdown
from vigil.report.model import Report, build_report

__all__ = ["Report", "build_report", "render_html", "render_markdown"]

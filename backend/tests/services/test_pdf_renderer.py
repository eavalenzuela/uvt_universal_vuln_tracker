from backend.services.pdf_renderer import render_pdf


def test_render_pdf_default_vulnerabilities_layout():
    rows = [
        {
            "cve_id": "CVE-2026-9001",
            "title": "Critical RCE in libfoo",
            "severity": "Critical",
            "cvss_score": 9.8,
            "status": "Open",
            "assigned_to": "alice",
            "published_date": "2026-04-01T00:00:00",
        }
    ]
    pdf = render_pdf(
        "default",
        {"title": "UVT Vulnerabilities Report", "report_type": "vulnerabilities", "rows": rows},
    )
    assert isinstance(pdf, bytes)
    assert pdf.startswith(b"%PDF-")
    assert len(pdf) > 1000


def test_render_pdf_default_dashboard_layout():
    summary = {
        "total": 7,
        "by_severity": {"Critical": 2, "High": 3, "Medium": 1, "Low": 1},
        "by_status": {"Open": 5, "In Progress": 2},
    }
    pdf = render_pdf(
        "default",
        {"title": "UVT Dashboard Summary", "report_type": "dashboard_summary", "summary": summary},
    )
    assert pdf.startswith(b"%PDF-")


def test_render_pdf_handles_empty_rows():
    pdf = render_pdf(
        "default",
        {"title": "UVT Vulnerabilities Report", "report_type": "vulnerabilities", "rows": []},
    )
    assert pdf.startswith(b"%PDF-")


def test_render_pdf_executive_summary_layout():
    from backend.services.pdf_charts import severity_donut, sla_bar

    pdf = render_pdf(
        "executive_summary",
        {
            "title": "UVT Executive Summary",
            "report_type": "vulnerabilities",
            "kpi": {"total_open": 5, "critical_open": 2, "sla_compliance_pct": 80.0, "new_in_period": 1},
            "period_days": 14,
            "severity_chart": severity_donut({"Critical": 2, "High": 3}),
            "sla_chart": sla_bar({"on_track": 4, "at_risk": 1, "breached": 0}),
            "rows": [
                {
                    "cve_id": "CVE-2026-9001",
                    "title": "demo",
                    "severity": "High",
                    "cvss_score": 7.4,
                    "status": "Open",
                    "assigned_to": "alice",
                    "published_date": "2026-04-01T00:00:00",
                }
            ],
            "branding": {"primary_color": "#2563eb", "footer_text": "UVT", "logo_data_uri": None},
        },
    )
    assert pdf.startswith(b"%PDF-")
    assert len(pdf) > 5000


def test_render_pdf_executive_summary_includes_top_components():
    pdf = render_pdf(
        "executive_summary",
        {
            "title": "UVT Executive Summary",
            "report_type": "vulnerabilities",
            "kpi": {"total_open": 3, "critical_open": 1, "sla_compliance_pct": 100.0, "new_in_period": 0},
            "period_days": 14,
            "severity_chart": None,
            "sla_chart": None,
            "trend_chart": None,
            "top_components": [
                {"name": "lodash", "ecosystem": "npm", "open_count": 4},
                {"name": "django", "ecosystem": "pypi", "open_count": 2},
            ],
            "rows": [],
            "branding": {"primary_color": "#2563eb", "footer_text": "", "logo_data_uri": None},
        },
    )
    assert pdf.startswith(b"%PDF-")


def test_render_pdf_executive_summary_handles_no_charts():
    pdf = render_pdf(
        "executive_summary",
        {
            "title": "UVT Executive Summary",
            "report_type": "vulnerabilities",
            "kpi": {"total_open": 0, "critical_open": 0, "sla_compliance_pct": None, "new_in_period": 0},
            "period_days": 14,
            "severity_chart": None,
            "sla_chart": None,
            "rows": [],
            "branding": {"primary_color": "#2563eb", "footer_text": "", "logo_data_uri": None},
        },
    )
    assert pdf.startswith(b"%PDF-")


def test_executive_summary_charts_fit_the_page(monkeypatch):
    """The trend chart sits outside the two-chart row and was wider than the
    page, so the last days of the period were cut off (found with the v4.17.0
    demo data; the empty test data never drew the chart)."""
    import weasyprint

    from backend.services import pdf_renderer
    from backend.services.pdf_charts import severity_donut, sla_bar, trend_line

    captured = {}
    real_html = pdf_renderer.HTML

    def capture(string):
        captured["html"] = string
        return real_html(string=string)

    monkeypatch.setattr(pdf_renderer, "HTML", capture)
    buckets = [{"date": f"2026-12-{day:02d}", "count": day % 4} for day in range(1, 15)]
    render_pdf(
        "executive_summary",
        {
            "title": "UVT Executive Summary",
            "report_type": "findings",
            "kpi": {"total_open": 3, "critical_open": 1, "sla_compliance_pct": 50.0, "new_in_period": 1},
            "period_days": 14,
            "severity_chart": severity_donut({"High": 2, "Low": 1}),
            "sla_chart": sla_bar({"on_track": 1, "at_risk": 1, "breached": 1}),
            "trend_chart": trend_line(buckets),
            "top_components": [],
            "rows": [],
            "branding": {"primary_color": "#2563eb", "footer_text": "", "logo_data_uri": None},
        },
    )
    images = 0
    for page in weasyprint.HTML(string=captured["html"]).render().pages:
        box = page._page_box
        content_right = box.margin_width() - box.margin_right
        for child in box.descendants():
            if getattr(child, "element_tag", None) == "img":
                images += 1
                assert child.position_x + child.margin_width() <= content_right + 0.5
    assert images == 3

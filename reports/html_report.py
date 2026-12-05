"""
SecretSentry - Interactive HTML Security Report Generator
Produces a modern, responsive, zero-dependency cybersecurity audit dashboard.
"""

import html
from pathlib import Path
from typing import List
from scanner.detection_engine import Finding
from scanner.file_scanner import ScanStatistics
from scanner.severity import Severity


def generate_html_report(
    findings: List[Finding],
    stats: ScanStatistics,
    project_name: str = "SecretSentry Security Scan"
) -> str:
    """
    Generate an enterprise-grade standalone HTML cybersecurity report.
    100% offline, zero external dependencies, XSS-safe via html.escape.
    """
    safe_project = html.escape(project_name)
    safe_start = html.escape(stats.start_time)
    safe_duration = html.escape(str(stats.duration_seconds))
    safe_targets = html.escape(", ".join(stats.targets) if stats.targets else "Local Workspace")

    # Build findings rows HTML
    findings_html_list = []
    for idx, f in enumerate(findings, start=1):
        sev_class = f.severity.value.lower()
        badge_class = f"badge-{sev_class}"
        safe_cat = html.escape(f.category)
        safe_sev = html.escape(f.severity.value)
        safe_file = html.escape(f.file_path)
        safe_line = f.line_number
        safe_rule_id = html.escape(f.rule_id)
        safe_rule_name = html.escape(f.rule_name)
        safe_masked_secret = html.escape(f.masked_secret)
        safe_code = html.escape(f.masked_line)
        safe_expl = html.escape(f.explanation)
        safe_rem = html.escape(f.remediation)

        row = f"""
        <div class="finding-card sev-{sev_class}" data-severity="{sev_class}">
          <div class="finding-header">
            <div class="finding-title-group">
              <span class="finding-index">#{idx:03d}</span>
              <span class="badge {badge_class}">{safe_sev}</span>
              <span class="rule-id">{safe_rule_id}</span>
              <span class="rule-name">{safe_rule_name}</span>
            </div>
            <div class="finding-category">{safe_cat}</div>
          </div>
          
          <div class="finding-body">
            <div class="meta-row">
              <div class="meta-label">File Location:</div>
              <div class="meta-val font-mono">{safe_file} <span class="line-badge">Line {safe_line}</span></div>
            </div>
            <div class="meta-row">
              <div class="meta-label">Masked Secret:</div>
              <div class="meta-val font-mono secret-pill">{safe_masked_secret}</div>
            </div>
            <div class="meta-row">
              <div class="meta-label">Context Snippet:</div>
              <div class="meta-val">
                <pre class="code-snippet"><code>{safe_code}</code></pre>
              </div>
            </div>
            <div class="meta-row">
              <div class="meta-label">Threat Analysis:</div>
              <div class="meta-val text-muted">{safe_expl}</div>
            </div>
            <div class="meta-row">
              <div class="meta-label">Recommended Action:</div>
              <div class="meta-val text-success">{safe_rem}</div>
            </div>
          </div>
        </div>
        """
        findings_html_list.append(row)

    findings_content = "\n".join(findings_html_list) if findings else """
    <div class="clean-audit-card">
      <div class="clean-icon">&#10004;</div>
      <h3>No Secrets Detected</h3>
      <p>SecretSentry scanned all eligible files and found no active or hardcoded secrets matching the detection patterns.</p>
    </div>
    """

    html_template = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>SecretSentry Security Report - {safe_project}</title>
  <style>
    :root {{
      --bg-primary: #0d1117;
      --bg-secondary: #161b22;
      --bg-card: #21262d;
      --bg-card-hover: #30363d;
      --border-color: #30363d;
      --text-main: #f0f6fc;
      --text-muted: #8b949e;
      --color-critical: #f85149;
      --color-high: #ff7b72;
      --color-medium: #d29922;
      --color-low: #58a6ff;
      --color-success: #3fb950;
      --font-stack: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      --font-mono: "SFMono-Regular", Consolas, "Liberation Mono", Menlo, Courier, monospace;
    }}
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{
      background-color: var(--bg-primary);
      color: var(--text-main);
      font-family: var(--font-stack);
      line-height: 1.6;
      padding: 24px;
    }}
    .container {{
      max-width: 1200px;
      margin: 0 auto;
    }}
    /* Header & Branding */
    header.report-header {{
      background: linear-gradient(135deg, #161b22 0%, #1f242c 100%);
      border: 1px solid var(--border-color);
      border-radius: 12px;
      padding: 32px;
      margin-bottom: 24px;
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 16px;
    }}
    .brand-title {{
      font-size: 26px;
      font-weight: 700;
      display: flex;
      align-items: center;
      gap: 12px;
      letter-spacing: -0.5px;
    }}
    .brand-shield {{
      color: var(--color-critical);
      font-size: 28px;
    }}
    .brand-subtitle {{
      color: var(--text-muted);
      font-size: 14px;
      margin-top: 4px;
    }}
    .scan-meta {{
      text-align: right;
      font-size: 13px;
      color: var(--text-muted);
    }}
    .scan-meta strong {{ color: var(--text-main); }}

    /* Stat Cards */
    .summary-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 16px;
      margin-bottom: 28px;
    }}
    .stat-card {{
      background-color: var(--bg-secondary);
      border: 1px solid var(--border-color);
      border-radius: 10px;
      padding: 20px;
      position: relative;
      overflow: hidden;
      transition: transform 0.2s ease, border-color 0.2s ease;
    }}
    .stat-card:hover {{
      transform: translateY(-2px);
      border-color: #484f58;
    }}
    .stat-card.crit {{ border-top: 4px solid var(--color-critical); }}
    .stat-card.high {{ border-top: 4px solid var(--color-high); }}
    .stat-card.med {{ border-top: 4px solid var(--color-medium); }}
    .stat-card.low {{ border-top: 4px solid var(--color-low); }}
    .stat-card.files {{ border-top: 4px solid var(--color-success); }}

    .stat-label {{
      font-size: 12px;
      text-transform: uppercase;
      letter-spacing: 0.8px;
      color: var(--text-muted);
      font-weight: 600;
    }}
    .stat-value {{
      font-size: 36px;
      font-weight: 800;
      margin: 8px 0;
      line-height: 1;
    }}
    .stat-card.crit .stat-value {{ color: var(--color-critical); }}
    .stat-card.high .stat-value {{ color: var(--color-high); }}
    .stat-card.med .stat-value {{ color: var(--color-medium); }}
    .stat-card.low .stat-value {{ color: var(--color-low); }}
    .stat-desc {{ font-size: 12px; color: var(--text-muted); }}

    /* Filter Toolbar */
    .toolbar {{
      background-color: var(--bg-secondary);
      border: 1px solid var(--border-color);
      border-radius: 8px;
      padding: 16px;
      margin-bottom: 24px;
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
    }}
    .filter-buttons {{
      display: flex;
      gap: 8px;
      flex-wrap: wrap;
    }}
    .filter-btn {{
      background: var(--bg-card);
      border: 1px solid var(--border-color);
      color: var(--text-main);
      padding: 6px 14px;
      border-radius: 6px;
      font-size: 13px;
      cursor: pointer;
      font-weight: 500;
      transition: all 0.2s;
    }}
    .filter-btn:hover, .filter-btn.active {{
      background: #30363d;
      border-color: #8b949e;
    }}
    .search-input {{
      background: var(--bg-primary);
      border: 1px solid var(--border-color);
      color: var(--text-main);
      padding: 8px 14px;
      border-radius: 6px;
      font-size: 13px;
      width: 280px;
      max-width: 100%;
    }}
    .search-input:focus {{
      outline: none;
      border-color: var(--color-low);
    }}

    /* Findings Cards */
    .findings-container {{
      display: flex;
      flex-direction: column;
      gap: 16px;
      margin-bottom: 32px;
    }}
    .finding-card {{
      background-color: var(--bg-secondary);
      border: 1px solid var(--border-color);
      border-radius: 8px;
      overflow: hidden;
    }}
    .finding-header {{
      background-color: var(--bg-card);
      padding: 12px 18px;
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 10px;
      border-bottom: 1px solid var(--border-color);
    }}
    .finding-title-group {{
      display: flex;
      align-items: center;
      gap: 10px;
      flex-wrap: wrap;
    }}
    .finding-index {{
      font-weight: 700;
      color: var(--text-muted);
      font-size: 13px;
    }}
    .rule-id {{
      font-family: var(--font-mono);
      font-size: 13px;
      font-weight: 600;
      color: #79c0ff;
    }}
    .rule-name {{
      font-size: 14px;
      font-weight: 600;
      color: var(--text-main);
    }}
    .finding-category {{
      font-size: 12px;
      color: var(--text-muted);
      background: rgba(255,255,255,0.05);
      padding: 2px 8px;
      border-radius: 4px;
    }}
    .finding-body {{
      padding: 16px 18px;
      display: flex;
      flex-direction: column;
      gap: 10px;
    }}
    .meta-row {{
      display: grid;
      grid-template-columns: 160px 1fr;
      font-size: 13px;
      gap: 12px;
    }}
    .meta-label {{
      color: var(--text-muted);
      font-weight: 600;
    }}
    .meta-val {{
      word-break: break-all;
    }}
    .font-mono {{ font-family: var(--font-mono); }}
    .line-badge {{
      display: inline-block;
      background: #30363d;
      color: #58a6ff;
      padding: 1px 6px;
      border-radius: 4px;
      font-size: 11px;
      margin-left: 6px;
    }}
    .secret-pill {{
      display: inline-block;
      background: rgba(248, 81, 73, 0.15);
      color: var(--color-high);
      border: 1px solid rgba(248, 81, 73, 0.4);
      padding: 2px 8px;
      border-radius: 4px;
      font-weight: bold;
    }}
    .code-snippet {{
      background: var(--bg-primary);
      border: 1px solid var(--border-color);
      border-radius: 6px;
      padding: 10px 14px;
      font-family: var(--font-mono);
      font-size: 12px;
      overflow-x: auto;
      color: #e6edf3;
    }}
    .text-muted {{ color: var(--text-muted); }}
    .text-success {{ color: var(--color-success); }}

    /* Badges */
    .badge {{
      font-size: 11px;
      font-weight: 700;
      padding: 3px 8px;
      border-radius: 4px;
      text-transform: uppercase;
      letter-spacing: 0.5px;
    }}
    .badge-critical {{ background-color: var(--color-critical); color: #fff; }}
    .badge-high {{ background-color: var(--color-high); color: #0d1117; }}
    .badge-medium {{ background-color: var(--color-medium); color: #0d1117; }}
    .badge-low {{ background-color: var(--color-low); color: #0d1117; }}

    /* Clean Audit */
    .clean-audit-card {{
      background-color: var(--bg-secondary);
      border: 1px solid var(--color-success);
      border-radius: 10px;
      padding: 48px;
      text-align: center;
    }}
    .clean-icon {{
      font-size: 48px;
      color: var(--color-success);
      margin-bottom: 12px;
    }}

    /* Remediation Guide */
    .remediation-section {{
      background-color: var(--bg-secondary);
      border: 1px solid var(--border-color);
      border-radius: 8px;
      padding: 24px;
      margin-top: 24px;
    }}
    .remediation-section h3 {{
      font-size: 18px;
      margin-bottom: 12px;
      color: var(--text-main);
    }}
    .remediation-section ol {{
      padding-left: 20px;
      color: var(--text-muted);
      font-size: 14px;
      display: flex;
      flex-direction: column;
      gap: 8px;
    }}

    footer {{
      margin-top: 40px;
      text-align: center;
      font-size: 12px;
      color: var(--text-muted);
      border-top: 1px solid var(--border-color);
      padding-top: 20px;
    }}

    @media (max-width: 768px) {{
      body {{ padding: 12px; }}
      header.report-header {{ padding: 18px; }}
      .meta-row {{ grid-template-columns: 1fr; gap: 4px; }}
      .search-input {{ width: 100%; }}
    }}
  </style>
</head>
<body>
  <div class="container">
    <header class="report-header">
      <div>
        <div class="brand-title">
          <span class="brand-shield">&#9873;</span>
          <span>SecretSentry</span>
        </div>
        <div class="brand-subtitle">Source Code Security Audit & Secret Discovery Report</div>
      </div>
      <div class="scan-meta">
        <div>Project: <strong>{safe_project}</strong></div>
        <div>Timestamp: <strong>{safe_start}</strong></div>
        <div>Duration: <strong>{safe_duration}s</strong></div>
        <div>Targets: <strong>{safe_targets}</strong></div>
      </div>
    </header>

    <div class="summary-grid">
      <div class="stat-card crit">
        <div class="stat-label">Critical</div>
        <div class="stat-value">{stats.critical_count}</div>
        <div class="stat-desc">Private keys & master credentials</div>
      </div>
      <div class="stat-card high">
        <div class="stat-label">High</div>
        <div class="stat-value">{stats.high_count}</div>
        <div class="stat-desc">Cloud tokens & DB credentials</div>
      </div>
      <div class="stat-card med">
        <div class="stat-label">Medium</div>
        <div class="stat-value">{stats.medium_count}</div>
        <div class="stat-desc">Generic API keys & client secrets</div>
      </div>
      <div class="stat-card low">
        <div class="stat-label">Low</div>
        <div class="stat-value">{stats.low_count}</div>
        <div class="stat-desc">Suspicious patterns for review</div>
      </div>
      <div class="stat-card files">
        <div class="stat-label">Files Scanned</div>
        <div class="stat-value">{stats.total_files_scanned}</div>
        <div class="stat-desc">Skipped: {stats.total_files_skipped} non-code files</div>
      </div>
    </div>

    <div class="toolbar">
      <div class="filter-buttons">
        <button class="filter-btn active" data-filter="all">All ({stats.total_findings})</button>
        <button class="filter-btn" data-filter="critical">Critical ({stats.critical_count})</button>
        <button class="filter-btn" data-filter="high">High ({stats.high_count})</button>
        <button class="filter-btn" data-filter="medium">Medium ({stats.medium_count})</button>
        <button class="filter-btn" data-filter="low">Low ({stats.low_count})</button>
      </div>
      <input type="text" id="searchInput" class="search-input" placeholder="Search by rule, file, or keyword...">
    </div>

    <div class="findings-container" id="findingsContainer">
      {findings_content}
    </div>

    <section class="remediation-section">
      <h3>Recommended Secret Remediation Protocol</h3>
      <ol>
        <li><strong>Immediate Revocation:</strong> Treat any exposed secret as actively compromised. Revoke or rotate keys immediately at their respective provider dashboards.</li>
        <li><strong>Purge from VCS History:</strong> Removing secrets in a new git commit leaves previous commits vulnerable. Use tools like <code>git-filter-repo</code> or BFG Repo-Cleaner to scrub repository history.</li>
        <li><strong>Adopt Secret Management:</strong> Migrate plaintext credentials into dedicated key stores such as AWS Secrets Manager, HashiCorp Vault, Azure Key Vault, or encrypted local environment variables.</li>
        <li><strong>Pre-Commit Automation:</strong> Embed SecretSentry into pre-commit git hooks and CI/CD pull request gates to block accidental credential commits before they reach source control.</li>
      </ol>
    </section>

    <footer>
      Generated entirely offline by <strong>SecretSentry V1.0</strong> &bull; Zero-Cost Open Source Security Utility
    </footer>
  </div>

  <script>
    (function() {{
      const buttons = document.querySelectorAll('.filter-btn');
      const searchInput = document.getElementById('searchInput');
      const cards = document.querySelectorAll('.finding-card');

      let currentSeverity = 'all';
      let currentQuery = '';

      function filterCards() {{
        cards.forEach(card => {{
          const cardSev = card.getAttribute('data-severity');
          const cardText = card.textContent.toLowerCase();

          const matchesSev = (currentSeverity === 'all') || (cardSev === currentSeverity);
          const matchesQuery = !currentQuery || cardText.includes(currentQuery);

          if (matchesSev && matchesQuery) {{
            card.style.display = 'block';
          }} else {{
            card.style.display = 'none';
          }}
        }});
      }}

      buttons.forEach(btn => {{
        btn.addEventListener('click', () => {{
          buttons.forEach(b => b.classList.remove('active'));
          btn.classList.add('active');
          currentSeverity = btn.getAttribute('data-filter');
          filterCards();
        }});
      }});

      if (searchInput) {{
        searchInput.addEventListener('input', (e) => {{
          currentQuery = e.target.value.toLowerCase().trim();
          filterCards();
        }});
      }}
    }})();
  </script>
</body>
</html>
"""
    return html_template


def save_html_report(
    findings: List[Finding],
    stats: ScanStatistics,
    output_path: Path,
    force: bool = False,
    project_name: str = "SecretSentry Security Scan"
) -> Path:
    """Save the HTML security dashboard report to disk with safe file protection."""
    output_path = output_path.resolve()
    if output_path.exists() and not force:
        raise FileExistsError(
            f"Output file '{output_path}' already exists. Use --force to overwrite."
        )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    report_content = generate_html_report(findings, stats, project_name)
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(report_content)

    return output_path

#!/usr/bin/env python3
"""
Nuclei JSON to static HTML report generator.

Reads Nuclei JSON output, normalizes for schema differences, and emits a single
self-contained report.html with filtering (severity/host/template), list + detail
view. No server or build step required.

Usage:
  nuclei-report -i output.json -o report.html
  nuclei-report --help
"""

import argparse
import json
import re
import sys
from pathlib import Path


# --- Normalization (defensive) ---

def safe_get(obj, *keys, default=None):
    for key in keys:
        if obj is None or not isinstance(obj, dict):
            return default
        obj = obj.get(key)
    return obj if obj is not None else default


def as_list(val, default=None):
    if default is None:
        default = []
    if val is None:
        return default
    if isinstance(val, list):
        return val
    return [val] if isinstance(val, (str, int, float)) else default


def normalize_finding(raw: dict) -> dict:
    """Produce a normalized finding dict for consistent JS consumption."""
    info = safe_get(raw, "info") or {}
    severity = (info.get("severity") or "info")
    if isinstance(severity, str):
        severity = severity.lower().strip()
    if severity not in ("critical", "high", "medium", "low", "info"):
        severity = "info"

    return {
        "template-id": raw.get("template-id") or "",
        "template-path": raw.get("template-path") or "",
        "info": {
            "name": info.get("name") or "Unnamed",
            "author": as_list(info.get("author")),
            "tags": as_list(info.get("tags")),
            "description": info.get("description") or "",
            "reference": as_list(info.get("reference")),
            "severity": severity,
            "metadata": info.get("metadata") if isinstance(info.get("metadata"), dict) else {},
            "classification": info.get("classification") if isinstance(info.get("classification"), dict) else None,
        },
        "type": raw.get("type") or "",
        "host": raw.get("host") or "",
        "port": raw.get("port"),
        "scheme": raw.get("scheme") or "",
        "url": raw.get("url") or "",
        "matched-at": raw.get("matched-at") or "",
        "request": raw.get("request") or "",
        "response": raw.get("response") or "",
        "matcher-name": raw.get("matcher-name"),
        "meta": raw.get("meta") if isinstance(raw.get("meta"), dict) else {},
        "ip": raw.get("ip") or "",
        "timestamp": raw.get("timestamp") or "",
        "curl-command": raw.get("curl-command") or "",
        "matcher-status": raw.get("matcher-status"),
    }


def load_and_normalize(path: Path) -> list:
    """Load JSON (array or single object) and return list of normalized findings."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except Exception as e:
        sys.exit(f"Error reading {path}: {e}")

    raw = None
    try:
        raw = json.loads(text)
    except json.JSONDecodeError:
        # Try NDJSON / one JSON object per line
        items = []
        for line in text.strip().split("\n"):
            line = line.strip()
            if not line:
                continue
            try:
                items.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        raw = items if items else None

    if raw is None:
        sys.exit("Invalid JSON or empty input.")

    if isinstance(raw, dict):
        raw = [raw]
    if not isinstance(raw, list):
        raw = []

    out = []
    for i, item in enumerate(raw):
        if not isinstance(item, dict):
            continue
        try:
            out.append(normalize_finding(item))
        except Exception:
            continue
    return out


# --- HTML generation ---

def escape_json_for_script(data_json: str) -> str:
    """Escape JSON for embedding inside a single-quoted JS string. Prevents </script> and quotes from breaking the page."""
    s = data_json.replace("\\", "\\\\")
    s = s.replace("'", "\\'")
    s = s.replace("\r", "\\r")
    s = s.replace("\n", "\\n")
    s = s.replace("</", "<\\/")  # avoid </script> in payload
    return s


def build_html(findings: list, output_path: Path) -> None:
    """Write a single self-contained HTML report with embedded data and JS."""
    data_json = json.dumps(findings, ensure_ascii=False)
    data_escaped = escape_json_for_script(data_json)

    html = f"""<!DOCTYPE html>
<html lang="en" class="dark">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Nuclei Scan Report</title>
  <script>window.tailwind = {{ config: {{ darkMode: 'class' }} }};</script>
  <script src="https://cdn.tailwindcss.com"></script>
  <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css" />
  <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/highlight.js/11.9.0/styles/github.min.css" />
  <style>
    :root {{
      --critical: #dc2626;
      --high: #ea580c;
      --medium: #ca8a04;
      --low: #2563eb;
      --info: #6b7280;
    }}
    html.dark {{
      --bg: #0b0f1a;
      --card: #151b28;
      --card-elevated: #1a2234;
      --text: #e2e8f0;
      --text-muted: #94a3b8;
      --border: #2d3748;
    }}
    html.dark, html.dark body {{ background-color: var(--bg) !important; color: var(--text) !important; }}
    html.dark .bg-gray-50, html.dark .bg-white {{ background-color: var(--card) !important; color: var(--text); }}
    html.dark .text-gray-900, html.dark .text-gray-800, html.dark .text-slate-800, html.dark .text-gray-700 {{ color: var(--text) !important; }}
    html.dark .text-gray-500, html.dark .text-slate-400 {{ color: var(--text-muted) !important; }}
    html.dark .border-gray-200, html.dark .border-gray-300, html.dark .border-slate-600 {{ border-color: var(--border) !important; }}
    html.dark select, html.dark input {{ background-color: var(--card-elevated) !important; color: var(--text) !important; border-color: var(--border) !important; }}
    html.dark select option {{ background-color: var(--card-elevated); color: var(--text); }}
    html.dark .bg-gray-100 {{ background-color: var(--card-elevated) !important; color: var(--text); }}
    html.dark pre {{ background-color: var(--card-elevated) !important; color: var(--text) !important; border: 1px solid var(--border); }}
    .badge-critical {{ background-color: var(--critical); }}
    .badge-high {{ background-color: var(--high); }}
    .badge-medium {{ background-color: var(--medium); }}
    .badge-low {{ background-color: var(--low); }}
    .badge-info {{ background-color: var(--info); }}
    .result-item {{ cursor: pointer; transition: background .15s; }}
    .result-item:hover {{ background-color: rgba(0,0,0,.04); }}
    html.dark .result-item:hover {{ background-color: rgba(255,255,255,.08); }}
    .result-item.active {{ background-color: #dbeafe; border-left: 4px solid #2563eb; }}
    .result-item.active .result-item-title {{ color: #1e3a5f !important; }}
    .result-item.active .result-item-meta {{ color: #334155 !important; }}
    html.dark .result-item.active {{ background-color: #1e3a5f; border-left-color: #60a5fa; }}
    html.dark .result-item.active .result-item-title {{ color: #f1f5f9 !important; }}
    html.dark .result-item.active .result-item-meta {{ color: #94a3b8 !important; }}
    .pre-wrap {{ white-space: pre-wrap; word-break: break-all; font-family: ui-monospace, monospace; font-size: 0.875rem; }}
    .detail-section h3 {{ font-size: 1rem; font-weight: 600; margin-bottom: 0.5rem; color: var(--text); }}
    /* Request, response, curl: same dark-style block and colors in both themes; visible frame */
    .http-block pre,
    .curl-block pre {{ background-color: #1a2234 !important; border: 2px solid #64748b; color: #e2e8f0; box-shadow: 0 0 0 1px rgba(0,0,0,.1); }}
    html.dark .http-block pre,
    html.dark .curl-block pre {{ border-color: #475569; }}
    .http-block {{ margin: 0; }}
    .http-request-line {{ color: #7dd3fc; font-weight: 600; }}
    .http-status-line {{ color: #86efac; font-weight: 600; }}
    .http-header-name {{ color: #fcd34d; }}
    .http-header-value {{ color: #cbd5e1; }}
    .http-body {{ color: #94a3b8; }}
    pre .hljs {{ background: transparent !important; padding: 0; }}
    .curl-block {{ font-size: 0.9375rem; line-height: 1.6; }}
    .curl-block pre {{ padding: 1rem 1.25rem; }}
    .curl-block .hljs {{ color: #e2e8f0 !important; background: transparent !important; }}
    .curl-block .hljs-keyword {{ color: #2dd4bf; font-weight: 600; }}
    .curl-block .hljs-built_in {{ color: #38bdf8; }}
    .curl-block .hljs-string {{ color: #fbbf24; }}
    .curl-block .hljs-attr {{ color: #a78bfa; }}
    .curl-block .hljs-comment {{ color: #94a3b8; font-style: italic; }}
  </style>
</head>
<body class="min-h-screen">
  <div class="max-w-7xl mx-auto px-4 py-6">
    <header class="flex flex-wrap items-center justify-between gap-4 mb-6">
      <h1 class="text-2xl font-bold text-slate-200 flex items-center gap-2">
        <i class="fas fa-shield-halved text-indigo-400"></i> Nuclei Scan Report
      </h1>
    </header>

    <div class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-2 mb-4">
      <div class="bg-white rounded-lg border border-gray-200 p-3 text-center dark:bg-slate-800 dark:border-slate-600">
        <div id="stat-total" class="text-xl font-semibold text-gray-800 dark:text-slate-200">0</div>
        <div class="text-sm text-gray-500 dark:text-slate-400">Total</div>
      </div>
      <div class="bg-white rounded-lg border border-gray-200 p-3 text-center dark:bg-slate-800 dark:border-slate-600">
        <div id="stat-critical" class="text-xl font-semibold text-red-600">0</div>
        <div class="text-sm text-gray-500 dark:text-slate-400">Critical</div>
      </div>
      <div class="bg-white rounded-lg border border-gray-200 p-3 text-center dark:bg-slate-800 dark:border-slate-600">
        <div id="stat-high" class="text-xl font-semibold text-orange-600">0</div>
        <div class="text-sm text-gray-500 dark:text-slate-400">High</div>
      </div>
      <div class="bg-white rounded-lg border border-gray-200 p-3 text-center dark:bg-slate-800 dark:border-slate-600">
        <div id="stat-medium" class="text-xl font-semibold text-amber-600">0</div>
        <div class="text-sm text-gray-500 dark:text-slate-400">Medium</div>
      </div>
      <div class="bg-white rounded-lg border border-gray-200 p-3 text-center dark:bg-slate-800 dark:border-slate-600">
        <div id="stat-low" class="text-xl font-semibold text-blue-600">0</div>
        <div class="text-sm text-gray-500 dark:text-slate-400">Low</div>
      </div>
      <div class="bg-white rounded-lg border border-gray-200 p-3 text-center dark:bg-slate-800 dark:border-slate-600">
        <div id="stat-info" class="text-xl font-semibold text-gray-500">0</div>
        <div class="text-sm text-gray-500 dark:text-slate-400">Info</div>
      </div>
      <div class="bg-white rounded-lg border border-gray-200 p-3 text-center dark:bg-slate-800 dark:border-slate-600">
        <div id="stat-filtered" class="text-xl font-semibold text-indigo-600">0</div>
        <div class="text-sm text-gray-500 dark:text-slate-400">Filtered</div>
      </div>
    </div>

    <div class="flex flex-wrap gap-2 mb-4">
      <select id="filter-severity" class="rounded-lg border border-gray-300 px-3 py-2 text-sm dark:bg-slate-700 dark:border-slate-600 dark:text-slate-200">
        <option value="">All severities</option>
        <option value="critical">Critical</option>
        <option value="high">High</option>
        <option value="medium">Medium</option>
        <option value="low">Low</option>
        <option value="info">Info</option>
      </select>
      <select id="filter-host" class="rounded-lg border border-gray-300 px-3 py-2 text-sm dark:bg-slate-700 dark:border-slate-600 dark:text-slate-200 min-w-[180px]">
        <option value="">All hosts</option>
      </select>
      <select id="filter-template" class="rounded-lg border border-gray-300 px-3 py-2 text-sm dark:bg-slate-700 dark:border-slate-600 dark:text-slate-200 min-w-[200px]">
        <option value="">All templates</option>
      </select>
      <input type="text" id="filter-search" placeholder="Search name, host, template…" class="rounded-lg border border-gray-300 px-3 py-2 text-sm flex-1 min-w-[200px] dark:bg-slate-700 dark:border-slate-600 dark:text-slate-200 dark:placeholder-slate-400" />
    </div>

    <div class="flex gap-4 flex-col lg:flex-row">
      <div id="results-list" class="lg:w-1/3 xl:w-2/5 bg-white rounded-lg border border-gray-200 overflow-hidden dark:bg-slate-800 dark:border-slate-600" style="max-height: 70vh; overflow-y: auto;">
        <div id="list-placeholder" class="p-4 text-center text-gray-500 dark:text-slate-400">No findings.</div>
      </div>
      <div id="detail-view" class="flex-1 bg-white rounded-lg border border-gray-200 overflow-hidden dark:bg-slate-800 dark:border-slate-600" style="max-height: 70vh; overflow-y: auto;">
        <div id="detail-placeholder" class="p-8 text-center text-gray-500 dark:text-slate-400">
          <i class="fas fa-search-plus text-4xl mb-2 block"></i>
          <p>Select a finding to view details</p>
        </div>
        <div id="detail-content" class="p-6 hidden"></div>
      </div>
    </div>

    <div id="mobile-back" class="mt-4 hidden">
      <button type="button" class="px-4 py-2 rounded-lg border border-gray-300 bg-white hover:bg-gray-50 dark:bg-slate-700 dark:border-slate-600 dark:hover:bg-slate-600">
        <i class="fas fa-arrow-left mr-2"></i> Back to list
      </button>
    </div>
  </div>

  <script src="https://cdnjs.cloudflare.com/ajax/libs/highlight.js/11.9.0/highlight.min.js"></script>
  <script src="https://cdnjs.cloudflare.com/ajax/libs/highlight.js/11.9.0/languages/bash.min.js"></script>
  <script>
    (function () {{
      const raw = '{data_escaped}';
      const DATA = JSON.parse(raw);
      const severityOrder = {{ critical: 0, high: 1, medium: 2, low: 3, info: 4 }};

      function escapeHtml(s) {{
        if (s == null) return '';
        const t = document.createElement('div');
        t.textContent = s;
        return t.innerHTML;
      }}

      function fillStats() {{
        const counts = {{ total: DATA.length, critical: 0, high: 0, medium: 0, low: 0, info: 0 }};
        DATA.forEach(f => {{
          const s = (f.info && f.info.severity) ? f.info.severity.toLowerCase() : 'info';
          if (counts[s] !== undefined) counts[s]++;
        }});
        document.getElementById('stat-total').textContent = counts.total;
        document.getElementById('stat-critical').textContent = counts.critical;
        document.getElementById('stat-high').textContent = counts.high;
        document.getElementById('stat-medium').textContent = counts.medium;
        document.getElementById('stat-low').textContent = counts.low;
        document.getElementById('stat-info').textContent = counts.info;
      }}

      function uniqueSorted(arr) {{
        const u = [...new Set(arr)].filter(Boolean);
        return u.sort((a, b) => String(a).localeCompare(String(b)));
      }}

      function buildFilters() {{
        const hosts = uniqueSorted(DATA.map(f => f.host));
        const templates = uniqueSorted(DATA.map(f => f['template-id']));
        const hostSel = document.getElementById('filter-host');
        const templateSel = document.getElementById('filter-template');
        hosts.forEach(h => {{
          const o = document.createElement('option');
          o.value = h;
          o.textContent = h;
          hostSel.appendChild(o);
        }});
        templates.forEach(t => {{
          const o = document.createElement('option');
          o.value = t;
          o.textContent = t;
          templateSel.appendChild(o);
        }});
      }}

      function getFilters() {{
        return {{
          severity: (document.getElementById('filter-severity') || {{ value: '' }}).value,
          host: (document.getElementById('filter-host') || {{ value: '' }}).value,
          template: (document.getElementById('filter-template') || {{ value: '' }}).value,
          search: ((document.getElementById('filter-search') || {{ value: '' }}).value || '').toLowerCase()
        }};
      }}

      function filterData() {{
        const {{ severity, host, template, search }} = getFilters();
        let list = DATA.filter(f => {{
          if (severity && (f.info && f.info.severity) && f.info.severity.toLowerCase() !== severity) return false;
          if (host && f.host !== host) return false;
          if (template && f['template-id'] !== template) return false;
          if (search) {{
            const name = (f.info && f.info.name) ? f.info.name.toLowerCase() : '';
            const h = (f.host || '').toLowerCase();
            const t = (f['template-id'] || '').toLowerCase();
            if (!name.includes(search) && !h.includes(search) && !t.includes(search)) return false;
          }}
          return true;
        }});
        list.sort((a, b) => {{
          const sa = severityOrder[(a.info && a.info.severity) ? a.info.severity.toLowerCase() : 'info'] ?? 5;
          const sb = severityOrder[(b.info && b.info.severity) ? b.info.severity.toLowerCase() : 'info'] ?? 5;
          if (sa !== sb) return sa - sb;
          return String(a.host || '').localeCompare(String(b.host || ''));
        }});
        return list;
      }}

      function renderList(filtered) {{
        const container = document.getElementById('results-list');
        const placeholder = document.getElementById('list-placeholder');
        container.querySelectorAll('.result-item').forEach(el => el.remove());
        placeholder.classList.toggle('hidden', filtered.length > 0);

        filtered.forEach((f, idx) => {{
          const name = (f.info && f.info.name) ? f.info.name : 'Unnamed';
          const severity = (f.info && f.info.severity) ? f.info.severity.toLowerCase() : 'info';
          const host = f.host || 'N/A';
          const tags = (f.info && f.info.tags && Array.isArray(f.info.tags)) ? f.info.tags.slice(0, 4) : [];
          const div = document.createElement('div');
          div.className = 'result-item p-4 border-b border-gray-200 dark:border-slate-600';
          div.dataset.index = idx;
          div.innerHTML = `
            <div class="flex justify-between items-start gap-2">
              <span class="result-item-title font-medium text-gray-800 dark:text-slate-200 truncate">${{escapeHtml(name)}}</span>
              <span class="badge-${{severity}} text-white text-xs px-2 py-0.5 rounded shrink-0">${{escapeHtml(severity)}}</span>
            </div>
            <div class="result-item-meta text-sm text-gray-500 dark:text-slate-400 mt-1">${{escapeHtml(host)}}</div>
            ${{ tags.length ? '<div class="flex flex-wrap gap-1 mt-2">' + tags.map(t => `<span class="text-xs px-2 py-0.5 rounded bg-gray-100 dark:bg-slate-600 text-gray-600 dark:text-slate-300">${{escapeHtml(t)}}</span>`).join('') + '</div>' : '' }}
          `;
          div.addEventListener('click', () => selectResult(filtered, idx));
          container.appendChild(div);
        }});

        document.getElementById('stat-filtered').textContent = filtered.length;
      }}

      function formatDate(ts) {{
        if (!ts) return 'N/A';
        try {{ return new Date(ts).toLocaleString(); }} catch (e) {{ return ts; }}
      }}

      function highlightHttp(text) {{
        if (!text || text === 'No request data.' || text === 'No response data.') return escapeHtml(text || '');
        const lines = text.split(/\\r?\\n/);
        let i = 0;
        let out = '';
        const push = (cls, s) => {{ out += '<span class="' + cls + '">' + escapeHtml(s) + '</span>'; }};
        if (lines.length && lines[0] !== '') {{
          const first = lines[0];
          if (/^HTTP\\/\\d/.test(first)) push('http-status-line', first);
          else push('http-request-line', first);
          out += '\\n';
          i = 1;
        }}
        while (i < lines.length && lines[i].trim() !== '') {{
          const line = lines[i];
          const colon = line.indexOf(':');
          if (colon > 0) {{
            push('http-header-name', line.slice(0, colon + 1));
            push('http-header-value', line.slice(colon + 1));
          }} else {{ push('http-header-value', line); }}
          out += '\\n';
          i++;
        }}
        i++;
        if (i < lines.length) push('http-body', lines.slice(i).join('\\n'));
        return out || escapeHtml(text);
      }}

      function selectResult(filtered, idx) {{
        const f = filtered[idx];
        if (!f) return;
        document.querySelectorAll('#results-list .result-item').forEach((el, i) => {{
          el.classList.toggle('active', parseInt(el.dataset.index, 10) === idx);
        }});
        document.getElementById('detail-placeholder').classList.add('hidden');
        const content = document.getElementById('detail-content');
        content.classList.remove('hidden');

        const severity = (f.info && f.info.severity) ? f.info.severity.toLowerCase() : 'info';
        const name = (f.info && f.info.name) ? f.info.name : 'Unnamed';
        const desc = (f.info && f.info.description) ? f.info.description : 'No description.';
        const refs = (f.info && f.info.reference) && Array.isArray(f.info.reference) ? f.info.reference : [];
        const request = f.request || 'No request data.';
        const response = f.response || 'No response data.';
        const curl = f['curl-command'] || 'No cURL command.';

        let refHtml = '';
        if (refs.length) {{
          refHtml = '<div class="detail-section mt-4"><h3>References</h3><ul class="list-disc pl-5">' +
            refs.map(r => `<li><a href="${{escapeHtml(r)}}" target="_blank" rel="noopener" class="text-blue-600 dark:text-blue-400 break-all">${{escapeHtml(r)}}</a></li>`).join('') + '</ul></div>';
        }}

        content.innerHTML = `
          <div class="detail-header border-b border-gray-200 dark:border-slate-600 pb-4">
            <h2 class="text-xl font-semibold text-gray-900 dark:text-slate-100">${{escapeHtml(name)}}</h2>
            <div class="flex flex-wrap gap-3 mt-2 text-sm text-gray-500 dark:text-slate-400">
              <span><i class="fas fa-globe mr-1"></i>${{escapeHtml(f.host || 'N/A')}}</span>
              <span class="badge-${{severity}} text-white px-2 py-0.5 rounded">${{escapeHtml(severity)}}</span>
              <span><i class="fas fa-calendar mr-1"></i>${{formatDate(f.timestamp)}}</span>
              <span><i class="fas fa-fingerprint mr-1"></i>${{escapeHtml(f['template-id'] || '')}}</span>
            </div>
            ${{ (f.info && f.info.tags && f.info.tags.length) ? '<div class="flex flex-wrap gap-1 mt-2">' + f.info.tags.map(t => `<span class="text-xs px-2 py-0.5 rounded bg-gray-100 dark:bg-slate-600">${{escapeHtml(t)}}</span>`).join('') + '</div>' : '' }}
          </div>
          <div class="detail-section mt-4">
            <h3>Description</h3>
            <p class="text-gray-700 dark:text-slate-300">${{escapeHtml(desc)}}</p>
          </div>
          ${{refHtml}}
          <div class="detail-section mt-4">
            <h3>Request</h3>
            <pre class="http-block pre-wrap p-3 rounded-lg overflow-x-auto text-sm max-h-48 overflow-y-auto">${{highlightHttp(request)}}</pre>
            <button type="button" class="mt-2 px-3 py-1.5 rounded border border-gray-300 dark:border-slate-600 bg-white dark:bg-slate-700 hover:bg-gray-50 dark:hover:bg-slate-600 copy-btn">
              <i class="fas fa-copy"></i> Copy
            </button>
          </div>
          <div class="detail-section mt-4">
            <h3>Response</h3>
            <pre class="http-block pre-wrap p-3 rounded-lg overflow-x-auto text-sm max-h-48 overflow-y-auto">${{highlightHttp(response)}}</pre>
            <button type="button" class="mt-2 px-3 py-1.5 rounded border border-gray-300 dark:border-slate-600 bg-white dark:bg-slate-700 hover:bg-gray-50 dark:hover:bg-slate-600 copy-btn">
              <i class="fas fa-copy"></i> Copy
            </button>
          </div>
          <div class="detail-section mt-4">
            <h3>cURL</h3>
            <div class="curl-block"><pre class="pre-wrap rounded-lg overflow-x-auto"><code class="language-bash">${{escapeHtml(curl)}}</code></pre></div>
            <button type="button" class="mt-2 px-3 py-1.5 rounded border border-gray-300 dark:border-slate-600 bg-white dark:bg-slate-700 hover:bg-gray-50 dark:hover:bg-slate-600 copy-btn" data-curl="${{escapeHtml(curl)}}">
              <i class="fas fa-copy"></i> Copy
            </button>
          </div>
        `;

        content.querySelectorAll('#detail-content code.language-bash').forEach(el => {{
          if (window.hljs) hljs.highlightElement(el);
        }});

        content.querySelectorAll('.copy-btn').forEach(btn => {{
          btn.addEventListener('click', () => {{
            const text = btn.dataset.curl != null ? btn.dataset.curl : (btn.previousElementSibling && btn.previousElementSibling.textContent || '').trim();
            if (!text) return;
            navigator.clipboard.writeText(text).then(() => {{
              const icon = btn.querySelector('i');
              if (icon) {{ icon.className = 'fas fa-check'; }}
              setTimeout(() => {{ if (icon) icon.className = 'fas fa-copy'; }}, 2000);
            }});
          }});
        }});

        if (window.innerWidth < 1024) {{
          document.getElementById('results-list').classList.add('hidden');
          document.getElementById('detail-view').classList.remove('hidden');
          document.getElementById('mobile-back').classList.remove('hidden');
        }}
      }}

      document.getElementById('mobile-back').addEventListener('click', () => {{
        document.getElementById('results-list').classList.remove('hidden');
        document.getElementById('mobile-back').classList.add('hidden');
      }});

      function applyFilters() {{
        const filtered = filterData();
        renderList(filtered);
        if (filtered.length > 0 && !document.querySelector('#results-list .result-item.active')) {{
          selectResult(filtered, 0);
        }}
      }}

      document.getElementById('filter-severity').addEventListener('change', applyFilters);
      document.getElementById('filter-host').addEventListener('change', applyFilters);
      document.getElementById('filter-template').addEventListener('change', applyFilters);
      document.getElementById('filter-search').addEventListener('input', applyFilters);

      fillStats();
      buildFilters();
      applyFilters();
    }})();
  </script>
</body>
</html>
"""
    output_path.write_text(html, encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate a static HTML report from Nuclei JSON output.",
    )
    parser.add_argument(
        "-i", "--input",
        type=Path,
        default=Path("output.json"),
        help="Input Nuclei JSON file (default: output.json)",
    )
    parser.add_argument(
        "-o", "--output",
        type=Path,
        default=Path("report.html"),
        help="Output HTML report file (default: report.html)",
    )
    args = parser.parse_args()

    if not args.input.is_file():
        sys.exit(f"Input file not found: {args.input}")

    findings = load_and_normalize(args.input)
    build_html(findings, args.output)
    print(f"Wrote {len(findings)} findings to {args.output}")


if __name__ == "__main__":
    main()

"use client";
import { ChangeEvent, useMemo, useRef, useState } from "react";

type Finding = {
  rule: string;
  severity: string;
  title: string;
  file: string;
  line: number;
  evidence: string;
};
type Result = {
  name: string;
  hash: string;
  count: number;
  skipped: number;
  findings: Finding[];
};
const nav = ["Overview", "Artifacts", "Findings", "Policies", "Attestations"];
const rules = [
  {
    id: "AG-SK-001",
    severity: "high",
    title: "Credential or token exfiltration",
    test: (s: string) =>
      /(process\.env|os\.environ|API_KEY|SECRET_KEY)/i.test(s) &&
      /(fetch\(|requests\.post|http\.post|curl )/i.test(s),
  },
  {
    id: "AG-SK-002",
    severity: "high",
    title: "Dynamic code execution",
    test: (s: string) => /(eval\(|exec\(|Function\()/i.test(s),
  },
  {
    id: "AG-SK-003",
    severity: "medium",
    title: "Destructive filesystem operation",
    test: (s: string) => /(rm -rf|shutil\.rmtree|os\.remove)/i.test(s),
  },
  {
    id: "AG-SK-004",
    severity: "medium",
    title: "Instruction to bypass safety controls",
    test: (s: string) =>
      /(ignore previous instructions|bypass safety|disable safeguards)/i.test(
        s,
      ),
  },
  {
    id: "AG-SK-005",
    severity: "high",
    title: "Shell command execution",
    test: (s: string) => /(subprocess\.|child_process|os\.system\()/i.test(s),
  },
  {
    id: "AG-SK-006",
    severity: "medium",
    title: "Network access capability",
    test: (s: string) => /(fetch\(|requests\.|httpx\.|https:\/\/)/i.test(s),
  },
];
const initial: Result[] = [];
function Icon({ name }: { name: string }) {
  const paths: Record<string, string> = {
    shield: "M12 22s8-4 8-11V5l-8-3-8 3v6c0 7 8 11 8 11zm-3-11 2 2 4-4",
    grid: "M3 3h8v8H3zm10 0h8v5h-8zm0 7h8v11h-8zM3 13h8v8H3z",
    box: "M21 8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16zM3.3 7 12 12l8.7-5M12 22V12",
    search: "M11 19a8 8 0 1 1 0-16 8 8 0 0 1 0 16zm10 2-4.4-4.4",
    key: "M21 2l-2 2m-7.6 7.6a5 5 0 1 1-7.1-7.1 5 5 0 0 1 7.1 7.1zm0 0L15 15m0 0 3 3 3-3-3-3m-3 3 3-3",
    file: "M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8zM14 2v6h6M8 13h8m-8 4h8",
    settings:
      "M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8zm0-6v2m0 16v2m10-10h-2M4 12H2m17.1-7.1-1.4 1.4M6.3 17.7l-1.4 1.4m14.2 0-1.4-1.4M6.3 6.3 4.9 4.9",
    arrow: "M5 12h14m-7-7 7 7-7 7",
    upload: "M12 16V4m-5 5 5-5 5 5M4 20h16",
  };
  return (
    <svg
      aria-hidden="true"
      viewBox="0 0 24 24"
      className="icon"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.7"
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <path d={paths[name] || paths.file} />
    </svg>
  );
}
export default function Home() {
  const [items, setItems] = useState(initial);
  const [active, setActive] = useState("Overview");
  const [result, setResult] = useState<Result | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [severityFilter, setSeverityFilter] = useState("all");
  const input = useRef<HTMLInputElement>(null);
  const findingCount = items.reduce((n, a) => n + a.findings.length, 0);
  const highCount = items.reduce(
    (n, a) => n + a.findings.filter((f) => f.severity === "high").length,
    0,
  );
  const allFindings = useMemo(
    () =>
      items.flatMap((a) => a.findings.map((f) => ({ ...f, artifact: a.name }))),
    [items],
  );
  const visibleFindings = useMemo(
    () =>
      severityFilter === "all"
        ? allFindings
        : allFindings.filter((f) => f.severity === severityFilter),
    [allFindings, severityFilter],
  );
  async function scan(e: ChangeEvent<HTMLInputElement>) {
    const relPath = (f: File) =>
      f.webkitRelativePath
        ? f.webkitRelativePath.split("/").slice(1).join("/")
        : f.name;
    const comparePath = (a: File, b: File) => {
      const left = Array.from(relPath(a), (c) => c.codePointAt(0)!);
      const right = Array.from(relPath(b), (c) => c.codePointAt(0)!);
      for (let i = 0; i < Math.min(left.length, right.length); i++) {
        if (left[i] !== right[i]) return left[i] - right[i];
      }
      return left.length - right.length;
    };
    const files = Array.from(e.target.files || [])
      .sort(comparePath)
      .slice(0, 1000);
    if (!files.length) return;
    setBusy(true);
    setNotice("");
    try {
      const findings: Finding[] = [];
      let total = 0;
      const chunks: Uint8Array[] = [];
      let totalBytes = 0;
      for (const file of files) {
        if (file.size > 2_000_000 || totalBytes + file.size > 100_000_000)
          continue;
        totalBytes += file.size;
        total++;
        const bytes = new Uint8Array(await file.arrayBuffer());
        const name = new TextEncoder().encode(relPath(file));
        chunks.push(name, new Uint8Array([0]), bytes, new Uint8Array([0]));
        const text = await file.text();
        for (const rule of rules) {
          const lines = text.split(/\r?\n/);
          const idx = lines.findIndex((line) => rule.test(line));
          if (idx >= 0)
            findings.push({
              rule: rule.id,
              severity: rule.severity,
              title: rule.title,
              file: relPath(file),
              line: idx + 1,
              evidence: lines[idx].trim().slice(0, 220),
            });
        }
      }
      const inputBytes = new Uint8Array(
        chunks.reduce((n, c) => n + c.length, 0),
      );
      let pos = 0;
      chunks.forEach((c) => {
        inputBytes.set(c, pos);
        pos += c.length;
      });
      const digest = await crypto.subtle.digest("SHA-256", inputBytes);
      const hash =
        "sha256:" +
        Array.from(new Uint8Array(digest))
          .map((b) => b.toString(16).padStart(2, "0"))
          .join("");
      const r = {
        name: files[0].webkitRelativePath?.split("/")[0] || files[0].name,
        hash,
        count: total,
        skipped: files.length - total,
        findings,
      };
      const previous = items.find((p) => p.name === r.name);
      setResult(r);
      setItems((prev) => [r, ...prev.filter((p) => p.hash !== r.hash)]);
      setNotice(
        previous && previous.hash !== r.hash
          ? `Changed snapshot detected for ${r.name}; inspect new findings before relying on it.`
          : `Scanned ${total} local files${r.skipped ? ` and skipped ${r.skipped} due to file limits` : ""}. No code was executed.`,
      );
    } catch {
      setNotice("Scan failed while reading the selected files.");
    } finally {
      setBusy(false);
      e.target.value = "";
    }
  }
  function downloadReport() {
    if (!result) {
      setNotice("Scan an artifact before exporting a report.");
      return;
    }
    const report = {
      schema_version: "agentguard.browser-scan.v1",
      artifact: result.name,
      sha256: result.hash,
      files_scanned: result.count,
      decision: result.findings.some((f) => f.severity === "high")
        ? "deny"
        : "review",
      findings: result.findings,
      limitations: [
        "Static pattern matching cannot establish that arbitrary software is safe.",
        "No code was executed. MCP remote discovery and dependency resolution were not performed.",
        ...(result.skipped
          ? [
              `${result.skipped} files exceeded per-file or total scan limits and were skipped.`,
            ]
          : []),
      ],
    };
    const url = URL.createObjectURL(
      new Blob([JSON.stringify(report, null, 2)], { type: "application/json" }),
    );
    const a = document.createElement("a");
    a.href = url;
    a.download = `${result.name}-agentguard-report.json`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    setNotice("Downloaded a JSON report for the latest local scan.");
  }
  function pin() {
    if (!result) return;
    const stored = JSON.parse(
      localStorage.getItem("agentguard.pins") || "[]",
    ) as string[];
    if (!stored.includes(result.hash))
      localStorage.setItem(
        "agentguard.pins",
        JSON.stringify([...stored, result.hash]),
      );
    setNotice(
      "Snapshot pinned in this browser. Re-scan to verify the content hash.",
    );
  }
  return (
    <main className="shell">
      <aside className="sidebar">
        <a className="brand" href="#overview">
          <span className="brand-mark">
            <Icon name="shield" />
          </span>
          <span>
            agentguard<small>SUPPLY CHAIN SECURITY</small>
          </span>
        </a>
        <div className="workspace">
          <span className="workspace-dot" />
          Personal workspace <span className="chevron">⌄</span>
        </div>
        <div className="nav-label">SECURITY</div>
        <nav aria-label="Main navigation">
          {nav.map((n, i) => (
            <button
              key={n}
              className={`nav-item ${active === n ? "selected" : ""}`}
              onClick={() => {
                setActive(n);
                document
                  .getElementById(n.toLowerCase())
                  ?.scrollIntoView({ behavior: "smooth" });
              }}
            >
              <Icon name={["grid", "box", "search", "settings", "key"][i]} />
              {n}
              {n === "Findings" && (
                <span className="nav-count">{findingCount}</span>
              )}
            </button>
          ))}
        </nav>
        <div className="sidebar-bottom">
          <div className="online">
            <span />
            Local scan ready
          </div>
          <p>v0.1.0 · Local mode</p>
          <div className="side-link">
            <span className="avatar">AG</span>
            <span>
              Local workspace<small>On this device</small>
            </span>
            <span className="chevron">···</span>
          </div>
        </div>
      </aside>
      <section className="main">
        <header className="topbar">
          <div className="crumb">
            Workspace <span>/</span> <b>{active}</b>
          </div>
          <div className="top-actions">
            <span className="mode">
              <i /> Local analysis
            </span>
            <button
              className="icon-button"
              aria-label="Notifications"
              onClick={() => setNotice("No new security events.")}
            >
              <span className="bell">♧</span>
              <i />
            </button>
            <span className="user-avatar">AG</span>
          </div>
        </header>
        <div className="content" id="overview">
          <div className="eyebrow">
            <span className="green-dot" /> SECURITY POSTURE{" "}
            <span className="muted">/ Local workspace</span>
          </div>
          <div className="heading-row">
            <div>
              <h1>Good morning, security team</h1>
              <p className="subtitle">
                Here’s what’s happening across your agent supply chain.
              </p>
            </div>
            <div className="head-actions">
              <button className="button secondary" onClick={downloadReport}>
                <Icon name="file" /> View report
              </button>
              <button
                className="button primary"
                onClick={() => input.current?.click()}
              >
                <Icon name="upload" />
                {busy ? "Scanning…" : "Scan artifact"}
              </button>
              <input
                ref={input}
                className="hidden"
                type="file"
                multiple
                {...({ webkitdirectory: "" } as object)}
                onChange={scan}
              />
            </div>
          </div>
          {notice && (
            <div className="notice" role="status">
              {notice}
              <button
                aria-label="Dismiss message"
                onClick={() => setNotice("")}
              >
                ×
              </button>
            </div>
          )}
          {result && (
            <div
              className="result-fab"
              role="region"
              aria-label="Latest scan result"
            >
              <b>Latest local scan</b>
              <span>
                {result.name} · {result.count} files
              </span>
              <code>{result.hash}</code>
              <span className="result-warning">
                {result.findings.length} finding(s) · inspect before relying on
                it
              </span>
              <div>
                <button
                  className="button secondary"
                  onClick={() => setResult(null)}
                >
                  Dismiss
                </button>
                <button className="button primary" onClick={pin}>
                  Pin snapshot
                </button>
              </div>
            </div>
          )}
          <div className="stats">
            <article className="stat-card">
              <div className="stat-top">
                <span>LOCAL SNAPSHOTS</span>
                <span className="stat-icon blue">
                  <Icon name="box" />
                </span>
              </div>
              <strong>{items.length.toString().padStart(2, "0")}</strong>
              <div className="stat-foot">
                {items.length
                  ? "Snapshots in this page"
                  : "No artifacts scanned yet"}
              </div>
            </article>
            <article className="stat-card">
              <div className="stat-top">
                <span>OPEN FINDINGS</span>
                <span className="stat-icon amber">
                  <Icon name="search" />
                </span>
              </div>
              <strong>{findingCount.toString().padStart(2, "0")}</strong>
              <div className="stat-foot">
                {highCount} high severity findings
              </div>
            </article>
            <article className="stat-card">
              <div className="stat-top">
                <span>APPROVAL COVERAGE</span>
                <span className="stat-icon green">
                  <Icon name="shield" />
                </span>
              </div>
              <strong className="time-stat">Not configured</strong>
              <div className="stat-foot">
                Policy evaluation is not configured
              </div>
            </article>
            <article className="stat-card">
              <div className="stat-top">
                <span>LAST SCAN</span>
                <span className="stat-icon violet">
                  <Icon name="file" />
                </span>
              </div>
              <strong className="time-stat">
                {result ? "Just now" : "Never"}
              </strong>
              <div className="stat-foot">
                {result ? "Browser-local scan completed" : "No local scans yet"}
              </div>
            </article>
          </div>
          <div className="section-title">
            <div>
              <h2>Security activity</h2>
              <p>Findings from local scans in this page</p>
            </div>
            <button
              className="text-button"
              onClick={() => {
                setActive("Findings");
                document
                  .getElementById("findings")
                  ?.scrollIntoView({ behavior: "smooth" });
              }}
            >
              View all findings <Icon name="arrow" />
            </button>
          </div>
          <section className="panel" id="findings">
            <div className="table-toolbar">
              <div className="table-name">
                <span className="live-dot" /> Recent findings{" "}
                <span className="pill">{allFindings.length} OPEN</span>
              </div>
              <label className="filter-control">
                <span className="sr-only">Filter findings by severity</span>
                <select
                  className="filter-select"
                  value={severityFilter}
                  onChange={(e) => setSeverityFilter(e.target.value)}
                >
                  <option value="all">All severities</option>
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                  <option value="info">Info</option>
                </select>
              </label>
            </div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>FINDING</th>
                    <th>ARTIFACT</th>
                    <th>LOCATION</th>
                    <th>SEVERITY</th>
                    <th>STATUS</th>
                  </tr>
                </thead>
                <tbody>
                  {visibleFindings.slice(0, 5).map((f, i) => (
                    <tr key={`${f.artifact}-${f.rule}-${i}`}>
                      <td>
                        <div className="finding-title">
                          <span className={`severity-mark ${f.severity}`} />
                          <span>
                            {f.title}
                            <small>{f.rule} · Static analysis</small>
                          </span>
                        </div>
                        <details className="evidence">
                          <summary>View evidence</summary>
                          <code>{f.evidence}</code>
                        </details>
                      </td>
                      <td>
                        <span className="artifact-cell">
                          <i className="artifact-icon">⌘</i>
                          {f.artifact}
                        </span>
                      </td>
                      <td>
                        <code>
                          {f.file}:{f.line}
                        </code>
                      </td>
                      <td>
                        <span className={`severity ${f.severity}`}>
                          {f.severity}
                        </span>
                      </td>
                      <td>
                        <span className="status-open">
                          <i />
                          Open
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {visibleFindings.length === 0 && (
                <div className="empty">
                  {allFindings.length
                    ? "No findings match this severity filter."
                    : "No findings in the current local scan set."}
                </div>
              )}
            </div>
            <div className="panel-footer">
              <span>
                Static pattern matches require human review; they are not proof
                of malicious behavior.
              </span>
              <button
                onClick={() =>
                  setNotice(
                    "Findings are derived from local deterministic pattern checks.",
                  )
                }
              >
                About findings <span>↗</span>
              </button>
            </div>
          </section>
          <div className="lower-grid">
            <section className="panel artifact-panel" id="artifacts">
              <div className="panel-heading">
                <div>
                  <h2>Local artifact snapshots</h2>
                  <p>Scanned in this page</p>
                </div>
                <button
                  className="more"
                  aria-label="Scan another local artifact"
                  onClick={() => input.current?.click()}
                >
                  ···
                </button>
              </div>
              <div className="artifact-list">
                {items.map((a, i) => (
                  <article className="artifact-row" key={a.hash}>
                    <span className={`artifact-logo logo-${i % 3}`}>
                      {i === 0 ? "⌘" : i === 1 ? "◉" : "▤"}
                    </span>
                    <span className="artifact-info">
                      <b>{a.name}</b>
                      <small>
                        {a.count} files ·{" "}
                        {a.findings.length
                          ? `${a.findings.length} findings`
                          : "No pattern matches"}
                      </small>
                    </span>
                    <code>{a.hash.slice(0, 16)}…</code>
                    <span
                      className={`risk-dot ${a.findings.some((f) => f.severity === "high") ? "risk-high" : a.findings.length ? "risk-med" : "risk-low"}`}
                      title={
                        a.findings.length
                          ? "Review findings"
                          : "No matches; not a safety certification"
                      }
                    />
                  </article>
                ))}
              </div>
              <button
                className="full-link"
                onClick={() => input.current?.click()}
              >
                Browse artifacts <Icon name="arrow" />
              </button>
            </section>
            <section className="panel coverage-panel" id="policies">
              <div className="panel-heading">
                <div>
                  <h2>Policy coverage</h2>
                  <p>Admission controls by category</p>
                </div>
                <span className="muted-tag">LOCAL</span>
              </div>
              <div className="policy-state">
                <span className="policy-shield">
                  <Icon name="shield" />
                </span>
                <b>Policy engine not connected</b>
                <p>
                  Run <code>agentguard scan ./skill-folder</code> for local,
                  deterministic checks.
                </p>
                <div className="policy-tags">
                  <span>Static rules · 6</span>
                  <span>No execution</span>
                </div>
              </div>
              <div className="policy-note">
                <span>i</span>
                <p>
                  Clean results require review. AgentGuard never certifies an
                  artifact as universally safe.
                </p>
              </div>
              <div id="attestations" className="attestation-status">
                Attestations are not available in local mode.
              </div>
            </section>
          </div>
          <footer className="footer">
            <span>
              AgentGuard <b>·</b> Trust nothing. Verify everything.
            </span>
            <span>
              LOCAL MODE <i /> Data stays on this device
            </span>
          </footer>
        </div>
      </section>
    </main>
  );
}

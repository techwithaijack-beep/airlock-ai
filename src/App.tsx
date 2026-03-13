import { useEffect, useState } from "react";
import { analyzeText, groupFindings, sanitizeText, severityLabel } from "./lib/analyzer";
import { sampleText } from "./lib/sampleText";
import { FindingCategory, Severity } from "./lib/types";

const severityOrder: Record<Severity, number> = { high: 3, medium: 2, low: 1 };

function toTermList(input: string): string[] {
  return input
    .split(/[\n,]/g)
    .map((item) => item.trim())
    .filter(Boolean);
}

function downloadText(filename: string, data: string): void {
  const blob = new Blob([data], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  URL.revokeObjectURL(url);
}

function categoryClass(severity: Severity): string {
  return `pill ${severity}`;
}

export default function App() {
  const [sourceText, setSourceText] = useState("");
  const [customTermsInput, setCustomTermsInput] = useState("NIGHTFALL, merger");
  const [enabledCategories, setEnabledCategories] = useState<Record<FindingCategory, boolean>>({
    email: true,
    phone: true,
    credit_card: true,
    secret: true,
    url: true,
    ip: true,
    person_org_cue: true,
    custom_term: true
  });
  const [copied, setCopied] = useState<"raw" | "clean" | null>(null);

  const customTerms = toTermList(customTermsInput);
  const allFindings = analyzeText(sourceText, customTerms);
  const activeFindings = allFindings.filter((finding) => enabledCategories[finding.category]);
  const groupedFindings = groupFindings(activeFindings);
  const sanitizedText = sanitizeText(sourceText, activeFindings);

  const totalSeverity = activeFindings.reduce<Severity>((current, finding) => {
    return severityOrder[finding.severity] > severityOrder[current] ? finding.severity : current;
  }, "low");

  useEffect(() => {
    if (!copied) return;
    const timer = window.setTimeout(() => setCopied(null), 1600);
    return () => window.clearTimeout(timer);
  }, [copied]);

  const hasInput = sourceText.trim().length > 0;
  const hasFindings = activeFindings.length > 0;
  const reduction = sourceText.length > 0
    ? Math.max(sourceText.length - sanitizedText.length, 0)
    : 0;

  return (
    <div className="app-shell">
      <div className="glow glow-one" />
      <div className="glow glow-two" />
      <main className="container">
        <header className="hero">
          <p className="eyebrow">Airlock AI</p>
          <h1>Client-side AI safe pasteboard</h1>
          <p className="subtitle">
            Analyze and sanitize sensitive text before it leaves your browser. No servers, no signup,
            no data retention.
          </p>
          <div className="hero-tags">
            <span>Privacy-first</span>
            <span>Static deployable</span>
            <span>Heuristic detection</span>
          </div>
        </header>

        <section className="panel input-panel">
          <div className="panel-title-row">
            <h2>1. Paste content</h2>
            <div className="panel-actions">
              <button type="button" onClick={() => setSourceText(sampleText)}>
                Load sample
              </button>
              <button type="button" onClick={() => setSourceText("")}>
                Clear
              </button>
            </div>
          </div>

          <textarea
            className="text-input"
            placeholder="Paste incident notes, prompts, logs, support tickets, or docs before sending to an LLM..."
            value={sourceText}
            onChange={(event) => setSourceText(event.target.value)}
          />

          <div className="custom-term-row">
            <label htmlFor="custom-terms">Custom high-risk terms (comma/newline separated)</label>
            <input
              id="custom-terms"
              type="text"
              value={customTermsInput}
              onChange={(event) => setCustomTermsInput(event.target.value)}
              placeholder="Project codenames, clients, regulated entities..."
            />
          </div>
        </section>

        <section className="summary-grid">
          <article className="panel summary-card">
            <h3>Findings</h3>
            <p className="summary-value">{activeFindings.length}</p>
            <p className="muted">Sensitive fragments detected with local heuristics.</p>
          </article>
          <article className="panel summary-card">
            <h3>Risk Level</h3>
            <p className={`summary-value risk-${totalSeverity}`}>{severityLabel(totalSeverity)}</p>
            <p className="muted">Highest severity across active redaction categories.</p>
          </article>
          <article className="panel summary-card">
            <h3>Output Delta</h3>
            <p className="summary-value">{reduction}</p>
            <p className="muted">Characters removed or compressed by placeholder masks.</p>
          </article>
        </section>

        <section className="panel findings-panel">
          <div className="panel-title-row">
            <h2>2. Review findings</h2>
            <p className="muted">Toggle categories before applying redactions.</p>
          </div>
          {!hasInput && (
            <div className="empty-state">
              <h3>Nothing to scan yet</h3>
              <p>Paste text or load sample data to run local analysis.</p>
            </div>
          )}
          {hasInput && !hasFindings && (
            <div className="empty-state ok">
              <h3>No obvious sensitive content detected</h3>
              <p>Heuristics found no matches in enabled categories. You can still sanitize manually.</p>
            </div>
          )}
          {hasFindings && (
            <div className="category-grid">
              {groupedFindings.map((group) => (
                <article key={group.category} className="category-card">
                  <div className="category-head">
                    <div>
                      <h3>{group.label}</h3>
                      <p>{group.explanation}</p>
                    </div>
                    <label className="toggle">
                      <input
                        type="checkbox"
                        checked={enabledCategories[group.category]}
                        onChange={(event) =>
                          setEnabledCategories((prev) => ({
                            ...prev,
                            [group.category]: event.target.checked
                          }))
                        }
                      />
                      <span>Apply</span>
                    </label>
                  </div>
                  <p className={categoryClass(group.severity)}>
                    {severityLabel(group.severity)} • {group.items.length} match{group.items.length === 1 ? "" : "es"}
                  </p>
                  <ul className="match-list">
                    {group.items.slice(0, 4).map((item) => (
                      <li key={item.id}>
                        <code>{item.match}</code>
                        <span>{item.placeholder}</span>
                      </li>
                    ))}
                  </ul>
                </article>
              ))}
            </div>
          )}
        </section>

        <section className="panel output-panel">
          <div className="panel-title-row">
            <h2>3. Export safe text</h2>
            <div className="panel-actions">
              <button
                type="button"
                disabled={!hasInput}
                onClick={() => {
                  void navigator.clipboard.writeText(sourceText);
                  setCopied("raw");
                }}
              >
                {copied === "raw" ? "Copied raw" : "Copy original"}
              </button>
              <button
                type="button"
                disabled={!hasInput}
                onClick={() => {
                  void navigator.clipboard.writeText(sanitizedText);
                  setCopied("clean");
                }}
              >
                {copied === "clean" ? "Copied safe" : "Copy sanitized"}
              </button>
              <button
                type="button"
                disabled={!hasInput}
                onClick={() => downloadText("airlock-safe-output.txt", sanitizedText)}
              >
                Download sanitized
              </button>
            </div>
          </div>
          <div className="diff-grid">
            <div className="diff-pane">
              <p className="pane-label">Before</p>
              <pre>{sourceText || "Original text appears here."}</pre>
            </div>
            <div className="diff-pane sanitized">
              <p className="pane-label">After redaction</p>
              <pre>{sanitizedText || "Sanitized output appears here."}</pre>
            </div>
          </div>
        </section>
      </main>
    </div>
  );
}

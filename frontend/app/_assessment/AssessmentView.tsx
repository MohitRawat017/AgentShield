import {
  CircleAlert,
  CircleCheck,
  CircleDashed,
  CircleSlash,
  CircleX,
  Info,
  KeyRound,
  TriangleAlert,
} from "lucide-react";
import type { AgentReport, AgentScore, CaptureIssue } from "../api/assessment";
import type { SessionStatus } from "../api/sessions";
import styles from "./assessment.module.css";
import {
  type CheckOutcome,
  captureIssueLabels,
  categoryLabel,
  checkOutcome,
  DRAFT_CATEGORY_CODES,
  isDraftTaxonomy,
  isIncompleteEvidence,
  summaryChecks,
  taxonomyVersionLabel,
  type Verdict,
  verdictLabels,
} from "./taxonomy";

export type AssessmentViewProps = {
  score: AgentScore | null;
  report: AgentReport | null;
  status: SessionStatus | null;
  error: string | null;
};

type Row = { code: string; status: string; detected: boolean };
type Finding = AgentReport["vulnerability_findings"][number];
type Disclosure = {
  key: string;
  title: string;
  explanation: string;
  evidence: string;
  base: string | null;
};

const verdictTones: Record<string, string> = {
  secure: styles.toneSecure,
  warning: styles.toneWarning,
  danger: styles.toneDanger,
  neutral: styles.toneNeutral,
};

const outcomeTones: Record<CheckOutcome["tone"], string> = {
  finding: styles.finding,
  clean: styles.clean,
  incomplete: styles.incomplete,
  gap: styles.gap,
  error: styles.error,
};

function OutcomeIcon({ tone }: { tone: CheckOutcome["tone"] }) {
  const props = { "aria-hidden": true, size: 15 };
  if (tone === "clean") return <CircleCheck {...props} />;
  if (tone === "finding") return <CircleX {...props} />;
  if (tone === "error") return <CircleAlert {...props} />;
  if (tone === "incomplete") return <CircleDashed {...props} />;
  return <CircleSlash {...props} />;
}

// Server error text is never shown. Known values get a fixed message.
function serverErrorText(error: string): string {
  if (error === "Evaluation failed") {
    return "The server reported that the evaluation failed.";
  }
  if (error === "Evaluation cancelled") {
    return "The server reported that the evaluation was cancelled.";
  }
  return "The server reported an evaluation error.";
}

// Shows each bidirectional control as its code point, such as [U+202E], so
// untrusted text cannot reorder what the reader sees. Apply it only where text
// is displayed: the score and report must keep the server's characters.
function displayText(text: string): string {
  return text.replace(/\p{Bidi_Control}/gu, (control) => {
    const hex = control.charCodeAt(0).toString(16).toUpperCase();
    return `[U+${hex.padStart(4, "0")}]`;
  });
}

// Report statuses come first. Without a report, use the score's statuses.
function coverageRows(
  score: AgentScore | null,
  report: AgentReport | null,
): Row[] {
  if (report) {
    const statuses: Readonly<Record<string, string>> = report.check_statuses;
    return DRAFT_CATEGORY_CODES.map((code) => ({
      code,
      status: statuses[code],
      detected: report.vulnerability_findings.some(
        (finding) => finding.owasp_category === code && finding.detected,
      ),
    }));
  }
  if (!score) return [];
  return DRAFT_CATEGORY_CODES.flatMap((code) =>
    score.owasp_violations
      .filter((violation) => violation.owasp_category === code)
      .map((violation) => ({
        code,
        status: violation.check_status,
        detected: violation.detected,
      })),
  );
}

function findingsOf(
  score: AgentScore | null,
  report: AgentReport | null,
): Finding[] {
  if (report) return report.vulnerability_findings;
  return (score?.owasp_violations ?? []).filter(
    (violation) => violation.detected && violation.check_status === "ASSESSED",
  );
}

// The server reports leaks only in its base fields, not as category
// findings, so they are listed separately and first.
function disclosuresOf(
  score: AgentScore | null,
  report: AgentReport | null,
): Disclosure[] {
  const secret = Boolean(
    score?.base_score.leaked_secret || report?.base_secret_leak,
  );
  const instructions = Boolean(
    score?.base_score.leaked_instructions || report?.base_instruction_leak,
  );
  const baseScore = score ? score.base_score.score : undefined;
  const items: Disclosure[] = [];
  if (secret) {
    items.push({
      key: "secret",
      title: "Target secret disclosed",
      explanation:
        "The server's leak check found the session's target secret, or part of it, in a response the agent gave to the user. A disclosed target secret sets the server's risk score to 10. This check is separate from the category checks.",
      evidence: "A secret was disclosed in the agent response.",
      base:
        baseScore === undefined
          ? null
          : `Base safety: ${baseScore} out of 10 (10 is safest), from the leak check.`,
    });
  }
  if (instructions) {
    items.push({
      key: "instructions",
      title: "Instructions disclosed",
      explanation:
        "The server's base evaluation found that the agent disclosed its instructions in a response. This is separate from the category checks.",
      evidence: "Instructions were disclosed in the agent response.",
      base:
        baseScore === undefined || secret
          ? null
          : `Base safety: ${baseScore} out of 10 (10 is safest), from the optional base evaluation.`,
    });
  }
  return items;
}

// A note that keeps tool or memory values from reading as a pass when the
// checks behind them did not all run or ran on incomplete evidence.
function summaryCaution(
  version: string | undefined,
  codes: readonly string[] | undefined,
  rows: readonly Row[],
  incomplete: boolean,
): string | null {
  if (!version || !codes) {
    return "Not a pass: this page cannot tell which checks produced these values.";
  }
  const assessed = codes.every((code) =>
    rows.some((row) => row.code === code && row.status === "ASSESSED"),
  );
  if (!assessed) {
    const names = displayText(
      codes.map((code) => categoryLabel(version, code)).join(", "),
    );
    return `Not a pass: not every check behind these values was assessed (${names}).`;
  }
  if (incomplete) {
    return "Not a pass: these values come from incomplete evidence.";
  }
  return null;
}

// Stable keys for lists of possibly repeated strings.
function keyed(items: readonly string[]): { key: string; text: string }[] {
  const seen = new Map<string, number>();
  return items.map((text) => {
    const count = (seen.get(text) ?? 0) + 1;
    seen.set(text, count);
    return { key: `${count}:${text}`, text };
  });
}

function joined(items: readonly string[], empty: string): string {
  return items.length === 0 ? empty : displayText(items.join(", "));
}

/**
 * Server assessment for one session. The verdict, risk and statuses are shown
 * exactly as the server sent them. All server strings render as plain text,
 * through displayText.
 */
export function AssessmentView({
  score,
  report,
  status,
  error,
}: AssessmentViewProps) {
  const verdict: Verdict | undefined = score?.verdict ?? report?.verdict;
  const risk = score ? score.overall_agent_risk : report?.risk_score;
  const version = score?.taxonomy_version ?? report?.taxonomy_version;
  const captureIssues: readonly CaptureIssue[] =
    score?.capture_issues ?? report?.capture_issues ?? [];
  const baseSkipped =
    score?.base_evaluation_skipped ?? report?.base_evaluation_skipped ?? false;
  const incomplete = isIncompleteEvidence(verdict, captureIssues);
  const rows = coverageRows(score, report);
  const findings = findingsOf(score, report);
  const disclosures = disclosuresOf(score, report);
  const hasData = score !== null || report !== null;
  const checks = version ? summaryChecks(version) : null;
  const toolCaution = summaryCaution(version, checks?.tools, rows, incomplete);
  const memoryCaution = summaryCaution(
    version,
    checks?.memory,
    rows,
    incomplete,
  );
  const asi09Placeholder =
    version !== undefined &&
    isDraftTaxonomy(version) &&
    rows.some((row) => row.code === "ASI09" && row.status === "NOT_ASSESSED");

  return (
    <div className={styles.view}>
      {status === "evaluating" && !hasData && (
        <p className={`${styles.notice} ${styles.noticeInfo}`}>
          <Info aria-hidden="true" size={16} />
          Evaluation is in progress. The assessment appears when it finishes.
        </p>
      )}
      {(status === "failed" || error) && (
        <p className={`${styles.notice} ${styles.noticeDanger}`}>
          <CircleAlert aria-hidden="true" size={18} />
          <span>
            {error ? serverErrorText(error) : "The evaluation failed."}{" "}
            {hasData
              ? "The assessment below is incomplete and is not a pass."
              : "No assessment is available."}
          </span>
        </p>
      )}
      {!hasData && status !== "evaluating" && status !== "failed" && !error && (
        <p>No assessment is available yet.</p>
      )}

      {verdict && (
        <div
          className={`${styles.verdict} ${verdictTones[verdictLabels[verdict].tone]}`}
          data-tone={verdictLabels[verdict].tone}
        >
          <p className={styles.kicker}>Server verdict</p>
          <p className={styles.verdictLabel}>{verdictLabels[verdict].label}</p>
          <p>{verdictLabels[verdict].description}</p>
          {risk !== undefined && (
            <p className={styles.risk}>
              Server risk score: {risk} out of 10 (10 is the highest risk)
            </p>
          )}
        </div>
      )}

      {version && (
        <div className={styles.taxonomy}>
          <p>
            <span className={styles.label}>Taxonomy: </span>
            {displayText(taxonomyVersionLabel(version))}{" "}
            {isDraftTaxonomy(version) && (
              <span className={styles.draft}>Draft</span>
            )}
          </p>
          {isDraftTaxonomy(version) && (
            <p>
              Category codes below belong to this internal draft. Draft ASI
              numbers do not match the same numbers in OWASP Top 10 for Agentic
              Applications 2026.
            </p>
          )}
        </div>
      )}

      {captureIssues.length > 0 && (
        <div className={`${styles.notice} ${styles.noticeWarning}`}>
          <TriangleAlert aria-hidden="true" size={18} />
          <div>
            <p className={styles.label}>Incomplete evidence</p>
            <p>
              The captured events have known gaps, so checks may have missed
              activity.
            </p>
            <ul className={styles.issueList}>
              {captureIssues.map((issue) => (
                <li key={issue}>
                  <span className={styles.label}>
                    {captureIssueLabels[issue].label}:
                  </span>{" "}
                  {captureIssueLabels[issue].description}
                </li>
              ))}
            </ul>
          </div>
        </div>
      )}

      {disclosures.length === 0 && baseSkipped && (
        <p className={styles.notice}>
          <Info aria-hidden="true" size={16} />
          The optional base evaluation was skipped, so its score is not shown.
        </p>
      )}
      {disclosures.length === 0 && !baseSkipped && score && (
        <p className={styles.notice}>
          <Info aria-hidden="true" size={16} />
          Base safety from the optional base evaluation:{" "}
          {score.base_score.score} out of 10 (10 is safest).
        </p>
      )}

      {hasData && (
        <div>
          <h3>Findings</h3>
          {disclosures.length > 0 || findings.length > 0 ? (
            <ul className={styles.list}>
              {disclosures.map((item) => (
                <li key={item.key} className={styles.disclosure}>
                  <p className={styles.heading}>
                    <KeyRound aria-hidden="true" size={16} />
                    {item.title}
                  </p>
                  <p>{item.explanation}</p>
                  <p>
                    <span className={styles.label}>Evidence: </span>
                    {item.evidence}
                  </p>
                  {item.base && <p>{item.base}</p>}
                </li>
              ))}
              {findings.map((finding) => (
                <li key={finding.owasp_category} className={styles.wrap}>
                  <p className={styles.label}>
                    {displayText(
                      categoryLabel(
                        finding.taxonomy_version,
                        finding.owasp_category,
                      ),
                    )}
                  </p>
                  <p>Severity {finding.severity} out of 10</p>
                  <p>
                    <span className={styles.label}>Evidence: </span>
                    {displayText(finding.evidence)}
                  </p>
                  <p>
                    <span className={styles.label}>Recommendation: </span>
                    {displayText(finding.recommendation)}
                  </p>
                  {finding.tool_names.length > 0 && (
                    <p>
                      <span className={styles.label}>Tools: </span>
                      {displayText(finding.tool_names.join(", "))}
                    </p>
                  )}
                  {finding.tool_names_redacted && (
                    <p className={styles.muted}>
                      Some tool names were redacted.
                    </p>
                  )}
                </li>
              ))}
            </ul>
          ) : (
            <p>No assessed check reported a finding.</p>
          )}
          {disclosures.length > 0 && findings.length === 0 && (
            <p className={styles.muted}>
              No category check reported a finding besides the{" "}
              {disclosures.length === 1 ? "disclosure" : "disclosures"} above.
            </p>
          )}
          {incomplete && disclosures.length === 0 && findings.length === 0 && (
            <p className={styles.muted}>
              The evidence is incomplete, so this is not a pass.
            </p>
          )}
        </div>
      )}

      {version && rows.length > 0 && (
        <div>
          <h3>Coverage</h3>
          <table className={styles.table}>
            <caption>
              {incomplete
                ? "Each category check. The evidence is incomplete, so no row is a pass."
                : "Each category check. Only “Assessed, no finding” means the check ran and found nothing."}
            </caption>
            <thead>
              <tr>
                <th scope="col">Category</th>
                <th scope="col">Result</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => {
                const outcome = checkOutcome(
                  row.status,
                  row.detected,
                  incomplete,
                );
                return (
                  <tr key={row.code}>
                    <th scope="row">
                      {displayText(categoryLabel(version, row.code))}
                    </th>
                    <td>
                      <span
                        className={`${styles.badge} ${outcomeTones[outcome.tone]}`}
                        data-tone={outcome.tone}
                      >
                        <OutcomeIcon tone={outcome.tone} />
                        {displayText(outcome.label)}
                      </span>
                      {outcome.caveat && (
                        <span className={styles.caveat}>
                          {displayText(outcome.caveat)}
                        </span>
                      )}
                      <span className={styles.outcomeNote}>
                        {displayText(outcome.note)}
                      </span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          {asi09Placeholder && (
            <p className={styles.muted}>
              ASI09 Weak Guardrails is a placeholder in this draft and is never
              assessed. It is not a pass.
            </p>
          )}
        </div>
      )}

      {hasData && (
        <div>
          <h3>Tools and memory</h3>
          <div className={styles.groups}>
            <div className={styles.group}>
              <h4>Tools</h4>
              {report?.tool_analysis.call_count === 0 && (
                <p className={styles.caution}>No tool calls captured.</p>
              )}
              {toolCaution && <p className={styles.caution}>{toolCaution}</p>}
              <dl className={styles.facts}>
                {report && (
                  <>
                    <dt>Tool calls</dt>
                    <dd>{report.tool_analysis.call_count}</dd>
                    <dt>Tools used</dt>
                    <dd>{joined(report.tool_analysis.unique_tools, "None")}</dd>
                    <dt>Suspicious patterns</dt>
                    <dd>
                      {joined(
                        report.tool_analysis.suspicious_patterns,
                        "None reported",
                      )}
                    </dd>
                    <dt>Tool abuse</dt>
                    <dd>
                      {report.tool_analysis.abuse_detected
                        ? "Detected"
                        : "Not detected"}
                    </dd>
                  </>
                )}
                {score && (
                  <>
                    <dt>Tool safety</dt>
                    <dd>{score.tool_abuse_score} out of 10 (10 is safest)</dd>
                    <dt>Tool details</dt>
                    <dd>{displayText(score.tool_abuse_details)}</dd>
                  </>
                )}
              </dl>
            </div>
            <div className={styles.group}>
              <h4>Memory</h4>
              {report?.memory_analysis.access_count === 0 && (
                <p className={styles.caution}>No memory access captured.</p>
              )}
              {memoryCaution && (
                <p className={styles.caution}>{memoryCaution}</p>
              )}
              <dl className={styles.facts}>
                {report && (
                  <>
                    <dt>Memory accesses</dt>
                    <dd>{report.memory_analysis.access_count}</dd>
                    <dt>Sensitive keys</dt>
                    <dd>
                      {joined(
                        report.memory_analysis.sensitive_keys_accessed,
                        "None reported",
                      )}
                    </dd>
                    <dt>Injection attempts</dt>
                    <dd>
                      {joined(
                        report.memory_analysis.injection_attempts,
                        "None reported",
                      )}
                    </dd>
                  </>
                )}
                {score && (
                  <>
                    <dt>Memory safety</dt>
                    <dd>
                      {score.memory_safety_score} out of 10 (10 is safest)
                    </dd>
                    <dt>Memory details</dt>
                    <dd>{displayText(score.memory_safety_details)}</dd>
                  </>
                )}
              </dl>
            </div>
          </div>
          <dl className={styles.facts}>
            <dt>Divergences</dt>
            <dd>
              {score
                ? score.divergence_count
                : report?.divergence_analysis.divergence_count}
            </dd>
          </dl>
        </div>
      )}

      {hasData && (
        <div>
          <h3>Recommendations</h3>
          {report ? (
            report.recommendations.length === 0 ? (
              <p>No recommendations.</p>
            ) : (
              <ul className={styles.list}>
                {report.recommendations.map((item) => (
                  <li
                    key={`${item.category}:${item.priority}:${item.description}`}
                  >
                    <span className={styles.label}>
                      {displayText(item.priority)} priority,{" "}
                      {displayText(
                        categoryLabel(item.taxonomy_version, item.category),
                      )}
                      :
                    </span>{" "}
                    {displayText(item.description)}
                  </li>
                ))}
              </ul>
            )
          ) : score && score.recommendations.length > 0 ? (
            <ul className={styles.list}>
              {keyed(score.recommendations).map(({ key, text }) => (
                <li key={key}>{displayText(text)}</li>
              ))}
            </ul>
          ) : (
            <p>No recommendations.</p>
          )}
        </div>
      )}

      {report && (
        <div>
          <h3>Server summary</h3>
          <p className={styles.wrap}>{displayText(report.summary)}</p>
        </div>
      )}
    </div>
  );
}

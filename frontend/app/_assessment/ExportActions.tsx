"use client";

import { FileBraces, FileText } from "lucide-react";
import { useId, useState } from "react";
import type { AgentReport, AgentScore } from "../api/assessment";
import styles from "./assessment.module.css";
import {
  downloadText,
  type ExportKind,
  type ExportSource,
  prepareExport,
} from "./export";

export type ExportActionsProps = {
  score: AgentScore | null;
  report: AgentReport | null;
  source: ExportSource;
};

/**
 * JSON and Markdown downloads of the assessment shown above. Both are built
 * from the validated score and report only. Neither has an event list, but
 * findings, evidence and divergence examples can quote short excerpts of
 * events.
 */
export function ExportActions({ score, report, source }: ExportActionsProps) {
  const id = useId();
  const [saved, setSaved] = useState("");
  const [failed, setFailed] = useState(false);
  const unavailable = report === null;

  function save(kind: ExportKind) {
    if (!report) return;
    try {
      const file = prepareExport(kind, { score, report, source });
      downloadText(file.filename, file.mime, file.text);
      setFailed(false);
      setSaved(file.filename);
    } catch {
      setSaved("");
      setFailed(true);
    }
  }

  return (
    <section className={styles.exports} aria-labelledby={`${id}-title`}>
      <h3 id={`${id}-title`}>Export</h3>
      <p className={styles.muted}>
        {source === "recorded-sample"
          ? "Download this recorded sample as JSON or Markdown. Both files say it is a recorded sample."
          : "Download this assessment as JSON or Markdown."}{" "}
        Exports hold only the score and report, exactly as the server returned
        them. They never include the API token, target secret, session id or
        context. No event list is included, but findings, evidence and
        divergence examples can quote short excerpts of events, such as tool
        names and memory keys.
      </p>
      <div className={styles.exportButtons}>
        <button
          type="button"
          className={styles.exportButton}
          onClick={() => save("json")}
          disabled={unavailable}
          aria-describedby={unavailable ? `${id}-unavailable` : undefined}
        >
          <FileBraces aria-hidden="true" size={16} /> Download JSON
        </button>
        <button
          type="button"
          className={styles.exportButton}
          onClick={() => save("markdown")}
          disabled={unavailable}
          aria-describedby={unavailable ? `${id}-unavailable` : undefined}
        >
          <FileText aria-hidden="true" size={16} /> Download Markdown
        </button>
      </div>
      {unavailable && (
        <p id={`${id}-unavailable`} className={styles.muted}>
          Nothing to export: the server returned no report for this assessment.
        </p>
      )}
      {failed && (
        <p role="alert" className={styles.exportError}>
          This assessment did not pass validation, so nothing was downloaded.
        </p>
      )}
      <output className={styles.exportStatus}>
        {saved ? `Started the download of ${saved}.` : ""}
      </output>
    </section>
  );
}

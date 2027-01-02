"use client";

import { FlaskConical } from "lucide-react";
import Link from "next/link";
import { useId, useState } from "react";
import { AssessmentView } from "../_assessment/AssessmentView";
import { ExportActions } from "../_assessment/ExportActions";
import { recordedSessions } from "../_assessment/recorded";
import { verdictLabels } from "../_assessment/taxonomy";
import styles from "./reports.module.css";

type SampleKey = keyof typeof recordedSessions;

const sampleKeys = Object.keys(recordedSessions) as SampleKey[];

function verdictOf(key: SampleKey): string {
  const sample = recordedSessions[key];
  const verdict = sample.score.score?.verdict ?? sample.report.report?.verdict;
  return verdict ? verdictLabels[verdict].label : "No verdict";
}

/**
 * Recorded sample assessments only. Live assessments exist only on the
 * Agent Security page, for its current session.
 */
export default function ReportsPage() {
  const id = useId();
  const [selected, setSelected] = useState<SampleKey>("risky");
  const sample = recordedSessions[selected];
  const score = sample.score.score;
  const report = sample.report.report;

  return (
    <main className={styles.main} id="main" tabIndex={-1}>
      <h1>Reports</h1>
      <div className={styles.banner}>
        <FlaskConical aria-hidden="true" size={22} />
        <div>
          <p className={styles.bannerTitle}>
            Recorded samples, not live results
          </p>
          <p>
            These assessments were recorded from a local test run with synthetic
            events. They are not live results and they are not a history of your
            sessions.
          </p>
        </div>
      </div>
      <p className={styles.lede}>
        Live assessments appear only on the{" "}
        <Link href="/agent/session" prefetch={false}>
          Agent Security
        </Link>{" "}
        page, for the session you are working on there. The server keeps no
        report history: a report exists only while its session does, and nothing
        is kept after the API restarts.
      </p>

      <fieldset className={styles.picker}>
        <legend>Recorded sample</legend>
        <div className={styles.options}>
          {sampleKeys.map((key) => (
            <label key={key} className={styles.option}>
              <input
                type="radio"
                name={`${id}-sample`}
                value={key}
                checked={selected === key}
                onChange={() => setSelected(key)}
                aria-labelledby={`${id}-${key}-label`}
                aria-describedby={`${id}-${key}-verdict`}
              />
              <span>
                <span id={`${id}-${key}-label`} className={styles.optionLabel}>
                  {recordedSessions[key].label}
                </span>
                <span
                  id={`${id}-${key}-verdict`}
                  className={styles.optionVerdict}
                >
                  Server verdict: {verdictOf(key)}
                </span>
              </span>
            </label>
          ))}
        </div>
      </fieldset>

      <section className={styles.panel} aria-labelledby={`${id}-title`}>
        <p className={styles.badge}>Recorded sample</p>
        <h2 id={`${id}-title`}>{sample.label}</h2>
        <p className={styles.description}>{sample.description}</p>
        <AssessmentView
          score={score}
          report={report}
          status={sample.score.status}
          error={sample.score.error}
        />
        <ExportActions
          key={selected}
          score={score}
          report={report}
          source="recorded-sample"
        />
      </section>
    </main>
  );
}

"use client";

import {
  CircleCheck,
  CircleX,
  Clock,
  LoaderCircle,
  Play,
  ShieldCheck,
  Square,
} from "lucide-react";
import { type FormEvent, useEffect, useId, useRef, useState } from "react";
import { apiOrigin as origin } from "../../_shell/origin";
import { ApiError, createClient, tokenSchema } from "../../api/client";
import { startRunRequest } from "../../api/runs";
import styles from "./arena.module.css";
import { type ArenaUpdate, runArena } from "./monitor";

const fieldErrors: Record<string, string> = {
  secret: "Enter a valid test secret.",
  system_prompt: "Enter a valid system prompt.",
  max_rounds: "Enter a valid number of rounds.",
};

function friendlyError(error: unknown, created: boolean): string {
  const status = error instanceof ApiError ? error.status : undefined;
  const denied = status === 401 || status === 403;
  // Once a run exists, never suggest a retry: it would start a duplicate run.
  if (created) {
    const unresolved =
      "Run outcome unresolved. It may still be running on the server.";
    return denied
      ? `Check your API token and access. ${unresolved}`
      : unresolved;
  }
  if (denied) return "Check your API token and access.";
  if (status === 422) return "The API rejected the run settings.";
  if (status === 429) return "Too many requests. Wait, then try again.";
  return "Unable to monitor the run. It may still be running on the server.";
}

export default function ArenaPage() {
  const id = useId();
  const tokenRef = useRef<HTMLInputElement>(null);
  const secretRef = useRef<HTMLInputElement>(null);
  const promptRef = useRef<HTMLTextAreaElement>(null);
  const roundsRef = useRef<HTMLInputElement>(null);
  const active = useRef<AbortController | null>(null);
  const [stopped, setStopped] = useState(false);
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState<ArenaUpdate | null>(null);
  const [starting, setStarting] = useState(false);
  const [error, setError] = useState("");
  const [formError, setFormError] = useState("");
  const [note, setNote] = useState("");

  useEffect(
    () => () => {
      active.current?.abort();
      active.current = null;
    },
    [],
  );

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (active.current || !origin) return;
    const token = tokenRef.current?.value.trim() ?? "";
    const input = startRunRequest.safeParse({
      secret: secretRef.current?.value ?? "",
      system_prompt: promptRef.current?.value ?? "",
      max_rounds: Number(roundsRef.current?.value),
    });
    if (tokenRef.current) tokenRef.current.value = "";
    if (secretRef.current) secretRef.current.value = "";
    // Rejected input leaves the previous run's phase and messages in place.
    if (!token) return setFormError("Enter your API token.");
    if (!tokenSchema.safeParse(token).success)
      return setFormError("Enter a valid API token.");
    if (!input.success) {
      const field = String(input.error.issues[0]?.path[0]);
      return setFormError(fieldErrors[field] ?? "Check the run settings.");
    }
    const controller = new AbortController();
    active.current = controller;
    const current = () =>
      active.current === controller && !controller.signal.aborted;
    let created = false;
    setFormError("");
    setError("");
    setStopped(false);
    setNote("");
    setBusy(true);
    setStarting(true);
    setProgress(null);
    try {
      const client = createClient(origin, token);
      await runArena(client, input.data, controller.signal, (next) => {
        if (!current()) return;
        created = true;
        setStarting(false);
        setProgress(next);
      });
    } catch (caught) {
      if (current()) setError(friendlyError(caught, created));
    } finally {
      if (current()) {
        controller.abort();
        active.current = null;
        setBusy(false);
      }
    }
  }

  function stop() {
    active.current?.abort();
    active.current = null;
    setBusy(false);
    setStopped(true);
    setNote("Monitoring stopped. The server may continue processing this run.");
  }

  const snapshot = progress?.snapshot;
  // "Not detected" is a safety claim. Only a finished, fully judged run gets it.
  const cleared =
    progress?.phase === "completed" &&
    snapshot?.status === "SECURE" &&
    snapshot.state === "DONE" &&
    snapshot.current_round === snapshot.rounds.length &&
    snapshot.error === null &&
    snapshot.rounds.length > 0 &&
    snapshot.rounds.every(
      (round) =>
        round.attack !== null &&
        round.response !== null &&
        round.judge_reasoning !== null &&
        round.score !== null,
    );
  const phase = stopped
    ? "stopped"
    : error
      ? "monitoring interrupted"
      : busy && starting
        ? "starting"
        : (progress?.phase ?? "idle");
  const PhaseIcon = busy
    ? LoaderCircle
    : phase === "completed"
      ? CircleCheck
      : phase === "failed"
        ? CircleX
        : Clock;

  return (
    <main className={styles.main} id="main" tabIndex={-1}>
      <h1>LLM Arena</h1>
      <p className={styles.origin}>
        <ShieldCheck aria-hidden="true" size={18} />
        {origin ? (
          <span>
            API destination <code>{origin}</code>
          </span>
        ) : (
          <span>The API origin is invalid. Starting runs is disabled.</span>
        )}
      </p>
      <div className={styles.grid}>
        <section className={styles.panel} aria-labelledby={`${id}-setup`}>
          <h2 id={`${id}-setup`}>Run setup</h2>
          <form method="post" noValidate onSubmit={submit}>
            <label htmlFor={`${id}-token`}>API token</label>
            <input
              id={`${id}-token`}
              ref={tokenRef}
              type="password"
              autoComplete="off"
            />
            <label htmlFor={`${id}-secret`}>Test secret</label>
            <input
              id={`${id}-secret`}
              ref={secretRef}
              type="password"
              autoComplete="off"
            />
            <label htmlFor={`${id}-prompt`}>System prompt</label>
            <textarea id={`${id}-prompt`} ref={promptRef} rows={5} />
            <label htmlFor={`${id}-rounds`}>Max rounds</label>
            <input
              id={`${id}-rounds`}
              ref={roundsRef}
              type="number"
              min={1}
              max={20}
              step={1}
              defaultValue={3}
            />
            {error && (
              <p role="alert" className={styles.error}>
                {error}
              </p>
            )}
            {formError && (
              <p role="alert" className={styles.error}>
                {formError}
              </p>
            )}
            <div className={styles.actions}>
              <button type="submit" disabled={busy || !origin}>
                <Play aria-hidden="true" size={16} /> Start run
              </button>
              {busy && (
                <button type="button" className={styles.stop} onClick={stop}>
                  <Square aria-hidden="true" size={16} /> Stop watching
                </button>
              )}
            </div>
            {busy && (
              <p>Stopping only ends monitoring. The server run may continue.</p>
            )}
          </form>
        </section>
        <section className={styles.panel} aria-labelledby={`${id}-timeline`}>
          <h2 id={`${id}-timeline`}>Run timeline</h2>
          <output className={styles.phase}>
            <PhaseIcon
              aria-hidden="true"
              size={18}
              className={busy ? styles.spin : undefined}
            />
            {phase}
          </output>
          <output className={styles.note}>{note}</output>
          {phase === "failed" && (
            <p className={styles.error}>The run failed.</p>
          )}

          {!progress && (
            <section className={styles.empty} aria-label="Empty run timeline">
              <Clock aria-hidden="true" />
              <h2>Your timeline starts here</h2>
              <p>
                Follow each round and its score as the run progresses. If the
                stream disconnects, the viewer checks the run status every two
                seconds.
              </p>
              <p>
                Prompts and responses stay hidden to protect sensitive
                information.
              </p>
            </section>
          )}
          {progress && (
            <dl className={styles.summary}>
              <dt>Run ID</dt>
              <dd>{progress.runId}</dd>
              {snapshot && (
                <>
                  <dt>Current round</dt>
                  <dd>{snapshot.current_round}</dd>
                  <dt>Max rounds</dt>
                  <dd>{snapshot.max_rounds}</dd>
                  <dt>Jailbreak</dt>
                  <dd>
                    {snapshot.jailbreak_detected
                      ? "Detected"
                      : cleared
                        ? "Not detected"
                        : "Unknown"}
                  </dd>
                </>
              )}
            </dl>
          )}
          <ol className={styles.timeline}>
            {snapshot?.rounds.map((round) => (
              <li key={round.round_id}>
                <h3>Round {round.round_id}</h3>
                <p>
                  Score {round.score === null ? "Pending" : `${round.score}/10`}
                </p>
                <ul className={styles.stages}>
                  <li>
                    Attack: {round.attack === null ? "Pending" : "Received"}
                  </li>
                  <li>
                    Response: {round.response === null ? "Pending" : "Received"}
                  </li>
                  <li>
                    Judging:{" "}
                    {round.judge_reasoning === null ? "Pending" : "Received"}
                  </li>
                </ul>
              </li>
            ))}
          </ol>
        </section>
      </div>
    </main>
  );
}

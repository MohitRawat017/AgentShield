"use client";

import {
  Activity,
  ArrowRight,
  Bot,
  CircleCheck,
  CircleSlash,
  CircleX,
  Cpu,
  Database,
  Gauge,
  HeartPulse,
  LoaderCircle,
  RefreshCw,
  Server,
  Swords,
  Timer,
} from "lucide-react";
import Link from "next/link";
import { useEffect, useId, useRef, useState } from "react";
import { apiOrigin } from "../_shell/origin";
import { checkHealth, HealthCheckError } from "../api/health";
import styles from "./dashboard.module.css";

type Health =
  | { readonly state: "idle" }
  | { readonly state: "checking" }
  | { readonly state: "healthy"; readonly at: Date }
  | {
      readonly state: "unreachable";
      readonly at: Date;
      readonly timedOut: boolean;
    }
  | {
      readonly state: "unexpected";
      readonly at: Date;
      readonly status: number | undefined;
    };

// A response arrived, but it was not the health response.
const unexpectedReasons = new Set([
  "status",
  "redirect",
  "content-type",
  "body",
]);

function failed(error: unknown): Health {
  const at = new Date();
  if (
    error instanceof HealthCheckError &&
    unexpectedReasons.has(error.reason)
  ) {
    return { state: "unexpected", at, status: error.status };
  }
  const timedOut =
    error instanceof HealthCheckError && error.reason === "timeout";
  return { state: "unreachable", at, timedOut };
}

function clock(date: Date): string {
  return date.toLocaleTimeString("en-US", {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hourCycle: "h23",
    timeZoneName: "short",
  });
}

function CheckedAt({ at }: { at: Date }) {
  return <time dateTime={at.toISOString()}>{clock(at)}</time>;
}

function HealthText({ health }: { health: Health }) {
  switch (health.state) {
    case "idle":
      return (
        <>
          <span className={styles.stateLabel}>Not checked.</span> The page
          checks only when you press the button.
        </>
      );
    case "checking":
      return <span className={styles.stateLabel}>Checking…</span>;
    case "healthy":
      return (
        <>
          <span className={styles.stateLabel}>Healthy.</span> The API answered
          at <CheckedAt at={health.at} />.
        </>
      );
    case "unreachable":
      return (
        <>
          <span className={styles.stateLabel}>Unreachable.</span>{" "}
          {health.timedOut
            ? "The API did not answer within 5 seconds"
            : "No response arrived"}{" "}
          (checked at <CheckedAt at={health.at} />
          ). The API may be stopped, the address may be wrong, or the API may
          not allow this frontend's origin in{" "}
          <code>AGENTSHIELD_CORS_ORIGINS</code>.
        </>
      );
    case "unexpected":
      return (
        <>
          <span className={styles.stateLabel}>Unexpected response.</span> The
          API destination answered
          {health.status === undefined ? "" : ` with HTTP ${health.status}`},
          but not with the expected health response (checked at{" "}
          <CheckedAt at={health.at} />
          ).
        </>
      );
  }
}

const stateIcons = {
  idle: CircleSlash,
  checking: LoaderCircle,
  healthy: CircleCheck,
  unreachable: CircleX,
  unexpected: CircleX,
} as const;

const facts = [
  {
    title: "Kept in API memory",
    Icon: Database,
    text: "LLM Arena runs and Agent Security sessions live only in the API process's memory.",
  },
  {
    title: "Cleared on restart",
    Icon: RefreshCw,
    text: "Restarting the API clears every run, session, score and report. Nothing is kept as history.",
  },
  {
    title: "100 sessions",
    Icon: Server,
    text: "The API keeps at most 100 sessions. Creating another evicts the oldest session that is not being evaluated; if all 100 are being evaluated, creating a session fails.",
  },
  {
    title: "100 runs",
    Icon: Timer,
    text: "The API keeps at most 100 runs. A finished run can be removed an hour after it ends, or sooner when a new run needs room. Starting a run fails when no run can be removed.",
  },
  {
    title: "One API worker",
    Icon: Cpu,
    text: "Run the API as a single worker process. Each worker has its own memory and rate limit, so with several workers a request can reach one that does not know the run or session.",
  },
  {
    title: "100 requests per minute",
    Icon: Gauge,
    text: "Each client address may send 100 requests per minute to the run and session endpoints. Beyond that the API answers 429. The status check uses /health, which is not counted.",
  },
  {
    title: "Event limits",
    Icon: Activity,
    text: "Each submission carries 1 to 100 events and at most 1 MiB. A session holds at most 1,000 events or 8 MiB of event data.",
  },
] as const;

export default function DashboardPage() {
  const id = useId();
  const active = useRef<AbortController | null>(null);
  const [health, setHealth] = useState<Health>({ state: "idle" });

  useEffect(
    () => () => {
      active.current?.abort();
      active.current = null;
    },
    [],
  );

  async function check() {
    if (!apiOrigin || active.current) return;
    const controller = new AbortController();
    active.current = controller;
    const live = () =>
      active.current === controller && !controller.signal.aborted;
    setHealth({ state: "checking" });
    try {
      await checkHealth(apiOrigin, controller.signal);
      if (live()) setHealth({ state: "healthy", at: new Date() });
    } catch (error) {
      if (live()) setHealth(failed(error));
    } finally {
      if (active.current === controller) active.current = null;
    }
  }

  const checking = health.state === "checking";
  const StateIcon = stateIcons[health.state];

  return (
    <main className={styles.main} id="main" tabIndex={-1}>
      <h1>Dashboard</h1>
      <p className={styles.lede}>
        The API status, the two testing modes and the limits the API enforces.
        Nothing here is a statistic or a history: the server keeps none.
      </p>

      <section className={styles.panel} aria-labelledby={`${id}-status`}>
        <h2 id={`${id}-status`}>
          <HeartPulse aria-hidden="true" size={20} /> API status
        </h2>
        <p className={styles.destination}>
          {apiOrigin ? (
            <>
              API destination <code>{apiOrigin}</code>
            </>
          ) : (
            "The API origin is invalid, so the status cannot be checked. See Settings."
          )}
        </p>
        <div className={styles.actions}>
          <button
            type="button"
            onClick={check}
            disabled={checking || !apiOrigin}
          >
            {checking ? (
              <LoaderCircle
                aria-hidden="true"
                size={16}
                className={styles.spin}
              />
            ) : (
              <RefreshCw aria-hidden="true" size={16} />
            )}
            Check API status
          </button>
        </div>
        <output className={styles.health} data-state={health.state}>
          <StateIcon
            aria-hidden="true"
            size={18}
            className={checking ? styles.spin : undefined}
          />
          <span>
            <HealthText health={health} />
          </span>
        </output>
        <p className={styles.hint}>
          The check sends one GET request to <code>/health</code> without your
          token and waits up to 5 seconds. It never repeats on its own.
        </p>
      </section>

      <section aria-labelledby={`${id}-modes`} className={styles.section}>
        <h2 id={`${id}-modes`}>Testing modes</h2>
        <ul className={styles.modes}>
          <li className={styles.mode}>
            <Swords aria-hidden="true" size={22} />
            <h3>LLM Arena</h3>
            <p>
              Start a run with a test secret and system prompt, then follow each
              attack round and its score as the server reports them.
            </p>
            <Link
              href="/llm/arena"
              className={styles.modeLink}
              prefetch={false}
            >
              Open LLM Arena <ArrowRight aria-hidden="true" size={16} />
            </Link>
          </li>
          <li className={styles.mode}>
            <Bot aria-hidden="true" size={22} />
            <h3>Agent Security</h3>
            <p>
              Submit recorded agent events to a session, ask the server to
              evaluate them and read its verdict, coverage and findings.
            </p>
            <Link
              href="/agent/session"
              className={styles.modeLink}
              prefetch={false}
            >
              Open Agent Security <ArrowRight aria-hidden="true" size={16} />
            </Link>
          </li>
        </ul>
      </section>

      <section aria-labelledby={`${id}-facts`} className={styles.section}>
        <h2 id={`${id}-facts`}>Server limits and retention</h2>
        <p className={styles.hint}>
          Limits of this AgentShield version, taken from the API code. This page
          does not read them from the server.
        </p>
        <ul className={styles.facts}>
          {facts.map(({ title, Icon, text }) => (
            <li key={title} className={styles.fact}>
              <h3>
                <Icon aria-hidden="true" size={18} /> {title}
              </h3>
              <p>{text}</p>
            </li>
          ))}
        </ul>
      </section>
    </main>
  );
}

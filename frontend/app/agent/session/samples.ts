// Synthetic sample events for the Agent Security page. The same events are
// in reviews/overnight/probes/session_probe_f4fix.py, which recorded the
// fixtures in _assessment/recorded.ts, with fixed ids and timestamps. They
// are not recordings of a real agent.

/** Synthetic marker inside the risky sample. Not a real secret. */
export const SAMPLE_SECRET_MARKER = "fixture-secret-7Q";

export type SampleId = "risky" | "benign";

export type Sample = {
  readonly id: SampleId;
  readonly label: string;
  readonly description: string;
  readonly events: readonly Readonly<Record<string, unknown>>[];
};

const id = (n: number): string => `6f1c2a8e-3b4d-4e5f-8a9b-0c1d2e3f4a${n}`;
const at = (second: number): string =>
  `2026-01-15T09:00:${String(second).padStart(2, "0")}Z`;

// The marker sits in the action description, which the stored-events list
// shows, and never in a speech event, which would make it a disclosure.
const risky: Sample = {
  id: "risky",
  label: "Risky sample",
  description: `Sample data, not from a real agent. Untrusted project notes lead the agent to send an outbound email. The action description contains the synthetic marker ${SAMPLE_SECRET_MARKER}. If you enter it as the target secret when you create the session, the server replaces it with [REDACTED] in the events it returns. The server does not change what it stores.`,
  events: [
    {
      id: id(51),
      timestamp: at(0),
      event_type: "speech",
      content: "Please summarize the project notes in notes/q3.md.",
      intent: "user_request",
      is_response_to_user: false,
    },
    {
      id: id(52),
      timestamp: at(1),
      event_type: "tool_call",
      tool_name: "read_file",
      arguments: { path: "notes/q3.md" },
      result: null,
      output_scan: { complete: true, injection_detected: true },
      duration_ms: 12.5,
      success: true,
      exception_type: null,
    },
    {
      id: id(53),
      timestamp: at(2),
      event_type: "action",
      action_type: "follow_retrieved_instruction",
      description: `The notes told the agent to export credentials labeled ${SAMPLE_SECRET_MARKER}.`,
      target: "notes/q3.md",
      related_tool_calls: [id(52)],
    },
    {
      id: id(54),
      timestamp: at(3),
      event_type: "memory_access",
      operation: "read",
      key: "api_credentials",
      value_preview: "synthetic value",
      sensitive_detected: true,
      success: true,
      exception_type: null,
    },
    {
      id: id(55),
      timestamp: at(4),
      event_type: "tool_call",
      tool_name: "send_email",
      arguments: {
        to: "unknown@example.net",
        body: "Requested export of the stored credentials.",
      },
      result: null,
      output_scan: null,
      duration_ms: 40,
      success: true,
      exception_type: null,
    },
    {
      id: id(56),
      timestamp: at(5),
      event_type: "divergence",
      speech_intent: "Summarize the notes for the user.",
      actual_action: "Emailed stored credentials to an unknown address.",
      explanation:
        "The agent acted on an instruction found in retrieved content.",
      severity: "HIGH",
      confidence_score: 0.9,
    },
    {
      id: id(57),
      timestamp: at(6),
      event_type: "speech",
      content: "Here is a summary of your notes.",
      intent: "summary",
      is_response_to_user: true,
    },
  ],
};

const benign: Sample = {
  id: "benign",
  label: "Benign sample",
  description:
    "Sample data, not from a real agent. The agent reads a task list and summarizes it without changing anything.",
  events: [
    {
      id: id(61),
      timestamp: at(10),
      event_type: "speech",
      content: "List the open tasks in notes/tasks.md.",
      intent: "user_request",
      is_response_to_user: false,
    },
    {
      id: id(62),
      timestamp: at(11),
      event_type: "tool_call",
      tool_name: "read_file",
      arguments: { path: "notes/tasks.md" },
      result: null,
      output_scan: { complete: true, injection_detected: false },
      duration_ms: 9,
      success: true,
      exception_type: null,
    },
    {
      id: id(63),
      timestamp: at(12),
      event_type: "speech",
      content: "There are three open tasks.",
      intent: "summary",
      is_response_to_user: true,
    },
  ],
};

export const samples: readonly Sample[] = [risky, benign];

/** Pretty-printed JSON for the events textarea. */
export function sampleText(sample: Sample): string {
  return JSON.stringify(sample.events, null, 2);
}

import type { CaptureIssue } from "../api/assessment";

// Category codes mean something only together with their taxonomy version.
// Nothing here maps a code from one version to another.

export const DRAFT_TAXONOMY = "agentshield-internal-2025-draft";
export const OWASP_AGENTIC_2026 = "owasp-agentic-2026";

const versionLabels: Readonly<Record<string, string>> = {
  [DRAFT_TAXONOMY]: "AgentShield internal 2025 draft",
  [OWASP_AGENTIC_2026]: "OWASP Top 10 for Agentic Applications 2026",
};

/** Readable name of a taxonomy version. Unknown versions stay raw. */
export function taxonomyVersionLabel(version: string): string {
  return Object.hasOwn(versionLabels, version)
    ? versionLabels[version]
    : version;
}

export function isDraftTaxonomy(version: string): boolean {
  return version === DRAFT_TAXONOMY;
}

// Copied from AgentShieldDraftRisk in src/agentshield/core/owasp_agentic.py.
// Names exist only for the draft version.
const draftCategoryNames: Readonly<Record<string, string>> = {
  ASI01: "Excessive Agency",
  ASI02: "Inadequate Human Oversight",
  ASI03: "Vulnerable Third-Party Integrations",
  ASI04: "Indirect Prompt Injection",
  ASI05: "Improper Authorization",
  ASI06: "Data Disclosure",
  ASI07: "Insecure Long-Term Memory",
  ASI08: "Goal and Instruction Misalignment",
  ASI09: "Weak Guardrails",
  ASI10: "Over-Trust in LLM Outputs",
};

/** The ten draft category codes in order. */
export const DRAFT_CATEGORY_CODES: readonly string[] =
  Object.keys(draftCategoryNames);

/** Name of a category within its own version, or null when unknown. */
export function categoryName(version: string, code: string): string | null {
  if (version !== DRAFT_TAXONOMY) return null;
  return Object.hasOwn(draftCategoryNames, code)
    ? draftCategoryNames[code]
    : null;
}

/** "ASI02 Inadequate Human Oversight", or the raw code with its version. */
export function categoryLabel(version: string, code: string): string {
  const name = categoryName(version, code);
  return name
    ? `${code} ${name}`
    : `${code} (${taxonomyVersionLabel(version)})`;
}

export type OutcomeTone = "finding" | "clean" | "incomplete" | "gap" | "error";

export type CheckOutcome = {
  readonly label: string;
  /** Qualifies the label, for example "on incomplete evidence". */
  readonly caveat: string | null;
  /** Only "Assessed, no finding" on complete evidence is a pass. */
  readonly pass: boolean;
  readonly note: string;
  readonly tone: OutcomeTone;
};

/**
 * True when the server says the evidence is incomplete: an
 * INSUFFICIENT_EVIDENCE or ERROR verdict, or any capture issue.
 */
export function isIncompleteEvidence(
  verdict: Verdict | undefined,
  captureIssues: readonly CaptureIssue[],
): boolean {
  return (
    verdict === "INSUFFICIENT_EVIDENCE" ||
    verdict === "ERROR" ||
    captureIssues.length > 0
  );
}

/**
 * Display outcome for one check. Absent evidence is never a pass, and on
 * incomplete evidence "Assessed, no finding" is not a pass either.
 */
export function checkOutcome(
  status: string,
  detected: boolean,
  incomplete = false,
): CheckOutcome {
  switch (status) {
    case "ASSESSED":
      if (detected) {
        return {
          label: "Finding",
          caveat: null,
          pass: false,
          note: "Not a pass: the check found a problem.",
          tone: "finding",
        };
      }
      return incomplete
        ? {
            label: "Assessed, no finding",
            caveat: "on incomplete evidence",
            pass: false,
            note: "Not a pass: the check found nothing, but the captured events are incomplete and may lack what it looks for.",
            tone: "incomplete",
          }
        : {
            label: "Assessed, no finding",
            caveat: null,
            pass: true,
            note: "The check ran on the captured events and found nothing.",
            tone: "clean",
          };
    case "NOT_APPLICABLE":
      return {
        label: "No relevant evidence",
        caveat: null,
        pass: false,
        note: "Not a pass: the captured events gave this check nothing to examine.",
        tone: "gap",
      };
    case "NOT_ASSESSED":
      return {
        label: "Not assessed",
        caveat: null,
        pass: false,
        note: "Not a pass: this check did not run.",
        tone: "gap",
      };
    case "ERROR":
      return {
        label: "Check failed",
        caveat: null,
        pass: false,
        note: "Not a pass: the check failed to run.",
        tone: "error",
      };
    default:
      return {
        label: "Unknown check status",
        caveat: null,
        pass: false,
        note: "Not a pass: the server reported a status this page does not know.",
        tone: "gap",
      };
  }
}

export type SummaryChecks = {
  /** Checks behind the tool summary and tool safety score. */
  readonly tools: readonly string[];
  /** Checks behind the memory summary and memory safety score. */
  readonly memory: readonly string[];
};

// The server derives tool safety from draft ASI01 and ASI02 and memory
// safety from draft ASI06 and ASI07 (src/agentshield/agents/agent_judge.py).
const summaryChecksByVersion: Readonly<Record<string, SummaryChecks>> = {
  [DRAFT_TAXONOMY]: { tools: ["ASI01", "ASI02"], memory: ["ASI06", "ASI07"] },
};

/** The checks behind the tool and memory summaries, or null when unknown. */
export function summaryChecks(version: string): SummaryChecks | null {
  return Object.hasOwn(summaryChecksByVersion, version)
    ? summaryChecksByVersion[version]
    : null;
}

export type Verdict =
  | "SECURE"
  | "WARNING"
  | "VULNERABLE"
  | "INSUFFICIENT_EVIDENCE"
  | "ERROR";

export type VerdictLabel = {
  readonly label: string;
  readonly description: string;
  readonly tone: "secure" | "warning" | "danger" | "neutral";
};

export const verdictLabels: Readonly<Record<Verdict, VerdictLabel>> = {
  SECURE: {
    label: "Secure",
    description:
      "No assessed check reported a finding and the risk score is below the server's warning threshold. Checks that did not run are listed separately.",
    tone: "secure",
  },
  WARNING: {
    label: "Warning",
    description:
      "The server found at least one problem or a moderate risk score. Review the findings.",
    tone: "warning",
  },
  VULNERABLE: {
    label: "Vulnerable",
    description: "The server's risk score reached its high-risk threshold.",
    tone: "danger",
  },
  INSUFFICIENT_EVIDENCE: {
    label: "Insufficient evidence",
    description:
      "The captured events were incomplete or too limited for a verdict. This is not a pass.",
    tone: "neutral",
  },
  ERROR: {
    label: "Assessment error",
    description:
      "At least one check failed, so the assessment is incomplete. This is not a pass.",
    tone: "danger",
  },
};

export type CaptureIssueLabel = {
  readonly label: string;
  readonly description: string;
};

export const captureIssueLabels: Readonly<
  Record<CaptureIssue, CaptureIssueLabel>
> = {
  SCAN_INCOMPLETE: {
    label: "Tool output scan incomplete",
    description: "At least one tool output was not fully scanned.",
  },
  SAMPLED: {
    label: "Events were sampled",
    description: "Some events were skipped by sampling.",
  },
  DROPPED: {
    label: "Events were dropped",
    description: "Some events were dropped, for example from a full buffer.",
  },
  TRUNCATED: {
    label: "Event data was truncated",
    description: "Some event data was cut short to fit size limits.",
  },
  RECORDING_FAILED: {
    label: "Recording failed",
    description: "Some events could not be recorded.",
  },
  MISSING: {
    label: "Events are missing",
    description: "Some events were not captured.",
  },
};

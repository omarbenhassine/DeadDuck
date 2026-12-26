// What the server sends. Texts in it come from samples: show them only through `printable`.

export type Severity = "high" | "medium" | "low" | "info";
export type Result = "malicious" | "suspicious" | "no-threat-found" | "unknown";

export interface Progress {
  work: {
    phase: "idle" | "waiting" | "quick" | "slow";
    done: number;
    left: number;
    plugin: string;
    error: string;
  };
  unfinished: boolean;
}

export interface CaseRow extends Progress {
  id: number;
  title: string;
  created: string;
  verdict: Result | null;
  confidence: string | null;
  not_checked: number;
  files: number;
}

export interface Place {
  name: string;
  parent: string | null;
  how: string | null;
}

export interface SampleFile {
  sha256: string;
  size: number;
  type: string | null;
  found: Place[];
}

export interface Evidence {
  kind: string;
  start: number;
  length?: number;
}

export interface Finding {
  id: number;
  file: string;
  plugin: string;
  claim: string;
  severity: Severity;
  confidence: string;
  origin: string;
  attack: string[];
  reassuring: boolean;
  evidence: Evidence[];
}

export interface Indicator {
  kind: string;
  value: string;
  seen: { file: string; context: string }[];
}

export interface Run {
  file: string;
  plugin: string;
  version: string;
  outcome: string;
  message: string;
  seconds: number;
}

export interface CaseView extends Progress {
  deadduck: string;
  case: { id: number; title: string; created: string };
  verdict: {
    result: Result;
    confidence: string;
    reasons_for: number[];
    reasons_against: number[];
    not_checked: string[];
    next: string;
  };
  files: SampleFile[];
  findings: Finding[];
  indicators: Indicator[];
  runs: Run[];
}

export interface Relation {
  case: number;
  title: string;
  created: string;
  verdict: Result | null;
  strength: "strong" | "moderate" | "weak";
  links: { kind: string; value: string; strength: string; file: string; other_file: string }[];
}

export interface Notes {
  text: string;
  left_out: number[];
}

export interface Found {
  found: { kind: string; value: string; file: string; case: number }[];
  more: boolean;
}

export interface Status {
  deadduck: string;
  problem: string;
  max_mb: number;
  max_files: number;
}

export interface Check {
  name: string;
  ok: boolean;
  detail: string;
  fix: string;
  required: boolean;
}

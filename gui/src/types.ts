// What the server sends. Texts in it come from samples: show them only through `printable`.

export type Severity = "high" | "medium" | "low" | "info";

/** Who is signed in. There is no name if this DeadDuck has only one analyst. */
export interface Me {
  name: string;
  role: "analyst" | "reader";
}

/** What somebody may do with a case. Each may do what those before it may. */
export type Access = "reader" | "editor" | "owner";

export interface Member {
  name: string;
  active: boolean;
  access: Access;
}

export interface Person {
  name: string;
  role: Me["role"];
}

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
  to_check: number | null; // nothing yet if its checks have not ended once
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
  code?: { file: string; start: number; length: number } | null; // if the program was taken apart
}

/** A function, or a class of an Android app. Then `address` is its number and `size` its lines. */
export interface CodeFunction {
  address: number;
  size: number;
  start: number;
  length: number;
  name: string;
  findings: number[];
}

/** Without `functions`, nobody has asked for the code yet. */
export interface CodeView {
  possible: boolean;
  tool?: string;
  part?: "function" | "class";
  file?: string | null;
  message?: string;
  found?: number;
  functions?: CodeFunction[];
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

/** A check that has not ended yet. */
export interface ToDo {
  file: string;
  plugin: string;
  running: boolean;
  slow: boolean;
}

export interface CaseView extends Progress {
  deadduck: string;
  case: { id: number; title: string; created: string };
  summary: {
    to_check: number[];
    reassuring: number[];
    not_checked: string[];
    next: string;
  };
  no_verdict: string;
  practice: string; // what to say if this is the practice case
  experimental: string[];
  files: SampleFile[];
  findings: Finding[];
  indicators: Indicator[];
  runs: Run[];
  to_do: ToDo[];
  detonations: Detonation[];
  events: number;
  suggestions: Suggestion[];
  access: Access;
}

/** What an AI claims. It is no finding. */
export interface Suggestion {
  id: number;
  claim: string;
  cites: string[];
  source: string;
  state: "waiting" | "accepted" | "dismissed";
}

/** A file that was sent to a sandbox. */
export interface Detonation {
  request: number;
  file: string;
  plan: { network: string; seconds: string };
  state: "running" | "finished" | "failed";
  message: string;
  other_networks: string[];
}

/** One thing a sample did. Processes are numbered within one report. */
export interface SampleEvent {
  number: number;
  time: number | null; // milliseconds
  kind: "process" | "file" | "registry" | "network" | "system";
  action: string;
  target: string;
  process: number | null;
  parent: number | null;
  detail: Record<string, string>;
}

export interface Recorded {
  file: string;
  plugin: string;
  events: SampleEvent[];
}

export interface Relation {
  case: number;
  title: string;
  created: string;
  to_check: number | null;
  strength: "strong" | "moderate" | "weak";
  links: { kind: string; value: string; strength: string; file: string; other_file: string }[];
}

export interface Notes {
  text: string;
  left_out: number[];
}

export interface Found {
  found: { kind: string; value: string; file: string; case: number }[];
  cases: { id: number; title: string; to_check: number | null }[];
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

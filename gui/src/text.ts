// Makes text that came from a sample safe and clear to show. React keeps it from becoming HTML.
// These do the same as `deadduck.core.text`.

const ODD = /[\p{C}\p{Z}]/u;

/** One line, with anything invisible or able to reorder text spelled out. */
export function printable(text: string, longest = 200): string {
  const letters = Array.from(text.slice(0, longest * 2 + 2)).slice(0, longest + 1);
  const shown = letters
    .map((letter) =>
      letter === " " || !ODD.test(letter) ? letter : `\\u{${letter.codePointAt(0)?.toString(16)}}`,
    )
    .join("");
  return shown.length <= longest ? shown : `${shown.slice(0, longest - 1)}…`;
}

/** An address that cannot be opened by accident after it is copied. */
export function defanged(kind: string, value: string): string {
  if (kind === "url") {
    const [, scheme = "", host = "", path = ""] = /^([^:]*):\/\/([^/]*)(.*)$/s.exec(value) ?? [];
    return scheme
      ? `${scheme.toLowerCase().replace("http", "hxxp")}://${host.replaceAll(".", "[.]")}${path}`
      : value;
  }
  if (kind === "domain" || kind === "ip" || kind === "email") {
    return value.replaceAll(".", "[.]").replaceAll("@", "[@]");
  }
  return value;
}

const URLS = /(?<![a-z0-9+.-])[a-z][a-z0-9+.-]{0,30}:\/\/[^/\s"']*/gi;

/** What an event was about. Addresses in it, or in a command, cannot be opened by accident. */
export function targetOf(event: { kind: string; target: string }): string {
  const safe = event.target.replace(URLS, (found) => defanged("url", found));
  return event.kind === "network" && safe === event.target ? defanged("domain", safe) : safe;
}

export function size(count: number): string {
  let amount = count;
  for (const unit of ["bytes", "KB", "MB"]) {
    if (amount < 1024) return unit === "bytes" ? `${amount} bytes` : `${amount.toFixed(1)} ${unit}`;
    amount /= 1024;
  }
  return `${amount.toFixed(1)} GB`;
}

export function many(count: number, one: string, more = `${one}s`): string {
  return `${count.toLocaleString("en")} ${count === 1 ? one : more}`;
}

export function moment(iso: string): string {
  return new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

export function caseName(id: number): string {
  return String(id).padStart(4, "0");
}

/** What a finding says, without the name of the rule. */
export function claim(finding: { claim: string; origin: string }): string {
  const end = finding.claim.lastIndexOf(" [");
  const short =
    finding.origin === "rule" && finding.claim.endsWith("]") && end > 0
      ? finding.claim.slice(0, end)
      : finding.claim;
  return printable(short, 500);
}

const KINDS: Record<string, string> = {
  url: "URL",
  domain: "Domain",
  ip: "IP address",
  email: "Email address",
  registry: "Registry key",
  path: "Path",
  "network-path": "Network path",
};

export function kindName(kind: string): string {
  return KINDS[kind] ?? printable(kind, 40);
}

export const RESULTS = {
  malicious: ["Malicious", "Strong evidence that this is malware."],
  suspicious: ["Suspicious", "Signs of malware, but no proof."],
  "no-threat-found": [
    "No threat found",
    "Every check that applies ran and found nothing notable. This is not a guarantee.",
  ],
  unknown: ["Unknown", "Too much could not be checked to say more."],
} as const;

export const SEVERITIES = ["high", "medium", "low", "info"] as const;

// Talks to the server. The token comes in the part of the address after "#", which a browser never
// sends anywhere, or from signing in. It is kept only as long as this tab is open.

const KEY = "deadduck-token";

export class Refused extends Error {
  readonly status: number;
  readonly team: boolean; // whether one can sign in with a name

  constructor(status: number, message: string, team = false) {
    super(message);
    this.status = status;
    this.team = team;
  }
}

/** Takes the token out of the address, so that it does not stay in the history. */
export async function signIn(): Promise<void> {
  const found = /^#(token|code)=([\w-]+)$/.exec(location.hash);
  if (!found) return;
  history.replaceState(null, "", `${location.pathname}#/`);
  let token = found[2] ?? "";
  if (found[1] === "code") {
    const body = JSON.stringify({ code: token });
    const answer = await fetch("/api/session", { method: "POST", body });
    if (!answer.ok) return; // Whoever has a token already carries on with that.
    token = (await answer.json()).token;
  }
  sessionStorage.setItem(KEY, token);
}

/** Signs in, or changes a password, which ends the old session too. Returns the name. */
export async function signInAs(method: string, path: string, asked: object): Promise<string> {
  sessionStorage.setItem(KEY, (await ask<{ token: string }>(method, path, asked)).token);
  return (await ask<{ name: string }>("GET", "/me")).name;
}

export async function signOut(): Promise<void> {
  const token = sessionStorage.getItem(KEY);
  sessionStorage.removeItem(KEY);
  // Whatever is on the screen goes too. If the server does not answer, the session ends by itself.
  await ask("DELETE", "/session", { token }).catch(() => undefined);
  location.assign("/");
}

export const SIGNED_OUT = "deadduck-signed-out";

async function send(method: string, path: string, body?: BodyInit): Promise<Response> {
  const token = sessionStorage.getItem(KEY) ?? "";
  let answer: Response;
  try {
    answer = await fetch(`/api${path}`, {
      method,
      headers: { Authorization: `Bearer ${token}` },
      ...(body === undefined ? {} : { body }),
    });
  } catch {
    throw new Refused(0, "DeadDuck does not answer. Is it still running?");
  }
  if (!answer.ok) {
    const told = await answer.json().catch(() => ({}));
    // Not if somebody signed in while this was on its way.
    if (answer.status === 401 && token === (sessionStorage.getItem(KEY) ?? "")) {
      window.dispatchEvent(new Event(SIGNED_OUT));
    }
    const message = told.error ?? `DeadDuck answered with ${answer.status}`;
    throw new Refused(answer.status, message, told.team === true);
  }
  return answer;
}

export async function ask<T>(method: string, path: string, data?: unknown): Promise<T> {
  const body = data === undefined ? undefined : JSON.stringify(data);
  return (await send(method, path, body)).json();
}

export async function bytes(path: string, method = "GET"): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(await (await send(method, path)).arrayBuffer());
}

export interface UploadOptions {
  title?: string;
  passwords?: string[];
  quick?: boolean;
}

/** One line that lists the files, followed by their contents. */
export function packed(files: File[], options: UploadOptions): Blob {
  const listed = files.map((file) => ({ name: file.name, size: file.size }));
  return new Blob([`${JSON.stringify({ files: listed, ...options })}\n`, ...files]);
}

export async function upload<T>(files: File[], options: UploadOptions): Promise<T> {
  return (await send("POST", "/cases", packed(files, options))).json();
}

/** Lets the browser save bytes as a file. */
export function save(name: string, content: Uint8Array<ArrayBuffer>): void {
  const address = URL.createObjectURL(new Blob([content], { type: "application/octet-stream" }));
  const link = document.createElement("a");
  link.href = address;
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(address), 60_000);
}

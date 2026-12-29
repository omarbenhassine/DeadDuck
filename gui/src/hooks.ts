import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useRef,
  useState,
  useSyncExternalStore,
} from "react";
import { ask, Refused, SIGNED_OUT } from "./api.ts";
import type { Me } from "./types.ts";

export function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export interface Asked<T> {
  data: T | undefined;
  error: string;
  refused: Refused | undefined;
  again: () => void;
}

/**
 * Asks the server, and again every `every` milliseconds if that is not 0. It also asks again when
 * `since` changes, for an answer that depends on something else on the page.
 */
export function useAsk<T>(path: string, every = 0, since?: unknown): Asked<T> {
  const [answer, setAnswer] = useState<{ path: string; data?: T; error?: unknown }>({ path });
  const [turn, setTurn] = useState(0);
  const again = useCallback(() => setTurn((count) => count + 1), []);

  // biome-ignore lint/correctness/useExhaustiveDependencies: `turn` and `since` ask once more.
  useEffect(() => {
    let current = true;
    let timer = 0;
    const load = async () => {
      try {
        const data = await ask<T>("GET", path);
        if (current) setAnswer({ path, data });
      } catch (error) {
        // What was known stays on the screen, with the error above it.
        if (current) setAnswer((old) => (old.path === path ? { ...old, error } : { path, error }));
      }
      if (current && every) timer = window.setTimeout(load, every);
    };
    load();
    return () => {
      current = false;
      window.clearTimeout(timer);
    };
  }, [path, every, turn, since]);

  const fresh = answer.path === path ? answer : { path };
  const error = "error" in fresh ? fresh.error : undefined;
  return {
    data: "data" in fresh ? fresh.data : undefined,
    error: error === undefined ? "" : messageOf(error),
    refused: error instanceof Refused ? error : undefined,
    again,
  };
}

/** Runs one thing at a time, and remembers why the last one failed. */
export function useAction(): [
  (work: () => Promise<unknown>) => Promise<void>,
  { busy: boolean; error: string },
] {
  const [state, setState] = useState({ busy: false, error: "" });
  const running = useRef(false);
  const run = useCallback(async (work: () => Promise<unknown>) => {
    if (running.current) return;
    running.current = true;
    setState({ busy: true, error: "" });
    let error = "";
    try {
      await work();
    } catch (problem) {
      error = messageOf(problem);
    }
    running.current = false;
    setState({ busy: false, error });
  }, []);
  return [run, state];
}

function onHash(call: () => void): () => void {
  window.addEventListener("hashchange", call);
  return () => window.removeEventListener("hashchange", call);
}

/** The parts of the address after "#/". */
export function useRoute(): string[] {
  const hash = useSyncExternalStore(onHash, () => location.hash);
  return hash.replace(/^#\/?/, "").split("/").filter(Boolean).map(safeDecode);
}

const PATIENCE = 10_000; // milliseconds to wait for a title

/**
 * Moves the focus to the title of a page that opens, for people who use the keyboard or listen.
 * Within a case it moves only if what had the focus is gone, so that the tabs keep it.
 */
export function useFocusOnTitle(page: string, part: string): void {
  const last = useRef(page);
  const loaded = useRef(false);

  // biome-ignore lint/correctness/useExhaustiveDependencies: `part` looks again.
  useEffect(() => {
    const same = last.current === page;
    last.current = page;
    if (!loaded.current) {
      loaded.current = true;
      return; // the browser begins at the top by itself
    }
    const before = document.activeElement;
    if (same && before !== document.body && before !== null) return;
    const main = document.getElementById("main");
    const move = () => {
      const title = main?.querySelector<HTMLElement>(same ? ".pane h2" : "h1");
      if (!title) return false;
      title.tabIndex = -1;
      title.focus({ preventScroll: true });
      return true;
    };
    if (!main || move()) return;
    // The title comes with the answer of the server.
    const watcher = new MutationObserver(() => {
      if (document.activeElement !== before && document.activeElement !== document.body) stop();
      else if (move()) stop();
    });
    const timer = window.setTimeout(() => stop(), PATIENCE);
    const stop = () => {
      watcher.disconnect();
      window.clearTimeout(timer);
    };
    watcher.observe(main, { childList: true, subtree: true });
    return stop;
  }, [page, part]);
}

function safeDecode(part: string): string {
  try {
    return decodeURIComponent(part);
  } catch {
    return part;
  }
}

/** A choice that stays while the tab is open, so that going back to a page finds it as it was. */
export function useChoice<T extends string>(
  name: string,
  known: readonly T[],
  usual: T,
): [T, (choice: T) => void] {
  const [choice, setChoice] = useState<T>(() => {
    const kept = sessionStorage.getItem(name);
    return known.find((one) => one === kept) ?? usual;
  });
  const choose = (next: T) => {
    sessionStorage.setItem(name, next);
    setChoice(next);
  };
  return [choice, choose];
}

const WIDE = "(min-width: 68rem)"; // as in style.css

function onWidth(call: () => void): () => void {
  const wide = window.matchMedia(WIDE);
  wide.addEventListener("change", call);
  return () => wide.removeEventListener("change", call);
}

/** Whether there is room for two things next to each other. */
export function useWide(): boolean {
  return useSyncExternalStore(onWidth, () => window.matchMedia(WIDE).matches);
}

const MeContext = createContext<Me>({ name: "", role: "analyst" });
export const MeProvider = MeContext.Provider;
export const useMe = () => useContext(MeContext);

/** Counts how often the server said that nobody is signed in. */
export function useSignedOut(): number {
  const [times, setTimes] = useState(0);
  useEffect(() => {
    const count = () => setTimes((old) => old + 1);
    window.addEventListener(SIGNED_OUT, count);
    return () => window.removeEventListener(SIGNED_OUT, count);
  }, []);
  return times;
}

export function useTitle(title: string): void {
  useEffect(() => {
    document.title = title ? `${title} · DeadDuck` : "DeadDuck";
  }, [title]);
}

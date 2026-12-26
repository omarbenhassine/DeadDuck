import type { SampleEvent } from "./types.ts";

export interface Process {
  number: number;
  name: string;
  command: string;
  depth: number;
  count: number; // things that it did, its own start included
}

/** Every process under the one that started it. */
export function processes(events: SampleEvent[]): Process[] {
  const started = new Map<number, SampleEvent>();
  const counts = new Map<number, number>();
  for (const event of events) {
    if (event.process === null) continue;
    counts.set(event.process, (counts.get(event.process) ?? 0) + 1);
    if (event.kind === "process" && event.action === "start" && !started.has(event.process)) {
      started.set(event.process, event);
    }
  }
  const children = new Map<number | null, number[]>();
  for (const [number, { parent }] of started) {
    const place = parent !== null && started.has(parent) ? parent : null;
    children.set(place, [...(children.get(place) ?? []), number]);
  }
  const made: Process[] = [];
  const seen = new Set<number>();
  const show = (first: number) => {
    // A list of what is left instead of recursion, because a hostile report can be deep.
    const waiting = [{ number: first, depth: 0 }];
    for (let next = waiting.pop(); next; next = waiting.pop()) {
      const { number, depth } = next;
      const event = started.get(number);
      if (!event || seen.has(number)) continue;
      seen.add(number);
      const name = event.detail.name || event.target;
      made.push({ number, name, command: event.target, depth, count: counts.get(number) ?? 0 });
      for (const child of [...(children.get(number) ?? [])].reverse()) {
        waiting.push({ number: child, depth: depth + 1 });
      }
    }
  };
  for (const number of children.get(null) ?? []) show(number);
  for (const number of started.keys()) show(number); // what is left started each other in a circle
  return made;
}

/** In the order they happened. What has no time comes last. */
export function inOrder(events: SampleEvent[]): SampleEvent[] {
  const when = (event: SampleEvent) => event.time ?? Number.POSITIVE_INFINITY;
  return [...events].sort((a, b) =>
    when(a) === when(b) ? a.number - b.number : when(a) - when(b),
  );
}

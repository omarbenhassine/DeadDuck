import { expect, test } from "vitest";
import { inOrder, processes } from "../src/events.ts";
import { targetOf } from "../src/text.ts";
import type { SampleEvent } from "../src/types.ts";

function start(process: number, parent: number | null = null): SampleEvent {
  return {
    number: process,
    time: process,
    kind: "process",
    action: "start",
    target: `p${process}`,
    process,
    parent,
    detail: {},
  };
}

const depths = (events: SampleEvent[]) =>
  processes(events).map(({ number, depth }) => [number, depth]);

test("processes stand below the one that started them", () => {
  expect(depths([start(1), start(2, 1), start(3), start(4, 2), start(5, 1)])).toEqual([
    [1, 0],
    [2, 1],
    [4, 2],
    [5, 1],
    [3, 0],
  ]);
});

test("a missing parent and a circle hide nothing", () => {
  expect(depths([start(1, 9), start(2, 3), start(3, 2)])).toEqual([
    [1, 0],
    [2, 0],
    [3, 1],
  ]);
});

test("a very deep chain is no problem", () => {
  const chain = Array.from({ length: 9000 }, (_, at) => start(at + 1, at || null));
  expect(processes(chain).at(-1)?.depth).toBe(8999);
});

test("events without a time come last", () => {
  const events = [{ ...start(1), time: null }, start(3), { ...start(2), time: 3 }];
  expect(inOrder(events).map((event) => event.number)).toEqual([2, 3, 1]);
});

test("network targets cannot be opened by accident", () => {
  const network = (target: string) => targetOf({ kind: "network", target });
  expect(network("GET http://a.example/b.exe")).toBe("GET hxxp://a[.]example/b.exe");
  expect(network("a.example:443")).toBe("a[.]example:443");
  const command = "iwr 'https://a.example' http://b.example:80/x.y -o c.d";
  expect(targetOf({ kind: "process", target: command })).toBe(
    "iwr 'hxxps://a[.]example' hxxp://b[.]example:80/x.y -o c.d",
  );
  expect(targetOf({ kind: "file", target: "C:\\a.exe" })).toBe("C:\\a.exe");
});

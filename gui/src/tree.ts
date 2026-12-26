import type { Place, SampleFile } from "./types.ts";

export interface Row {
  key: string;
  file: SampleFile;
  place: Place;
  depth: number;
  again: boolean; // its contents are shown further up
}

/** Every file under the one it came from. A file that turns up again is not opened again. */
export function rows(files: SampleFile[]): Row[] {
  const children = new Map<string | null, [SampleFile, Place][]>();
  for (const file of files) {
    for (const place of file.found) {
      const siblings = children.get(place.parent) ?? [];
      siblings.push([file, place]);
      children.set(place.parent, siblings);
    }
  }
  const opened = new Set<string>();
  const made: Row[] = [];
  // A list of what is left instead of recursion, because a hostile case can be deep.
  const waiting = (children.get(null) ?? []).map(([file, place]) => ({ file, place, depth: 0 }));
  waiting.reverse();
  for (let next = waiting.pop(); next; next = waiting.pop()) {
    const { file, place, depth } = next;
    const below = children.get(file.sha256) ?? [];
    const again = opened.has(file.sha256);
    made.push({ key: String(made.length), file, place, depth, again: again && below.length > 0 });
    if (again) continue;
    opened.add(file.sha256);
    for (const [child, where] of [...below].reverse()) {
      waiting.push({ file: child, place: where, depth: depth + 1 });
    }
  }
  return made;
}

export function nameOf(files: SampleFile[], sha256: string): string {
  const file = files.find((item) => item.sha256 === sha256);
  return file?.found[0]?.name || sha256.slice(0, 12);
}

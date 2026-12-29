// Turns some bytes of a file into rows of hex or into text, with one part of them marked.

export const PAGE = 4096;
export const TEXT_PAGE = 32_768;

export interface Span {
  start: number;
  length: number;
}

export interface HexRow {
  offset: string;
  cells: { byte: string; letter: string; marked: boolean }[];
}

export function hexRows(data: Uint8Array, start: number, mark: Span): HexRow[] {
  const rows: HexRow[] = [];
  for (let at = 0; at < data.length; at += 16) {
    const cells = Array.from(data.subarray(at, at + 16), (value, index) => {
      const place = start + at + index;
      return {
        byte: value.toString(16).padStart(2, "0"),
        letter: value >= 32 && value < 127 ? String.fromCharCode(value) : ".",
        marked: place >= mark.start && place < mark.start + mark.length,
      };
    });
    rows.push({ offset: (start + at).toString(16).padStart(8, "0"), cells });
  }
  return rows;
}

export type Encoding = "utf-8" | "utf-16le" | "utf-16be" | "windows-1252";

/** Guesses from the first bytes of a file. */
export function encodingOf(head: Uint8Array): Encoding {
  if (head[0] === 0xff && head[1] === 0xfe) return "utf-16le";
  if (head[0] === 0xfe && head[1] === 0xff) return "utf-16be";
  const zeros = [0, 0];
  head.forEach((value, index) => {
    if (!value) zeros[index % 2] = (zeros[index % 2] ?? 0) + 1;
  });
  const [even = 0, odd = 0] = zeros;
  const half = head.length / 2;
  if (half > 1 && odd > half * 0.6 && even < half * 0.1) return "utf-16le";
  if (half > 1 && even > half * 0.6 && odd < half * 0.1) return "utf-16be";
  try {
    // A letter may be cut off at the end, which `stream` allows.
    new TextDecoder("utf-8", { fatal: true }).decode(head, { stream: true });
    return "utf-8";
  } catch {
    return "windows-1252";
  }
}

/** Whether most people would rather read this than look at its bytes. */
export function looksLikeText(head: Uint8Array): boolean {
  if (!head.length) return true;
  if (encodingOf(head).startsWith("utf-16")) return true;
  const odd = head.filter((value) => value < 9 || (value > 13 && value < 32)).length;
  return odd < head.length * 0.01;
}

const ODD = /[\p{C}\p{Z}]/u;

/** Text over several lines, with everything invisible except spaces spelled out. */
export function readable(text: string): string {
  return Array.from(text.replaceAll("\r\n", "\n"))
    .map((letter) =>
      letter === " " || letter === "\n" || letter === "\t" || !ODD.test(letter)
        ? letter
        : `\\u{${letter.codePointAt(0)?.toString(16)}}`,
    )
    .join("");
}

/** The text before the marked part, the marked part, and the text after it. */
export function textParts(
  data: Uint8Array,
  start: number,
  mark: Span,
  encoding: Encoding,
): [string, string, string] {
  const from = Math.min(Math.max(mark.start - start, 0), data.length);
  const to = Math.min(Math.max(mark.start + mark.length - start, from), data.length);
  const decode = (part: Uint8Array) => readable(new TextDecoder(encoding).decode(part));
  return [
    decode(data.subarray(0, from)),
    decode(data.subarray(from, to)),
    decode(data.subarray(to)),
  ];
}

/** Where to begin showing, so that the marked part has something before it. */
export function pageStart(mark: number, page: number, size: number): number {
  const start = Math.min(Math.max(mark - page / 8, 0), Math.max(size - 1, 0));
  return Math.floor(start / 16) * 16;
}

/** How many bytes are shown next to a reason. */
export const LOOK = 512;

export interface Excerpt {
  start: number;
  mark: Span;
  data: Uint8Array;
  encoding?: Encoding; // only if it reads as text
}

export function excerptStart(mark: number): number {
  return Math.floor(Math.max(mark - 48, 0) / 16) * 16;
}

/**
 * The text in letters of two bytes that the marked bytes belong to, without what surrounds it. In a
 * program or shortcut such letters can begin at any place, and the marked ones tell where. From one
 * byte too early, every letter would be another one.
 */
function wideRun(data: Uint8Array, from: number, length: number) {
  const marked = data.subarray(from, from + length);
  const encoding = encodingOf(marked);
  if (marked.length < 8 || !encoding.startsWith("utf-16")) return undefined;
  const second = encoding === "utf-16le" ? 1 : 0; // where the empty half of a letter is
  const isLetter = (at: number) => {
    const value = data[at + 1 - second] ?? 0;
    const shown = value > 31 ? value < 127 || value > 159 : value > 8 && value < 14;
    return data[at + second] === 0 && shown;
  };
  let start = from;
  while (start >= 2 && isLetter(start - 2)) start -= 2;
  let end = from + marked.length;
  while (end + 2 <= data.length && isLetter(end)) end += 2;
  return { start, data: data.subarray(start, end), encoding };
}

/** A few bytes from the middle of a file, as text if they look like it. */
export function excerpt(data: Uint8Array, start: number, mark: Span): Excerpt {
  const wide = wideRun(data, mark.start - start, mark.length);
  if (wide) return { ...wide, start: start + wide.start, mark };
  if (!looksLikeText(data)) return { start, mark, data };
  // The first bytes can be the rest of a letter that began earlier.
  let skip = 0;
  while (start && skip < 3 && ((data[skip] ?? 0) & 0xc0) === 0x80) skip += 1;
  const rest = data.subarray(skip);
  if (skip && encodingOf(rest) === "utf-8" && start + skip <= mark.start) {
    return { start: start + skip, mark, data: rest, encoding: "utf-8" };
  }
  return { start, mark, data, encoding: encodingOf(data) };
}

/** A place as somebody writes it: 1024 or 0x400. */
export function placeOf(text: string): number | undefined {
  const clean = text.trim();
  if (!/^(0x[0-9a-f]{1,12}|\d{1,15})$/i.test(clean)) return undefined;
  return Number(clean);
}

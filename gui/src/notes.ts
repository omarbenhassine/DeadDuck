// What was written for the reports and not saved yet. It is kept while this page is open, so that
// a look at the evidence in between loses nothing. Only the server keeps it for longer.

import { useSyncExternalStore } from "react";
import type { Notes } from "./types.ts";

export interface Draft extends Notes {
  was: Notes; // as it was when the server last said so
}

const drafts = new Map<number, Draft>();
const watching = new Set<() => void>();

const tell = () => {
  for (const call of watching) call();
};

export function isUnsaved({ text, left_out, was }: Draft): boolean {
  return text !== was.text || [...left_out].sort().join() !== [...was.left_out].sort().join();
}

export const draftOf = (id: number) => drafts.get(id);

export function keepDraft(id: number, draft: Draft): void {
  drafts.set(id, draft);
  tell();
}

/** The server has these notes now. What was written in the meantime stays unsaved. */
export function savedDraft(id: number, was: Notes): void {
  const draft = drafts.get(id);
  if (draft) keepDraft(id, { ...draft, was });
}

export function dropDraft(id: number): void {
  if (drafts.delete(id)) tell();
}

/** Forgets the notes of a case if they are saved, so that the next look asks the server. */
export function tidyDraft(id: number): void {
  const draft = drafts.get(id);
  if (draft && !isUnsaved(draft)) dropDraft(id);
}

export function dropDrafts(): void {
  drafts.clear();
  tell();
}

export const anyUnsaved = () => [...drafts.values()].some(isUnsaved);

function watch(call: () => void): () => void {
  watching.add(call);
  return () => watching.delete(call);
}

export function useDraft(id: number): Draft | undefined {
  return useSyncExternalStore(watch, () => drafts.get(id));
}

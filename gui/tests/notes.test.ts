import { afterEach, expect, test } from "vitest";
import {
  anyUnsaved,
  draftOf,
  dropDrafts,
  isUnsaved,
  keepDraft,
  savedDraft,
  tidyDraft,
} from "../src/notes.ts";

const was = { text: "", left_out: [2, 10] };

afterEach(dropDrafts);

test("notes are unsaved if their words or their findings differ", () => {
  expect(isUnsaved({ text: "", left_out: [10, 2], was })).toBe(false);
  expect(isUnsaved({ text: "a", left_out: [2, 10], was })).toBe(true);
  expect(isUnsaved({ text: "", left_out: [2], was })).toBe(true);
});

test("only saved notes are forgotten", () => {
  keepDraft(1, { text: "a", left_out: [], was });
  tidyDraft(1);
  expect(draftOf(1)?.text).toBe("a");
  savedDraft(1, { text: "a", left_out: [] });
  expect(anyUnsaved()).toBe(false);
  tidyDraft(1);
  expect(draftOf(1)).toBeUndefined();
});

test("what is written while the notes are being saved stays unsaved", () => {
  keepDraft(1, { text: "a, and more", left_out: [], was });
  savedDraft(1, { text: "a", left_out: [] });
  expect(anyUnsaved()).toBe(true);
  expect(draftOf(1)?.text).toBe("a, and more");
  savedDraft(2, was); // a case that was deleted in the meantime
  expect(draftOf(2)).toBeUndefined();
});

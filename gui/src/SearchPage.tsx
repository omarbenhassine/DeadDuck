import { useAsk, useTitle } from "./hooks.ts";
import { Trouble } from "./parts.tsx";
import { caseName, defanged, kindName, printable } from "./text.ts";
import type { Found } from "./types.ts";

export function SearchPage({ text }: { text: string }) {
  useTitle(`Search for ${printable(text, 40)}`);
  const { data, error } = useAsk<Found>(`/search?text=${encodeURIComponent(text)}`);
  const cases = new Map<number, Found["found"]>();
  for (const row of data?.found ?? []) cases.set(row.case, [...(cases.get(row.case) ?? []), row]);
  return (
    <>
      <h1>Search for “{printable(text, 80)}”</h1>
      <Trouble>{error}</Trouble>
      {data && !data.found.length ? (
        <p className="empty">No case has this. Try a shorter part of it.</p>
      ) : null}
      {[...cases].map(([id, rows]) => (
        <section key={id}>
          <h2>
            <a href={`#/case/${id}`}>Case {caseName(id)}</a>
          </h2>
          <div className="wide">
            <table>
              <tbody>
                {rows.map((row) => (
                  <tr key={`${row.kind} ${row.value} ${row.file}`}>
                    <td className="short soft">{kindName(row.kind)}</td>
                    <td>
                      {row.file ? (
                        <a href={`#/case/${id}/file/${row.file}`}>
                          {printable(defanged(row.kind, row.value), 300)}
                        </a>
                      ) : (
                        printable(row.value, 300)
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      ))}
      {data?.more ? <p>There is more. Search for a longer text to see fewer.</p> : null}
    </>
  );
}

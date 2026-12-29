import { useAsk, useTitle } from "./hooks.ts";
import { Loading, State, Trouble } from "./parts.tsx";
import { caseName, defanged, kindName, many, printable } from "./text.ts";
import type { Found } from "./types.ts";

export function SearchPage({ text }: { text: string }) {
  useTitle(`Search for ${printable(text, 40)}`);
  const { data, error } = useAsk<Found>(`/search?text=${encodeURIComponent(text)}`);
  return (
    <>
      <h1>Search for “{printable(text, 80)}”</h1>
      {data?.found.length ? (
        <p className="soft">
          {data.more ? "The first " : ""}
          {many(data.found.length, "match", "matches")} in {many(data.cases.length, "case")}.
          Addresses are written so that they cannot be opened by accident.
        </p>
      ) : null}
      {data ? <Trouble>{error}</Trouble> : <Loading error={error} />}
      {data && !data.found.length ? (
        <p className="empty">No case has this. Try a shorter part of it.</p>
      ) : null}
      {data?.cases.map(({ id, title, to_check }) => (
        <section key={id} className="card">
          <div className="controls">
            <h2>
              <a href={`#/case/${id}`}>
                Case {caseName(id)}, {printable(title, 80)}
              </a>
            </h2>
            <State toCheck={to_check} />
          </div>
          <div className="wide">
            <table>
              <tbody>
                {data.found
                  .filter((row) => row.case === id)
                  .map((row) => (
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

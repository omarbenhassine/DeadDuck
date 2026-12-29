import { useAsk } from "./hooks.ts";
import { Loading, Sign, Trouble } from "./parts.tsx";
import { defanged, many, printable } from "./text.ts";
import type { CaseView } from "./types.ts";

const MAX_LINKS = 8;
const MAX_PEOPLE = 5;

/** What the email plugin wrote down. Older versions of it knew nothing of checks and links. */
interface EmailFacts {
  from: { name: string; address: string };
  reply_to: string;
  to: string[];
  subject: string;
  date: string;
  sender_checks?: Record<string, string>;
  links?: { text: string; target: string; other: boolean }[];
  links_found?: number;
}

const isEmail = (type: string | null) => type?.startsWith("email/") ?? false;

/** The email that a case is about: the first one that was not found in another file. */
export function emailOf(view: CaseView): string | undefined {
  return view.files.find(
    (file) => isEmail(file.type) && file.found.some((place) => place.parent === null),
  )?.sha256;
}

/** Who sent an email, where answers go and where its links lead. */
export function Email({ view, sha256 }: { view: CaseView; sha256: string }) {
  const { data, error } = useAsk<{ plugin: string; facts: EmailFacts }[]>(
    `/cases/${view.case.id}/runs/${sha256}`,
    0,
    view, // or it would stay empty if it was opened before the email was read
  );
  if (!data) return <Loading error={error} />;
  const facts = data?.find((run) => run.plugin === "email")?.facts;
  if (!facts?.from) return <Trouble>{error}</Trouble>;
  const { from, reply_to, to, subject, date } = facts;
  const known = (text: string) => (text ? printable(text, 300) : "not given");
  return (
    <section className="email" aria-labelledby="email-title">
      <h2 id="email-title">The email</h2>
      <dl className="facts">
        <dt>From</dt>
        <dd>
          {from.name ? `${printable(from.name, 200)} ` : null}
          {from.address ? <Address of={from.address} /> : from.name ? null : "not given"}
        </dd>
        <dt>Answers go to</dt>
        <dd>
          {reply_to && reply_to.toLowerCase() !== from.address.toLowerCase() ? (
            <>
              <Address of={reply_to} /> <Mark>not the sender’s address</Mark>
            </>
          ) : (
            "the sender"
          )}
        </dd>
        <dt>To</dt>
        <dd>
          {to.length ? to.slice(0, MAX_PEOPLE).map((one) => <Address key={one} of={one} />) : null}
          {to.length ? null : "not given"}
          {to.length > MAX_PEOPLE ? ` and ${to.length - MAX_PEOPLE} more` : null}
        </dd>
        <dt>Subject</dt>
        <dd>{known(subject)}</dd>
        <dt>Date</dt>
        <dd>{known(date)}</dd>
        {facts.sender_checks ? (
          <>
            <dt>Sender check</dt>
            <dd>
              <Checked answers={facts.sender_checks} />
            </dd>
          </>
        ) : null}
      </dl>
      {facts.links ? <Links links={facts.links} found={facts.links_found ?? 0} /> : null}
      {facts.links ? null : (
        <p className="soft">“Check again” also shows the sender check and the links.</p>
      )}
    </section>
  );
}

function Address({ of }: { of: string }) {
  return <code>{printable(defanged("email", of), 300)}</code>;
}

/** A word that stands out, with a sign, so that it can be told without its colour. */
function Mark({ children }: { children: string }) {
  return (
    <strong className="stands-out">
      <Sign name="warning" height={15} /> {children}
    </strong>
  );
}

const BAD = ["fail", "softfail", "permerror"];

function Checked({ answers }: { answers: Record<string, string> }) {
  const known = (["spf", "dkim", "dmarc"] as const).filter((name) => answers[name]);
  if (!known.length) return "The email holds no answer of a mail server about its sender.";
  return (
    <>
      {known.map((name) => {
        const text = `${name.toUpperCase()}: ${printable(answers[name] ?? "", 20)}`;
        return (
          <span key={name} className="answer">
            {BAD.includes(answers[name] ?? "") ? <Mark>{text}</Mark> : text}
          </span>
        );
      })}
      <span className="soft">
        This is what the email says a mail server found. A sender can write it too, if your own
        server adds nothing.
      </span>
    </>
  );
}

function Links({ links, found }: { links: EmailFacts["links"] & object; found: number }) {
  if (!links.length) return <p>It has no links to websites in its HTML part.</p>;
  return (
    <>
      <h3>{many(found, "link")}, and where they lead</h3>
      <ul>
        {links.slice(0, MAX_LINKS).map(({ text, target, other }) => (
          <li key={`${text} ${target}`}>
            {text ? `“${printable(defanged("url", text), 120)}”` : "No text"}{" "}
            {other ? <Mark>shows another address</Mark> : null}{" "}
            <code>{printable(defanged("url", target), 300)}</code>
          </li>
        ))}
      </ul>
      {found > MAX_LINKS ? (
        <p className="soft">
          {many(found - MAX_LINKS, "more is", "more are")} left out here. “What the plugins noted”
          about the file lists up to 200.
        </p>
      ) : null}
    </>
  );
}

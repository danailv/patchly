import { ExternalLink } from "lucide-react";
import type { ReactNode } from "react";
import type { Finding, Location, Reference, VulnerablePackage } from "@patchly-cli/shared";
import type { Item } from "../items.ts";
import {
  CATEGORY_LABEL,
  CONFIDENCE_LABEL,
  plural,
  RELATIONSHIP_LABEL,
  SEVERITY_LABEL,
} from "../labels.ts";
import { SeverityIcon } from "./severity-icon.tsx";
import { Tag } from "./ui.tsx";

export const DETAIL_HEADING_ID = "detail-heading";

export function ItemDetail({ item }: { item: Item }) {
  return item.kind === "finding" ? (
    <FindingDetail finding={item.finding} />
  ) : (
    <PackageDetail item={item.package} />
  );
}

function Heading({ children }: { children: ReactNode }) {
  return (
    <h2
      id={DETAIL_HEADING_ID}
      tabIndex={-1}
      className="mt-3 text-lg leading-snug font-semibold text-balance break-words outline-none"
    >
      {children}
    </h2>
  );
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="mt-5">
      <h3 className="text-ink-soft text-xs font-medium">{title}</h3>
      <div className="mt-1 leading-relaxed break-words">{children}</div>
    </section>
  );
}

function FindingDetail({ finding }: { finding: Finding }) {
  return (
    <article className="max-w-[70ch]">
      <div className="flex flex-wrap gap-1.5">
        <Tag>
          <SeverityIcon severity={finding.severity} />
          {SEVERITY_LABEL[finding.severity]}
        </Tag>
        <Tag>{finding.status === "confirmed" ? "Confirmed in the files" : "Potential risk"}</Tag>
        <Tag>{CONFIDENCE_LABEL[finding.confidence]}</Tag>
        <Tag>{CATEGORY_LABEL[finding.category]}</Tag>
      </div>
      <Heading>{finding.title}</Heading>
      {finding.location && <LocationLine location={finding.location} />}
      {finding.evidence !== undefined && (
        <p className="text-ink-soft mt-1 break-words">{finding.evidence}</p>
      )}
      {finding.severityNote !== undefined && (
        <p className="text-ink-soft mt-1 break-words">{finding.severityNote}</p>
      )}
      <Section title="What was found">{finding.description}</Section>
      <Section title="Why it matters">{finding.impact}</Section>
      <Section title="How to fix it">{finding.remediation}</Section>
      <References references={finding.references} />
      <p className="text-ink-faint mt-6 text-xs">
        Rule <span className="font-mono">{finding.ruleId}</span>
      </p>
    </article>
  );
}

function PackageDetail({ item }: { item: VulnerablePackage }) {
  const first = item.findings[0];
  return (
    <article className="max-w-[70ch]">
      <div className="flex flex-wrap gap-1.5">
        <Tag>
          <SeverityIcon severity={item.severity} />
          {SEVERITY_LABEL[item.severity]}
        </Tag>
        <Tag>{RELATIONSHIP_LABEL[item.relationship]}</Tag>
      </div>
      <Heading>
        {item.name} {item.version}
      </Heading>
      {first?.location && <LocationLine location={first.location} />}
      <Section title="How to fix it">
        {item.updateTo === null ? (
          "None of the advisories lists a fixed version. Check them for workarounds, or replace the package."
        ) : (
          <>
            Update to <strong className="font-semibold">{item.updateTo}</strong> or later.
            {item.unfixed > 0 &&
              ` ${plural(item.unfixed, "advisory", "advisories")} below without a known fix will remain.`}
            {item.relationship === "transitive" &&
              " Another package installs this one, so update that package first."}
          </>
        )}
      </Section>
      <Section title={plural(item.findings.length, "known vulnerability", "known vulnerabilities")}>
        <ul className="divide-line border-line mt-1 divide-y rounded-md border">
          {item.findings.map((finding) => (
            <Advisory key={finding.id} finding={finding} />
          ))}
        </ul>
      </Section>
      <p className="text-ink-faint mt-4 text-xs leading-relaxed">
        The installed version is listed as affected. Whether your application is at risk depends on
        how it uses the package.
      </p>
    </article>
  );
}

function Advisory({ finding }: { finding: Finding }) {
  const { dependency, title, severity, severityNote } = finding;
  if (!dependency) return null;
  const prefix = `${dependency.name} ${dependency.installedVersion}: `;
  return (
    <li className="flex gap-3 p-3">
      <span className="mt-0.5">
        <SeverityIcon severity={severity} />
      </span>
      <div className="min-w-0">
        <p>
          <span className="sr-only">{SEVERITY_LABEL[severity]}: </span>
          {title.startsWith(prefix) ? title.slice(prefix.length) : title}
        </p>
        <p className="text-ink-soft mt-0.5 text-xs">
          Affected: {dependency.vulnerableRange ?? "not stated"}. Fixed in:{" "}
          {dependency.fixedVersion ?? "no known fix"}.
          {severityNote !== undefined && ` ${severityNote}`}
        </p>
        <p className="mt-1 text-xs">
          <ReferenceLink
            {...dependency.source}
            title={[dependency.advisoryId, ...dependency.aliases].join(", ")}
          />
        </p>
      </div>
    </li>
  );
}

function LocationLine({ location }: { location: Location }) {
  const position = [location.startLine, location.startColumn].filter((n) => n !== undefined);
  return (
    <p className="text-ink-soft mt-1.5 font-mono text-[13px] break-all">
      {[location.path, ...position].join(":")}
    </p>
  );
}

function References({ references }: { references: readonly Reference[] }) {
  if (references.length === 0) return null;
  return (
    <Section title="Read more">
      <ul className="space-y-1">
        {references.map((reference) => (
          <li key={reference.url}>
            <ReferenceLink {...reference} />
          </li>
        ))}
      </ul>
    </Section>
  );
}

/** The report format only allows https links. */
function ReferenceLink({ title, url }: Reference) {
  return (
    <a
      href={url}
      target="_blank"
      rel="noreferrer"
      className="text-accent underline underline-offset-2"
    >
      {title}
      <ExternalLink aria-hidden className="ml-1 inline size-3" />
      <span className="sr-only"> (opens in a new tab)</span>
    </a>
  );
}

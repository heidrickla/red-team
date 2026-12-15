import { Fragment, type MouseEvent, type ReactNode } from "react";

import { findingHref, plainClick } from "@/screens/report/reading";

/** Inline `code` and **bold**; the report uses nothing else inline. */
function inline(text: string): ReactNode[] {
  return text.split(/(`[^`]+`|\*\*[^*]+\*\*)/g).map((part, index) => {
    if (part.startsWith("`") && part.endsWith("`") && part.length > 2) {
      return (
        <code key={index} className="rounded bg-raised px-1 py-px font-mono text-[12.5px]">
          {part.slice(1, -1)}
        </code>
      );
    }
    if (part.startsWith("**") && part.endsWith("**") && part.length > 4) {
      return <strong key={index}>{part.slice(2, -2)}</strong>;
    }
    return <Fragment key={index}>{part}</Fragment>;
  });
}

const TABLE_ROW = /^\s*\|.*\|\s*$/;
const TABLE_RULE = /^\s*\|(\s*:?-+:?\s*\|)+\s*$/;

/** The cells of one `| a | b |` row; the generator never writes a pipe inside a cell. */
function cells(line: string): string[] {
  return line.trim().slice(1, -1).split("|").map((cell) => cell.trim());
}

/** The id a section heading gets, so the contents can link to it. */
function sectionId(text: string): string {
  return `report-${text.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "")}`;
}

/** The finding a `### FND-0001 Title` heading names. */
const FINDING_HEADING = /^(FND-\d+)\s+(.*)$/;

export interface MarkdownPreviewProps {
  source: string;
  /** Opens a finding's remediation status; the key names the link, so focus can come back to it. */
  onOpenFinding?: (id: string, key: string) => void;
}

/** A small renderer for the generated report's Markdown: headings, bullets, tables, quotes, code fences, paragraphs. */
export function MarkdownPreview({ source, onOpenFinding }: MarkdownPreviewProps) {
  const nodes: ReactNode[] = [];
  const sections: Array<{ id: string; text: string }> = [];
  // The contents go just before the first section, under the report's title and front matter.
  let contentsAt = -1;
  const lines = source.split("\n");
  let index = 0;
  const key = () => nodes.length;
  const findingLink = (id: string, text: string) => {
    const returnKey = `preview:${id}`;
    return (
      <a
        href={findingHref(id)}
        data-return-key={returnKey}
        title="Open this finding's remediation status"
        className="rounded-sm text-primary underline-offset-4 hover:underline"
        onClick={(event: MouseEvent<HTMLAnchorElement>) => {
          if (onOpenFinding && plainClick(event)) {
            event.preventDefault();
            onOpenFinding(id, returnKey);
          }
        }}
      >
        {text}
      </a>
    );
  };
  while (index < lines.length) {
    const line = lines[index];
    if (line.startsWith("```")) {
      const code: string[] = [];
      index += 1;
      while (index < lines.length && !lines[index].startsWith("```")) {
        code.push(lines[index]);
        index += 1;
      }
      index += 1;
      nodes.push(
        <pre key={key()} className="overflow-x-auto rounded-lg bg-page px-3 py-2 font-mono text-[12.5px] ring-1 ring-border">
          {code.join("\n")}
        </pre>,
      );
      continue;
    }
    const heading = /^(#{1,6})\s+(.*)$/.exec(line);
    if (heading) {
      const level = heading[1].length;
      const text = heading[2];
      const finding = level >= 3 ? FINDING_HEADING.exec(text) : null;
      if (level === 1) {
        nodes.push(
          <h2 key={key()} className="text-[20px] leading-tight font-semibold text-foreground">
            {inline(text)}
          </h2>,
        );
      } else if (level === 2) {
        const id = sectionId(text);
        sections.push({ id, text });
        if (contentsAt < 0) {
          contentsAt = nodes.length;
        }
        nodes.push(
          <h3 key={key()} id={id} className="mt-6 scroll-mt-24 border-b border-border pb-1.5 font-mono text-[12px] font-semibold tracking-[.14em] text-muted-foreground uppercase">
            {inline(text)}
          </h3>,
        );
      } else {
        nodes.push(
          <h4 key={key()} id={finding ? `report-${finding[1]}` : undefined} className="mt-4 scroll-mt-24 text-[14.5px] font-semibold text-foreground">
            {finding ? findingLink(finding[1], text) : inline(text)}
          </h4>,
        );
      }
      index += 1;
      continue;
    }
    if (TABLE_ROW.test(line) && index + 1 < lines.length && TABLE_RULE.test(lines[index + 1])) {
      const head = cells(line);
      const body: string[][] = [];
      index += 2;
      while (index < lines.length && TABLE_ROW.test(lines[index])) {
        body.push(cells(lines[index]));
        index += 1;
      }
      nodes.push(
        <div key={key()} className="overflow-x-auto">
          <table className="reflow w-full border-collapse text-left text-[13px]">
            <thead>
              <tr className="border-b border-border">
                {head.map((cell, cellIndex) => (
                  <th scope="col" className="px-2 py-1.5 text-muted-foreground" key={cellIndex}>
                    {inline(cell)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {body.map((row, rowIndex) => (
                <tr className="border-b border-border/60 align-top" key={rowIndex}>
                  {head.map((label, cellIndex) => (
                    <td className="px-2 py-1.5" data-l={label} key={cellIndex}>
                      {inline(row[cellIndex] ?? "")}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>,
      );
      continue;
    }
    if (/^>\s?/.test(line)) {
      const quoted: string[] = [];
      while (index < lines.length && /^>\s?/.test(lines[index])) {
        quoted.push(lines[index].replace(/^>\s?/, ""));
        index += 1;
      }
      nodes.push(
        <blockquote key={key()} className="whitespace-pre-wrap border-l-2 border-border pl-3 text-muted-foreground">
          {quoted.join("\n")}
        </blockquote>,
      );
      continue;
    }
    if (/^\s*[-*]\s+/.test(line)) {
      const items: string[] = [];
      while (index < lines.length && /^\s*[-*]\s+/.test(lines[index])) {
        items.push(lines[index].replace(/^\s*[-*]\s+/, ""));
        index += 1;
      }
      nodes.push(
        <ul key={key()} className="list-disc space-y-0.5 pl-5">
          {items.map((item, itemIndex) => (
            <li key={itemIndex}>{inline(item)}</li>
          ))}
        </ul>,
      );
      continue;
    }
    if (line.trim()) {
      nodes.push(<p key={key()}>{inline(line)}</p>);
    }
    index += 1;
  }
  const at = contentsAt < 0 ? nodes.length : contentsAt;
  return (
    <div className="space-y-2 text-[14px] leading-relaxed">
      {nodes.slice(0, at)}
      {sections.length > 1 ? (
        <nav aria-label="Report sections" className="my-4 rounded-button border border-border bg-raised/40 px-3 py-2">
          <h3 className="font-mono text-[11px] font-semibold tracking-[.12em] text-subtle uppercase">Sections</h3>
          <ul className="mt-1 flex flex-wrap gap-x-4 gap-y-1 text-[13px]">
            {sections.map((section) => (
              <li key={section.id}>
                <a href={`#${section.id}`} className="rounded-sm text-primary underline-offset-4 hover:underline">
                  {section.text}
                </a>
              </li>
            ))}
          </ul>
        </nav>
      ) : null}
      {nodes.slice(at)}
    </div>
  );
}

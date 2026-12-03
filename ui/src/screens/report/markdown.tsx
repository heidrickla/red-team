import { Fragment, type ReactNode } from "react";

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

/** A small renderer for the generated report's Markdown: headings, bullets, tables, quotes, code fences, paragraphs. */
export function MarkdownPreview({ source }: { source: string }) {
  const nodes: ReactNode[] = [];
  const lines = source.split("\n");
  let index = 0;
  const key = () => nodes.length;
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
      nodes.push(
        level === 1 ? (
          <h2 key={key()} className="mt-1 text-[18px] font-semibold">
            {inline(heading[2])}
          </h2>
        ) : (
          <h3 key={key()} className={level === 2 ? "mt-4 text-[15px] font-semibold" : "mt-3 text-[13.5px] font-semibold"}>
            {inline(heading[2])}
          </h3>
        ),
      );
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
          <table className="w-full border-collapse text-left text-[12.5px]">
            <thead>
              <tr className="border-b border-border text-muted-foreground">
                {head.map((cell, cellIndex) => (
                  <th className="px-2 py-1.5 font-medium text-muted-foreground" key={cellIndex}>
                    {inline(cell)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {body.map((row, rowIndex) => (
                <tr className="border-b border-border/60 align-top" key={rowIndex}>
                  {head.map((_, cellIndex) => (
                    <td className="px-2 py-1.5" key={cellIndex}>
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
  return <div className="space-y-2 text-[13.5px] leading-relaxed">{nodes}</div>;
}

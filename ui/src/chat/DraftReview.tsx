// The review card under a reply that proposed field drafts: what each field got and why, a review
// link, "Use chat value" for fields left alone, the server's notices and the undo.

import type { DraftController } from "./controller";
import { MAPPED_NOTE, mappingSummary, rowNeedsReview, UNDO_LABEL } from "./controller";

export interface DraftReviewProps {
  drafts: DraftController;
  mappingId: number;
  // Opens the form that holds the field; the link is left out without it.
  onReviewField?: (id: string) => void;
}

export function DraftReview({ drafts, mappingId, onReviewField }: DraftReviewProps) {
  const mapping = drafts.mapping(mappingId);
  if (!mapping) return null;
  const open = mapping.rows.some(rowNeedsReview) || mapping.notices.length > 0;
  return (
    <div className="mr-8 space-y-1.5 rounded-card border border-border bg-card px-3 py-2 text-[12.5px]" data-testid="draft-review">
      <p>{MAPPED_NOTE}</p>
      <details open={open}>
        <summary className="cursor-pointer text-muted-foreground">{mappingSummary(mapping)}</summary>
        <ul className="mt-1 space-y-1">
          {mapping.rows.map((row) => (
            <li key={row.field} className="flex flex-wrap items-center gap-1.5">
              <span title={row.source !== undefined ? "From your message: " + row.source : "From your message"}>
                {`${row.label}: ${row.value} — ${row.status}. `}
              </span>
              {onReviewField ? (
                <button type="button" className="bare text-primary underline underline-offset-2" onClick={() => onReviewField(row.field)}>
                  {"Review " + row.label}
                </button>
              ) : null}
              {rowNeedsReview(row) || row.used ? (
                <button
                  type="button"
                  className="rounded-md border border-border px-1.5 py-0.5 hover:bg-raised disabled:opacity-50"
                  disabled={row.used}
                  onClick={() => drafts.useChatValue(mappingId, row.field)}
                >
                  {"Use chat value for " + row.label}
                </button>
              ) : null}
            </li>
          ))}
        </ul>
        {mapping.notices.map((notice) => (
          <p key={notice} className="mt-1 text-subtle">
            {notice}
          </p>
        ))}
        <button
          type="button"
          className="mt-1.5 rounded-md border border-border px-1.5 py-0.5 hover:bg-raised disabled:opacity-50"
          disabled={mapping.undone}
          onClick={() => drafts.undo(mappingId)}
        >
          {UNDO_LABEL}
        </button>
      </details>
    </div>
  );
}

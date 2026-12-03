// The fixture servers' copy of workflow_actions.py `apply_scope_command`: typed scope entries only,
// a refusal answered as {ok: false, message}. Development and VITE_API_FIXTURES=1 builds only.
import { coveringEntry, parseEntry } from "@/fields/checks";

export const SCOPE_COMMANDS = ["/add-target", "/remove-target", "/allow", "/remove-allow", "/block", "/remove-block"];

export interface ScopeLists {
  allowed: string[];
  blocklist: string[];
}

export interface ScopeOutcome {
  ok: boolean;
  message: string;
  /** Set by /add-target of an IP: the new working target. */
  working?: string;
}

function same(a: string, b: string): boolean {
  const left = parseEntry(a);
  const right = parseEntry(b);
  return left !== null && right !== null && left.kind === right.kind && left.value === right.value;
}

export function isScopeCommand(command: string): boolean {
  return SCOPE_COMMANDS.includes(command.trim().split(" ")[0]);
}

/** Applies one scope command to `lists` in place. */
export function applyScopeCommand(command: string, lists: ScopeLists): ScopeOutcome {
  const text = command.trim();
  const space = text.indexOf(" ");
  const name = space < 0 ? text : text.slice(0, space);
  const raw = space < 0 ? "" : text.slice(space + 1).trim();
  const target = parseEntry(raw);
  if (!target) {
    return { ok: false, message: `${raw || "An empty entry"} is not a scope entry.` };
  }
  const entry = target.kind === "ip" || target.kind === "cidr" ? raw : `${target.kind}:${target.value}`;
  if (name === "/add-target" || name === "/allow") {
    if (lists.blocklist.some((item) => same(item, entry)) || coveringEntry(target, lists.blocklist)) {
      return { ok: false, message: `${entry} is blocklisted; remove the block before authorizing it.` };
    }
    const present = lists.allowed.some((item) => same(item, entry));
    if (!present) lists.allowed.push(entry);
    // parseEntry reads a bare address as its one-address network; only a bare address becomes the working target.
    const working = name === "/add-target" && target.kind === "cidr" && !raw.includes("/") ? raw : undefined;
    return { ok: true, message: `${entry} ${present ? "was already" : "is now"} in the authorized scope.`, working };
  }
  if (name === "/block") {
    if (lists.blocklist.some((item) => same(item, entry))) return { ok: true, message: `${entry} was already blocklisted.` };
    lists.blocklist.push(entry);
    return { ok: true, message: `${entry} is now blocklisted; runs against it are refused.` };
  }
  const current = name === "/remove-block" ? lists.blocklist : lists.allowed;
  const kept = current.filter((item) => !same(item, entry));
  if (kept.length === current.length) {
    return { ok: false, message: `${entry} is not in the ${name === "/remove-block" ? "blocklist" : "authorized scope"}.` };
  }
  current.splice(0, current.length, ...kept);
  return {
    ok: true,
    message: name === "/remove-block" ? `${entry} is no longer blocklisted.` : `${entry} is no longer in the authorized scope.`,
  };
}

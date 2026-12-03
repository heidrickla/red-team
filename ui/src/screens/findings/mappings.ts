import type { CoverageLabel, EngagementPayload, Finding } from "@/api/types";
import { SEVERITY_ORDER } from "@/screens/report/lib";

export type Label = CoverageLabel;

export interface MappingLabels {
  attack: Label[];
  owasp: Label[];
  cis: Label[];
}

/** The labels the payload resolves for mapped ids (the dashboard coverage lists every mapped one). */
export function mappingLabels(payload: EngagementPayload): MappingLabels {
  const { attack, owasp, cis } = payload.coverage;
  return { attack: attack.tactics.flatMap((tactic) => tactic.techniques), owasp: owasp.categories, cis: cis.controls };
}

export function severityCounts(findings: readonly Finding[]): Array<[string, number]> {
  return SEVERITY_ORDER.map((level): [string, number] => [level, findings.filter((item) => item.severity === level).length]).filter(
    ([, count]) => count > 0,
  );
}

import type { EngagementPayload, Evidence, EvidenceArtifact, ToolRun } from "@/api/types";

export function artifactsFor(payload: EngagementPayload, evidenceId: string): EvidenceArtifact[] {
  return payload.engagement.evidence_artifacts.filter((item) => item.linked_evidence_ids.includes(evidenceId));
}

/** The run that published an evidence record, and the asset it was recorded against. */
export function linkOf(payload: EngagementPayload, item: Evidence): { run?: ToolRun; asset?: string } {
  const run = payload.tool_runs.find((candidate) => candidate.evidence_id === item.id);
  const address = payload.engagement.guided_workflow.evidence_targets[item.id] ?? run?.targets[0]?.value;
  const asset = payload.engagement.attack_surface.assets.find((entry) => entry.address === address);
  const name = typeof asset?.name === "string" ? asset.name : "";
  return { run, asset: address ? (name ? `${name} (${address})` : address) : undefined };
}

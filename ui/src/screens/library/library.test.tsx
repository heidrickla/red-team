// @vitest-environment jsdom
import { cleanup, fireEvent, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";

import { fixtures } from "@/api/fixtures";
import { renderScreen } from "../settings/testkit";
import { LibraryScreen } from "./LibraryScreen";


afterEach(cleanup);

describe("Library", () => {
  it("lists every tool of the catalog with its group, summary and reference lists", () => {
    renderScreen(<LibraryScreen />);
    const tools = fixtures.engagement.tools;
    expect(document.querySelectorAll("[data-tool]")).toHaveLength(tools.length);
    const tool = tools.find((item) => item.safety_notes.length && item.prerequisites.length && item.evidence_outputs.length) ?? tools[0];
    const entry = document.querySelector(`[data-tool="${tool.name}"]`) as HTMLElement;
    expect(within(entry).getByText(tool.summary)).toBeTruthy();
    const group = fixtures.engagement.task_groups.find((item) => item.tools.includes(tool.name))!;
    expect(within(entry).getByText(group.label)).toBeTruthy();
    for (const text of [tool.safety_notes[0], tool.prerequisites[0], tool.evidence_outputs[0]]) {
      expect(within(entry).getByText(text)).toBeTruthy();
    }
    expect(screen.getByRole("status").textContent).toBe(`${tools.length} of ${tools.length} tools`);
  });

  it("narrows by search and by group, and offers nothing that runs", () => {
    renderScreen(<LibraryScreen />);
    const first = fixtures.engagement.tools[0];
    fireEvent.change(screen.getByLabelText("Search the library"), { target: { value: first.name } });
    expect(document.querySelector(`[data-tool="${first.name}"]`)).toBeTruthy();
    expect(document.querySelectorAll("[data-tool]").length).toBeLessThan(fixtures.engagement.tools.length);
    fireEvent.change(screen.getByLabelText("Search the library"), { target: { value: "" } });
    const group = fixtures.engagement.task_groups.find((item) => item.tools.includes(first.name))!;
    fireEvent.change(screen.getByLabelText("Filter by group"), { target: { value: group.id } });
    expect(document.querySelectorAll("[data-tool]")).toHaveLength(group.tools.length);
    expect(screen.queryByRole("button", { name: /run|prepare/i })).toBeNull();
  });

  it("groups by the payload's task groups in their order, not by catalog category", () => {
    renderScreen(<LibraryScreen />);
    const headings = screen.getAllByRole("heading", { level: 2 }).map((item) => item.textContent?.replace(/ \(\d+\)$/, ""));
    expect(headings).toEqual(fixtures.engagement.task_groups.filter((item) => item.tools.length).map((item) => item.label));
    const kube = document.querySelector('[data-tool="kube-bench"]')!;
    expect(kube.closest("section")?.getAttribute("aria-label")).toBe("Kubernetes");
  });
});

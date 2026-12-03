// @vitest-environment jsdom
import { cleanup, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { FieldForm } from "./FieldForm";
import { WIDGETS } from "./registry";
import { CATALOG, makeField } from "./testing";
import { FIELD_KINDS } from "./types";

let errorSpy: ReturnType<typeof vi.spyOn>;
let warnSpy: ReturnType<typeof vi.spyOn>;

beforeEach(() => {
  errorSpy = vi.spyOn(console, "error");
  warnSpy = vi.spyOn(console, "warn");
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const forms = CATALOG.flatMap((tool) =>
  Object.entries(tool.fields).map(([action, fields]) => ({ tool: tool.name, action, fields })),
);

describe("the live catalog fixture", () => {
  it("holds all 34 tools", () => {
    expect(CATALOG).toHaveLength(34);
  });

  it("uses only kinds the renderer has a widget for, and every kind has one", () => {
    const used = new Set(forms.flatMap((form) => form.fields.map((field) => field.kind)));
    for (const kind of used) expect(FIELD_KINDS).toContain(kind);
    for (const kind of FIELD_KINDS) expect(WIDGETS[kind]).toBeTypeOf("function");
  });

  it.each(forms.map((form) => [`${form.tool} ${form.action}`, form] as const))(
    "%s renders every field with no console error",
    (_name, form) => {
      const { container } = render(
        <FieldForm
          allowedAssets={["203.0.113.0/24", "aws:111122223333"]}
          assets={[{ id: "asset-1", name: "web", address: "203.0.113.5" }]}
          fields={form.fields}
          hostLabel="kali-lab-01"
          nodeDataRoot="/opt/redteam/data"
          workingTarget="203.0.113.5"
        />,
      );
      const rendered = container.querySelectorAll("[data-field]");
      expect(rendered).toHaveLength(form.fields.length);
      form.fields.forEach((field, index) => {
        const box = rendered[index] as HTMLElement;
        expect(box.dataset.kind).toBe(field.kind);
        expect(within(box).getAllByLabelText(field.label).length).toBeGreaterThan(0);
      });
      expect(errorSpy).not.toHaveBeenCalled();
      expect(warnSpy).not.toHaveBeenCalled();
    },
  );

  it("renders run-ref, which no catalog tool uses yet", () => {
    const field = makeField("run-ref", { label: "Source run", ref_tool: "scanner", ref_output: "out.json" });
    render(
      <FieldForm
        allowedAssets={[]}
        fields={[field]}
        runs={[{ id: "a".repeat(32), tool: "scanner", status: "completed", outputs: { "out.json": {} } }]}
      />,
    );
    const select = screen.getByLabelText("Source run") as HTMLSelectElement;
    expect([...select.options].map((option) => option.value)).toContain("a".repeat(32));
    expect(errorSpy).not.toHaveBeenCalled();
  });
});

// @vitest-environment jsdom
// The mockup's nmap, nuclei and prowler forms (docs/ui-mockup.html), filled as drawn, give the options prepare takes.
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { createRef } from "react";
import { afterEach, describe, expect, it } from "vitest";
import { FieldForm, type FieldFormHandle } from "./FieldForm";
import { catalogFields } from "./testing";

afterEach(cleanup);

function addToken(label: string, text: string) {
  const input = screen.getByLabelText(label);
  fireEvent.change(input, { target: { value: text } });
  fireEvent.keyDown(input, { key: "Enter" });
}

describe("values() round-trips the mockup forms", () => {
  it("nmap: working target and four ports", () => {
    const ref = createRef<FieldFormHandle>();
    render(<FieldForm allowedAssets={["203.0.113.5"]} fields={catalogFields("nmap", "run")} ref={ref} workingTarget="203.0.113.5" />);
    expect((screen.getByLabelText("Target IP") as HTMLInputElement).value).toBe("203.0.113.5");
    expect(screen.getByText("working target")).toBeTruthy();
    expect(screen.getByText("In scope: authorized 203.0.113.5")).toBeTruthy();
    expect(screen.getByText("Default 22,80,443")).toBeTruthy();
    addToken("TCP ports", "8443");
    expect(screen.getByText("4 of 32")).toBeTruthy();
    expect(ref.current?.values()).toEqual({ target: "203.0.113.5", ports: "22,80,443,8443" });
    expect(ref.current?.check()).toEqual({});
  });

  it("nuclei: https origin on 8443, lowest severity low, default templates", () => {
    const ref = createRef<FieldFormHandle>();
    const fields = catalogFields("nuclei", "run");
    render(
      <FieldForm
        allowedAssets={["203.0.113.5"]}
        fields={fields}
        hostLabel="kali-lab-01"
        nodeDataRoot="/opt/redteam/data"
        ref={ref}
        workingTarget="203.0.113.5"
      />,
    );
    const origin = fields.find((field) => field.kind === "origin")!;
    fireEvent.change(screen.getByLabelText(`${origin.label} port`), { target: { value: "8443" } });
    expect(screen.getByText("In scope: authorized 203.0.113.5")).toBeTruthy();
    expect(screen.getByRole("radio", { name: "low" }).getAttribute("aria-checked")).toBe("true");
    expect(ref.current?.values()).toEqual({
      origin: "https://203.0.113.5:8443",
      severity: "low",
      profile: "default",
      max_seconds: "900",
    });
  });

  it("nuclei: a templates path is sent under the node's data root", () => {
    const ref = createRef<FieldFormHandle>();
    const fields = catalogFields("nuclei", "run");
    render(<FieldForm allowedAssets={[]} fields={fields} nodeDataRoot="/opt/redteam/data" ref={ref} workingTarget="203.0.113.5" />);
    const templates = fields.find((field) => field.kind === "node-path")!;
    expect(screen.getByText("/opt/redteam/data/")).toBeTruthy();
    fireEvent.change(screen.getByLabelText(templates.label), { target: { value: "nuclei-templates/http/misconfiguration" } });
    expect(ref.current?.values().templates).toBe("/opt/redteam/data/nuclei-templates/http/misconfiguration");
  });

  it("prowler: profile, grouped account, two regions, critical", () => {
    const ref = createRef<FieldFormHandle>();
    render(
      <FieldForm allowedAssets={["aws:111122223333"]} fields={catalogFields("prowler", "run")} hostLabel="cloud-audit-01" ref={ref} />,
    );
    fireEvent.change(screen.getByLabelText("AWS profile on the node"), { target: { value: "lab-audit" } });
    const account = screen.getByLabelText("AWS account") as HTMLInputElement;
    fireEvent.change(account, { target: { value: "111122223333" } });
    expect(account.value).toBe("1111 2222 3333");
    expect(screen.getByText("In scope: authorized aws:111122223333")).toBeTruthy();
    expect(screen.getByText("A profile name on cloud-audit-01, never a key")).toBeTruthy();
    addToken("Regions", "us-west-2");
    expect(screen.getByText("2 of 4")).toBeTruthy();
    // The severity choices are the catalog's own words, Prowler's "informational" included.
    expect(screen.getByRole("radio", { name: "informational" })).toBeTruthy();
    fireEvent.click(screen.getByRole("radio", { name: "critical" }));
    expect(ref.current?.values()).toEqual({
      profile: "lab-audit",
      account: "111122223333",
      regions: "us-east-1,us-west-2",
      severity: "critical",
    });
  });
});

describe("errors", () => {
  it("shows the server's 400 message beside its field", () => {
    render(
      <FieldForm
        allowedAssets={["203.0.113.5"]}
        fields={catalogFields("nmap", "run")}
        serverErrors={{ target: "203.0.113.9 is outside the authorized IP scope." }}
        workingTarget="203.0.113.9"
      />,
    );
    expect(screen.getByRole("alert").textContent).toBe("203.0.113.9 is outside the authorized IP scope.");
    expect(screen.getByLabelText("Target IP").getAttribute("aria-invalid")).toBe("true");
  });

  it("shows a client refusal as the value is typed, and required fields on check()", () => {
    const ref = createRef<FieldFormHandle>();
    render(<FieldForm allowedAssets={[]} fields={catalogFields("nmap", "run")} ref={ref} />);
    expect(screen.queryByRole("alert")).toBeNull();
    expect(Object.keys(ref.current!.check())).toEqual(["target"]);
    fireEvent.change(screen.getByLabelText("Target IP"), { target: { value: "lab.example" } });
    expect(screen.getByRole("alert").textContent).toBe("Use one literal IPv4 or IPv6 address, not a hostname or range.");
  });
});

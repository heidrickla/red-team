// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { createRef } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { ChatSession, ChatSessionContext } from "@/chat";

import { FieldForm, type FieldFormHandle } from "./FieldForm";
import { catalogFields } from "./testing";

afterEach(cleanup);

function renderForm() {
  const session = new ChatSession();
  const onChange = vi.fn();
  const ref = createRef<FieldFormHandle>();
  render(
    <ChatSessionContext.Provider value={session}>
      <FieldForm allowedAssets={["203.0.113.5"]} fields={catalogFields("tcp-connect", "run")} onChange={onChange} ref={ref} />
    </ChatSessionContext.Provider>,
  );
  return { session, onChange, ref };
}

describe("chat drafts in FieldForm", () => {
  it("setValue fills a field without onChange or a manual-edit mark", () => {
    const { session, onChange, ref } = renderForm();
    act(() => ref.current?.setValue("target", "203.0.113.5"));
    expect(ref.current?.values().target).toBe("203.0.113.5");
    expect(onChange).not.toHaveBeenCalled();
    expect(session.drafts.fieldState("target").owner).not.toBe("manual");
  });

  it("a user edit marks the field manual, by its field name", () => {
    const { session, onChange } = renderForm();
    const target = catalogFields("tcp-connect", "run").find((field) => field.name === "target")!;
    fireEvent.change(screen.getByLabelText(target.label), { target: { value: "203.0.113.5" } });
    expect(onChange).toHaveBeenCalledTimes(1);
    expect(session.drafts.fieldState("target").owner).toBe("manual");
  });
});

import { renderToStaticMarkup } from "react-dom/server";
import { RadioGroup } from "radix-ui";
import { describe, expect, it, vi } from "vitest";
import { buttonsIn, buttonTag, DISABLED, elementsOf, text, textIn } from "@/components/keychain/test-markup";
import { DatabaseTypePickerView, type DatabaseTypePickerViewProps } from "./DatabaseTypePicker";

function picker(chosen: DatabaseTypePickerViewProps["chosen"]) {
  const props: DatabaseTypePickerViewProps = { chosen, onChosen: vi.fn(), onContinue: vi.fn(), onCancel: vi.fn() };
  return { props, tree: DatabaseTypePickerView(props), markup: renderToStaticMarkup(<>{DatabaseTypePickerView(props)}</>) };
}

describe("the database type picker", () => {
  it("picker offers the kinds", () => {
    const none = picker(null);
    const html = text(none.markup);
    expect(html).toContain("Cloud SQL");
    expect(html).toContain("Google Cloud SQL for PostgreSQL, signed in with your Google account");
    expect(html).toContain("PostgreSQL");
    expect(html).toContain("Any PostgreSQL server, by connection URL or address");
    const group = elementsOf(none.tree, RadioGroup.Root)[0].props as unknown as { "aria-label": string; value: string; onValueChange: (value: string) => void };
    expect(group["aria-label"]).toBe("Database type");
    expect(elementsOf(none.tree, RadioGroup.Item).map((item) => (item.props as unknown as { value: string }).value)).toEqual(["cloud_sql", "postgres"]);
    // Nothing is chosen until the person chooses, and Continue waits for it.
    expect(buttonTag(none.markup, "Continue")).toContain(DISABLED);
    group.onValueChange("postgres");
    expect(none.props.onChosen).toHaveBeenCalledWith("postgres");
    const chosen = picker("postgres");
    expect(buttonTag(chosen.markup, "Continue")).not.toContain(DISABLED);
    buttonsIn(chosen.tree).find((button) => textIn(button) === "Continue")!.props.onClick!();
    expect(chosen.props.onContinue).toHaveBeenCalledTimes(1);
    buttonsIn(chosen.tree).find((button) => textIn(button) === "Cancel")!.props.onClick!();
    expect(chosen.props.onCancel).toHaveBeenCalledTimes(1);
  });
});

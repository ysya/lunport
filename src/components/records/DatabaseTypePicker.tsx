import { useState } from "react";
import { RadioGroup } from "radix-ui";
import { Button } from "@/components/ui/button";
import { DialogFooter } from "@/components/ui/dialog";
import { TaskDialogBody } from "@/components/app/TaskDialog";
import { kindLabels } from "@/lib/databases";
import { cn } from "@/lib/utils";

/*
 * The first step of New database: which kind of database to add. Choosing one and pressing Continue opens that kind's editor in the
 * same dialog. Continue is a step of its own because arrow keys move the choice in a radio group, and moving it must not open an editor.
 *
 * `DatabaseTypePicker` keeps the choice; `DatabaseTypePickerView` draws it without hooks, so that the tests can press it.
 */

/** The kinds of database New database can add. */
export type NewDatabaseKind = "cloud_sql" | "postgres";

const kinds: [NewDatabaseKind, string][] = [
  ["cloud_sql", "Google Cloud SQL for PostgreSQL, signed in with your Google account"],
  ["postgres", "Any PostgreSQL server, by connection URL or address"],
];

export type DatabaseTypePickerViewProps = {
  chosen: NewDatabaseKind | null;
  onChosen: (kind: NewDatabaseKind) => void;
  onContinue: () => void;
  onCancel: () => void;
};

export function DatabaseTypePickerView({ chosen, onChosen, onContinue, onCancel }: DatabaseTypePickerViewProps) {
  return (
    <>
      <TaskDialogBody>
        <RadioGroup.Root aria-label="Database type" value={chosen ?? ""} onValueChange={(kind) => onChosen(kind as NewDatabaseKind)} className="grid gap-2">
          {kinds.map(([kind, description]) => (
            <RadioGroup.Item
              key={kind}
              value={kind}
              className={cn(
                "flex items-start gap-3 rounded-lg border p-3 text-left outline-none hover:bg-muted/40 focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50",
                "data-[state=checked]:border-primary data-[state=checked]:bg-primary/5",
              )}
            >
              {/* The ring marks the choice in a way that does not rely on colour alone. */}
              <span aria-hidden="true" className="mt-0.5 flex size-4 shrink-0 items-center justify-center rounded-full border border-input">
                <RadioGroup.Indicator className="size-2 rounded-full bg-primary" />
              </span>
              <span className="min-w-0">
                <span className="block text-sm font-medium">{kindLabels[kind]}</span>
                <span className="block text-xs text-muted-foreground">{description}</span>
              </span>
            </RadioGroup.Item>
          ))}
        </RadioGroup.Root>
      </TaskDialogBody>
      <DialogFooter>
        <Button type="button" variant="outline" onClick={onCancel}>
          Cancel
        </Button>
        <Button type="button" disabled={chosen === null} onClick={onContinue}>
          Continue
        </Button>
      </DialogFooter>
    </>
  );
}

export type DatabaseTypePickerProps = {
  /** Told the kind chosen once Continue is pressed. */
  onChoose: (kind: NewDatabaseKind) => void;
  onCancel: () => void;
};

/** The kind step of New database, with nothing chosen until the person chooses. */
export function DatabaseTypePicker({ onChoose, onCancel }: DatabaseTypePickerProps) {
  const [chosen, setChosen] = useState<NewDatabaseKind | null>(null);
  return <DatabaseTypePickerView chosen={chosen} onChosen={setChosen} onContinue={() => { if (chosen) onChoose(chosen); }} onCancel={onCancel} />;
}

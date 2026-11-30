import { Plus } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Command, CommandEmpty, CommandGroup, CommandInput, CommandItem, CommandList } from "@/components/ui/command";
import type { RecordOverview } from "@/lib/records";
import { revealHidden } from "@/lib/reveal-hidden";
import { cn } from "@/lib/utils";
import { HOST_UNAVAILABLE, libraryHosts, type JumpHost } from "@/lib/databases";
import { groupPath, recordHostSearchText } from "./group-tree";

/*
 * The host a database goes through, as both database editors choose it: the host chosen (or that it is unavailable), a search over every
 * host of the library, the hosts suggested before anything is searched for, and New IAP host when the editor offers it.
 *
 * A plain function rather than a component: it holds no state and no hooks, and the editors' tests read its controls straight from the
 * view's element tree.
 */

export type RouteHostPickerProps = {
  /** The library, whose hosts the search goes through. */
  overview: RecordOverview;
  /** The host chosen, or none yet. */
  host: string | null;
  /** The hosts listed before anything is searched for (at most six of them), and the heading they are listed under. */
  suggested: { label: string; hosts: JumpHost[] };
  search: string;
  onSearch: (text: string) => void;
  /** Told the host chosen from the list. */
  onPick: (id: string) => void;
  busy: boolean;
  /** New IAP host, offered when given: the editor decides when it is. */
  createIapHost?: () => void;
};

export function routeHostPicker({ overview, host, suggested, search, onSearch, onPick, busy, createIapHost }: RouteHostPickerProps) {
  const hosts = libraryHosts(overview);
  const selectedEntry = overview.hosts.find((entry) => entry.id === host);
  const selectedPath = selectedEntry ? groupPath(overview, selectedEntry.payload.group_id, selectedEntry.scope) : "";
  const routeWords = search.toLocaleLowerCase().trim().split(/\s+/).filter(Boolean);
  const initialSuggested = suggested.hosts.slice(0, 6);
  const initialIds = new Set(initialSuggested.map((candidate) => candidate.id));
  const selectedOther = hosts.find((candidate) => candidate.id === host && !initialIds.has(candidate.id));
  const matchingHosts = routeWords.length ? hosts.filter((candidate) => {
    const entry = overview.hosts.find((item) => item.id === candidate.id);
    return entry && routeWords.every((word) => recordHostSearchText(overview, entry).toLocaleLowerCase().includes(word));
  }) : [];
  const routeSections = routeWords.length
    ? [{ label: "Matching hosts", hosts: matchingHosts }]
    : [
      { label: "Selected host", hosts: selectedOther ? [selectedOther] : [] },
      { label: suggested.label, hosts: initialSuggested },
    ];
  // A host the library no longer has stays the route until another is chosen, and the field shows it as unavailable.
  const unavailable = host !== null && !hosts.some((candidate) => candidate.id === host);
  return <div className="space-y-2">
    <p className={cn("text-xs", unavailable ? "text-warning" : "text-muted-foreground")}>
      {unavailable ? HOST_UNAVAILABLE : host ? `Selected host: ${revealHidden([selectedEntry?.payload.alias, selectedPath].filter(Boolean).join(" · "))}` : "Choose a host to connect through."}
    </p>
    <Command shouldFilter={false} className="h-auto rounded-lg border bg-background">
      <CommandInput aria-label="Search route hosts" placeholder="Search hosts by name, address or Group…" disabled={busy}
        value={search} onValueChange={onSearch} />
      <CommandList className="max-h-60">
        <CommandEmpty>{routeWords.length ? "No matching hosts." : hosts.length ? "Search to find other hosts." : "No hosts available."}</CommandEmpty>
        {routeSections.map((section) => section.hosts.length > 0 && <CommandGroup key={section.label} heading={section.label}>
          {section.hosts.map((candidate) => {
            const entry = overview.hosts.find((item) => item.id === candidate.id)!;
            const group = groupPath(overview, entry.payload.group_id, entry.scope);
            return <CommandItem key={candidate.id} value={recordHostSearchText(overview, entry)} data-checked={host === candidate.id} disabled={busy}
              onSelect={() => { onPick(candidate.id); onSearch(""); }}>
              <span className="min-w-0 flex-1">
                <span className="block truncate font-medium">{revealHidden(candidate.alias)}</span>
                <span className="block truncate text-xs text-muted-foreground">{revealHidden([entry.effective_payload.hostname, group].filter(Boolean).join(" · "))}</span>
              </span>
            </CommandItem>;
          })}
        </CommandGroup>)}
      </CommandList>
    </Command>
    {!routeWords.length && hosts.length > initialSuggested.length + (selectedOther ? 1 : 0) &&
      <p className="text-xs text-muted-foreground">Search to find other hosts by name, address, or Group path.</p>}
    {createIapHost && <Button type="button" variant="outline" size="sm" className="w-fit" onClick={createIapHost}>
      <Plus />New IAP host
    </Button>}
  </div>;
}

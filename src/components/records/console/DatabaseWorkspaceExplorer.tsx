import "./database-console.css";
import { useCallback, useEffect, useMemo, useState, useSyncExternalStore } from "react";
import { useQuery } from "@tanstack/react-query";
import { ChevronDown, ChevronRight, Cloud, Database, ListCollapse, LoaderCircle, RotateCw, Search, SquareTerminal, type LucideIcon } from "lucide-react";
import type { SchemaNode } from "@/bindings/SchemaNode";
import type { SchemaTree } from "@/bindings/SchemaTree";
import {
  HOST_UNAVAILABLE, databaseKind, databasesQuery, kindLabels, routeHost, routeSummary,
  type DatabaseEnvironment, type DatabaseKind, type DatabaseView, type SavedDatabase,
} from "@/lib/databases";
import type { ConsoleSession } from "@/lib/database-console-session";
import type { RecordOverview } from "@/lib/records";
import { revealHidden } from "@/lib/reveal-hidden";
import { errorMessage } from "@/lib/utils";
import { useTerminalStore, type DatabaseTab, type SessionTab } from "@/stores/terminals";
import { openDatabaseConsole } from "../DatabasesPanel";
import { filterSchemaTree, SchemaTreeBranches, TRUNCATED } from "./SchemaTree";

export const DATABASE_EXPLORER_ID = "database-workspace-explorer";

type ExplorerProps = {
  activeId: string | null;
  /** The library, which says whether the host a database is reached through is still here. */
  overview: RecordOverview;
  hidden?: boolean;
  /** The session each open console holds, by its tab's id. */
  sources: ReadonlyMap<string, ConsoleSession>;
  onBrowse: (sessionId: string, schema: string, relation: string) => void;
  onOpenQuery: (sessionId: string) => void;
};

/**
 * A database of the explorer, keyed by its id: a saved database the console opens (`row`), or the database of a console still open whose
 * record is no longer listed, which has nothing to connect.
 */
export type ExplorerSource = {
  key: string;
  name: string;
  environment: DatabaseEnvironment;
  kind: DatabaseKind;
  /** It is reached through a host the library no longer has. */
  routeUnavailable: boolean;
  row?: DatabaseView;
};

/** Which databases are shown open, and which of the ones a filter matches are folded. */
export type ExplorerExpansion = { expanded: ReadonlySet<string>; collapsedMatches: ReadonlySet<string> };

/** The kinds the console opens; a MySQL server or a SQLite file is not offered. */
const CONSOLE_KINDS: ReadonlySet<DatabaseKind> = new Set(["cloud_sql", "postgres"]);

/** Whether `database` is reached through a host the library no longer has. */
export function routeUnavailable(overview: RecordOverview, database: SavedDatabase): boolean {
  return routeHost(database) !== null && routeSummary(overview, database).alias === null;
}

/**
 * The databases the explorer lists: each saved database the console opens and that is not removed, in the list's order, then the database
 * of each open console the list no longer has.
 */
export function explorerSources(rows: readonly DatabaseView[], tabs: readonly SessionTab[], overview: RecordOverview): ExplorerSource[] {
  const sources = new Map<string, ExplorerSource>();
  for (const row of rows) {
    const kind = databaseKind(row.database);
    if (row.removed || !CONSOLE_KINDS.has(kind)) continue;
    sources.set(row.database.id, {
      key: row.database.id, name: row.database.name, environment: row.environment, kind, routeUnavailable: routeUnavailable(overview, row.database), row,
    });
  }
  for (const tab of tabs) {
    if (tab.kind !== "database" || sources.has(tab.databaseId)) continue;
    sources.set(tab.databaseId, {
      key: tab.databaseId, name: tab.name, environment: tab.environment, kind: tab.readOnly === "transaction" ? "postgres" : "cloud_sql", routeUnavailable: false,
    });
  }
  return [...sources.values()];
}

/** How a database's kind is named. */
export const sourceType = (source: Pick<ExplorerSource, "kind">): string => kindLabels[source.kind];

/** The icon of a database's kind: a cloud for Cloud SQL, a database for a server. */
export const sourceIcon = (kind: DatabaseKind): LucideIcon => (kind === "cloud_sql" ? Cloud : Database);

/**
 * The console tab each database's branch shows, by the database's id: the active tab for the active database, else the one last chosen
 * (`preferred`), else its first.
 */
export function sourceTabs(tabs: readonly SessionTab[], activeId: string | null, preferred: Readonly<Record<string, string>>): Map<string, DatabaseTab> {
  const active = tabs.find((tab): tab is DatabaseTab => tab.id === activeId && tab.kind === "database");
  const chosen = new Map<string, DatabaseTab>();
  for (const tab of tabs) {
    if (tab.kind !== "database") continue;
    const wanted = active?.databaseId === tab.databaseId ? active.id : preferred[tab.databaseId];
    const current = chosen.get(tab.databaseId);
    if (!current || (current.id !== wanted && tab.id === wanted)) chosen.set(tab.databaseId, tab);
  }
  return chosen;
}

/**
 * Opens a console for a database the way the Databases page does, and returns its tab's id: none for a database reached through a host the
 * library no longer has, for one with no saved record, and when the workspace refused the tab.
 */
export function connectSource(source: ExplorerSource): string | undefined {
  if (source.routeUnavailable || !source.row) return undefined;
  return openDatabaseConsole(source.row);
}

/** Whether a database's row is unavailable: no console of it is open and the host it is reached through is gone. */
export const sourceUnavailable = (source: Pick<ExplorerSource, "routeUnavailable">, tab: DatabaseTab | undefined): boolean =>
  !tab && source.routeUnavailable;

/**
 * What pressing a database's row does. An unavailable one does nothing. With a filter, a database whose console is open folds or unfolds
 * its matches. Otherwise it opens or closes; opening one without a console opens its console first (`connect`), and stays closed when no
 * console opened.
 */
export function toggleSource(
  current: ExplorerExpansion, source: ExplorerSource, tab: DatabaseTab | undefined, open: boolean, filtering: boolean,
  connect: (source: ExplorerSource) => string | undefined = connectSource,
): ExplorerExpansion {
  if (sourceUnavailable(source, tab)) return current;
  if (tab && filtering) {
    const collapsedMatches = new Set(current.collapsedMatches);
    if (open) collapsedMatches.add(source.key);
    else collapsedMatches.delete(source.key);
    return { ...current, collapsedMatches };
  }
  if (!open && !tab && connect(source) === undefined) return current;
  const expanded = new Set(current.expanded);
  if (open) expanded.delete(source.key);
  else expanded.add(source.key);
  return { ...current, expanded };
}

/** The words of a filter, lowercased; none for an empty one. */
export function searchTerms(filter: string): string[] {
  const trimmed = filter.trim().toLowerCase();
  return trimmed ? trimmed.split(/\s+/) : [];
}

function matches(terms: string[], ...path: string[]): boolean {
  const haystack = path.join(" ").toLowerCase();
  return terms.every((term) => haystack.includes(term));
}

/** What a filter reads of a database: its name, its kind and its environment. */
function sourceSearchText(source: Pick<ExplorerSource, "name" | "kind" | "environment">): string {
  return `${source.name} ${sourceType(source)} ${source.environment}`;
}

/**
 * The schemas and objects of a database's tree a filter keeps: those where every word is in the database's name, kind or environment, or
 * in `schema.object`; none (nothing filtered) without a word.
 */
export function filterSource(tree: SchemaTree | null, terms: string[], source: Pick<ExplorerSource, "name" | "kind" | "environment">): SchemaNode[] | undefined {
  if (!terms.length) return undefined;
  const context = sourceSearchText(source);
  return filterSchemaTree(tree, (schema, object) => matches(terms, context, `${schema}.${object}`));
}

function useConsoleState(session?: ConsoleSession) {
  const subscribe = useCallback((listener: () => void) => session?.subscribe(listener) ?? (() => {}), [session]);
  const snapshot = useCallback(() => session?.state ?? null, [session]);
  return useSyncExternalStore(subscribe, snapshot, snapshot);
}

function SourceBranch({ source, tab, session, active, hidden, open, collapsedMatch, terms, onToggle, onBrowse, onOpenQuery }:
  Pick<ExplorerProps, "onBrowse" | "onOpenQuery"> & {
    source: ExplorerSource;
    tab?: DatabaseTab;
    session?: ConsoleSession;
    active: boolean;
    hidden?: boolean;
    open: boolean;
    collapsedMatch: boolean;
    terms: string[];
    onToggle: (expanded: boolean) => void;
  }) {
  const state = useConsoleState(session);
  const tree = state?.schema ?? null;
  const type = sourceType(source);
  // Kept while the tree, the words and the database's own words are the same: the schema tree keeps the folds made under a filter only
  // while it is handed the same matches, and a source is rebuilt whenever the list, the tabs or the library change.
  const { name: sourceName, kind, environment } = source;
  const matching = useMemo(() => filterSource(tree, terms, { name: sourceName, kind, environment }), [tree, terms, sourceName, kind, environment]);
  const visible = !matching || matching.length > 0 || matches(terms, sourceSearchText(source));
  const expanded = !!tab && (matching ? !collapsedMatch : open);
  const showContents = visible && expanded;
  const name = revealHidden(source.name);
  const unavailable = sourceUnavailable(source, tab);
  const Chevron = expanded ? ChevronDown : ChevronRight;
  const KindIcon = sourceIcon(source.kind);
  const connecting = !!tab && (!state || state.status === "opening");
  const openQuery = () => { if (tab) onOpenQuery(tab.id); };
  const connectionError = state?.status !== "open" ? state?.message : null;

  return <li hidden={!visible}>
    <button type="button" className="console-tree-toggle database-workspace-source" aria-expanded={expanded}
      data-active={active} data-environment={source.environment} aria-disabled={unavailable ? true : undefined}
      title={`${name} · ${type}${unavailable ? ` · ${HOST_UNAVAILABLE}` : ""}`}
      onClick={() => onToggle(expanded)}>
      <Chevron className="size-3 shrink-0" aria-hidden="true" />
      {connecting ? <LoaderCircle className="size-3.5 shrink-0 motion-safe:animate-spin" aria-hidden="true" />
        : <KindIcon className="size-3.5 shrink-0" aria-hidden="true" />}
      <span className="database-workspace-source-label">
        <span className="console-tree-name">{name}</span>
        {unavailable && <span className="database-workspace-source-note">{HOST_UNAVAILABLE}</span>}
      </span>
      <span className="console-status-environment">{source.environment.toUpperCase()}</span>
    </button>
    <div className="database-workspace-source-content" hidden={!showContents}>
      {tab && <div className="database-workspace-source-actions">
        <button type="button" className="console-tree-toggle" aria-label={`Open SQL console for ${name}`} onClick={openQuery}>
          <SquareTerminal className="size-3.5 shrink-0" aria-hidden="true" /> SQL Console
        </button>
        <button type="button" className="console-icon-button" aria-label={`Refresh schema for ${name}`} title="Refresh schema"
          disabled={state?.status !== "open"} onClick={() => void session?.refreshSchema()}>
          <RotateCw className="size-3.5" aria-hidden="true" />
        </button>
      </div>}
      {connecting && <p className="console-schema-note" role="status">Connecting…</p>}
      {connectionError && <p className="console-schema-note" role="alert">{revealHidden(connectionError)}</p>}
      {state?.schemaError && <p className="console-schema-note" role="alert">{revealHidden(state.schemaError)}</p>}
      {tree?.truncated && <p className="console-schema-note">{TRUNCATED}</p>}
      {state?.status === "open" && !state.schemaError && (tree
        ? tree.schemas.length === 0 && <p className="console-schema-note">No schemas found.</p>
        : <p className="console-schema-note" role="status">Loading schema…</p>)}
      <SchemaTreeBranches key={tab?.id} tree={tree} matching={matching} hidden={hidden || !showContents}
        canBrowse={state?.status === "open" && !state.running} preview={active ? state?.preview ?? null : null} browseOnClick
        onBrowse={(schema, relation) => { if (tab) onBrowse(tab.id, schema, relation); }} />
    </div>
  </li>;
}

/**
 * One explorer of every saved database the console opens, beside the workspace. Expanding a database opens its console as the Databases
 * page does, or shows the console already open for it; its schemas and tables open in tabs of their own.
 */
export function DatabaseWorkspaceExplorer({ activeId, overview, hidden, sources, onBrowse, onOpenQuery }: ExplorerProps) {
  const rows = useQuery(databasesQuery);
  const tabs = useTerminalStore((state) => state.tabs);
  const activeTab = tabs.find((tab) => tab.id === activeId);
  const activeSource = activeTab?.kind === "database" ? activeTab.databaseId : null;
  const active = useConsoleState(activeId ? sources.get(activeId) : undefined);
  const previewSchema = active?.preview?.schema;
  const previewRelation = active?.preview?.relation;
  const [preferred, setPreferred] = useState<Record<string, string>>({});
  const [expansion, setExpansion] = useState<ExplorerExpansion>(() => ({ expanded: new Set(activeSource ? [activeSource] : []), collapsedMatches: new Set() }));
  const [filter, setFilter] = useState("");
  const terms = useMemo(() => searchTerms(filter), [filter]);

  const roots = useMemo(() => explorerSources(rows.data ?? [], tabs, overview), [rows.data, tabs, overview]);
  const tabBySource = sourceTabs(tabs, activeId, preferred);

  const activeRoot = activeSource === null ? undefined : roots.find((root) => root.key === activeSource);
  const activeSearch = activeRoot ? sourceSearchText(activeRoot) : null;
  useEffect(() => {
    if (activeSource === null || activeId === null) return;
    setPreferred((current) => current[activeSource] === activeId ? current : { ...current, [activeSource]: activeId });
    setExpansion((current) => {
      if (current.expanded.has(activeSource) && !current.collapsedMatches.has(activeSource)) return current;
      const collapsedMatches = new Set(current.collapsedMatches);
      collapsedMatches.delete(activeSource);
      return { expanded: new Set(current.expanded).add(activeSource), collapsedMatches };
    });
    // A table opened elsewhere clears a filter that would hide it.
    if (previewSchema !== undefined && previewRelation !== undefined && activeSearch !== null) {
      const relationPath = `${previewSchema}.${previewRelation}`;
      setFilter((current) => matches(searchTerms(current), activeSearch, relationPath) ? current : "");
    }
  }, [activeSource, activeId, activeSearch, previewSchema, previewRelation]);

  const changeFilter = (value: string) => {
    setFilter(value);
    setExpansion((current) => ({ ...current, collapsedMatches: new Set() }));
  };

  const loading = rows.isPending;
  return <aside id={DATABASE_EXPLORER_ID} className="database-workspace-explorer" hidden={hidden} aria-label="Database explorer">
    <div className="database-workspace-explorer-tools">
      <div className="database-workspace-explorer-heading">
        <h2>Databases</h2>
        <button type="button" className="console-icon-button" aria-label="Collapse all databases" title="Collapse all"
          onClick={() => { setFilter(""); setExpansion({ expanded: new Set(), collapsedMatches: new Set() }); }}>
          <ListCollapse className="size-3.5" aria-hidden="true" />
        </button>
      </div>
      <div className="console-schema-filter">
        <Search className="size-3.5" aria-hidden="true" />
        <input type="search" aria-label="Filter databases and objects" placeholder="Filter…" autoComplete="off" value={filter}
          onChange={(event) => changeFilter(event.target.value)} />
      </div>
    </div>
    <div className="database-workspace-tree">
      {rows.isError && <p className="console-schema-note" role="alert">{revealHidden(errorMessage(rows.error))}</p>}
      {loading && roots.length === 0 && <p className="console-schema-note" role="status">Loading databases…</p>}
      {!loading && !rows.isError && roots.length === 0 && <p className="console-schema-note">No databases saved.</p>}
      <ul className="console-tree database-workspace-sources">
        {roots.map((source) => {
          const tab = tabBySource.get(source.key);
          return <SourceBranch key={source.key} source={source} tab={tab} session={tab ? sources.get(tab.id) : undefined}
            active={!!tab && tab.id === activeId} hidden={hidden} open={expansion.expanded.has(source.key)}
            collapsedMatch={expansion.collapsedMatches.has(source.key)} terms={terms}
            onToggle={(open) => setExpansion(toggleSource(expansion, source, tab, open, terms.length > 0))}
            onBrowse={onBrowse} onOpenQuery={onOpenQuery} />;
        })}
      </ul>
      {!loading && roots.length > 0 && terms.length > 0 && <p className="console-schema-note database-workspace-no-matches" role="status">No matching objects.</p>}
    </div>
  </aside>;
}

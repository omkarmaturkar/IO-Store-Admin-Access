// Devices: every laptop, from the agents and from Intune.
import { useEffect, useRef, useState } from "react";
import { api, failed, toast } from "../lib/api";
import { hm, plural, when } from "../lib/format";
import { keepAddress, useAlive, useNav, usePageRefresh, usePanel } from "../lib/panel";
import type { IntuneInfo, Paged } from "../lib/types";
import { Icon } from "../lib/icons";
import { useInstallApp } from "../lib/admintime";
import { ActButton, ChipGroup, ComplianceCell, DeviceLink, Pager, SearchBox, SortTh, StatusDot } from "../lib/ui";

interface DeviceRow {
  id: number; name: string; kind?: string; model?: string | null; status?: string; online?: boolean; offline_text?: string | null;
  person?: { id: number; name: string } | null; problems: string[];
  flags: { defender: boolean | null; bitlocker: boolean | null; firewall: boolean | null };
  intune?: IntuneInfo | null; windows?: string | null; last_seen_utc?: string | null;
  agent_version?: string | null; older?: boolean;
  removed_utc?: string | null; removed_text?: string | null;
  old_problems?: string[]; fresh?: boolean; still_trying_utc?: string | null; can_bring_back?: boolean;
  not_reporting?: { since_utc: string; intune_utc: string; days: number } | null;
}
interface DevicesAnswer extends Paged<DeviceRow> {
  counts: { all: number; online: number; offline: number; problems: number; admins: number; older?: number; no_agent: number;
    noncompliant: number; removed: number; not_reporting?: number; still_trying?: number };
  newest_version?: string;
}

/** the IO Store version on the laptop (rc.43); an older one than the newest on a laptop in use is marked */
function VersionCell({ r, newest }: { r: DeviceRow; newest: string }) {
  if (r.kind === "intune" || (r.status && r.status !== "active")) return <span className="muted">-</span>;
  if (!r.agent_version) return <span className="muted">Not reported</span>;
  if (r.older) return <span className="dot warn" title={"Older than " + newest + ": Intune updates it"}>{r.agent_version}
    <span className="sr">, older than {newest}</span></span>;
  return <>{r.agent_version}</>;
}

interface JoinRow {
  id: number; name: string; serial: string; model: string; os_version: string; person: string; why: string; status: string;
  status_text: string; created_utc: string; seen_utc: string; tries: number; decided_utc?: string | null; decided_by?: string | null;
  device_id?: number | null; address: string;
}

/** laptops that could not prove they are the company's (no Windows device proof): IT allows or refuses each one */
function WaitingToJoin({ rows, reload }: { rows: JoinRow[]; reload(): void }) {
  const { me } = usePanel();
  const canAct = me.role === "owner" || me.role === "approver";
  const waiting = rows.filter((r) => r.status === "waiting");
  const decide = (r: JoinRow, what: "allow" | "refuse") => api<{ status: string }>("POST", "/api/admin/joins/" + r.id + "/" + what)
    .then(() => { toast(what === "allow" ? r.name + " joins now" : r.name + " is refused"); reload(); });
  return (
    <section className="card box" aria-label="Waiting to join">
      <div className="sechead"><h2>{"Waiting to join"}{waiting.length ? <span className="muted" style={{ fontWeight: 400, marginLeft: "6px" }}>{String(waiting.length)}</span> : null}</h2></div>
      <p className="sub">{"Laptops join by themselves when their Windows device certificate shows they are Info Origin laptops " +
        "(Microsoft Entra ID and Intune). These could not show it. Allow one only when you know the laptop: it joins within 5 minutes."}</p>
      <div className="tablebox flat">
        <table className="t">
          <thead><tr><th scope="col">Laptop</th><th scope="col">User</th><th scope="col">Why it waits</th><th scope="col">Asked</th>
            <th scope="col"><span className="sr">Decide</span></th></tr></thead>
          <tbody>{rows.map((r) => (
            <tr key={r.id}>
              <th scope="row"><div className="lastcell">{r.device_id && r.status === "joined" ? <DeviceLink id={r.device_id} name={r.name} /> : <b style={{ fontWeight: 500 }}>{r.name}</b>}
                <span className="small">{[r.model, r.serial ? "serial " + r.serial : ""].filter(Boolean).join(", ")}</span></div></th>
              <td>{r.person || <span className="muted">Nobody signed in</span>}</td>
              <td><span className="small">{r.why || "-"}</span></td>
              <td><span className="small nw">{when(r.created_utc)}</span>{r.status !== "waiting" ? <span className="small" style={{ display: "block" }}>{r.status_text + (r.decided_by ? " by " + r.decided_by : "")}</span> : null}</td>
              <td className="num"><div style={{ display: "flex", gap: "8px", justifyContent: "flex-end", flexWrap: "nowrap" }}>
                {r.status === "waiting" || r.status === "refused" ? <ActButton className="btn primary small" label="Allow" disabled={!canAct}
                  confirm={"Allow " + r.name + " to join? It gets the IO Store and reports to this panel."} run={() => decide(r, "allow")} /> : null}
                {r.status === "waiting" ? <ActButton className="btn danger small" label="Refuse" disabled={!canAct}
                  confirm={"Refuse " + r.name + "? It can't join. You can still allow it later here."} run={() => decide(r, "refuse")} /> : null}
              </div></td>
            </tr>
          ))}</tbody>
        </table>
      </div>
      {!canAct ? <span className="small muted">An IT owner or approver allows or refuses laptops.</span> : null}
    </section>
  );
}

function HealthCell({ r }: { r: DeviceRow }) {
  if (r.status !== "active") return <span className="muted">Removed</span>;
  if (r.problems.length) return <span className="dot bad">{r.problems.join(", ")}</span>;
  // rc.51: what it said at its last report, more than an hour ago: it may be fixed since (grey, not red)
  if (r.old_problems && r.old_problems.length) return (
    <span className="oldhealth" title="From the laptop's last report: it may be fixed since. It is checked again when the laptop reports.">
      <span className="dot off">{r.old_problems.join(", ")}</span>
      <span className="small" style={{ display: "block" }}>{"at the last report, " + when(r.last_seen_utc)}</span></span>);
  if (r.fresh === false) return <span className="muted">{"All good at the last report"}</span>;
  const f = r.flags;
  if (f.defender === null && f.bitlocker === null && f.firewall === null) return <span className="muted">Not reported yet</span>;
  return <span className="dot">All good</span>;
}

function StatusCell({ r }: { r: DeviceRow }) {
  if (r.kind === "intune") return <span className="dot off">Agent not installed</span>;
  if (r.status !== "active") return (
    <span><span className="dot off">{(r.removed_text || "Removed") + (r.removed_utc ? " " + when(r.removed_utc) : "")}</span>
      {r.still_trying_utc ? <span className="small" style={{ display: "block" }}>
        {"IO Store on it still tries to report (" + when(r.still_trying_utc) + ")"}</span> : null}</span>);
  if (r.not_reporting) return (
    <span title={"IO Store last reported " + when(r.not_reporting.since_utc) + ". Intune saw the laptop " +
      when(r.not_reporting.intune_utc) + ": IO Store may be stopped, removed or broken, or the laptop is away from the office network and the VPN."}>
      <span className="dot warn">IO Store not reporting</span>
      <span className="small" style={{ display: "block" }}>{"Intune saw it " + when(r.not_reporting.intune_utc)}</span></span>);
  return <StatusDot online={r.online} offlineText={r.offline_text} />;
}

/** rc.51: one action on the ticked laptops; the answer says how each went */
function BulkBar({ ids, rows, role, done }: { ids: number[]; rows: DeviceRow[]; role: string; done(): void }) {
  const names = (list: number[]) => list.map((i) => (rows.find((r) => r.id === i) || { name: "#" + i }).name);
  const go = (action: string, words: string) => api<{ done: number[]; failed: { id: number; why: string }[] }>(
    "POST", "/api/admin/devices/bulk", { action, ids }).then((r) => {
    const bad = r.failed.map((f) => names([f.id])[0] + " (" + f.why + ")");
    toast(words + ": " + plural(r.done.length, "laptop") + (bad.length ? ". Not done: " + bad.join("; ") : ""));
    done();
  });
  const owner = role === "owner";
  const removed = rows.filter((r) => ids.includes(r.id) && r.status !== "active").length;
  const installApp = useInstallApp();
  const liveIds = ids.filter((i) => rows.some((r) => r.id === i && r.status === "active"));
  return (
    <div className="bulkbar card" role="region" aria-label="Ticked laptops">
      <b style={{ fontWeight: 500 }}>{plural(ids.length, "laptop") + " ticked"}</b>
      <button type="button" className="btn small primary" disabled={!liveIds.length}
        onClick={() => installApp({ deviceIds: liveIds, names: names(liveIds), onDone: done })}>Install an app</button>
      <ActButton className="btn small" label="Check the agent" disabled={removed === ids.length}
        run={() => go("check", "Asked to check")} />
      <ActButton className="btn small" label="Update their apps" disabled={removed === ids.length}
        title="Updates every app (not from the IO Store) that has a newer version, as SYSTEM, on each ticked laptop"
        run={() => go("update", "Updates started")} />
      {owner ? <ActButton className="btn small danger" label="Remove" disabled={removed === ids.length}
        confirm={"Remove " + plural(ids.length - removed, "laptop") + " from the panel? Their agents stop reporting (Bring back undoes it). History is kept."}
        run={() => go("remove", "Removed")} /> : null}
      {owner && removed ? <ActButton className="btn small" label="Bring back" run={() => go("bring_back", "Brought back")} /> : null}
    </div>
  );
}

export function DevicesPage({ params }: { params: Record<string, string> }) {
  useNav("devices");
  const { me, refreshSummary } = usePanel();
  const alive = useAlive();
  const mayAct = me.role === "owner" || me.role === "approver";
  const [filter, setFilter] = useState(params.filter || "all");
  const [q, setQ] = useState(params.q || "");
  const [offset, setOffset] = useState(0);
  const [sort, setSort] = useState(params.sort || "");
  const [desc, setDesc] = useState(params.desc === "1");
  const [ticked, setTicked] = useState<Record<number, boolean>>({});
  const [d, setD] = useState<DevicesAnswer | null>(null);
  const [joins, setJoins] = useState<JoinRow[]>([]);
  const [updatedAt, setUpdatedAt] = useState<Date | null>(null);
  const state = useRef({ filter, q, offset, sort, desc });
  state.current = { filter, q, offset, sort, desc };

  useEffect(() => { keepAddress("devices", { filter: filter !== "all" ? filter : "", q, sort, desc: desc ? "1" : "" }); }, [filter, q, sort, desc]);
  useEffect(() => { setTicked({}); }, [filter, q, offset]);
  const listQuery = () => "filter=" + encodeURIComponent(filter) + "&q=" + encodeURIComponent(q) +
    (sort ? "&sort=" + sort + (desc ? "&desc=1" : "") : "");

  async function load(background: boolean): Promise<void> {
    const s = state.current;
    const r = await api<DevicesAnswer>("GET", "/api/admin/devices?filter=" + encodeURIComponent(s.filter) + "&q=" +
      encodeURIComponent(s.q) + "&limit=100&offset=" + s.offset + (s.sort ? "&sort=" + s.sort + (s.desc ? "&desc=1" : "") : ""),
      undefined, background);
    if (alive.current) { setD(r); setUpdatedAt(new Date()); }
    const j = await api<{ rows: JoinRow[] }>("GET", "/api/admin/joins", undefined, true).catch(() => ({ rows: [] as JoinRow[] }));
    if (alive.current) setJoins(j.rows || []);
  }
  useEffect(() => { load(false).catch(failed); /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, [filter, q, offset, sort, desc]);
  const onSort = (k: string, dsc: boolean) => { setSort(k); setDesc(dsc); setOffset(0); };
  const pickable = d ? d.rows.filter((r) => r.kind !== "intune") : [];
  const tickedIds = pickable.filter((r) => ticked[r.id]).map((r) => r.id);
  usePageRefresh(() => Promise.all([load(true), refreshSummary(true)]));

  const c = d ? d.counts : null;
  return (
    <div className="sect" style={{ gap: "24px" }}>
      <div className="head"><div><h1>Devices</h1>
        <div className="sub">{c && updatedAt ? plural(c.all, "laptop") + ", " + c.online + " online" +
          (c.no_agent ? ", " + c.no_agent + " without the agent" : "") + ", updated " + hm(updatedAt) : "Loading..."}</div></div>
        <div className="headright">
          <SearchBox id="dq" label="Search laptops" placeholder="Search laptop, user, model, serial or version" value={q}
            onInput={(v) => { setQ(v); setOffset(0); }} />
          <a className="btn" download="" href={"/api/admin/devices.csv?" + listQuery()}
            title="Every laptop of this list (filter, search and sort as shown) as a CSV file for Excel">
            <Icon name="download" />Download list</a></div></div>
      {joins.length ? <WaitingToJoin rows={joins} reload={() => { load(true).catch(failed); refreshSummary(true).catch(() => undefined); }} /> : null}
      <div>{c ? (
        <ChipGroup label="Show" selected={filter} onPick={(key) => { setFilter(key); setOffset(0); }} items={[
          { key: "all", label: "All", count: c.all }, { key: "online", label: "Online", count: c.online },
          { key: "offline", label: "Offline", count: c.offline }, { key: "problems", label: "Health problems", count: c.problems },
          { key: "admins", label: "Extra admins", count: c.admins },
          { key: "older", label: "Older IO Store", count: c.older || 0 },
          { key: "no_agent", label: "Agent not installed", count: c.no_agent },
          { key: "noncompliant", label: "Not compliant", count: c.noncompliant },
          { key: "not_reporting", label: "IO Store not reporting", count: c.not_reporting || 0 },
          { key: "removed", label: "Removed", count: c.removed },
          ...(c.still_trying ? [{ key: "still_trying", label: "Removed, still trying", count: c.still_trying }] : []),
        ]} />
      ) : null}</div>
      <div className="tablebox">{d && c ? (!d.rows.length ? (
        <div className="empty">{q ? "No laptop matches \u201c" + q + "\u201d"
          : c.all || filter === "removed" ? "No laptops in this list"
          : "No laptops yet. Connect Microsoft 365 in Settings to list every company laptop, and install the IO Store package on them: they join by themselves."}</div>
      ) : (
        <table className="t">
          <thead><tr>
            {mayAct ? <th scope="col" className="sel"><input type="checkbox" aria-label="Tick every laptop on this page"
              checked={pickable.length > 0 && tickedIds.length === pickable.length}
              onChange={(e) => { const on = e.currentTarget.checked; const next: Record<number, boolean> = {};
                if (on) pickable.forEach((r) => { next[r.id] = true; }); setTicked(next); }} /></th> : null}
            <SortTh k="name" label="Laptop" sort={sort} desc={desc} onSort={onSort} />
            <SortTh k="person" label="User" sort={sort} desc={desc} onSort={onSort} />
            <SortTh k="status" label="Status" sort={sort} desc={desc} onSort={onSort} />
            <SortTh k="health" label="Health" sort={sort} desc={desc} onSort={onSort} />
            <SortTh k="intune" label="Intune" sort={sort} desc={desc} onSort={onSort} />
            <SortTh k="windows" label="Windows" sort={sort} desc={desc} onSort={onSort} />
            <SortTh k="version" label="IO Store" sort={sort} desc={desc} onSort={onSort} />
            <SortTh k="last" label="Last report" sort={sort} desc={desc} onSort={onSort} />
          </tr></thead>
          <tbody>{d.rows.map((r) => (
            <tr key={(r.kind || "agent") + r.id} className={ticked[r.id] && r.kind !== "intune" ? "picked" : undefined}>
              {mayAct ? <td className="sel">{r.kind !== "intune" ? <input type="checkbox" aria-label={"Tick " + r.name}
                checked={!!ticked[r.id]} onChange={(e) => { const on = e.currentTarget.checked;
                  setTicked((t) => ({ ...t, [r.id]: on })); }} /> : null}</td> : null}
              <th scope="row"><div className="lastcell"><DeviceLink id={r.id} name={r.name} kind={r.kind} /><span className="small">{r.model || ""}</span></div></th>
              <td>{r.person ? <a href={"#/person/" + r.person.id}>{r.person.name}</a> : <span className="muted">Nobody yet</span>}</td>
              <td><StatusCell r={r} /></td>
              <td>{r.kind === "intune" ? <span className="muted">Needs the agent</span> : <HealthCell r={r} />}</td>
              <td><ComplianceCell i={r.intune} /></td>
              <td>{r.windows || ""}</td>
              <td className="nw"><VersionCell r={r} newest={d.newest_version || ""} /></td>
              <td>{r.last_seen_utc ? when(r.last_seen_utc) : <span className="muted">{r.kind === "intune" ? "-" : "Never"}</span>}</td>
            </tr>
          ))}</tbody>
        </table>
      )) : null}</div>
      {mayAct && tickedIds.length ? <BulkBar ids={tickedIds} rows={pickable} role={me.role}
        done={() => { setTicked({}); load(true).catch(failed); refreshSummary(true).catch(() => undefined); }} /> : null}
      {d && d.rows.length ? <Pager d={d} go={(o) => setOffset(o)} /> : <div className="pager" />}
    </div>
  );
}

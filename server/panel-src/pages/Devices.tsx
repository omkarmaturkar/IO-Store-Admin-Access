// Devices: every laptop, from the agents and from Intune.
import { useEffect, useRef, useState } from "react";
import { api, failed, toast } from "../lib/api";
import { hm, plural, when } from "../lib/format";
import { keepAddress, useAlive, useNav, usePageRefresh, usePanel } from "../lib/panel";
import type { IntuneInfo, Paged } from "../lib/types";
import { ActButton, ChipGroup, ComplianceCell, DeviceLink, Pager, SearchBox, StatusDot } from "../lib/ui";

interface DeviceRow {
  id: number; name: string; kind?: string; model?: string | null; status?: string; online?: boolean; offline_text?: string | null;
  person?: { id: number; name: string } | null; problems: string[];
  flags: { defender: boolean | null; bitlocker: boolean | null; firewall: boolean | null };
  intune?: IntuneInfo | null; windows?: string | null; last_seen_utc?: string | null;
  agent_version?: string | null; older?: boolean;
  removed_utc?: string | null; removed_text?: string | null;
}
interface DevicesAnswer extends Paged<DeviceRow> {
  counts: { all: number; online: number; offline: number; problems: number; admins: number; older?: number; no_agent: number;
    noncompliant: number; removed: number };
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
  const f = r.flags;
  if (f.defender === null && f.bitlocker === null && f.firewall === null) return <span className="muted">Not reported yet</span>;
  return <span className="dot">All good</span>;
}

export function DevicesPage({ params }: { params: Record<string, string> }) {
  useNav("devices");
  const { refreshSummary } = usePanel();
  const alive = useAlive();
  const [filter, setFilter] = useState(params.filter || "all");
  const [q, setQ] = useState(params.q || "");
  const [offset, setOffset] = useState(0);
  const [d, setD] = useState<DevicesAnswer | null>(null);
  const [joins, setJoins] = useState<JoinRow[]>([]);
  const [updatedAt, setUpdatedAt] = useState<Date | null>(null);
  const state = useRef({ filter, q, offset });
  state.current = { filter, q, offset };

  useEffect(() => { keepAddress("devices", { filter: filter !== "all" ? filter : "", q }); }, [filter, q]);

  async function load(background: boolean): Promise<void> {
    const s = state.current;
    const r = await api<DevicesAnswer>("GET", "/api/admin/devices?filter=" + encodeURIComponent(s.filter) + "&q=" +
      encodeURIComponent(s.q) + "&limit=100&offset=" + s.offset, undefined, background);
    if (alive.current) { setD(r); setUpdatedAt(new Date()); }
    const j = await api<{ rows: JoinRow[] }>("GET", "/api/admin/joins", undefined, true).catch(() => ({ rows: [] as JoinRow[] }));
    if (alive.current) setJoins(j.rows || []);
  }
  useEffect(() => { load(false).catch(failed); /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, [filter, q, offset]);
  usePageRefresh(() => Promise.all([load(true), refreshSummary(true)]));

  const c = d ? d.counts : null;
  return (
    <div className="sect" style={{ gap: "24px" }}>
      <div className="head"><div><h1>Devices</h1>
        <div className="sub">{c && updatedAt ? plural(c.all, "laptop") + ", " + c.online + " online" +
          (c.no_agent ? ", " + c.no_agent + " without the agent" : "") + ", updated " + hm(updatedAt) : "Loading..."}</div></div>
        <SearchBox id="dq" label="Search laptops" placeholder="Search laptop, user, model, serial or version" value={q}
          onInput={(v) => { setQ(v); setOffset(0); }} /></div>
      {joins.length ? <WaitingToJoin rows={joins} reload={() => { load(true).catch(failed); refreshSummary(true).catch(() => undefined); }} /> : null}
      <div>{c ? (
        <ChipGroup label="Show" selected={filter} onPick={(key) => { setFilter(key); setOffset(0); }} items={[
          { key: "all", label: "All", count: c.all }, { key: "online", label: "Online", count: c.online },
          { key: "offline", label: "Offline", count: c.offline }, { key: "problems", label: "Health problems", count: c.problems },
          { key: "admins", label: "Extra admins", count: c.admins },
          { key: "older", label: "Older IO Store", count: c.older || 0 },
          { key: "no_agent", label: "Agent not installed", count: c.no_agent },
          { key: "noncompliant", label: "Not compliant", count: c.noncompliant },
          { key: "removed", label: "Removed", count: c.removed },
        ]} />
      ) : null}</div>
      <div className="tablebox">{d && c ? (!d.rows.length ? (
        <div className="empty">{q ? "No laptop matches \u201c" + q + "\u201d"
          : c.all || filter === "removed" ? "No laptops in this list"
          : "No laptops yet. Connect Microsoft 365 in Settings to list every company laptop, and install the IO Store package on them: they join by themselves."}</div>
      ) : (
        <table className="t">
          <thead><tr>
            <th scope="col">Laptop</th><th scope="col">User</th><th scope="col">Status</th><th scope="col">Health</th>
            <th scope="col">Intune</th><th scope="col">Windows</th><th scope="col">IO Store</th><th scope="col">Last report</th>
          </tr></thead>
          <tbody>{d.rows.map((r) => (
            <tr key={(r.kind || "agent") + r.id}>
              <th scope="row"><div className="lastcell"><DeviceLink id={r.id} name={r.name} kind={r.kind} /><span className="small">{r.model || ""}</span></div></th>
              <td>{r.person ? <a href={"#/person/" + r.person.id}>{r.person.name}</a> : <span className="muted">Nobody yet</span>}</td>
              <td>{r.kind === "intune" ? <span className="dot off">Agent not installed</span>
                : r.status === "active" ? <StatusDot online={r.online} offlineText={r.offline_text} />
                : <span className="dot off">{(r.removed_text || "Removed") + (r.removed_utc ? " " + when(r.removed_utc) : "")}</span>}</td>
              <td>{r.kind === "intune" ? <span className="muted">Needs the agent</span> : <HealthCell r={r} />}</td>
              <td><ComplianceCell i={r.intune} /></td>
              <td>{r.windows || ""}</td>
              <td className="nw"><VersionCell r={r} newest={d.newest_version || ""} /></td>
              <td>{r.last_seen_utc ? when(r.last_seen_utc) : <span className="muted">{r.kind === "intune" ? "-" : "Never"}</span>}</td>
            </tr>
          ))}</tbody>
        </table>
      )) : null}</div>
      {d && d.rows.length ? <Pager d={d} go={(o) => setOffset(o)} /> : <div className="pager" />}
    </div>
  );
}

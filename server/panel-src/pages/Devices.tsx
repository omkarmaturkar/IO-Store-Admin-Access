// Devices: every laptop, from the agents and from Intune.
import { useEffect, useRef, useState } from "react";
import { api, failed } from "../lib/api";
import { hm, plural, when } from "../lib/format";
import { keepAddress, useAlive, useNav, usePageRefresh, usePanel } from "../lib/panel";
import type { IntuneInfo, Paged } from "../lib/types";
import { ChipGroup, ComplianceCell, DeviceLink, Pager, SearchBox, StatusDot } from "../lib/ui";

interface DeviceRow {
  id: number; name: string; kind?: string; model?: string | null; status?: string; online?: boolean; offline_text?: string | null;
  person?: { id: number; name: string } | null; problems: string[];
  flags: { defender: boolean | null; bitlocker: boolean | null; firewall: boolean | null };
  intune?: IntuneInfo | null; windows?: string | null; last_seen_utc?: string | null;
}
interface DevicesAnswer extends Paged<DeviceRow> {
  counts: { all: number; online: number; offline: number; problems: number; admins: number; no_agent: number; noncompliant: number; removed: number };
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
  const [updatedAt, setUpdatedAt] = useState<Date | null>(null);
  const state = useRef({ filter, q, offset });
  state.current = { filter, q, offset };

  useEffect(() => { keepAddress("devices", { filter: filter !== "all" ? filter : "", q }); }, [filter, q]);

  async function load(background: boolean): Promise<void> {
    const s = state.current;
    const r = await api<DevicesAnswer>("GET", "/api/admin/devices?filter=" + encodeURIComponent(s.filter) + "&q=" +
      encodeURIComponent(s.q) + "&limit=100&offset=" + s.offset, undefined, background);
    if (alive.current) { setD(r); setUpdatedAt(new Date()); }
  }
  useEffect(() => { load(false).catch(failed); /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, [filter, q, offset]);
  usePageRefresh(() => Promise.all([load(true), refreshSummary(true)]));

  const c = d ? d.counts : null;
  return (
    <div className="sect" style={{ gap: "24px" }}>
      <div className="head"><div><h1>Devices</h1>
        <div className="sub">{c && updatedAt ? plural(c.all, "laptop") + ", " + c.online + " online" +
          (c.no_agent ? ", " + c.no_agent + " without the agent" : "") + ", updated " + hm(updatedAt) : "Loading..."}</div></div>
        <SearchBox id="dq" label="Search laptops" placeholder="Search laptop, user, model or serial" value={q}
          onInput={(v) => { setQ(v); setOffset(0); }} /></div>
      <div>{c ? (
        <ChipGroup label="Show" selected={filter} onPick={(key) => { setFilter(key); setOffset(0); }} items={[
          { key: "all", label: "All", count: c.all }, { key: "online", label: "Online", count: c.online },
          { key: "offline", label: "Offline", count: c.offline }, { key: "problems", label: "Health problems", count: c.problems },
          { key: "admins", label: "Extra admins", count: c.admins },
          { key: "no_agent", label: "Agent not installed", count: c.no_agent },
          { key: "noncompliant", label: "Not compliant", count: c.noncompliant },
          { key: "removed", label: "Removed", count: c.removed },
        ]} />
      ) : null}</div>
      <div className="tablebox">{d && c ? (!d.rows.length ? (
        <div className="empty">{q ? "No laptop matches \u201c" + q + "\u201d"
          : c.all || filter === "removed" ? "No laptops in this list"
          : "No laptops yet. Connect Intune in Settings to list every company laptop, and install the agent with a laptop code."}</div>
      ) : (
        <table className="t">
          <thead><tr>
            <th scope="col">Laptop</th><th scope="col">User</th><th scope="col">Status</th><th scope="col">Health</th>
            <th scope="col">Intune</th><th scope="col">Windows</th><th scope="col">Last report</th>
          </tr></thead>
          <tbody>{d.rows.map((r) => (
            <tr key={(r.kind || "agent") + r.id}>
              <th scope="row"><div className="lastcell"><DeviceLink id={r.id} name={r.name} kind={r.kind} /><span className="small">{r.model || ""}</span></div></th>
              <td>{r.person ? <a href={"#/person/" + r.person.id}>{r.person.name}</a> : <span className="muted">Nobody yet</span>}</td>
              <td>{r.kind === "intune" ? <span className="dot off">Agent not installed</span>
                : r.status === "active" ? <StatusDot online={r.online} offlineText={r.offline_text} /> : <span className="dot off">Removed</span>}</td>
              <td>{r.kind === "intune" ? <span className="muted">Needs the agent</span> : <HealthCell r={r} />}</td>
              <td><ComplianceCell i={r.intune} /></td>
              <td>{r.windows || ""}</td>
              <td>{r.last_seen_utc ? when(r.last_seen_utc) : <span className="muted">{r.kind === "intune" ? "-" : "Never"}</span>}</td>
            </tr>
          ))}</tbody>
        </table>
      )) : null}</div>
      {d && d.rows.length ? <Pager d={d} go={(o) => setOffset(o)} /> : <div className="pager" />}
    </div>
  );
}

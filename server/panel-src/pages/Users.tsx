// Users: everyone with a laptop (from the agents and from Intune), filtered and searched.
import { useEffect, useRef, useState } from "react";
import { api, failed } from "../lib/api";
import { hm, plural, when } from "../lib/format";
import { keepAddress, useAlive, usePageRefresh, usePanel } from "../lib/panel";
import type { AdminState, Paged } from "../lib/types";
import { Icon } from "../lib/icons";
import { AdminTimeActions, EndAllAdminTime, useGiveAdminTime } from "../lib/admintime";
import { AdminCell, ChipGroup, DeviceLink, Pager, SearchBox, SortTh, StatusDot } from "../lib/ui";

interface PersonRow {
  id: number; initials: string; name: string; upn: string; department?: string | null; job_title?: string | null;
  devices: { id: number; name: string; kind?: string }[]; has_agent?: boolean; online?: boolean; offline_text?: string | null;
  admin?: AdminState | null; last?: { summary: string; ts_utc: string; severity?: string } | null;
}
interface PeopleAnswer extends Paged<PersonRow> {
  counts: { all: number; admin_now: number; waiting: number; alerts: number; offline: number; no_agent: number };
}

export function UsersPage({ params }: { params: Record<string, string> }) {
  const { me, refreshSummary, markNav } = usePanel();
  const give = useGiveAdminTime();
  const alive = useAlive();
  const [filter, setFilter] = useState(params.filter || "all");
  const [q, setQ] = useState(params.q || "");
  const [offset, setOffset] = useState(0);
  const [sort, setSort] = useState(params.sort || "");
  const [desc, setDesc] = useState(params.desc === "1");
  const [d, setD] = useState<PeopleAnswer | null>(null);
  const [sub, setSub] = useState("Loading...");
  const state = useRef({ filter, q, offset, sort, desc });
  state.current = { filter, q, offset, sort, desc };

  useEffect(() => {
    keepAddress("users", { filter: filter !== "all" ? filter : "", q, sort, desc: desc ? "1" : "" });
    markNav(filter === "admin_now" ? "adminnow" : "users");
  }, [filter, q, sort, desc, markNav]);
  const onSort = (k: string, dsc: boolean) => { setSort(k); setDesc(dsc); setOffset(0); };
  const listQuery = () => "filter=" + encodeURIComponent(filter) + "&q=" + encodeURIComponent(q) +
    (sort ? "&sort=" + sort + (desc ? "&desc=1" : "") : "");

  async function loadList(background: boolean): Promise<void> {
    const s = state.current;
    const url = "/api/admin/people?filter=" + encodeURIComponent(s.filter) + "&q=" + encodeURIComponent(s.q) +
      "&limit=50&offset=" + s.offset + (s.sort ? "&sort=" + s.sort + (s.desc ? "&desc=1" : "") : "");
    const r = await api<PeopleAnswer>("GET", url, undefined, background);
    if (alive.current) setD(r);
  }
  async function loadAll(background: boolean): Promise<void> {
    const [s] = await Promise.all([refreshSummary(background), loadList(background)]);
    if (alive.current) setSub(plural(s.people || 0, "user") + ", " + plural(s.laptops || 0, "laptop") + ", updated " + hm(new Date()));
  }
  useEffect(() => { loadAll(false).catch(failed); /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, []);
  // a new filter, search or page: the list again
  const first = useRef(true);
  useEffect(() => {
    if (first.current) { first.current = false; return; }
    loadList(false).catch(failed);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [filter, q, offset, sort, desc]);
  usePageRefresh(() => loadAll(true));

  const counts = d ? d.counts : null;
  return (
    <div className="sect" style={{ gap: "24px" }}>
      <div className="head"><div><h1>Users</h1><div className="sub">{sub}</div></div>
        <div className="headright">
          <SearchBox id="q" label="Search users or laptops" placeholder="Search name, email or laptop" value={q}
            onInput={(v) => { setQ(v); setOffset(0); }} />
          {filter === "admin_now" && me.role === "owner" ? <button type="button" className="btn"
            onClick={() => give({ onDone: () => { loadAll(true).catch(failed); } })}>Give admin time</button> : null}
          {filter === "admin_now" && counts ? <EndAllAdminTime count={counts.admin_now} onDone={() => { loadAll(true).catch(failed); }} /> : null}
          <a className="btn" download="" href={"/api/admin/people.csv?" + listQuery()}
            title="Everyone in this list (filter, search and sort as shown) as a CSV file for Excel">
            <Icon name="download" />Download list</a></div></div>
      <div>{counts ? (
        <ChipGroup label="Show" selected={filter} onPick={(key) => { setFilter(key); setOffset(0); }} items={[
          { key: "all", label: "Everyone", count: counts.all },
          { key: "admin_now", label: "Admin time now", count: counts.admin_now },
          { key: "waiting", label: "Waiting for IT", count: counts.waiting },
          { key: "alerts", label: "Alerts", count: counts.alerts },
          { key: "offline", label: "Offline", count: counts.offline },
          { key: "no_agent", label: "Agent not installed", count: counts.no_agent },
        ]} />
      ) : null}</div>
      <div className="tablebox">{d ? (!d.rows.length ? (
        <div className="empty">{q ? "Nobody matches \u201c" + q + "\u201d"
          : d.counts.all ? "Nobody in this list right now"
          : "No users yet. Users appear when the agent is installed on their laptop, or when Intune is connected in Settings."}</div>
      ) : (
        <table className="t stackphone">
          <thead><tr>
            <SortTh k="name" label="User" sort={sort} desc={desc} onSort={onSort} />
            <SortTh k="department" label="Department" className="opt" sort={sort} desc={desc} onSort={onSort} />
            <SortTh k="laptop" label="Laptop" sort={sort} desc={desc} onSort={onSort} />
            <SortTh k="status" label="Status" sort={sort} desc={desc} onSort={onSort} />
            <SortTh k="admin" label="Admin time" sort={sort} desc={desc} onSort={onSort} />
            <SortTh k="last" label="Last thing that happened" sort={sort} desc={desc} onSort={onSort} />
          </tr></thead>
          <tbody>{d.rows.map((r) => (
            <tr key={r.id}>
              <th scope="row"><a className="who" href={"#/person/" + r.id}><span className="av2" aria-hidden="true">{r.initials}</span>
                <span><b>{r.name}</b><span className="small">{r.upn}</span></span></a></th>
              <td className="opt">{r.department ? <div className="lastcell"><span>{r.department}</span>
                {r.job_title ? <span className="small">{r.job_title}</span> : null}</div> : <span className="muted">-</span>}</td>
              <td>{r.devices.length ? (
                <div className="lastcell"><DeviceLink id={r.devices[0].id} name={r.devices[0].name} kind={r.devices[0].kind} />
                  {r.devices.length > 1 ? <span className="small">{"+" + plural(r.devices.length - 1, "more laptop")}</span> : null}</div>
              ) : <span className="muted">No laptop yet</span>}</td>
              <td>{r.has_agent ? <StatusDot online={r.online} offlineText={r.offline_text} /> : <span className="dot off">{r.offline_text}</span>}</td>
              <td className="admcol"><AdminCell a={r.admin} />
                {r.admin && r.admin.state === "active" && r.admin.session_id ? <AdminTimeActions small sessionId={r.admin.session_id}
                  who={r.name + (r.admin.device_name ? " on " + r.admin.device_name : "")} onDone={() => { loadAll(true).catch(failed); }} /> : null}
                {r.admin && r.admin.state === "waiting" && r.admin.request_id ? <a className="btn small" style={{ marginTop: "6px" }}
                  href={"#/approvals?r=" + r.admin.request_id}>Decide</a> : null}</td>
              <td>{r.last ? (
                <div className={"lastcell" + (r.last.severity === "alert" ? " alert" : "")}><span>{r.last.summary}</span>
                  <span className="small">{when(r.last.ts_utc)}</span></div>
              ) : <span className="muted">Nothing yet</span>}</td>
            </tr>
          ))}</tbody>
        </table>
      )) : null}</div>
      {d && d.rows.length ? <Pager d={d} go={(o) => setOffset(o)} /> : <div className="pager" />}
    </div>
  );
}

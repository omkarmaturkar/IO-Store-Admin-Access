// Alerts (the queue). One row per problem per laptop. New -> Being handled (acknowledged) -> Resolved (by IT, or by
// itself when the laptop is fine again). Repeats are counted in "Times", not listed again.
import { useEffect, useRef, useState } from "react";
import { api, failed, toast } from "../lib/api";
import { EventLine } from "../lib/events";
import { fmtNum, when } from "../lib/format";
import { useAlive, useNav, usePageRefresh, usePanel } from "../lib/panel";
import type { EventRow } from "../lib/types";
import { ActButton, ChipGroup, Fact, PageHead, SearchBox } from "../lib/ui";

const ALERT_VIEWS = [{ key: "active", label: "Needs action" }, { key: "open", label: "New" },
  { key: "acknowledged", label: "Being handled" }, { key: "resolved", label: "Resolved" }, { key: "all", label: "All" }];

interface AlertRow {
  id: number; title: string; kind: string; kind_text: string; status: string; count: number; first_utc: string; last_utc: string;
  device_id?: number | null; device_name?: string | null; person_id?: number | null; person_name?: string | null;
  ack_by?: string | null; ack_utc?: string | null; resolved_by?: string | null; resolved_utc?: string | null; resolved_how?: string | null;
  note?: string | null; events?: EventRow[];
}
interface AlertsAnswer {
  rows: AlertRow[]; total: number; page: number; pages: number; per_page: number; view: string;
  counts: { open: number; acknowledged: number; resolved_7d: number; new_7d: number };
  kinds: { kind: string; kind_text: string; count: number }[];
}

function AlertState({ a }: { a: AlertRow }) {
  if (a.status === "open") return <span className="pill red">New</span>;
  if (a.status === "acknowledged") return <span className="pill amber" title={"By " + (a.ack_by || "IT") + " " + when(a.ack_utc)}>Being handled</span>;
  const how = a.resolved_how === "auto" ? "Resolved by itself" : a.resolved_how === "old" ? "Closed (old)" : "Resolved";
  return <span className="pill soft" title={(a.resolved_by || "") + " " + when(a.resolved_utc)}>{how}</span>;
}

type DoAct = (ids: number[], action: "acknowledge" | "resolve" | "reopen", note: string) => Promise<void> | undefined;

function DetailRow({ id, cols, mayAct, stamp, doAct }: { id: number; cols: number; mayAct: boolean; stamp: number; doAct: DoAct }) {
  const alive = useAlive();
  const [d, setD] = useState<AlertRow | null>(null);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  useEffect(() => {
    api<AlertRow>("GET", "/api/admin/alerts/" + id, undefined, true)
      .then((r) => { if (alive.current) { setD(r); setError(""); } })
      .catch((e) => { if (alive.current) setError(e instanceof Error ? e.message : String(e)); });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [id, stamp]);
  return (
    <tr className="detailrow"><td colSpan={cols} className="detail">
      {error ? <div className="msg bad show">{error}</div> : !d ? <div className="small muted">Loading...</div> : <>
        <div className="facts">
          <Fact k="First seen">{when(d.first_utc)}</Fact>
          <Fact k="Last seen">{when(d.last_utc)}</Fact>
          <Fact k="Times">{String(d.count)}</Fact>
          {d.ack_by ? <Fact k="Acknowledged">{d.ack_by + ", " + when(d.ack_utc)}</Fact> : null}
          {d.resolved_utc ? <Fact k={d.resolved_how === "auto" ? "Resolved by itself" : "Resolved"}>
            {(d.resolved_how === "it" ? d.resolved_by + ", " : "") + when(d.resolved_utc)}</Fact> : null}
          {d.note ? <Fact k="Note">{d.note}</Fact> : null}
        </div>
        {mayAct && d.status !== "resolved" ? (
          <div className="filters"><input className="in" placeholder="Note (optional)" maxLength={500} aria-label="Note" value={note}
            onChange={(e) => setNote((e.currentTarget as HTMLInputElement).value)} /></div>
        ) : null}
        <div className="btnrow">
          {mayAct && d.status === "open" ? <ActButton className="btn" label="Acknowledge" run={() => doAct([d.id], "acknowledge", note)} /> : null}
          {mayAct && d.status !== "resolved" ? <ActButton className="btn primary" label="Resolve" run={() => doAct([d.id], "resolve", note)} /> : null}
          {mayAct && d.status === "resolved" ? <ActButton className="btn" label="Reopen" run={() => doAct([d.id], "reopen", "")} /> : null}
          {d.device_id ? <>
            <a className="btn quiet" href={"#/device/" + d.device_id}>Open the laptop</a>
            <a className="btn quiet" href={"#/activity?tab=events&device=" + d.device_id + "&period=30d"}>Laptop activity</a>
          </> : null}
        </div>
        <div className="small muted" style={{ marginTop: "8px" }}>What happened (newest first)</div>
        <div className="timeline">{(d.events || []).map((ev) => <EventLine key={ev.seq} ev={ev} withWho={false} />)}</div>
      </>}
    </td></tr>
  );
}

export function AlertsPage({ params }: { params: Record<string, string> }) {
  useNav("alerts");
  const { me, refreshSummary } = usePanel();
  const alive = useAlive();
  const mayAct = me.role === "owner" || me.role === "approver";
  const st = useRef({
    view: params.view || "active", kind: params.kind || "", q: params.q || "", page: +params.page || 1,
    device: /^\d+$/.test(params.device || "") ? params.device : "", person: /^\d+$/.test(params.person || "") ? params.person : "",
  });
  const [data, setData] = useState<AlertsAnswer | null>(null);
  const [selected, setSelected] = useState<Record<number, boolean>>({});
  // rc.51: a Teams message or an email can open one alert (#/alerts?device=..&open=ID)
  const [expanded, setExpanded] = useState<Record<number, boolean>>(() =>
    (/^\d+$/.test(params.open || "") ? { [+params.open]: true } : {}));
  const [bulkNote, setBulkNote] = useState("");
  const [stamp, setStamp] = useState(0);

  async function load(background: boolean): Promise<void> {
    const s = st.current;
    const parts = ["view=" + s.view, "page=" + s.page, "per_page=50"];
    if (s.kind) parts.push("kind=" + encodeURIComponent(s.kind));
    if (s.q) parts.push("q=" + encodeURIComponent(s.q));
    if (s.device) parts.push("device=" + s.device);
    if (s.person) parts.push("person=" + s.person);
    const d = await api<AlertsAnswer>("GET", "/api/admin/alerts?" + parts.join("&"), undefined, background);
    if (!alive.current) return;
    setSelected((old) => {
      const still: Record<number, boolean> = {};
      d.rows.forEach((a) => { if (old[a.id]) still[a.id] = true; });
      return still;
    });
    setData(d);
    setStamp((n) => n + 1);
  }

  function changed(): void {
    const s = st.current;
    const parts: string[] = [];
    if (s.view !== "active") parts.push("view=" + s.view);
    if (s.kind) parts.push("kind=" + encodeURIComponent(s.kind));
    if (s.q) parts.push("q=" + encodeURIComponent(s.q));
    if (s.page > 1) parts.push("page=" + s.page);
    if (s.device) parts.push("device=" + s.device);
    if (s.person) parts.push("person=" + s.person);
    history.replaceState(null, "", "#/alerts" + (parts.length ? "?" + parts.join("&") : ""));
    load(false).catch(failed);
  }
  const set = (patch: Partial<typeof st.current>) => { Object.assign(st.current, patch); st.current.page = 1; changed(); };

  useEffect(() => { changed(); /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, []);
  usePageRefresh(() => Promise.all([refreshSummary(true), load(true)]));

  const doAct: DoAct = (list, action, note) => {
    if (!list.length) return undefined;
    return api<{ changed: number }>("POST", "/api/admin/alerts/action", { ids: list, action, note: note || "" }).then((r) => {
      toast(r.changed + (r.changed === 1 ? " alert " : " alerts ") +
        { acknowledge: "marked as being handled", resolve: "resolved", reopen: "reopened" }[action]);
      setSelected({});
      setBulkNote("");
      return load(false).then(() => refreshSummary(true)).then(() => undefined);
    });
  };

  const s = st.current;
  const ids = Object.keys(selected).map(Number);
  const d = data;
  const cols = mayAct ? 8 : 7;
  const tiles: [string, string, number, string, string][] = d ? [
    ["open", "New", d.counts.open, "Nobody has looked at these yet", "red"],
    ["acknowledged", "Being handled", d.counts.acknowledged, "Someone in IT is on it", "amber"],
    ["resolved", "Resolved in 7 days", d.counts.resolved_7d, "By IT, or by itself", ""],
    ["all", "New in 7 days", d.counts.new_7d, "Problems that started this week", ""]] : [];
  let scopeChip = null;
  if (d && (s.device || s.person)) {
    const first: Partial<AlertRow> = d.rows[0] || {};
    scopeChip = (
      <span className="fchip">{s.device ? "Laptop: " + (first.device_name || "this laptop") : "Person: " + (first.person_name || "this person")}
        <button type="button" aria-label="Show every laptop" onClick={() => set({ device: "", person: "" })}>{"\u00d7"}</button></span>
    );
  }
  const allOn = !!d && d.rows.length > 0 && d.rows.every((a) => selected[a.id]);
  return (
    <div className="sect" style={{ gap: "16px" }}>
      <PageHead title="Alerts" sub={"What needs IT's attention. One row per problem per laptop; when it happens again, \u201cTimes\u201d " +
        "goes up instead of a new row. Some resolve by themselves when the laptop is fine again."} />
      <section className="stats even" aria-label="Alerts">{tiles.map((t) => (
        <button key={t[0]} type="button" className={"card stat tile" + (s.view === t[0] ? " on" : "")} onClick={() => set({ view: t[0] })}>
          <span className="k">{t[1]}</span><span className={"v" + (t[4] && t[2] ? " " + t[4] : "")}>{fmtNum(t[2])}</span>
          <span className="s">{t[3]}</span>
        </button>
      ))}</section>
      <div className="toolbar">
        <div>{d ? <ChipGroup label="Show" items={ALERT_VIEWS} selected={d.view} onPick={(k) => set({ view: k })} /> : null}</div>
        <span className="grow" />
        <select className="in" aria-label="Kind of alert" style={{ width: "auto" }} value={s.kind}
          onChange={(e) => set({ kind: (e.currentTarget as HTMLSelectElement).value })}>
          {d ? <>
            <option value="">Every kind</option>
            {d.kinds.map((k) => <option key={k.kind} value={k.kind}>{k.kind_text + " (" + k.count + ")"}</option>)}
            {s.kind && !d.kinds.some((k) => k.kind === s.kind) ? <option value={s.kind}>{s.kind}</option> : null}
          </> : null}
        </select>
        <SearchBox id="alq" label="Search alerts" placeholder="Search a laptop, a person or words" value={s.q} onInput={(v) => set({ q: v })} />
      </div>
      <div className="scopebar">{scopeChip}</div>
      <div className="bulkbar" style={{ display: mayAct && ids.length ? "" : "none" }}>
        <strong>{ids.length + " selected"}</strong>
        <input className="in" placeholder="Note (optional), for example what you did" maxLength={500} aria-label="Note for the selected alerts"
          value={bulkNote} onChange={(e) => setBulkNote((e.currentTarget as HTMLInputElement).value)} />
        <ActButton className="btn" label="Acknowledge" run={() => doAct(ids, "acknowledge", bulkNote)} />
        <ActButton className="btn primary" label="Resolve" run={() => doAct(ids, "resolve", bulkNote)} />
        <button type="button" className="btn quiet" onClick={() => setSelected({})}>Clear selection</button>
      </div>
      <div>{!d ? null : !d.rows.length ? (
        <div className="card empty">{s.view === "active" && !s.q && !s.kind ? "Nothing needs action. Every alert is resolved." : "No alerts match these filters"}</div>
      ) : (
        <div className="tablebox"><table className="t"><caption className="sr">Alerts</caption>
          <thead><tr>
            {mayAct ? <th scope="col" className="sel"><input type="checkbox" aria-label="Select every alert on this page" checked={allOn}
              onChange={() => setSelected(() => {
                const next: Record<number, boolean> = {};
                if (!allOn) d.rows.forEach((a) => { next[a.id] = true; });
                return next;
              })} /></th> : null}
            {["Alert", "Laptop", "Person", "Last seen", "Times", "State", ""].map((t, i) => (
              <th key={i} scope="col" className={i === 4 ? "num opt" : ""}>{t || <span className="sr">Actions</span>}</th>
            ))}
          </tr></thead>
          <tbody>{d.rows.map((a) => [
            <tr key={a.id} className={a.status === "open" ? "rowalert" : ""}>
              {mayAct ? <td className="sel"><input type="checkbox" aria-label={"Select " + a.title} checked={!!selected[a.id]}
                onChange={(e) => {
                  const on = (e.currentTarget as HTMLInputElement).checked;
                  setSelected((old) => { const next = { ...old }; if (on) next[a.id] = true; else delete next[a.id]; return next; });
                }} /></td> : null}
              <th scope="row"><div className="strong">{a.title}</div><div className="small muted">{a.kind_text}</div></th>
              <td>{a.device_id ? <a href={"#/device/" + a.device_id}>{a.device_name}</a> : <span className="muted">Server</span>}</td>
              <td>{a.person_id ? <a href={"#/person/" + a.person_id}>{a.person_name}</a> : <span className="muted">{"\u2013"}</span>}</td>
              <td className="small nowrap">{when(a.last_utc)}{a.count > 1 ? <div className="muted">{"First " + when(a.first_utc)}</div> : null}</td>
              <td className="num opt">{a.count > 1 ? <span className="pill soft">{"\u00d7" + a.count}</span> : "1"}</td>
              <td><AlertState a={a} /></td>
              <td className="acts">
                {mayAct && a.status === "open" ? <ActButton label="Acknowledge" run={() => doAct([a.id], "acknowledge", "")} /> : null}
                {mayAct && a.status === "acknowledged" ? <ActButton label="Resolve" run={() => doAct([a.id], "resolve", "")} /> : null}
                <button type="button" className="btn small quiet" aria-expanded={expanded[a.id] ? "true" : "false"} onClick={() => setExpanded((old) => {
                  const next = { ...old }; if (next[a.id]) delete next[a.id]; else next[a.id] = true; return next;
                })}>{expanded[a.id] ? "Close" : "Details"}</button>
              </td>
            </tr>,
            expanded[a.id] ? <DetailRow key={"d" + a.id} id={a.id} cols={cols} mayAct={mayAct} stamp={stamp} doAct={doAct} /> : null,
          ])}</tbody>
        </table></div>
      )}</div>
      {d && d.rows.length ? (
        <div className="pager">
          <span>{"Showing " + fmtNum((d.page - 1) * d.per_page + 1) + "\u2013" + fmtNum(Math.min(d.total, d.page * d.per_page)) + " of " + fmtNum(d.total)}</span>
          {d.pages > 1 ? (
            <span style={{ display: "flex", gap: "8px", alignItems: "center" }}>
              <button type="button" className="btn" disabled={d.page <= 1} onClick={() => { st.current.page--; changed(); }}>Previous</button>
              <span className="small muted">{"Page " + d.page + " of " + d.pages}</span>
              <button type="button" className="btn" disabled={d.page >= d.pages} onClick={() => { st.current.page++; changed(); }}>Next</button>
            </span>
          ) : null}
        </div>
      ) : <div className="pager" />}
    </div>
  );
}

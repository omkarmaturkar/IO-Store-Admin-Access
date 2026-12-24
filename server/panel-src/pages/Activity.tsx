// Activity. Built for many laptops: "By laptop" sums up a period per laptop (the ones needing attention first), and
// "All events" is a paged table with counts per kind. Windows' own changes are hidden until "Show hidden".
import { useEffect, useRef, useState } from "react";
import type { ReactNode } from "react";
import { api, failed } from "../lib/api";
import { eventDetail, eventIcon, isAdminTime } from "../lib/events";
import { dateText, fmtNum, hm, isoDay, localDay, toDate, when } from "../lib/format";
import { Icon } from "../lib/icons";
import { useAlive, useNav, usePageRefresh } from "../lib/panel";
import type { EventRow } from "../lib/types";
import { ChipGroup, SearchBox, BackButton } from "../lib/ui";

export const PERIODS = [{ key: "today", label: "Today" }, { key: "yesterday", label: "Yesterday" },
  { key: "7d", label: "Last 7 days" }, { key: "30d", label: "Last 30 days" }, { key: "custom", label: "Choose dates" }];
const KINDS = [{ key: "all", label: "All" }, { key: "alerts", label: "Red alerts" }, { key: "warnings", label: "Warnings" },
  { key: "admin", label: "Admin time" }, { key: "apps", label: "Apps" }, { key: "changes", label: "Changes" },
  { key: "programs", label: "Programs opened" }, { key: "laptop", label: "Laptops" }, { key: "it", label: "IT actions" }];

interface ActState {
  tab: string; period: string; from: string; to: string; q: string; category: string; device: string; person: string;
  deviceName?: string; personName?: string; hidden: boolean; sort: string; page: number;
}

/** the period as local days: { from: "2026-12-05", to: "2026-12-11" } (to is included) */
export function periodDays(state: { period: string; from?: string; to?: string }): { from: string; to: string } {
  const today = new Date();
  const back = (n: number) => { const d = new Date(today); d.setDate(d.getDate() - n); return localDay(d); };
  if (state.period === "today") return { from: localDay(today), to: localDay(today) };
  if (state.period === "yesterday") return { from: back(1), to: back(1) };
  if (state.period === "30d") return { from: back(29), to: localDay(today) };
  if (state.period === "custom") return { from: state.from || "", to: state.to || "" };
  return { from: back(6), to: localDay(today) };
}

function query(st: ActState, withCategory: boolean): string {
  const parts: string[] = [];
  const d = periodDays(st);
  const since = isoDay(d.from, 0), until = isoDay(d.to, 1);
  if (since) parts.push("since=" + encodeURIComponent(since));
  if (until) parts.push("until=" + encodeURIComponent(until));
  if (st.q) parts.push("q=" + encodeURIComponent(st.q));
  if (withCategory && st.category !== "all") parts.push("category=" + encodeURIComponent(st.category));
  if (/^\d+$/.test(st.device)) parts.push("device=" + st.device);
  if (/^\d+$/.test(st.person)) parts.push("person=" + st.person);
  if (st.hidden) parts.push("hidden=1");
  return parts.join("&");
}

interface LaptopRow {
  device_id: number; device_name: string; person_name?: string | null; alerts: number; warnings: number; admin: number;
  installed: number; removed: number; changes: number; programs: number; total: number; last_utc: string;
}
interface LaptopsAnswer { rows: LaptopRow[]; total: number; page: number; pages: number; per_page: number; sort: string }
interface EventsAnswer { events?: (EventRow & { type_text?: string })[]; total?: number; hidden_count?: number; kinds?: Record<string, number> }

function CountCell({ n, cls }: { n: number; cls?: string }) {
  return <td className="num">{n ? <span className={cls || ""}>{fmtNum(n)}</span> : <span className="muted">{"\u2013"}</span>}</td>;
}

function PageButtons({ page, pages, total, per, go }: { page: number; pages: number; total: number; per: number; go(p: number): void }) {
  if (!total) return <div className="pager" />;
  const from = (page - 1) * per + 1, to = Math.min(total, page * per);
  return (
    <div className="pager">
      <span>{"Showing " + fmtNum(from) + "\u2013" + fmtNum(to) + " of " + fmtNum(total)}</span>
      {pages > 1 ? (
        <span style={{ display: "flex", gap: "8px", alignItems: "center" }}>
          <button type="button" className="btn" disabled={page <= 1} onClick={() => go(page - 1)}>Previous</button>
          <span className="small muted">{"Page " + page + " of " + pages}</span>
          <button type="button" className="btn" disabled={page >= pages} onClick={() => go(page + 1)}>Next</button>
        </span>
      ) : null}
    </div>
  );
}

function EventsTable({ events }: { events: (EventRow & { type_text?: string })[] }) {
  return (
    <div className="tablebox"><table className="t evt"><caption className="sr">Events</caption>
      <thead><tr>{["Time", "Kind", "What happened", "Person", "Laptop"].map((t) => <th key={t} scope="col">{t}</th>)}</tr></thead>
      <tbody>{events.map((ev) => {
        const d = toDate(ev.ts_utc);
        const detail = eventDetail(ev);
        const selfTest = !!(ev.details && ev.details.self_test === true);
        const tags: ReactNode[] = [];
        if (selfTest) tags.push(<span key="t" className="lbl test">self-test</span>);
        if (isAdminTime(ev)) tags.push(<span key="a" className="lbl">admin time</span>);
        if (ev.hidden) tags.push(<span key="h" className="lbl hid" title={ev.hidden}>hidden</span>);
        return (
          <tr key={ev.seq} className={(ev.severity === "alert" && !selfTest ? "rowalert" : ev.severity === "warn" ? "rowwarn" : "") + (ev.hidden ? " rowhid" : "")}>
            <td className="small nowrap" title={ev.ts_utc + " UTC"}>{d ? dateText(d) + ", " + hm(d) : ""}</td>
            <td className="kindcell"><Icon name={eventIcon(ev)} /><span>{ev.type_text || ""}</span></td>
            <td><div>{ev.summary}{tags.length ? <span className="tags">{tags}</span> : null}</div>
              {detail ? <div className="small muted">{detail}</div> : null}</td>
            <td>{ev.person_id ? <a href={"#/person/" + ev.person_id}>{ev.person_name || "Person"}</a>
              : <span className="muted">{ev.category === "it" ? (ev.actor || "IT") : "\u2013"}</span>}</td>
            <td>{ev.device_id ? <a href={"#/device/" + ev.device_id}>{ev.device_name || "Laptop"}</a> : <span className="muted">{"\u2013"}</span>}</td>
          </tr>
        );
      })}</tbody>
    </table></div>
  );
}

export function ActivityPage({ params }: { params: Record<string, string> }) {
  useNav("activity");
  const alive = useAlive();
  const st = useRef<ActState>({
    tab: params.tab || (params.device || params.person || params.category ? "events" : "laptops"),
    period: params.from && !params.period ? "custom" : params.period || "7d", from: params.from || "", to: params.to || "",
    q: params.q || "", category: params.category || "all", device: params.device || "", person: params.person || "",
    hidden: params.hidden === "1", sort: params.sort || "attention", page: 1,
  });
  const [, setTick] = useState(0);
  const redraw = () => setTick((t) => t + 1);
  const [laptops, setLaptops] = useState<LaptopsAnswer | null>(null);
  const [events, setEvents] = useState<EventsAnswer | null>(null);
  const [loading, setLoading] = useState(true);
  const [hiddenCount, setHiddenCount] = useState(0);
  const cursor = useRef({ stack: [] as (number | null)[], first: null as number | null, last: null as number | null, total: 0 });

  async function loadLaptops(background: boolean): Promise<void> {
    const s = st.current;
    const d = await api<LaptopsAnswer>("GET", "/api/admin/activity/laptops?" + query(s, false) + "&page=" + s.page +
      "&per_page=25&sort=" + s.sort, undefined, background);
    if (!alive.current) return;
    setLaptops(d);
    setLoading(false);
    const e = await api<EventsAnswer>("GET", "/api/admin/events?" + query(s, false) + "&limit=1", undefined, true);
    if (alive.current) setHiddenCount(e.hidden_count || 0);
  }

  async function loadEvents(move: "older" | "newer" | undefined, background: boolean): Promise<void> {
    const cur = cursor.current;
    let url = "/api/admin/events?" + query(st.current, true) + "&limit=50&total=1";
    if (move === "older" && cur.last) url += "&before=" + cur.last;
    if (move === "newer" && cur.first) url += "&after=" + cur.first;
    const d = await api<EventsAnswer>("GET", url, undefined, background);
    if (!alive.current) return;
    const evs = d.events || [];
    if (move === "older") cur.stack.push(cur.first);
    if (move === "newer") cur.stack.pop();
    if (!move) cur.stack = [];
    cur.first = evs.length ? evs[0].seq : null;
    cur.last = evs.length ? evs[evs.length - 1].seq : null;
    cur.total = d.total || 0;
    if (typeof d.hidden_count === "number") setHiddenCount(d.hidden_count);
    setEvents(d);
    setLoading(false);
  }

  function changed(): void {
    const s = st.current;
    const parts = ["tab=" + s.tab];
    (["period", "q", "category", "device", "person", "sort"] as const).forEach((k) => {
      const v = s[k];
      if (v && !(k === "period" && v === "7d") && !(k === "category" && v === "all") && !(k === "sort" && v === "attention")) {
        parts.push(k + "=" + encodeURIComponent(v));
      }
    });
    if (s.period === "custom") { parts.push("from=" + s.from); parts.push("to=" + s.to); }
    if (s.hidden) parts.push("hidden=1");
    history.replaceState(null, "", "#/activity?" + parts.join("&"));
    setLoading(true);
    redraw();
    (s.tab === "laptops" ? loadLaptops(false) : loadEvents(undefined, false)).catch(failed);
  }

  useEffect(() => {
    const s = st.current;
    // names for the "Laptop: ..." chip when the page was opened from a laptop or person page
    if (s.device) api<{ name: string }>("GET", "/api/admin/devices/" + s.device, undefined, true).then((d) => {
      s.deviceName = d.name; redraw(); }).catch(() => undefined);
    if (s.person) api<{ person?: { display_name?: string }; display_name?: string }>("GET", "/api/admin/people/" + s.person, undefined, true)
      .then((d) => { s.personName = (d.person || d).display_name; redraw(); }).catch(() => undefined);
    changed();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  usePageRefresh(() => {
    if (st.current.tab === "laptops") return loadLaptops(true);
    if (!cursor.current.stack.length) return loadEvents(undefined, true);       // on the newest page: new events show
    return Promise.resolve();
  });

  const s = st.current;
  const set = (patch: Partial<ActState>) => { Object.assign(s, patch); s.page = 1; changed(); };
  const scope: ReactNode[] = [];
  if (s.device || s.person) {
    const label = s.device ? (s.deviceName || "one laptop") : (s.personName || "one person");
    scope.push(<span key="chip" className="fchip">{(s.device ? "Laptop: " : "Person: ") + label}
      <button type="button" aria-label="Show every laptop" onClick={() => set({ device: "", person: "", deviceName: "", personName: "" })}>{"\u00d7"}</button></span>);
    scope.push(<a key="open" className="small" href={s.device ? "#/device/" + s.device : "#/person/" + s.person}>
      {s.device ? "Open the laptop page" : "Open the person's page"}</a>);
  }
  if (s.q || s.device || s.person || s.category !== "all" || s.period !== "7d" || s.hidden) {
    scope.push(<button key="clear" type="button" className="btn quiet small" onClick={() => { location.hash = "#/activity?tab=" + s.tab; }}>Clear filters</button>);
  }

  let body: ReactNode = <div className="card empty">Loading...</div>;
  let pager: ReactNode = <div className="pager" />;
  if (!loading && s.tab === "laptops" && laptops) {
    const d = laptops;
    body = <>
      <div className="toolbar"><span className="small muted">{d.total ? fmtNum(d.total) + (d.total === 1 ? " laptop" : " laptops") +
        " had activity in this period" : "No laptop had activity in this period"}</span><span className="grow" />
        <select className="in" aria-label="Order" style={{ width: "auto" }} value={d.sort}
          onChange={(e) => set({ sort: (e.currentTarget as HTMLSelectElement).value })}>
          {[["attention", "Needs attention first"], ["recent", "Most recent first"], ["most", "Most activity first"], ["name", "By laptop name"]]
            .map((o) => <option key={o[0]} value={o[0]}>{o[1]}</option>)}
        </select></div>
      {!d.rows.length ? <div className="card empty">Nothing matches these filters</div> : (
        <div className="tablebox"><table className="t"><caption className="sr">Activity per laptop</caption>
          <thead><tr>{["Laptop", "Red alerts", "Warnings", "Admin time", "Installed", "Removed", "Changes", "Programs opened", "All",
            "Last activity", ""].map((t, i) => <th key={i} scope="col" className={i >= 1 && i <= 8 ? "num" : ""}>{t || <span className="sr">Actions</span>}</th>)}</tr></thead>
          <tbody>{d.rows.map((r) => (
            <tr key={r.device_id}>
              <th scope="row"><a href={"#/device/" + r.device_id} className="strong">{r.device_name}</a>
                <div className="small muted">{r.person_name || "Nobody signed in yet"}</div></th>
              <CountCell n={r.alerts} cls="pill red" /><CountCell n={r.warnings} cls="pill amber" /><CountCell n={r.admin} />
              <CountCell n={r.installed} /><CountCell n={r.removed} /><CountCell n={r.changes} /><CountCell n={r.programs} />
              <CountCell n={r.total} />
              <td className="small">{when(r.last_utc)}</td>
              <td className="acts"><button type="button" className="btn small" onClick={() => {
                Object.assign(s, { tab: "events", device: String(r.device_id), deviceName: r.device_name, person: "" });
                s.page = 1; changed();
              }}>Events</button></td>
            </tr>
          ))}</tbody>
        </table></div>
      )}
    </>;
    if (d.rows.length) {
      pager = <PageButtons page={d.page} pages={d.pages} total={d.total} per={d.per_page}
        go={(p) => { s.page = p; loadLaptops(false).catch(failed); }} />;
    }
  } else if (!loading && s.tab === "events" && events) {
    const evs = events.events || [];
    const k = events.kinds || {};
    const cur = cursor.current;
    const pageNo = cur.stack.length;
    const to = pageNo * 50 + evs.length;
    body = <>
      <ChipGroup label="Kind" selected={s.category} onPick={(key) => set({ category: key })}
        items={KINDS.map((x) => ({ key: x.key, label: x.label, count: fmtNum(k[x.key] || 0) }))} />
      {!evs.length ? <div className="card empty">Nothing matches these filters</div> : <EventsTable events={evs} />}
    </>;
    if (evs.length) {
      pager = (
        <div className="pager">
          <span>{"Showing " + fmtNum(pageNo * 50 + 1) + "\u2013" + fmtNum(to) + " of " + fmtNum(cur.total) + (pageNo ? "" : ", newest first")}</span>
          <span style={{ display: "flex", gap: "8px" }}>
            <button type="button" className="btn" disabled={!pageNo} onClick={() => { loadEvents("newer", false).catch(failed); }}>Newer</button>
            <button type="button" className="btn" disabled={to >= cur.total} onClick={() => { loadEvents("older", false).catch(failed); }}>Older</button>
          </span>
        </div>
      );
    }
  }

  return (
    <div className="sect" style={{ gap: "16px" }}>
      {params.device || params.person ? <div className="crumbrow"><BackButton fallback="#/activity" /></div> : null}
      <div className="head"><div><h1>Activity</h1>
        <div className="sub">What happened on every laptop and in this panel. Pick a period, then look per laptop or at every event.</div></div>
        <div className="headright"><a className="btn" download="" href={"/api/admin/events.csv?" + query(s, s.tab === "events")}>
          <Icon name="download" />Download CSV</a></div></div>
      <div className="toolbar">
        <div><ChipGroup label="View" items={[{ key: "laptops", label: "By laptop" }, { key: "events", label: "All events" }]}
          selected={s.tab} onPick={(key) => set({ tab: key })} /></div>
        <span className="grow" />
        <div><ChipGroup label="Period" items={PERIODS} selected={s.period} onPick={(key) => {
          const patch: Partial<ActState> = { period: key };
          if (key === "custom" && !s.from) { const d = periodDays({ period: "7d" }); patch.from = d.from; patch.to = d.to; }
          set(patch);
        }} /></div>
        <span className="filters" style={{ gap: "8px", display: s.period === "custom" ? "" : "none" }}>
          <label className="small">{"From "}<input className="in" type="date" aria-label="From date" style={{ width: "auto" }} value={s.from}
            onChange={(e) => set({ from: (e.currentTarget as HTMLInputElement).value })} /></label>
          <label className="small">{"To "}<input className="in" type="date" aria-label="To date" style={{ width: "auto" }} value={s.to}
            onChange={(e) => set({ to: (e.currentTarget as HTMLInputElement).value })} /></label>
        </span>
      </div>
      <div className="filters">
        <SearchBox id="actq" label="Search the activity" placeholder="Search a laptop, a person or words" value={s.q} onInput={(v) => set({ q: v })} />
        <div className="scopebar">{scope}</div>
      </div>
      <div className="hiddenbar" style={{ display: s.hidden || hiddenCount ? "" : "none" }}>
        <Icon name="eye" />
        <span className="small muted">{s.hidden
          ? "Hidden entries are shown too, marked \u201chidden\u201d: changes Windows makes by itself, such as its tips."
          : fmtNum(hiddenCount) + (hiddenCount === 1 ? " entry is" : " entries are") +
            " hidden in this period: changes Windows makes by itself, such as its tips. They stay in the log."}</span>
        <button type="button" className="btn quiet small" onClick={() => set({ hidden: !s.hidden })}>{s.hidden ? "Hide them again" : "Show hidden"}</button>
      </div>
      <div className="sect" style={{ gap: "12px" }}>{body}</div>
      {pager}
    </div>
  );
}

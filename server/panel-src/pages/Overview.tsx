// Overview: today's numbers, what needs IT now (decide right here), laptops that need a look, and the newest events.
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import type { ReactNode } from "react";
import { api, failed, toast } from "../lib/api";
import { EventLine } from "../lib/events";
import { dayLabel, hm, minText, minutesAgo, plural, toDate, when } from "../lib/format";
import { Icon } from "../lib/icons";
import type { IconName } from "../lib/icons";
import { useAlive, useNav, usePageRefresh, usePanel } from "../lib/panel";
import { RequestWhat } from "../lib/requests";
import type { RequestRow } from "../lib/requests";
import type { EventRow, Summary } from "../lib/types";
import { LaptopTag, StatCards } from "../lib/ui";
import { AdminTimeActions } from "../lib/admintime";

const FEED_MIN = 5;          // events always shown beside the other cards
const FEED_ONE_COLUMN = 10;  // events shown when the page is one column (a narrow window)
const FEED_SENT = 30;        // events the server sends (OVERVIEW_RECENT in views.py)

interface IntuneState {
  configured?: boolean; last_sync_utc?: string | null; last_error?: string | null; last_error_utc?: string | null;
  error_since_utc?: string | null; next_try_utc?: string | null; sync_minutes?: number;
}
interface OverviewData {
  summary: Summary & { people: number; laptops: number };
  device_counts: { all: number; online: number; offline: number; problems: number; admins: number; no_agent: number; noncompliant: number; removed: number;
    not_reporting?: number; still_trying?: number };
  problem_devices: { id: number; name: string; person?: { name: string } | null; problems: string[] }[];
  intune: IntuneState;
  agent_versions: { version: string; count: number; older?: boolean }[];
  recent?: EventRow[];
  waiting_join?: number;
}
interface AlertBrief { title: string; device_name?: string | null; person_name?: string | null; last_utc: string }
interface Running { id?: number; person?: { id?: number; name?: string } | null; device?: { id: number; name: string } | null; minutes_left: number }
interface Needs { waiting: RequestRow[]; running: Running[]; alerts: AlertBrief[]; alertCount: number }

function whenMid(utc: string | null | undefined): string { return when(utc).replace(/^Yesterday/, "yesterday"); }
function soonText(utc: string | null | undefined): string {
  const d = toDate(utc);
  return !d || d.getTime() <= Date.now() ? "within a minute" : whenMid(utc);
}

function CardHead({ icon, title, count, link }: { icon: IconName; title: string; count?: number; link?: ReactNode }) {
  return (
    <div className="sechead">
      <h2><Icon name={icon} size={18} />{title}{count ? <span className="muted" style={{ fontWeight: 400, marginLeft: "6px" }}>{String(count)}</span> : null}</h2>
      {link || null}
    </div>
  );
}

/** Needs your action: one request waiting for IT, decided right here */
function NeedRow({ r, canAct, onDone, onDenyForm }: { r: RequestRow; canAct: boolean; onDone(): void; onDenyForm(open: boolean): void }) {
  const [yesBusy, setYesBusy] = useState(false);
  const [deny, setDeny] = useState(false);
  const [note, setNote] = useState("");
  const [sendBusy, setSendBusy] = useState(false);
  const noteRef = useRef<HTMLInputElement>(null);
  useEffect(() => { if (deny) noteRef.current?.focus(); }, [deny]);
  const details = <a className="btn quiet small" href={"#/approvals?r=" + r.id}>Details</a>;
  const off = r.kind === "admin_time" && !!r.person && r.person.admin_time_allowed === false;
  const openDeny = (open: boolean) => { setDeny(open); onDenyForm(open); };
  return (
    <div className="needrow">
      <div className="needinfo">
        <div><RequestWhat r={r} /></div>
        <div className="small">
          {r.person && r.person.id ? <a href={"#/person/" + r.person.id}>{r.person.name}</a> : "Unknown person"}
          {r.device && r.device.id ? <>{" on "}<a href={"#/device/" + r.device.id}>{r.device.name}</a></> : null}
          {", asked " + minutesAgo(r.created_utc)}
        </div>
        {r.reason ? <span className="reason clamp">{"\u201c" + r.reason + "\u201d"}</span> : null}
        {(r.flags_text || []).map((f, i) => <span key={i} className="dot warn small" style={{ display: "flex", marginTop: "4px" }}>{f}</span>)}
      </div>
      <div className="btnrow nowrap" hidden={deny}>
        {canAct ? <>
          <button type="button" className="btn primary small" disabled={off || yesBusy}
            title={off ? "Admin time is turned off for this person" : undefined} onClick={() => {
              setYesBusy(true);
              api("POST", "/api/admin/requests/" + r.id + "/approve", r.kind === "admin_time" ? { minutes: r.minutes_asked || 15 } : {})
                .then(() => {
                  setYesBusy(false);
                  toast(r.kind === "admin_time" ? "Admin time given. It starts when the laptop picks it up (within a minute when online)."
                    : r.kind === "app" ? "Approved. The laptop installs it within a minute when online."
                    : r.kind === "uninstall" ? "Approved. The laptop uninstalls it within a minute when online." : "Marked as taken");
                  onDone();
                }).catch((e) => { setYesBusy(false); failed(e); });
            }}>
            {r.kind === "admin_time" ? "Give " + minText(r.minutes_asked || 15) : r.kind === "app" ? "Approve" : r.kind === "uninstall" ? "Uninstall it" : "Mark as taken"}
          </button>
          <button type="button" className="btn small" onClick={() => openDeny(true)}>Say no</button>
        </> : null}
        {details}
      </div>
      {deny ? (
        <div className="denyform">
          <input ref={noteRef} className="in" autoComplete="off" spellCheck="false" maxLength={300} placeholder="Why not (the person sees this)"
            value={note} onChange={(e) => setNote((e.currentTarget as HTMLInputElement).value)} />
          <div className="btnrow">
            <button type="button" className="btn danger small" disabled={sendBusy} onClick={() => {
              setSendBusy(true);
              api("POST", "/api/admin/requests/" + r.id + "/deny", { note: note.trim() }).then(() => {
                setSendBusy(false);
                toast("Said no to " + (r.person ? r.person.name : "the request"));
                openDeny(false);
                onDone();
              }).catch((e) => { setSendBusy(false); failed(e); });
            }}>Say no</button>
            <button type="button" className="btn quiet small" onClick={() => openDeny(false)}>Cancel</button>
          </div>
        </div>
      ) : null}
    </div>
  );
}

function CountRow({ label, n, href, bad }: { label: string; n: number; href: string; bad?: boolean }) {
  return <a className="countrow" href={href}><span className="rowtext">{label}</span><span className={"num" + (bad && n ? " badnum" : "")}>{n}</span></a>;
}

/** Intune: connected or not, when it was read, and a failed read in plain words (the full text is in Settings) */
function IntuneStatus({ i }: { i: IntuneState }) {
  if (!i.configured) {
    return <p className="small">{"Not connected. "}<a href="#/settings/microsoft">Connect it in Settings</a>
      {" to list every company laptop, also those without the agent." + (i.last_sync_utc ? " Last read " + whenMid(i.last_sync_utc) + "." : "")}</p>;
  }
  if (i.last_error) {
    const since = i.error_since_utc && i.error_since_utc !== i.last_error_utc ? "Failing since " + whenMid(i.error_since_utc) + ". " : "";
    return (
      <div className="ovnote">
        <span className="dot warn">{"Last read failed " + whenMid(i.last_error_utc || "")}</span>
        <p className="small clamp3" title={i.last_error}>{i.last_error}</p>
        <p className="small">{since + (i.last_sync_utc ? "The lists show what was read " + whenMid(i.last_sync_utc) + ". " : "")
          + "Next try " + soonText(i.next_try_utc) + ". "}<a href="#/settings/microsoft">Intune settings</a></p>
      </div>
    );
  }
  return <p className="small">{i.last_sync_utc
    ? "Read " + whenMid(i.last_sync_utc) + ", every " + (i.sync_minutes || 30) + " minutes. Next read " + soonText(i.next_try_utc) + "."
    : "Not read yet. The first read starts within a minute."}</p>;
}

export function OverviewPage() {
  useNav("overview");
  const { me, refreshSummary, setCounts } = usePanel();
  const alive = useAlive();
  const canAct = me.role === "owner" || me.role === "approver";
  const [data, setData] = useState<OverviewData | null>(null);
  const [needs, setNeeds] = useState<Needs | null>(null);
  const [updatedAt, setUpdatedAt] = useState<Date | null>(null);
  const denyOpen = useRef(0);
  const [fitTick, setFitTick] = useState(0);
  const recent = (data && data.recent) || [];
  const [shown, setShown] = useState<{ of: EventRow[]; n: number } | null>(null);
  const grid = useRef<HTMLDivElement>(null);
  const leftCol = useRef<HTMLDivElement>(null);
  const rightCol = useRef<HTMLDivElement>(null);
  const tl = useRef<HTMLDivElement>(null);

  async function load(background: boolean): Promise<void> {
    const [o, waiting, running, alerts] = await Promise.all([
      api<OverviewData>("GET", "/api/admin/overview", undefined, background),
      api<{ rows?: RequestRow[] }>("GET", "/api/admin/requests?status=waiting", undefined, true).catch(() => ({ rows: [] as RequestRow[] })),
      api<{ rows?: Running[] }>("GET", "/api/admin/admin-time", undefined, true).catch(() => ({ rows: [] as Running[] })),
      api<{ rows?: AlertBrief[] }>("GET", "/api/admin/alerts?view=open", undefined, true).catch(() => ({ rows: [] as AlertBrief[] })),
    ]);
    if (!alive.current) return;
    // keep a half-written "Say no" during the automatic refresh
    if (!(background && denyOpen.current > 0)) {
      setNeeds({ waiting: waiting.rows || [], running: running.rows || [], alerts: alerts.rows || [], alertCount: o.summary.alerts.count || 0 });
    }
    setData(o);
    setUpdatedAt(new Date());
    setCounts(o.summary);          // the menu counts come with the Overview
  }

  useEffect(() => {
    load(false).catch(failed);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  usePageRefresh(() => load(true));
  const reloadNow = () => { load(true).catch(failed); };

  // The newest events fill the left column down to where the right column ends, so neither side leaves an empty area
  useLayoutEffect(() => {
    const g = grid.current, l = leftCol.current, r = rightCol.current, box = tl.current;
    if (!g || !l || !r || !box || !recent.length) return;
    const cs = getComputedStyle(g);
    const twoColumns = cs.display === "grid" && cs.gridTemplateColumns.trim().split(/\s+/).length > 1;
    if (!twoColumns) { setShown({ of: recent, n: Math.min(FEED_ONE_COLUMN, recent.length) }); return; }
    g.classList.add("fitting");
    const items = Array.prototype.slice.call(box.querySelectorAll("[data-i]")) as HTMLElement[];
    const show = (n: number) => items.forEach((el) => { el.style.display = +(el.getAttribute("data-i") || 0) < n ? "" : "none"; });
    let n = recent.length;
    show(n);
    while (n > FEED_MIN && l.offsetHeight > r.offsetHeight) { n--; show(n); }
    items.forEach((el) => { el.style.display = ""; });
    g.classList.remove("fitting");
    setShown({ of: recent, n });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [data, needs, fitTick]);

  useEffect(() => {
    let timer = 0;
    const onResize = () => { window.clearTimeout(timer); timer = window.setTimeout(() => setFitTick((t) => t + 1), 120); };
    window.addEventListener("resize", onResize);
    return () => { window.removeEventListener("resize", onResize); window.clearTimeout(timer); };
  }, []);

  const s = data ? data.summary : null;
  const c = data ? data.device_counts : null;
  const n = shown && shown.of === recent ? shown.n : recent.length;
  const feedRows: ReactNode[] = [];
  let lastDay = "";
  recent.slice(0, n).forEach((ev, i) => {
    const d = toDate(ev.ts_utc);
    const label = d ? dayLabel(d) : "";
    if (label !== lastDay) { feedRows.push(<div key={"d" + i} className="dayl" data-i={i}>{label}</div>); lastDay = label; }
    feedRows.push(<EventLine key={ev.seq} ev={ev} withWho dataI={i} />);
  });
  const onDone = () => { load(true).catch(failed); refreshSummary(true).catch(() => undefined); };
  const onDenyForm = (open: boolean) => { denyOpen.current += open ? 1 : -1; setFitTick((t) => t + 1); };

  let needL: ReactNode = null, needR: ReactNode = null;
  if (needs) {
    const { waiting, running, alerts, alertCount } = needs;
    const joinN = (data && data.waiting_join) || 0;
    if (!waiting.length && !running.length && !alerts.length && !joinN) {
      needL = (
        <section className="card allclear" aria-label="Needs your action"><span className="okmark"><Icon name="check" size={18} /></span>
          <span><b>Nothing needs you right now</b><span className="small" style={{ display: "block" }}>
            New requests and alerts show here within a second or two.</span></span></section>
      );
    } else {
      needL = (
        <section className="card box needcard" aria-label="Waiting for you">
          <CardHead icon="inbox" title="Waiting for you" count={waiting.length} link={<a href="#/approvals" className="small">Open Approvals</a>} />
          {joinN ? (
            <div className="countlist"><a className="countrow" href="#/devices"><span className="rowtext">
              <b style={{ fontWeight: 500, display: "block" }}>{joinN === 1 ? "1 laptop waits to join" : joinN + " laptops wait to join"}</b>
              <span className="small">It could not prove it is an Info Origin laptop. Allow or refuse it in Devices.</span></span>
              <span className="small nw">Devices</span></a></div>
          ) : null}
          {!waiting.length && !joinN ? <p className="sub">Nothing is waiting.</p> : null}
          {waiting.slice(0, 5).map((r) => <NeedRow key={r.id} r={r} canAct={canAct} onDone={onDone} onDenyForm={onDenyForm} />)}
          {waiting.length > 5 ? <a href="#/approvals" className="small">{"See all " + waiting.length}</a> : null}
        </section>
      );
      needR = <>
        <section className="card box needcard" aria-label="New alerts">
          <CardHead icon="alert" title="New alerts" count={alertCount} link={<a href="#/alerts" className="small">Open Alerts</a>} />
          {!alerts.length ? <p className="sub">No new alerts.</p> : (
            <div className="countlist">
              {alerts.slice(0, 3).map((a, i) => (
                <a key={i} className="countrow" href="#/alerts"><span className="rowtext"><b style={{ fontWeight: 500, display: "block" }}>{a.title}</b>
                  <span className="small">{[a.device_name, a.person_name].filter(Boolean).join(", ")}</span></span>
                  <span className="small nw">{minutesAgo(a.last_utc)}</span></a>
              ))}
            </div>
          )}
        </section>
        <section className="card box needcard" aria-label="Admin time running">
          <CardHead icon="clock" title="Admin time running" count={running.length} link={<a href="#/approvals" className="small">Change or end</a>} />
          {!running.length ? <p className="sub">Nobody has admin time right now.</p> : (
            <div className="countlist">
              {running.map((x, i) => (
                <div key={i} className="countrow admrow"><span className="rowtext">
                  {x.person && x.person.id ? <a href={"#/person/" + x.person.id}>{x.person.name}</a> : ""}
                  {x.device ? <>{" on "}<a href={"#/device/" + x.device.id}>{x.device.name}</a></> : null}</span>
                  <span className="nw"><b>{minText(x.minutes_left) + " left"}</b>
                    {x.id ? <AdminTimeActions small sessionId={x.id} who={((x.person && x.person.name) || "this person") +
                      (x.device ? " on " + x.device.name : "")} onDone={() => { reloadNow(); }} /> : null}</span></div>
              ))}
            </div>
          )}
        </section>
      </>;
    }
  }

  return (
    <div className="sect" style={{ gap: "24px" }}>
      <div className="head"><div><h1>Overview</h1>
        <div className="sub">{s && updatedAt ? plural(s.people, "user") + ", " + plural(s.laptops, "laptop") + ", updated " + hm(updatedAt) : "Loading..."}</div>
      </div></div>
      <div className="ovpart">{s ? <StatCards s={s} /> : null}</div>
      <div ref={grid} className="ovgrid">
        <div ref={leftCol} className="ovcol">
          <div className="ovpart">{needL}</div>
          <section className="card box needcard ovfeed" aria-labelledby="feedH">
            <div className="sechead"><h2 id="feedH"><Icon name="activity" size={18} />Latest from the laptops</h2>
              <a href="#/activity" className="small">Open Activity</a></div>
            <div ref={tl} className="timeline">
              {data && !recent.length ? <div className="empty">Nothing from the laptops yet</div> : feedRows}
              {/* every event fits: say so at the bottom of the card, so its free space reads as the end of the list */}
              {recent.length && n === recent.length ? (
                <p className="feedend small">{recent.length < FEED_SENT ? "That is everything from the laptops so far." : "Older events are in "}
                  {recent.length < FEED_SENT ? null : <a href="#/activity">Activity</a>}{recent.length < FEED_SENT ? null : "."}</p>
              ) : null}
            </div>
          </section>
        </div>
        <div ref={rightCol} className="ovcol">
          <div className="ovpart">{needR}</div>
          <div className="ovpart">{data && c ? (
            <section className="card box needcard" aria-label="Need a look">
              <CardHead icon="eye" title="Need a look" count={c.problems} link={c.problems
                ? <a href="#/devices?filter=problems" className="small">{c.problems > data.problem_devices.length ? "See all " + c.problems : "Open Devices"}</a> : null} />
              {!data.problem_devices.length ? (
                <p className="sub">{c.all ? "All laptops look healthy: Defender, BitLocker and firewall on, nobody extra in Administrators."
                  : "No laptops have registered yet."}</p>
              ) : (
                <div className="countlist">
                  {data.problem_devices.map((d) => (
                    <a key={d.id} className="countrow lookrow" href={"#/device/" + d.id}>
                      <span className="lookwho"><LaptopTag name={d.name} />{d.person ? <span>{d.person.name}</span> : null}</span>
                      <span className="dot bad">{d.problems.join(", ")}</span></a>
                  ))}
                </div>
              )}
            </section>
          ) : null}</div>
          <div className="ovpart">{data && c ? (
            <section className="card box needcard grow" aria-label="Laptops">
              <CardHead icon="laptop" title="Laptops" count={0} link={<a href="#/devices" className="small">Open Devices</a>} />
              <div className="countlist">
                <CountRow label="Online now" n={c.online} href="#/devices?filter=online" />
                <CountRow label="Offline" n={c.offline} href="#/devices?filter=offline" />
                <CountRow label="Health problems" n={c.problems} href="#/devices?filter=problems" bad />
                <CountRow label="Extra people in Administrators" n={c.admins} href="#/devices?filter=admins" bad />
                <CountRow label="Agent not installed (known from Intune)" n={c.no_agent} href="#/devices?filter=no_agent" bad />
                <CountRow label="Not compliant in Intune" n={c.noncompliant} href="#/devices?filter=noncompliant" bad />
                <CountRow label="IO Store not reporting (Intune sees the laptop)" n={c.not_reporting || 0} href="#/devices?filter=not_reporting" bad />
                <CountRow label="Removed" n={c.removed} href="#/devices?filter=removed" />
                {c.still_trying ? <CountRow label="Removed, but IO Store still tries to report" n={c.still_trying} href="#/devices?filter=still_trying" bad /> : null}
              </div>
              <div className="ovsub"><h3 className="mini">Intune</h3><IntuneStatus i={data.intune} /></div>
              <div className="ovsub"><h3 className="mini">Agent versions</h3>
                <p className="small">{data.agent_versions.length
                  ? data.agent_versions.map((v, i) => <span key={v.version}>{i ? ", " : ""}
                    <a href={"#/devices?q=" + encodeURIComponent(v.version)} className={v.older ? "warnlink" : undefined}
                      title={"The laptops with IO Store " + v.version}>{v.version}</a>{" on " + plural(v.count, "laptop")}
                    {v.older ? <span className="sr"> (older)</span> : null}</span>) : "No laptops yet"}</p></div>
            </section>
          ) : null}</div>
        </div>
      </div>
    </div>
  );
}

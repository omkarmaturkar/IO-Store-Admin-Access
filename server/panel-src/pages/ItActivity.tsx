// IT activity (rc.44): who of IT signed in to this panel, when and from where, and what each one did here.
// Only IT owners see this page (the server refuses everyone else). It reads the activity log: every change in the
// panel is logged with its IT account, every sign-in, sign-out, refused sign-in and lock on its own.
import { useEffect, useRef, useState } from "react";
import { api, failed, toast } from "../lib/api";
import { eventDetail, eventIcon } from "../lib/events";
import { dateText, fmtNum, hm, isoDay, toDate, when } from "../lib/format";
import { Icon } from "../lib/icons";
import { useAlive, useNav, usePageRefresh, usePanel } from "../lib/panel";
import type { EventRow } from "../lib/types";
import { ActButton, ChipGroup, SearchBox } from "../lib/ui";
import { PERIODS, periodDays } from "./Activity";

interface Account { id: number; username: string; display_name: string; role: string; active: boolean; last_signin_utc?: string | null }
interface SignedIn { username: string; name: string; role: string; since_utc: string; last_seen_utc: string; address: string;
  browser: string; method: string; ref?: string; current?: boolean }
interface ItAnswer {
  events: (EventRow & { type_text?: string })[]; total: number; counts: Record<string, number>;
  accounts: Account[]; signed_in: SignedIn[];
}
interface ItState { who: string; kind: string; period: string; from: string; to: string; q: string }

const KINDS = [{ key: "all", label: "All" }, { key: "signins", label: "Sign-ins" }, { key: "changes", label: "What they did" }];
const ROLE: Record<string, string> = { owner: "IT owner", approver: "IT approver", viewer: "IT viewer" };

function query(s: ItState): string {
  const d = periodDays(s);
  const parts: string[] = [];
  const since = isoDay(d.from, 0), until = isoDay(d.to, 1);
  if (since) parts.push("since=" + encodeURIComponent(since));
  if (until) parts.push("until=" + encodeURIComponent(until));
  if (s.who) parts.push("who=" + encodeURIComponent(s.who));
  if (s.kind !== "all") parts.push("kind=" + s.kind);
  if (s.q) parts.push("q=" + encodeURIComponent(s.q));
  return parts.join("&");
}

function address(ev: EventRow): string {
  const d = (ev.details || {}) as Record<string, unknown>;
  return typeof d.address === "string" ? d.address : "";
}

export function ItActivityPage({ params }: { params: Record<string, string> }) {
  useNav("itactivity");
  const { me } = usePanel();
  const alive = useAlive();
  const st = useRef<ItState>({ who: params.who || "", kind: params.kind || "all", period: params.period || "7d",
    from: params.from || "", to: params.to || "", q: params.q || "" });
  const [, setTick] = useState(0);
  const [d, setD] = useState<ItAnswer | null>(null);
  const cursor = useRef({ stack: [] as (number | null)[], first: null as number | null, last: null as number | null });

  async function load(move: "older" | "newer" | undefined, background: boolean): Promise<void> {
    const cur = cursor.current;
    let url = "/api/admin/it-activity?" + query(st.current) + "&limit=50";
    if (move === "older" && cur.last) url += "&before=" + cur.last;
    if (move === "newer" && cur.first) url += "&after=" + cur.first;
    const r = await api<ItAnswer>("GET", url, undefined, background);
    if (!alive.current) return;
    if (move === "older") cur.stack.push(cur.first);
    if (move === "newer") cur.stack.pop();
    if (!move) cur.stack = [];
    cur.first = r.events.length ? r.events[0].seq : null;
    cur.last = r.events.length ? r.events[r.events.length - 1].seq : null;
    setD(r);
  }
  function set(patch: Partial<ItState>): void {
    st.current = { ...st.current, ...patch };
    const s = st.current;
    const parts = (["who", "kind", "period", "q"] as const).filter((k) => s[k] && !(k === "kind" && s[k] === "all")
      && !(k === "period" && s[k] === "7d")).map((k) => k + "=" + encodeURIComponent(s[k]));
    if (s.period === "custom") { parts.push("from=" + s.from); parts.push("to=" + s.to); }
    history.replaceState(null, "", "#/itactivity" + (parts.length ? "?" + parts.join("&") : ""));
    setTick((t) => t + 1);
    load(undefined, false).catch(failed);
  }
  useEffect(() => { if (me.role === "owner") load(undefined, false).catch(failed); /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, []);
  usePageRefresh(() => (me.role === "owner" ? load(undefined, true) : Promise.resolve()));

  if (me.role !== "owner") {
    return <div className="sect"><div className="head"><div><h1>IT activity</h1></div></div>
      <div className="card empty">Only IT owners see IT activity.</div></div>;
  }
  const s = st.current;
  const cur = cursor.current;
  const pageNo = cur.stack.length;
  const evs = d ? d.events : [];
  const to = pageNo * 50 + evs.length;
  return (
    <div className="sect" style={{ gap: "16px" }}>
      <div className="head"><div><h1>IT activity</h1>
        <div className="sub">Who of IT signed in to this panel, when and from where, and what each one did here. Only IT owners see this page.</div></div>
        <div className="headright"><a className="btn" download="" href={"/api/admin/it-activity.csv?" + query(s)}>
          <Icon name="download" />Download CSV</a></div></div>

      <section className="card" aria-labelledby="itNow">
        <h2 id="itNow" className="mini">Signed in now</h2>
        {!d ? <p className="small muted">Loading...</p> : !d.signed_in.length ? <p className="small muted">Nobody</p> : (
          <div className="tablebox"><table className="t"><caption className="sr">IT accounts signed in now</caption>
            <thead><tr><th scope="col">IT account</th><th scope="col">Role</th><th scope="col">Signed in</th>
              <th scope="col">Last used</th><th scope="col">From</th><th scope="col"><span className="sr">Sign out</span></th></tr></thead>
            <tbody>{d.signed_in.map((x, i) => (
              <tr key={x.username + i}>
                <th scope="row"><button type="button" className="linkbtn" onClick={() => set({ who: x.username })}>{x.name}</button>
                  <span className="small muted">{" " + x.username}</span></th>
                <td>{ROLE[x.role] || x.role}</td>
                <td className="nw">{when(x.since_utc)}</td>
                <td className="nw">{when(x.last_seen_utc)}</td>
                <td>{x.address}<div className="small muted">{x.browser + (x.method === "microsoft" ? ", Microsoft sign-in" : ", password")}</div></td>
                <td className="nw">{x.current ? <span className="small muted">You, now</span> : x.ref ? <ActButton className="btn small" label="Sign out"
                  ariaLabel={"Sign out " + x.name + " on " + x.browser}
                  confirm={"Sign out " + x.name + " on " + x.browser + (x.address ? " (" + x.address + ")" : "") + "? They can sign in again unless you also turn the account off or change its password."}
                  run={() => api("POST", "/api/admin/it-activity/sign-out", { ref: x.ref }).then(() => {
                    toast("Signed out " + x.name); return load(undefined, true);
                  })} /> : null}</td>
              </tr>
            ))}</tbody>
          </table></div>
        )}
      </section>

      <div className="toolbar">
        <label className="small" style={{ display: "flex", gap: "8px", alignItems: "center" }}>Who
          <select className="in" style={{ width: "auto" }} value={s.who} onChange={(e) => set({ who: e.currentTarget.value })}>
            <option value="">Every IT account</option>
            {(d ? d.accounts : []).map((a) => <option key={a.id} value={a.username}>{a.display_name + " (" + a.username + ")" +
              (a.active ? "" : ", turned off") + (a.last_signin_utc ? ", last sign-in " + when(a.last_signin_utc) : ", never signed in")}</option>)}
          </select></label>
        <span className="grow" />
        <div><ChipGroup label="Period" items={PERIODS} selected={s.period} onPick={(key) => {
          const patch: Partial<ItState> = { period: key };
          if (key === "custom" && !s.from) { const p = periodDays({ period: "7d" }); patch.from = p.from; patch.to = p.to; }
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
        <ChipGroup label="Show" selected={s.kind} onPick={(key) => set({ kind: key })}
          items={KINDS.map((k) => ({ key: k.key, label: k.label, count: fmtNum((d && d.counts[k.key]) || 0) }))} />
        <SearchBox id="itq" label="Search IT activity" placeholder="Search words, a laptop or a person" value={s.q} onInput={(v) => set({ q: v })} />
      </div>

      {!d ? null : !evs.length ? <div className="card empty">Nothing matches these filters</div> : (
        <div className="tablebox"><table className="t evt"><caption className="sr">IT activity</caption>
          <thead><tr>{["Time", "Who", "What happened", "Laptop or person"].map((t) => <th key={t} scope="col">{t}</th>)}</tr></thead>
          <tbody>{evs.map((ev) => {
            const t = toDate(ev.ts_utc);
            const detail = eventDetail(ev);
            const from = address(ev);
            return (
              <tr key={ev.seq} className={ev.severity === "alert" ? "rowalert" : ev.severity === "warn" ? "rowwarn" : ""}>
                <td className="small nowrap" title={ev.ts_utc + " UTC"}>{t ? dateText(t) + ", " + hm(t) : ""}</td>
                <td>{ev.actor || ""}</td>
                <td><div className="kindcell"><Icon name={eventIcon(ev)} /><span>{ev.summary}</span></div>
                  {detail || from ? <div className="small muted">{[ev.type_text || "", from ? "from " + from : "", detail || ""].filter(Boolean).join("; ")}</div> : null}</td>
                <td>{ev.device_id ? <a href={"#/device/" + ev.device_id}>{ev.device_name || "Laptop"}</a>
                  : ev.person_id ? <a href={"#/person/" + ev.person_id}>{ev.person_name || "Person"}</a> : <span className="muted">{"\u2013"}</span>}</td>
              </tr>
            );
          })}</tbody>
        </table></div>
      )}
      {d && evs.length ? (
        <div className="pager">
          <span>{"Showing " + fmtNum(pageNo * 50 + 1) + "\u2013" + fmtNum(to) + " of " + fmtNum(d.total) + (pageNo ? "" : ", newest first")}</span>
          <span style={{ display: "flex", gap: "8px" }}>
            <button type="button" className="btn" disabled={!pageNo} onClick={() => { load("newer", false).catch(failed); }}>Newer</button>
            <button type="button" className="btn" disabled={to >= d.total} onClick={() => { load("older", false).catch(failed); }}>Older</button>
          </span>
        </div>
      ) : null}
    </div>
  );
}

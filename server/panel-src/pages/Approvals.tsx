// Approvals: what is waiting (a list on the left; the one picked shows on the right with the person, their laptop's
// health and their earlier requests, and the buttons to decide), the admin time running now, and the last 30 days.
import { useEffect, useRef, useState } from "react";
import type { ReactNode } from "react";
import { api, failed, toast } from "../lib/api";
import { useGiveAdminTime } from "../lib/admintime";
import { initialsOf, minText, minutesAgo, when } from "../lib/format";
import { useAlive, useNav, usePageRefresh, usePanel } from "../lib/panel";
import { PersonCell, RequestWhat } from "../lib/requests";
import type { PersonRef, RequestRow } from "../lib/requests";
import type { Health } from "../lib/types";
import { ActButton, Fact, LaptopTag, MinutesBox, OnOff, PageHead, StatusDot, readMinutes } from "../lib/ui";

interface RunRow {
  id: number; person: PersonRef; account?: string; device: { id?: number; name: string }; started_utc: string; ends_utc: string;
  minutes_left: number; changing_to_utc?: string | null; reason?: string | null; given_by_it?: boolean; ticket?: string | null;
  already_admin?: boolean; approved_by?: string | null; ending?: boolean;
}
interface Rules {
  choices: number[]; leftChoices: number[]; longest: number;
}
type Reload = () => void;

// a person's and a laptop's details, kept for 30 seconds
const cache: Record<string, { at: number; data: unknown }> = {};
function cached<T>(url: string): Promise<T> {
  const c = cache[url];
  if (c && Date.now() - c.at < 30000) return Promise.resolve(c.data as T);
  return api<T>("GET", url, undefined, true).then((d) => { cache[url] = { at: Date.now(), data: d }; return d; });
}

function Outcome({ r }: { r: RequestRow & { ok?: boolean; result?: string | null } }) {
  if (r.status === "denied") {
    return <span><span className="dot bad">Said no</span>{r.decision_note ? <span className="small" style={{ display: "block" }}>{r.decision_note}</span> : null}</span>;
  }
  if (r.status === "done") {
    return <span><span className={r.ok ? "dot" : "dot warn"}>{r.ok ? "Done" : "Did not work"}</span>
      {r.result ? <span className="small" style={{ display: "block" }}>{r.result}</span> : null}</span>;
  }
  if (r.status === "approved") return <span className="dot off">Waiting for the laptop</span>;
  return <span className="dot off">{r.status_text}</span>;
}

/** the buttons to decide a waiting request (and the "Say no" note) */
function Decide({ r, rules, reload }: { r: RequestRow; rules: Rules; reload: Reload }) {
  const { me } = usePanel();
  const canAct = me.role === "owner" || me.role === "approver";
  const [mins, setMins] = useState(String(Math.min(r.minutes_asked || 15, rules.longest)));
  const [denying, setDenying] = useState(false);
  const [note, setNote] = useState("");
  const noteBox = useRef<HTMLInputElement>(null);
  useEffect(() => { if (denying && noteBox.current) noteBox.current.focus(); }, [denying]);
  if (!canAct) return <div className="decide"><span className="muted small">Owner or approver decides</span></div>;
  const person = r.person || {};
  return (
    <div className="decide">
      <div className="btnrow" hidden={denying}>
        {r.kind === "admin_time" ? <>
          <span className="small nw">Give</span>
          <MinutesBox value={mins} onChange={setMins} max={rules.longest} suggestions={rules.choices} label="Minutes of admin time to give"
            title={"Type the minutes: what they asked for, or less, or more (up to " + minText(rules.longest) + ", Settings, Admin time)"} />
        </> : null}
        <ActButton className="btn primary act-approve" label={r.kind === "admin_time" || r.kind === "app" ? "Approve" : r.kind === "uninstall" ? "Uninstall it" : "Mark as taken"}
          run={() => {
            const body: { minutes?: number } = {};
            if (r.kind === "admin_time") {
              const m = readMinutes(mins, rules.longest);
              if (m === null) return undefined;
              body.minutes = m;
            }
            return api("POST", "/api/admin/requests/" + r.id + "/approve", body).then(() => {
              toast(r.kind === "admin_time" ? "Admin time given. It starts when the laptop picks it up (within a minute when online)."
                : r.kind === "app" ? "Approved. The laptop installs it within a minute when online."
                : r.kind === "uninstall" ? "Approved. The laptop uninstalls it within a minute when online." : "Marked as taken");
              reload();
            });
          }} />
        {r.kind === "suggestion" && me.role === "owner" ? (
          <a className="btn" href={"#/store?suggest=" + encodeURIComponent(r.app_name || "") + "&request=" + r.id}>Add to the store</a>
        ) : null}
        <button type="button" className="btn act-deny" onClick={() => setDenying(true)}>Say no</button>
      </div>
      {denying ? (
        <div className="denyform">
          <input ref={noteBox} className="in" autoComplete="off" spellCheck="false" maxLength={300} placeholder="Why not (the person sees this)"
            value={note} onChange={(e) => setNote((e.currentTarget as HTMLInputElement).value)} />
          <div className="btnrow">
            <ActButton className="btn danger" label="Say no" run={() => api("POST", "/api/admin/requests/" + r.id + "/deny", { note: note.trim() })
              .then(() => { toast("Said no to " + person.name); reload(); })} />
            <button type="button" className="btn quiet" onClick={() => { setDenying(false); }}>Cancel</button>
          </div>
        </div>
      ) : null}
      {r.kind === "admin_time" && person.admin_time_allowed === false ? <div className="small bad">Admin time is turned off for this person</div> : null}
    </div>
  );
}

interface PersonInfo {
  id: number; name: string; initials?: string; upn?: string; job_title?: string; department?: string;
  admin_time_allowed?: boolean; admin_today?: { used: number; limit: number } | null;
}
interface LaptopInfo {
  id: number; name: string; online?: boolean; offline_text?: string | null; health?: Health | null; problems?: string[];
  signed_in?: { display_name?: string; account?: string; upn?: string } | null;
}

function PersonBox({ r }: { r: RequestRow }) {
  const alive = useAlive();
  const person = r.person || {};
  const [p, setP] = useState<PersonInfo | null>(null);
  const [bad, setBad] = useState(false);
  useEffect(() => {
    cached<PersonInfo>("/api/admin/people/" + person.id).then((x) => { if (alive.current) setP(x); })
      .catch(() => { if (alive.current) setBad(true); });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [person.id]);
  const t = p ? p.admin_today : null;
  return (
    <div className="dsec"><h3>Person</h3>
      {p ? <>
        <a className="who" href={"#/person/" + p.id}><span className="av2">{p.initials || initialsOf(p.name)}</span>
          <span><b>{p.name}</b><span className="small">{[p.upn, p.job_title, p.department].filter(Boolean).join(", ")}</span></span></a>
        <div className="facts two" style={{ marginTop: "10px" }}>
          <Fact k="Admin time">{p.admin_time_allowed === false ? <span className="dot bad">Turned off for this person</span> : <span className="dot">Allowed</span>}</Fact>
          <Fact k="Admin time asked today">{t ? t.used + " of " + t.limit : "Not known"}</Fact>
        </div>
      </> : bad ? <div className="small">{person.name + ", " + (person.upn || "")}</div> : <div className="small">Loading...</div>}
    </div>
  );
}

function LaptopBox({ r }: { r: RequestRow }) {
  const alive = useAlive();
  const dev = r.device || {};
  const [d, setD] = useState<LaptopInfo | null>(null);
  const [bad, setBad] = useState(false);
  useEffect(() => {
    if (!dev.id) return;
    cached<LaptopInfo>("/api/admin/devices/" + dev.id).then((x) => { if (alive.current) setD(x); })
      .catch(() => { if (alive.current) setBad(true); });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [dev.id]);
  let body: ReactNode = <div className="small">{dev.name ? "Loading..." : "No laptop"}</div>;
  if (dev.id && bad) body = <LaptopTag name={dev.name} />;
  else if (dev.id && d) {
    const hl: Health = d.health || {};
    const si = d.signed_in;
    body = <>
      <div className="dstate">
        <a href={"#/device/" + d.id}><LaptopTag name={d.name} /></a><StatusDot online={d.online} offlineText={d.offline_text || "Offline"} />
        {hl.defender ? <OnOff v={hl.defender} onText="Defender on" offText="Defender off" /> : null}
        {hl.bitlocker ? <OnOff v={hl.bitlocker} onText="BitLocker on" offText="BitLocker off" /> : null}
        {hl.firewall ? <OnOff v={hl.firewall} onText="Firewall on" offText="Firewall off" /> : null}
        {Array.isArray(hl.extra_admins) && hl.extra_admins.length ? <span className="dot bad">{"Extra administrators: " + hl.extra_admins.join(", ")}</span> : null}
        {(d.problems || []).map((pr, i) => <span key={i} className="dot bad">{pr}</span>)}
      </div>
      {si ? <div className="small" style={{ marginTop: "6px" }}>{"Signed in now: " + (si.display_name || si.account || si.upn)}</div> : null}
    </>;
  }
  return <div className="dsec"><h3>Laptop</h3>{body}</div>;
}

function Pane({ r, rows, recent, rules, reload }: { r: RequestRow; rows: RequestRow[]; recent: RequestRow[]; rules: Rules; reload: Reload }) {
  const pid = r.person ? r.person.id : null;
  const mine = recent.filter((x) => x.person && x.person.id === pid).slice(0, 5);
  const others = rows.filter((x) => x.person && x.person.id === pid && x.id !== r.id);
  const dev = r.device || {};
  return <>
    <div className="phead"><h2><RequestWhat r={r} /></h2>
      <div className="small">{"Asked " + when(r.created_utc) + (dev.name ? " on " + dev.name : "")}</div></div>
    {r.reason ? <blockquote className="why">{r.reason}</blockquote> : null}
    {r.ticket ? <div className="small">{"Helpdesk ticket " + r.ticket}</div> : null}
    {(r.flags_text || []).map((f, i) => <div key={i} className="dot warn" style={{ marginTop: "6px" }}>{f}</div>)}
    <Decide key={r.id} r={r} rules={rules} reload={reload} />
    <PersonBox r={r} />
    <LaptopBox r={r} />
    <div className="dsec"><h3>Earlier requests (30 days)</h3>
      {!mine.length && !others.length ? <div className="small">None. This is their first request in 30 days.</div> : (
        <div className="countlist">
          {others.map((x) => <div key={"w" + x.id} className="countrow"><span><RequestWhat r={x} /></span><span className="dot warn">Also waiting</span></div>)}
          {mine.map((x) => (
            <div key={"r" + x.id} className="countrow"><span><RequestWhat r={x} /><span className="small" style={{ display: "block" }}>
              {when(x.decided_utc || x.created_utc)}</span></span><Outcome r={x} /></div>
          ))}
        </div>
      )}
    </div>
  </>;
}

// rc.51: J / K the next or the previous request; A approve (asks first); N say no. Not while typing.
function WaitKeys({ rows, shown, pick }: { rows: RequestRow[]; shown: number; pick(id: number, focus?: boolean): void }) {
  const latest = useRef({ rows, shown, pick });
  latest.current = { rows, shown, pick };
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const t = e.target as HTMLElement | null;
      if (e.ctrlKey || e.metaKey || e.altKey || document.querySelector("dialog[open], .drawerwrap")) return;
      if (t && (t.isContentEditable || ["INPUT", "TEXTAREA", "SELECT"].indexOf(t.tagName) >= 0)) return;
      const { rows: list, shown: id, pick: go } = latest.current;
      const i = list.findIndex((x) => x.id === id);
      const k = e.key.toLowerCase();
      if (k === "j" && list[i + 1]) { e.preventDefault(); go(list[i + 1].id, true); }
      else if (k === "k" && i > 0) { e.preventDefault(); go(list[i - 1].id, true); }
      else if (k === "a") {
        const b = document.querySelector(".waitpane .act-approve") as HTMLButtonElement | null;
        if (b && !b.disabled) { e.preventDefault(); if (window.confirm((b.textContent || "Approve") + ": are you sure?")) b.click(); }
      } else if (k === "n") {
        const b = document.querySelector(".waitpane .act-deny") as HTMLButtonElement | null;
        if (b) { e.preventDefault(); b.click(); }
      }
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, []);
  return null;
}

function Waiting({ rows, recent, rules, reload, first }: { rows: RequestRow[]; recent: RequestRow[]; rules: Rules; reload: Reload; first: number }) {
  const [selected, setSelected] = useState(first);
  const trs = useRef<Record<number, HTMLTableRowElement | null>>({});
  if (!rows.length) return <div className="tablebox"><div className="empty">Nothing is waiting</div></div>;
  const shown = rows.some((x) => x.id === selected) ? selected : rows[0].id;
  const pick = (id: number, focus?: boolean) => {
    setSelected(id);
    if (focus) { const tr = trs.current[id]; if (tr) tr.focus(); }
  };
  const r = rows.filter((x) => x.id === shown)[0];
  return (
    <div className="split">
      <WaitKeys rows={rows} shown={shown} pick={pick} />
      <div className="tablebox waitlist">
        <table className="t picker stackphone" aria-label="Waiting requests: pick one to see it and decide">
          <thead><tr><th scope="col">Person and laptop</th><th scope="col">Asked for</th><th scope="col">Asked</th></tr></thead>
          <tbody>{rows.map((x, i) => {
            const person = x.person || {};
            const dev = x.device || {};
            const flags = x.flags_text || [];
            return (
              <tr key={x.id} ref={(el) => { trs.current[x.id] = el; }} className={"pick" + (x.id === shown ? " on" : "")} tabIndex={0} data-id={x.id}
                aria-selected={x.id === shown ? "true" : "false"}
                onClick={(e) => {
                  const t = e.target as Element;
                  if (t.closest("a, button")) return;
                  pick(x.id);
                  // rc.53: on a phone the request is shown under the list: go to it (Approve, Say no)
                  if (window.innerWidth <= 820) window.setTimeout(() => {
                    const pane = document.querySelector(".waitpane");
                    if (pane) pane.scrollIntoView({ block: "start", behavior: "smooth" });
                  }, 50);
                }}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") { e.preventDefault(); pick(x.id); }
                  else if (e.key === "ArrowDown" && rows[i + 1]) { e.preventDefault(); pick(rows[i + 1].id, true); }
                  else if (e.key === "ArrowUp" && rows[i - 1]) { e.preventDefault(); pick(rows[i - 1].id, true); }
                }}>
                <th scope="row"><span className="who"><span><b>{person.name || "Unknown person"}</b>
                  {dev.name ? <span className="lapcell" style={{ marginTop: "4px" }}><LaptopTag name={dev.name} /></span> : null}</span></span></th>
                <td><RequestWhat r={x} />{x.reason ? <span className="reason clamp">{"\u201c" + x.reason + "\u201d"}</span> : null}
                  {flags.length ? <span className="pill amber" style={{ marginTop: "4px", display: "inline-block" }}>
                    {flags.length === 1 ? flags[0] : flags.length + " warnings"}</span> : null}</td>
                <td className="nw small">{minutesAgo(x.created_utc)}</td>
              </tr>
            );
          })}</tbody>
        </table>
      </div>
      <div className="card waitpane" aria-live="polite">{r ? <Pane r={r} rows={rows} recent={recent} rules={rules} reload={reload} /> : null}</div>
    </div>
  );
}

/** IT sets how much admin time is left from now: more time, or less (up to the longest in Settings, Admin time) */
function RunningRow({ r, rules, reload }: { r: RunRow; rules: Rules; reload: Reload }) {
  const { me } = usePanel();
  const canAct = me.role === "owner" || me.role === "approver";
  const [changing, setChanging] = useState(false);
  const more = rules.leftChoices.filter((m) => m >= r.minutes_left + 5)[0];
  const [mins, setMins] = useState(String(Math.min(more || rules.longest, rules.longest)));
  return (
    <tr>
      <th scope="row"><PersonCell p={r.person} sub={r.account} /></th>
      <td><LaptopTag name={r.device.name} /></td>
      <td className="nw" data-label="Started ">{when(r.started_utc)}</td>
      <td className="nw"><b>{minText(r.minutes_left) + " left"}</b><span className="small" style={{ display: "block" }}>{"until " + when(r.ends_utc)}</span>
        {r.changing_to_utc ? <span className="small" style={{ display: "block" }}>{"Changing to " + when(r.changing_to_utc) + " (when the laptop picks it up)"}</span> : null}</td>
      <td>{r.reason || ""}{r.given_by_it ? <span className="small" style={{ display: "block" }}>Given by IT without a request</span> : null}
        {r.ticket ? <span className="small" style={{ display: "block" }}>{"Ticket " + r.ticket}</span> : null}
        {r.already_admin ? <span className="small" style={{ display: "block" }}>Was already an administrator</span> : null}</td>
      <td className="small" data-label={r.approved_by ? "Given by " : undefined}>{r.approved_by || ""}</td>
      <td className="acts">
        <div className="btnrow" hidden={changing}>
          <button type="button" className="btn" disabled={!canAct || r.ending} onClick={() => setChanging(true)}>Change time</button>
          <ActButton className="btn danger" label={r.ending ? "Ending..." : "End now"} disabled={!canAct || r.ending}
            confirm={"End admin time for " + (r.person.name || "this person") + " on " + r.device.name + " now?"}
            run={() => api("POST", "/api/admin/admin-time/" + r.id + "/end", {}).then(() => {
              toast("Ending. The laptop does it within a minute when it is online."); reload();
            })} />
        </div>
        {changing ? (
          <div className="denyform changeform">
            <span className="small">{"Time left from now (now " + minText(r.minutes_left) + "; up to " + minText(rules.longest) + ")"}</span>
            <div className="btnrow">
              <MinutesBox value={mins} onChange={setMins} max={rules.longest} suggestions={rules.leftChoices}
                label="Admin time left from now, in minutes" focus />
              <ActButton className="btn primary" label="Set" run={() => {
                const m = readMinutes(mins, rules.longest);
                if (m === null) return undefined;
                return api("POST", "/api/admin/admin-time/" + r.id + "/change", { minutes_left: m }).then(() => {
                  toast("Admin time set to " + minText(m) + " from now. The laptop applies it within a minute when it is online.");
                  setChanging(false);
                  reload();
                });
              }} />
              <button type="button" className="btn quiet" onClick={() => setChanging(false)}>Cancel</button>
            </div>
          </div>
        ) : null}
      </td>
    </tr>
  );
}

export function ApprovalsPage({ params }: { params: Record<string, string> }) {
  useNav("approvals");
  const { me, refreshSummary } = usePanel();
  const alive = useAlive();
  const give = useGiveAdminTime();
  const canAct = me.role === "owner" || me.role === "approver";
  const first = /^\d+$/.test(params.r || "") ? +params.r : 0;   // the request shown in the details panel
  const [waiting, setWaiting] = useState<RequestRow[] | null>(null);
  const [running, setRunning] = useState<RunRow[] | null>(null);
  const [recent, setRecent] = useState<RequestRow[] | null>(null);
  const [rules, setRules] = useState<Rules>({ choices: [15, 30, 45, 60], leftChoices: [5, 10, 15, 30, 45, 60], longest: 60 });

  async function load(background: boolean): Promise<void> {
    const all = await Promise.all([
      api<{ rows: RequestRow[]; minutes_choices?: number[] }>("GET", "/api/admin/requests?status=waiting", undefined, background),
      api<{ rows: RunRow[]; left_choices?: number[]; rules?: { max?: number } }>("GET", "/api/admin/admin-time", undefined, background),
      api<{ rows: RequestRow[] }>("GET", "/api/admin/requests?status=recent", undefined, background),
    ]);
    if (!alive.current) return;
    setRules((old) => ({
      choices: all[0].minutes_choices || old.choices,
      leftChoices: all[1].left_choices || old.leftChoices,
      longest: all[1].rules && all[1].rules.max ? all[1].rules.max : old.longest,
    }));
    setWaiting(all[0].rows);
    setRunning(all[1].rows);
    setRecent(all[2].rows);
  }
  const reload = () => { load(false).catch(failed); refreshSummary(true).catch(() => undefined); };
  useEffect(() => { load(false).catch(failed); /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, []);
  usePageRefresh(() => Promise.all([load(true), refreshSummary(true)]));

  const loading = <div className="empty">Loading...</div>;
  const run = running || [];
  return (
    <div className="sect" style={{ gap: "28px" }}>
      <PageHead title="Approvals" sub={canAct ? "Apps that need IT approval, admin time, and apps people suggest for the IO Store"
        : "What people asked for. Your IT role can look, not decide."} />
      <section className="sect">
        <h2>Waiting for you<span className="muted" style={{ fontWeight: 400, marginLeft: "6px" }}>{waiting && waiting.length ? String(waiting.length) : ""}</span></h2>
        <div className="tablebox">{waiting && recent ? <Waiting rows={waiting} recent={recent} rules={rules} reload={reload} first={first} /> : loading}</div>
      </section>
      <section className="sect">
        <div className="sechead"><h2>Admin time running</h2>
          <div className="btnrow">
            {running && me.role === "owner" ? <button type="button" className="btn" onClick={() => give({ onDone: reload })}>Give admin time</button> : null}
            {canAct && run.length > 1 ? <ActButton className="btn danger" label="End all admin time"
              confirm={"End admin time on all " + run.length + " laptops now? Programs opened with it are closed."}
              run={() => api<{ ended: number }>("POST", "/api/admin/admin-time/end-all", {}).then((d) => {
                toast("Ending admin time on " + d.ended + " laptop" + (d.ended === 1 ? "" : "s") + ". Each laptop does it within a minute when it is online.");
                reload();
              })} /> : null}
          </div></div>
        <div className="tablebox">{!running ? loading : !running.length ? <div className="empty">No admin time is running</div> : (
          <table className="t stackphone">
            <thead><tr><th scope="col">Person</th><th scope="col">Laptop</th><th scope="col">Started</th><th scope="col">Ends</th>
              <th scope="col">Why</th><th scope="col">Given by</th><th scope="col"><span className="sr">End</span></th></tr></thead>
            <tbody>{running.map((r) => <RunningRow key={r.id} r={r} rules={rules} reload={reload} />)}</tbody>
          </table>
        )}</div>
      </section>
      <section className="sect"><h2>Decided in the last 30 days</h2>
        <div className="tablebox">{!recent ? loading : !recent.length ? <div className="empty">Nothing decided in the last 30 days</div> : (
          <table className="t">
            <thead><tr><th scope="col">When</th><th scope="col">Person</th><th scope="col">Asked for</th><th scope="col">Outcome</th>
              <th scope="col">Decided by</th></tr></thead>
            <tbody>{recent.map((r) => (
              <tr key={r.id}>
                <td className="nw">{when(r.decided_utc || r.created_utc)}</td>
                <th scope="row"><PersonCell p={r.person} /></th>
                <td><RequestWhat r={r} /></td>
                <td><Outcome r={r} /></td>
                <td className="small">{r.decided_by || ""}</td>
              </tr>
            ))}</tbody>
          </table>
        )}</div>
      </section>
    </div>
  );
}

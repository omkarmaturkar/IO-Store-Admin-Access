// The side panel: a laptop, a person or an IO Store app's history, without leaving the list.
// On the lists (Overview, Approvals, Users, Devices, Activity, Alerts) a click on a laptop or a person opens a short
// summary on the right; "Open the full page" goes on. Ctrl-click or a middle click still opens the full page.
import { useEffect, useRef, useState } from "react";
import type { ReactNode } from "react";
import { api, toast } from "../lib/api";
import { AdminTimeActions, useGiveAdminTime, useInstallApp } from "../lib/admintime";
import { usePanel } from "../lib/panel";
import { hm, initialsOf, minutesAgo, secText, when } from "../lib/format";
import { Icon } from "../lib/icons";
import type { DrawerKind } from "../lib/panel";
import type { Health, IntuneInfo } from "../lib/types";
import { ActButton, Fact, HealthFacts, IntuneFacts, LaptopTag, StatusDot } from "../lib/ui";

interface Who { display_name?: string; name?: string; account?: string; upn?: string }
interface DeviceDrawerData {
  id: number; name: string; model?: string | null; online?: boolean; offline_text?: string | null;
  signed_in?: Who | null; person?: (Who & { id?: number }) | null;
  admin_session?: { id: number; ends_utc: string } | null; problems?: string[];
  health?: Health | null; intune?: IntuneInfo | null;
  os_version?: string | null; agent_version?: string | null; serial?: string | null;
  status?: string; removed_text?: string | null; removed_utc?: string | null; can_bring_back?: boolean;
  still_trying_utc?: string | null; old_problems?: string[]; fresh?: boolean; last_seen_utc?: string | null;
  not_reporting?: { since_utc: string; intune_utc: string } | null;
  other_updates?: { rows?: { busy?: string | null; held?: boolean }[] };
  open_alerts?: number;
}
interface PersonDrawerData {
  id: number; name: string; upn?: string; job_title?: string | null; department?: string | null;
  admin?: { state: string; text?: string; session_id?: number | null; device_name?: string | null; request_id?: number | null;
    ends_utc?: string | null } | null;
  account_enabled?: boolean | null;
  admin_time_allowed?: boolean; admin_today?: { used: number; limit: number } | null;
  waiting?: { id: number; text: string; created_utc: string }[];
  devices?: { id: number; name: string; model?: string | null; online?: boolean; offline_text?: string | null }[];
}
interface HistoryRow {
  kind: string; status: string; device: string; created_utc: string; finished_utc?: string | null;
  person?: string | null; by?: string | null; waited: number | null; ran: number | null;
  waiting?: { programs?: string[]; since: string } | null; steps_text?: string | null; cancelled_by?: string | null;
  problem?: { why: string; fix: string; docs?: string | null } | null; result?: string | null;
  output?: string | null; command?: string | null; code_hex?: string | null; exit_code?: number | null;
}
interface HistoryData {
  app?: { id: number; name: string; source: string; winget_id?: string | null; scope?: string; stage_note?: string | null };
  rows?: HistoryRow[];
}

function DrawerHead({ title, sub, href, linkText, onClose }: {
  title: ReactNode; sub?: string; href: string; linkText: string; onClose(): void;
}) {
  return (
    <div className="dhead">
      <div style={{ minWidth: "0" }}><h2 id="drawerTitle">{title}</h2>{sub ? <div className="small">{sub}</div> : null}</div>
      <button type="button" className="btn quiet small dclose" aria-label="Close" onClick={onClose}><Icon name="x" size={16} /></button>
      <a className="btn primary dopen" href={href} onClick={onClose}>{linkText}<Icon name="chev" size={14} /></a>
    </div>
  );
}

/** rc.51: the main actions of the laptop page, without leaving the list */
function DeviceActions({ d, reload }: { d: DeviceDrawerData; reload(): void }) {
  const { me } = usePanel();
  const give = useGiveAdminTime();
  const installApp = useInstallApp();
  const live = d.status === "active";
  const mayAct = live && (me.role === "owner" || me.role === "approver");
  const owner = me.role === "owner";
  const si = d.signed_in;
  const free = ((d.other_updates || {}).rows || []).filter((r) => !r.busy && !r.held).length;
  return (
    <div className="dacts" role="group" aria-label="Actions">
      {mayAct ? <button type="button" className="btn small primary" onClick={() => installApp({ deviceIds: [d.id], names: [d.name], onDone: reload })}>
        Install an app</button> : null}
      {mayAct ? <ActButton className="btn small" label="Check the agent" title="The agent answers with its version, account and winget"
        run={() => api("POST", "/api/admin/devices/" + d.id + "/check", {}).then(() =>
          toast("Asked. The answer appears in this laptop's activity within a minute when it is online."))} /> : null}
      {mayAct && free ? <ActButton className="btn small" label={"Update apps (" + free + ")"}
        title="Updates every app (not from the IO Store) with a newer version on this laptop, as SYSTEM"
        run={() => api<{ jobs: number }>("POST", "/api/admin/devices/" + d.id + "/other-updates", { all: true })
          .then(() => { toast("Updates started on " + d.name); reload(); })} /> : null}
      {live && owner && !d.admin_session && si && si.upn ? <button type="button" className="btn small"
        onClick={() => give({ deviceId: d.id, onDone: reload })}>Give admin time</button> : null}
      {d.open_alerts ? <a className="btn small" href={"#/alerts?device=" + d.id}>{"Alerts (" + d.open_alerts + ")"}</a> : null}
      <a className="btn small" href={"/api/admin/events.csv?device=" + d.id} download="">Download log</a>
      {live && owner ? <ActButton className="btn small danger" label="Remove this laptop"
        confirm={"Remove " + d.name + "? Its agent stops reporting (Bring back undoes it). History is kept."}
        run={() => api("POST", "/api/admin/devices/" + d.id + "/remove").then(() => { toast(d.name + " removed"); reload(); })} /> : null}
      {owner && d.can_bring_back ? <ActButton className="btn small primary" label="Bring back"
        run={() => api("POST", "/api/admin/devices/" + d.id + "/bring-back").then(() => { toast(d.name + " brought back"); reload(); })} /> : null}
    </div>
  );
}

function DeviceDrawer({ d, onClose, reload }: { d: DeviceDrawerData; onClose(): void; reload(): void }) {
  const who = d.signed_in || d.person;
  const pid = (d.person && d.person.id) || null;
  const live = d.status === undefined || d.status === "active";
  return (
    <>
      <DrawerHead title={d.name} sub={[d.model, !live ? d.removed_text || "Removed" : d.online ? "Online" : d.offline_text].filter(Boolean).join(", ")}
        href={"#/device/" + d.id} linkText="Open the laptop page" onClose={onClose} />
      <DeviceActions d={d} reload={reload} />
      <div className="dstate">
        {!live ? <span className="dot off">{(d.removed_text || "Removed") + (d.removed_utc ? " " + when(d.removed_utc) : "")}</span>
          : d.not_reporting ? <span className="dot warn">{"IO Store not reporting (Intune saw it " + when(d.not_reporting.intune_utc) + ")"}</span>
          : <StatusDot online={d.online} offlineText={d.offline_text || "Offline"} />}
        {!live && d.still_trying_utc ? <span className="dot warn">{"Still tries to report (" + when(d.still_trying_utc) + ")"}</span> : null}
        {d.admin_session ? <span className="dot warn">{"Admin time on, until " + when(d.admin_session.ends_utc)}</span> : null}
        {d.admin_session ? <AdminTimeActions small sessionId={d.admin_session.id} who={d.name} onDone={reload} /> : null}
        {(d.problems || []).map((pr, i) => <span key={i} className="dot bad">{pr}</span>)}
        {(d.old_problems || []).length ? <span className="dot off" title="From the last report: it may be fixed since">
          {(d.old_problems || []).join(", ") + " (at the last report)"}</span> : null}
      </div>
      {who ? (
        <div className="dsec"><h3>{d.signed_in ? "Signed in now" : "Usually used by"}</h3>
          {pid ? (
            <a href={"#/person/" + pid} className="who" data-drawer="person" data-id={pid}>
              <span className="av2">{initialsOf(who.display_name || who.name || "?")}</span>
              <span><b>{who.display_name || who.name || who.account}</b><span className="small">{who.upn || ""}</span></span>
            </a>
          ) : <span>{who.display_name || who.account || who.upn}</span>}
        </div>
      ) : null}
      <div className="dsec"><h3>Health</h3><HealthFacts dv={d} /></div>
      {d.intune ? <div className="dsec"><h3>Intune</h3><IntuneFacts i={d.intune} /></div> : null}
    </>
  );
}

/** an IO Store app's last installs and uninstalls: where the time went, and for a failure why and what to do */
function AppHistory({ d, onClose }: { d: HistoryData; onClose(): void }) {
  const a = d.app || { id: 0, name: "", source: "" };
  const rows = d.rows || [];
  return (
    <>
      <DrawerHead title={a.name + ": history"} sub={(a.source === "winget" ? "winget " + a.winget_id : "Installer file") + ", " +
        (a.scope === "user" ? "only for the person who asks" : "for everyone on the laptop")}
        href={"#/store?app=" + a.id} linkText="Open in IO Store" onClose={onClose} />
      {a.stage_note ? <div className="card note warn">{a.stage_note}</div> : null}
      {!rows.length ? <div className="empty">Not installed or uninstalled on a laptop yet.</div> : rows.map((r, i) => {
        const inst = r.kind === "install";
        const state = r.status === "done" ? (inst ? "Installed" : "Uninstalled") : r.status === "failed" ? (inst ? "Did not install" : "Not uninstalled")
          : r.status === "cancelled" ? (r.cancelled_by ? "Cancelled by " + r.cancelled_by : "Not picked up in time") : r.waiting ? "Update waits until the app is closed" : inst ? "Installing..." : "Uninstalling...";
        const dot = r.status === "done" ? "dot" : r.status === "failed" ? "dot bad" : "dot warn";
        const exit = r.code_hex ? "Exit code " + r.code_hex
          : (r.exit_code !== null && r.exit_code !== undefined ? "Exit code " + r.exit_code : "");
        return (
          <div key={i} className="dsec hist">
            <h3><span className={dot}>{state + " on " + r.device}</span></h3>
            <div className="facts two">
              <Fact k="When">{when(r.finished_utc || r.created_utc)}</Fact>
              <Fact k={inst ? "For" : "Asked by"}>{r.person || r.by || "Not known"}</Fact>
              <Fact k="Waited for the laptop">{r.waited === null ? "Not yet" : secText(r.waited)}</Fact>
              <Fact k="Took">{r.ran === null ? "Not yet" : secText(r.ran)}</Fact>
              {r.waiting ? <Fact k="Open on the laptop">{(r.waiting.programs || []).join(", ") || "winget says it is in use"}</Fact> : null}
              {r.waiting ? <Fact k="Waiting since">{when(r.waiting.since)}</Fact> : null}
            </div>
            {r.steps_text ? <span className="small" style={{ display: "block", marginTop: "6px" }}>{"Steps: " + r.steps_text}</span> : null}
            {r.problem ? (
              <div className="card note bad" style={{ marginTop: "10px" }}>
                <b>Why: </b>{r.problem.why}<br /><b>What to do: </b>{r.problem.fix}
                {r.problem.docs ? <span style={{ display: "block", marginTop: "4px" }}>
                  <a href={r.problem.docs} target="_blank" rel="noopener">Microsoft&apos;s list of winget codes</a></span> : null}
              </div>
            ) : r.status !== "done" && r.result ? <span className="small" style={{ display: "block" }}>{r.result}</span> : null}
            {r.output || r.command || r.code_hex || r.exit_code !== null ? (
              <details className="techbox"><summary>What the laptop said</summary>
                <div className="small" style={{ margin: "6px 0" }}>{[r.result, exit].filter(Boolean).join(". ")}</div>
                {r.command ? <code className="code cmd">{r.command}</code> : null}
                {r.output ? <pre className="code out">{r.output}</pre> : null}
              </details>
            ) : null}
          </div>
        );
      })}
    </>
  );
}

function PersonDrawer({ p, onClose, reload }: { p: PersonDrawerData; onClose(): void; reload(): void }) {
  const { me } = usePanel();
  const give = useGiveAdminTime();
  const t = p.admin_today;
  const laps = p.devices || [];
  return (
    <>
      <DrawerHead title={p.name} sub={[p.upn, p.job_title, p.department].filter(Boolean).join(", ")}
        href={"#/person/" + p.id} linkText="Open the person page" onClose={onClose} />
      <div className="dstate">
        {p.admin ? <span className={"dot" + (p.admin.state === "active" ? " warn" : p.admin.state === "waiting" ? " warn" : " off")}>
          {p.admin.state === "active" ? "Admin time on" + (p.admin.device_name ? " " + p.admin.device_name : "") + ", " + (p.admin.text || "") +
            (p.admin.ends_utc ? ", until " + hm(new Date(p.admin.ends_utc)) : "")
            : p.admin.state === "waiting" ? "Asked for admin time: waiting for you" : "Admin time: " + (p.admin.text || "").toLowerCase()}</span> : null}
        {p.account_enabled === false ? <span className="dot bad">Account turned off in Microsoft 365</span> : null}
      </div>
      <div className="dacts" role="group" aria-label="Actions">
        {p.admin && p.admin.state === "active" && p.admin.session_id ? <AdminTimeActions small sessionId={p.admin.session_id}
          who={p.name + (p.admin.device_name ? " on " + p.admin.device_name : "")} onDone={reload} /> : null}
        {p.admin && p.admin.state === "waiting" && p.admin.request_id ? <a className="btn small primary"
          href={"#/approvals?r=" + p.admin.request_id} onClick={onClose}>Decide</a> : null}
        {(!p.admin || p.admin.state !== "active") && me.role === "owner" ? <button type="button" className="btn small"
          onClick={() => give({ personId: p.id, onDone: reload })}>Give admin time</button> : null}
        <a className="btn small" href={"/api/admin/people/" + p.id + "/events.csv"} download="">Download log</a>
      </div>
      <div className="dsec"><h3>Admin time</h3>
        <div className="facts two">
          <Fact k="Allowed">{p.admin_time_allowed === false ? <span className="dot bad">Turned off for this person</span>
            : <span className="dot">Yes</span>}</Fact>
          <Fact k="Asked today">{t ? t.used + " of " + t.limit : "Not known"}</Fact>
        </div>
      </div>
      {p.waiting && p.waiting.length ? (
        <div className="dsec"><h3>Waiting for you</h3>
          <div className="countlist">
            {p.waiting.map((w) => (
              <a key={w.id} className="countrow" href={"#/approvals?r=" + w.id} onClick={onClose}>
                <span>{w.text}</span><span className="small">{minutesAgo(w.created_utc)}</span></a>
            ))}
          </div>
        </div>
      ) : null}
      {laps.length ? (
        <div className="dsec"><h3>{laps.length === 1 ? "Laptop" : "Laptops"}</h3>
          <div className="countlist">
            {laps.map((dv) => (
              <a key={dv.id} className="countrow" href={"#/device/" + dv.id} data-drawer="device" data-id={dv.id}>
                <span><LaptopTag name={dv.name} />{dv.model ? <span className="small">{" " + dv.model}</span> : null}</span>
                <StatusDot online={dv.online} offlineText={dv.offline_text || "Offline"} />
              </a>
            ))}
          </div>
        </div>
      ) : null}
    </>
  );
}

export function Drawer({ kind, id, onClose }: { kind: DrawerKind; id: number; onClose(): void }) {
  const [data, setData] = useState<unknown>(null);
  const [error, setError] = useState("");
  const [stamp, setStamp] = useState(0);
  const box = useRef<HTMLElement>(null);
  const shown = useRef("");
  useEffect(() => {
    let alive = true;
    const fresh = shown.current !== kind + ":" + id;     // another laptop or person: not the one being reloaded
    shown.current = kind + ":" + id;
    if (fresh) setData(null);
    setError("");
    const url = kind === "device" ? "/api/admin/devices/" + id : kind === "apphistory" ? "/api/admin/store/apps/" + id + "/history"
      : "/api/admin/people/" + id;
    api<unknown>("GET", url).then((d) => { if (alive) setData(d); })
      .catch((e: unknown) => { if (alive) setError(e instanceof Error ? e.message : String(e)); });
    if (box.current && fresh) box.current.focus();
    return () => { alive = false; };
  }, [kind, id, stamp]);
  const reload = () => setStamp((n) => n + 1);
  let body: ReactNode = <div className="empty">Loading...</div>;
  if (error) body = <div className="empty">{error}</div>;
  else if (data) {
    if (kind === "device") body = <DeviceDrawer d={data as DeviceDrawerData} onClose={onClose} reload={reload} />;
    else if (kind === "apphistory") body = <AppHistory d={data as HistoryData} onClose={onClose} />;
    else body = <PersonDrawer p={data as PersonDrawerData} onClose={onClose} reload={reload} />;
  }
  return (
    <div className="drawerwrap">
      <div className="drawerbg" onClick={onClose} />
      <aside ref={box} className="drawer" role="dialog" aria-modal="true" aria-labelledby="drawerTitle" tabIndex={-1}>{body}</aside>
    </div>
  );
}

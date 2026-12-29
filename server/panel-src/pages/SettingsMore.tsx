// Settings sections with longer forms: admin time, requests, installed apps, app updates, IT accounts, my account.
import { Fragment, useEffect, useState } from "react";
import { api, failed, toast } from "../lib/api";
import { minText, plural, when } from "../lib/format";
import { Icon } from "../lib/icons";
import { useAlive, usePanel } from "../lib/panel";
import type { Me } from "../lib/types";
import { ActButton, Area, Buttons, Field, MinutesBox, Pwd, Select, Tick, Txt, readMinutes } from "../lib/ui";
import { Card, SaveForm, useFields } from "./settingsKit";

export interface Settings {
  org: { org_name?: string; support_email?: string; support_phone?: string; support_url?: string; offline_message?: string;
    offline_message_max?: number; offline_message_default?: string };
  server: { base_url: string; data_dir: string; session_idle_minutes: number; version: string; started_utc: string; system: string;
    python: string; schema: number | string; db_bytes: number; events: number };
  graph: { configured: boolean; last_result?: { laptops: number; with_agent: number; without_agent: number } | null; last_sync_utc?: string | null;
    sync_minutes?: number; last_error?: string | null; last_error_utc?: string | null; error_since_utc?: string | null; next_try_utc?: string | null;
    error_network?: boolean; tenant_id?: string; client_id?: string; secret_set?: boolean };
  microsoft_signin: { on: boolean; redirect_uri: string; access_role: string };
  teams: { set: boolean; host?: string; outbox: { sent: number; waiting: number; failed: number; last_error?: string | null } };
  mail: { on: boolean; method: "smtp" | "graph"; sender: string; from_name: string; to: string[]; alerts: boolean; requests: boolean;
    summary?: boolean;
    smtp_host: string; smtp_port: number; smtp_security: "starttls" | "ssl" | "none"; smtp_username: string; password_set: boolean;
    max_to: number; outbox: { sent: number; waiting: number; failed: number; last_error?: string | null } };
  backup: { time: string; keep: number; last_date?: string | null; recent: { name: string; time_local: string; size: number }[] };
  security?: { password_alert: boolean };
  known_accounts?: { names: string[]; max: number; standard?: boolean };
  panel_networks?: PanelNetworks;
  offsite?: { on: boolean; site_url: string; folder: string; keep: number; keep_max: number; key_set: boolean; key_fingerprint: string;
    key_made_utc: string; sealed: boolean; sealed_utc: string; last_ok_utc: string; last_file: string; last_size: number;
    last_error: string; last_try_utc: string; installers: number };
  retention?: { months: number; min: number; max: number; anchor: { first_seq?: number; archived_utc?: string; file?: string } };
  admin_time: { rules: { ask: number[]; max: number; per_day: number; warn?: number; close_at_end?: boolean; health?: string };
    minutes_max?: number; lengths?: number[]; ask_max?: number; per_day_max: number; warn_max?: number; self_approval_until?: string | null;
    self_approval_days_max?: number };
  requests: { rules: { paused: boolean; pause_message?: string; hours_on: boolean; days: string[]; start: string; end: string; outside: string;
    ticket: string; conduct?: string; expire_hours: number; teams_new: boolean }; pause_default: string; days: string[]; tz?: string; conduct_max?: number };
  other_apps: { rules: { allowed: boolean; protected?: string[] }; defaults?: string[] };
  updates: { rules: { wait_days: number; if_open?: string; close_after_days?: number; check_after_utc?: string | null }; wait_max: number;
    close_days_max?: number; check_hours: number; others?: { rule: string; hold?: string[] } };
}
type Reload = () => void;

// ---------------- Admin time: the lengths people ask for, the longest IT gives, asks a day, the end
export function AdminTime({ s, reload }: { s: Settings; reload: Reload }) {
  const a = s.admin_time, r = a.rules;
  const maxAll = a.minutes_max || 480;
  const askMax = a.ask_max || 8;
  const [ask, setAsk] = useState(() => r.ask.slice().sort((x, y) => x - y));
  const [addMin, setAddMin] = useState("");
  const [v, set] = useFields({ longest: String(r.max), perDay: String(r.per_day), warn: String(r.warn || 5),
    closeEnd: r.close_at_end !== false, health: r.health || "flag" });
  const perDay: { value: number; label: string }[] = [];
  for (let i = 1; i <= a.per_day_max; i++) perDay.push({ value: i, label: plural(i, "time") + " a day" });
  const warnOpts = [1, 2, 3, 5, 10, 15, 20, 30].filter((m) => m <= (a.warn_max || 30)).map((m) => ({ value: m, label: minText(m) + " before" }));
  const add = () => {
    const m = readMinutes(addMin, maxAll);
    if (m === null) return;
    if (ask.indexOf(m) >= 0) { toast(minText(m) + " is already there", true); return; }
    if (ask.length >= askMax) { toast("At most " + askMax + " lengths. Remove one first.", true); return; }
    setAsk(ask.concat([m]).sort((x, y) => x - y));
    setAddMin("");
  };
  return <>
    <Card title="Admin time" intro={"Admin rights on a laptop for a short time, after IT says yes (or when an IT owner gives it). The agent " +
      "takes them away by itself when the time is up, also without network."}>
      <SaveForm gap="18px" run={() => {
        const mx = readMinutes(v.longest, maxAll);
        if (mx === null) return undefined;
        if (!ask.length) { toast("Add at least one length people can ask for", true); return undefined; }
        if (Math.max.apply(null, ask) > mx) {
          toast("The longest admin time can't be shorter than the longest people can ask for (" + minText(Math.max.apply(null, ask)) + ")", true);
          return undefined;
        }
        return api("POST", "/api/admin/settings/admin-time", { ask, max: mx, per_day: parseInt(v.perDay, 10),
          warn: parseInt(v.warn, 10), close_at_end: v.closeEnd, health: v.health }).then(() => {
          toast("Admin time rules saved. Laptops get them within a minute when they are online."); reload();
        });
      }}>{(saving) => <>
        <div className="field">
          <span className="lbl">Lengths people can choose when they ask (in the IO Store app)</span>
          <div className="chipchecks" role="list" aria-label="Lengths people can choose">{ask.map((m) => (
            <span key={m} className="chip on" role="listitem">{minText(m)}
              <button type="button" className="chipx" aria-label={"Remove " + minText(m)} title="Remove" onClick={() => {
                if (ask.length === 1) { toast("Keep at least one length people can ask for", true); return; }
                setAsk(ask.filter((x) => x !== m));
              }}>{"\u00d7"}</button></span>
          ))}</div>
          <div className="btnrow" style={{ marginTop: "6px" }}>
            <MinutesBox value={addMin} onChange={setAddMin} max={maxAll} suggestions={a.lengths} label="Add a length people can ask for, in minutes"
              placeholder="5" onEnter={add} />
            <button type="button" className="btn" onClick={add}>Add</button></div>
          <span className="small">{"Type any number of minutes, for example 5. At most " + askMax + " lengths."}</span>
        </div>
        <div className="formgrid two">
          <div className="field"><label htmlFor="atLongest">Longest admin time IT can give</label>
            <MinutesBox id="atLongest" value={v.longest} onChange={(x) => set({ longest: x })} max={maxAll} suggestions={a.lengths}
              label="Longest admin time IT can give, in minutes" />
            <span className="small">{"When IT approves or gives admin time, it types any number of minutes up to this (1 to " +
              maxAll + "). It is also the most time IT can set on admin time that is running."}</span></div>
          <Field label="Asks a day (standard)" hint={"How many times a person can ask in one day. Cancelled and refused asks count too; " +
            "admin time IT gives does not. You can change it for one person on their page."}>
            <Select options={perDay} value={v.perDay} onChange={(x) => set({ perDay: x })} /></Field>
          <Field label="Warn the person before the end" hint="A notification next to the clock, and in the IO Store app.">
            <Select options={warnOpts} value={v.warn} onChange={(x) => set({ warn: x })} /></Field>
          <Field label="When a laptop has a security problem" hint={"Defender, BitLocker or the firewall off (the laptop's last report). " +
            "Applies to asking, approving and giving admin time."}>
            <Select options={[{ value: "flag", label: "Allowed, but the request is marked for IT" }, { value: "block", label: "Refused until it is fixed" },
              { value: "off", label: "Not checked" }]} value={v.health} onChange={(x) => set({ health: x })} /></Field>
        </div>
        <label className="check"><Tick on={v.closeEnd} onChange={(x) => set({ closeEnd: x })} />{" When admin time ends, close the programs the person opened with admin rights " +
          "(otherwise they keep admin rights until they are closed)"}</label>
        <Buttons><button type="submit" className="btn primary" disabled={saving}>Save</button></Buttons>
      </>}</SaveForm>
    </Card>
    <Card title="While admin time is running">
      <ul className="list">
        <li>{"Approvals, Admin time running: Change time sets the time left from now (type the minutes), End now ends it " +
          "at once, End all admin time ends it on every laptop."}</li>
        <li>{"Give admin time (Approvals, a laptop's page or a person's page, IT owners): for the person signed in, without " +
          "a request, with a reason that is saved in the log. Teams is told."}</li>
        <li>{"Nobody can approve or give admin time to themselves (same work email): the panel refuses it and logs it. " +
          "Only for testing, an IT owner can allow it for a few days (below)."}</li>
        <li>The person sees the new end time in the IO Store app and gets a notification.</li>
        <li>Remote-support apps such as Quick Assist or AnyDesk keep working during admin time.</li>
      </ul>
    </Card>
    <SelfApproval s={s} reload={reload} />
  </>;
}

// ---------------- Testing: IT approves its own requests for a few days (turns off by itself)
function SelfApproval({ s, reload }: { s: Settings; reload: Reload }) {
  const { setSelfApproval } = usePanel();
  const a = s.admin_time, end = a.self_approval_until || "", max = a.self_approval_days_max || 30;
  const opts = [1, 3, 7, 14, max].filter((d, i, all) => d <= max && all.indexOf(d) === i).map((d) => ({ value: d, label: d === 1 ? "1 day" : d + " days" }));
  const [days, setDays] = useState("7");
  const send = (n: number) => api<{ until?: string }>("POST", "/api/admin/settings/self-approval", { days: n }).then((r) => {
    setSelfApproval(r.until || "");
    toast(r.until ? "IT can approve their own requests until " + when(r.until) + "." : "Approving your own requests is off again.");
    reload();
  });
  return (
    <Card title="Testing: approve your own requests" intro={"While one IT person tries the IO Store on their own laptop, nobody else can approve their requests. Allow it here " +
      "for a few days. It turns off by itself; every panel page shows a warning while it is on, and each own approval is " +
      "in the activity log. Turn it off before people use the IO Store."}>
      <p className="sub" style={end ? { color: "var(--warn)", fontWeight: "600" } : undefined}>{end ? "On until " + when(end) + "." : "Off (the standard)."}</p>
      <div className="btnrow"><span>Allow for</span>
        <Select options={opts} value={days} onChange={setDays} label="How long" style={{ width: "140px" }} />
        <ActButton className="btn primary" label={end ? "Change" : "Allow"} run={() => send(parseInt(days, 10))} />
        {end ? <ActButton className="btn" label="Turn off now" run={() => send(0)} /> : null}
      </div>
    </Card>
  );
}

// ---------------- Requests: pause, office hours, ticket number, rules to accept, waiting time, Teams
export function RequestRules({ s, reload }: { s: Settings; reload: Reload }) {
  const q = s.requests, r = q.rules;
  const [v, set] = useFields({ paused: r.paused, pauseMsg: r.pause_message || "", hoursOn: r.hours_on, days: r.days.slice(),
    start: r.start, end: r.end, outside: r.outside, ticket: r.ticket, conduct: r.conduct || "", expire: String(r.expire_hours), teamsNew: r.teams_new });
  const tz = q.tz ? " (" + q.tz + ", the server's time)" : " (the server's time)";
  return (
    <Card title="Requests" intro={"What people ask IT for in the IO Store app: admin time, apps that need approval, and uninstalls. The " +
      "server checks every request against these rules."}>
      <SaveForm gap="18px" run={() => {
        const chosen = q.days.filter((d) => v.days.indexOf(d) >= 0);
        if (v.hoursOn && !chosen.length) { toast("Choose at least one office day", true); return undefined; }
        if (v.hoursOn && !(v.start && v.end && v.end > v.start)) { toast("Office hours must end after they start", true); return undefined; }
        return api("POST", "/api/admin/settings/requests", {
          paused: v.paused, pause_message: v.pauseMsg.trim(), hours_on: v.hoursOn, days: chosen,
          start: v.start || "09:00", end: v.end || "19:00", outside: v.outside, ticket: v.ticket,
          conduct: v.conduct.trim(), expire_hours: parseInt(v.expire, 10), teams_new: v.teamsNew,
        }).then(() => { toast("Request rules saved. Laptops get them within a minute when they are online."); reload(); });
      }}>{(saving) => <>
        <label className="check"><Tick on={v.paused} onChange={(x) => set({ paused: x })} />{" Pause new requests: nobody can ask IT or install from the IO Store app. What is " +
          "already running continues, and uninstalling IO Store apps still works."}</label>
        <Field label="Message people see while paused" hint={"Leave it empty for: " + q.pause_default}>
          <Area className="in tall" rows={2} maxLength={300} placeholder={q.pause_default} value={v.pauseMsg} onChange={(x) => set({ pauseMsg: x })} /></Field>
        <label className="check"><Tick on={v.hoursOn} onChange={(x) => set({ hoursOn: x })} />{" Use office hours for requests to IT (admin time, apps that need approval, uninstalls)"}</label>
        <div className="field" role="group" aria-label="Office days"><span className="lbl">Office days</span>
          <div className="chipchecks">{q.days.map((d) => (
            <label key={d} className="check chipcheck"><Tick on={v.days.indexOf(d) >= 0} onChange={(on) => set({ days: on ? v.days.concat([d]) : v.days.filter((x) => x !== d) })} />{" " + d}</label>
          ))}</div></div>
        <div className="formgrid two">
          <div className="field"><label htmlFor="ohStart">{"Office hours" + tz}</label>
            <div className="btnrow nowrap">
              <input className="in time" type="time" id="ohStart" aria-label="Office hours start" value={v.start} onChange={(e) => set({ start: (e.currentTarget as HTMLInputElement).value })} />
              <span className="small">to</span>
              <input className="in time" type="time" aria-label="Office hours end" value={v.end} onChange={(e) => set({ end: (e.currentTarget as HTMLInputElement).value })} />
            </div></div>
          <Field label="Outside office hours" hint={"Allowed requests show \u201cSent outside office hours\u201d in Approvals."}>
            <Select options={[{ value: "block", label: "Requests are refused" }, { value: "allow", label: "Requests are allowed and marked" }]}
              value={v.outside} onChange={(x) => set({ outside: x })} /></Field>
          <Field label="Helpdesk ticket number" hint="Asked in the IO Store app with each request to IT, and shown in Approvals.">
            <Select options={[{ value: "off", label: "Off" }, { value: "optional", label: "Optional" }, { value: "required", label: "Required" }]}
              value={v.ticket} onChange={(x) => set({ ticket: x })} /></Field>
          <Field label="Cancel admin time requests nobody decided after" hint={"The person gets a notification and can ask again. " +
            "Requests for apps and uninstalls wait until IT decides."}>
            <Select options={[0, 1, 2, 4, 8, 12, 24, 48, 72, 168].map((n) => ({ value: n, label: n ? plural(n, "hour") : "Never (they wait until IT decides)" }))}
              value={v.expire} onChange={(x) => set({ expire: x })} /></Field>
        </div>
        <Field label="Rules people accept before each request to IT" hint={"Shown in the IO Store app with a tick box. Leave it empty " +
          "to turn it off. Which text was accepted is saved with each request."}>
          <Area className="in taller" rows={5} maxLength={q.conduct_max || 2000} value={v.conduct} onChange={(x) => set({ conduct: x })}
            placeholder="For example: I use admin rights only for the work I described. I don't change security settings." /></Field>
        <label className="check"><Tick on={v.teamsNew} onChange={(x) => set({ teamsNew: x })} />{" Send a Teams message when someone asks IT (needs the Teams link: Settings, Teams alerts)"}</label>
        <Buttons><button type="submit" className="btn primary" disabled={saving}>Save</button></Buttons>
      </>}</SaveForm>
    </Card>
  );
}

// ---------------- Installed apps: apps on the laptops that are not from the IO Store
export function OtherApps({ s, reload }: { s: Settings; reload: Reload }) {
  const o = s.other_apps, r = o.rules;
  const [allowed, setAllowed] = useState(r.allowed);
  const [prot, setProt] = useState((r.protected || []).join("\n"));
  return (
    <Card title="Installed apps" intro={"The IO Store app has a page Installed: every app on the laptop. Apps from the IO Store follow " +
      "the store's own rules. Apps that are only in the person's own profile they can always remove, as Windows allows. " +
      "Here you decide about the apps installed for everyone."}>
      <SaveForm gap="18px" run={() => api("POST", "/api/admin/settings/other-apps", { allowed, protected: prot }).then(() => {
        toast("Saved. Laptops get it within a minute when they are online."); reload();
      })}>{(saving) => <>
        <div className="field" role="radiogroup" aria-label="Who uninstalls apps installed for everyone">
          <span className="lbl">Apps installed for everyone on a laptop (they need admin rights to remove)</span>
          <label className="check"><input type="radio" name="oa" value="ask" checked={!allowed} onChange={() => setAllowed(false)} />
            {" People ask IT: Ask IT to uninstall in the IO Store app, IT approves in Approvals (the standard)"}</label>
          <label className="check"><input type="radio" name="oa" value="self" checked={allowed} onChange={() => setAllowed(true)} />
            {" People uninstall them themselves, except the protected apps below"}</label>
        </div>
        <Field label="Protected apps (one per line)" hint={"People never uninstall these themselves; they can still ask IT. " +
          "A part of the app's name (for example FortiClient), or publisher: and the start of the publisher's name " +
          "(for example publisher:Intel, for drivers)."}>
          <Area rows={10} maxLength={10000} spellCheck="false" value={prot} onChange={setProt}
            style={{ height: "auto", minHeight: "200px", fontFamily: "\"Cascadia Mono\",Consolas,monospace", fontSize: "13px" }} /></Field>
        <Buttons>
          <button type="submit" className="btn primary" disabled={saving}>Save</button>
          <button type="button" className="btn quiet" onClick={() => setProt((o.defaults || []).join("\n"))}>Use the standard list</button>
        </Buttons>
      </>}</SaveForm>
    </Card>
  );
}

// ---------------- App updates: the laptops find new versions themselves; automatic updates go to test laptops first
export function AppUpdates({ s, reload }: { s: Settings; reload: Reload }) {
  const u = s.updates, r = u.rules;
  const [v, set] = useFields({ wait: String(r.wait_days), ifOpen: r.if_open || "wait", closeDays: String(r.close_after_days || 3) });
  const ou = u.others || { rule: "person", hold: [] };
  const [orule, setOrule] = useState(ou.rule);
  const days: { value: number; label: string }[] = [];
  for (let i = 0; i <= u.wait_max; i++) days.push({ value: i, label: i === 0 ? "The same day (no wait)" : i + (i === 1 ? " day" : " days") + " later" });
  const closeOpts: { value: number; label: string }[] = [];
  for (let cd = 1; cd <= (u.close_days_max || 30); cd++) closeOpts.push({ value: cd, label: cd + (cd === 1 ? " day" : " days") });
  return <>
    <Card title="App updates" intro={"Every laptop asks winget once a day which of its IO Store apps have a newer version, so nobody " +
      "types version numbers. For each app you choose in the IO Store form what happens: it updates by itself (test laptops " +
      "first), the person clicks Update, it is held at its version, or the app updates itself. For an installer file, " +
      "upload the new installer and type its version: the laptops find it newer."}>
      <SaveForm run={() => api("POST", "/api/admin/settings/updates", { wait_days: Number(v.wait),
        if_open: v.ifOpen === "close" ? "close" : "wait", close_after_days: Number(v.closeDays) }).then(() => {
        toast("Saved. Laptops get it within a minute when they are online."); reload();
      })}>{(saving) => <>
        <Field label="Other laptops get an automatic update" hint={"Test laptops get each new version at once. When it works there, " +
          "the other laptops get it this many days later. When it fails on a test laptop, the other laptops do not get it and " +
          "you get an alert. On the IO Store page you can give a version to everyone sooner."}>
          <Select options={days} value={v.wait} onChange={(x) => set({ wait: x })} label="Days after the test laptops" /></Field>
        {/* an app that is open when its update comes: it waits (like the Microsoft Store), or IT closes it after some days */}
        <div className="field" role="radiogroup" aria-label="When an app is open">
          <span className="lbl">When an app is open as its update comes</span>
          {[["wait", "Wait until the person closes it, like the Microsoft Store. The update runs the moment it is closed, " +
            "or when they click Close and update. Nothing is closed without asking."],
            ["close", "Wait, but close it after the days below. The person is warned 15 minutes before; the app opens again after the update."]].map((x) => (
            <label key={x[0]} className="check"><input type="radio" name="ifopen" value={x[0]} checked={v.ifOpen === x[0]} onChange={() => set({ ifOpen: x[0] })} />{" " + x[1]}</label>
          ))}
        </div>
        <Field label="Close an open app after" hint={"Counted from when its update came to the laptop. Use it so security " +
          "fixes are not held up for weeks by an app that is never closed."}>
          <Select options={closeOpts} value={v.closeDays} onChange={(x) => set({ closeDays: x })} label="Days before an open app is closed"
            disabled={v.ifOpen !== "close"} /></Field>
        <Buttons><button type="submit" className="btn primary" disabled={saving}>Save</button></Buttons>
      </>}</SaveForm>
    </Card>
    <Card title="Check now" intro={"Laptops check once every " + u.check_hours + " hours by themselves. To see a new version sooner " +
      "(for example right after a security fix), ask every laptop to check now." + (r.check_after_utc ? " Last asked " + when(r.check_after_utc) + "." : "")}>
      <Buttons><ActButton className="btn" label={<><Icon name="refresh" size={16} />Check all laptops now</>}
        run={() => api("POST", "/api/admin/updates/check-now", {}).then(() => {
          toast("Asked. Each laptop checks within a few minutes when it is online; the IO Store page shows what they find.");
        })} /></Buttons>
    </Card>
    {/* the apps that are not in the IO Store: one rule for all of them, and the apps that are never updated */}
    <Card title="Other apps (not in the IO Store)" intro={"Every laptop also asks winget about all its other apps (for everyone, and " +
      "in each person's own profile), so people can keep them up to date without admin rights or a browser. Microsoft's own " +
      "parts of Windows and the apps you protect under Other apps are left out."}>
      <SaveForm run={() => api("POST", "/api/admin/other-updates/rule", { rule: orule }).then(() => { toast("Saved"); reload(); })}>{(saving) => <>
        <div className="field" role="radiogroup" aria-label="Other apps">
          <span className="lbl">When a newer version comes out</span>
          {[["person", "People update them in the IO Store app (Update, Update all), with no approval and no admin rights"],
            ["auto", "They update by themselves: test laptops first, the other laptops " + r.wait_days + " day" +
              (r.wait_days === 1 ? "" : "s") + " later (as above); people can update sooner"],
            ["it", "Only IT updates them, from the laptop's page or the IO Store page; people do not see them"]].map((x) => (
            <label key={x[0]} className="check"><input type="radio" name="orule" value={x[0]} checked={orule === x[0]} onChange={() => setOrule(x[0])} />{" " + x[1]}</label>
          ))}
        </div>
        <Buttons><button type="submit" className="btn primary" disabled={saving}>Save</button></Buttons>
      </>}</SaveForm>
      <div className="sect" style={{ gap: "8px", marginTop: "12px" }}><span className="lbl">Never updated (held by IT)</span>
        {!(ou.hold || []).length ? <span className="small">None. To hold an app at its version, click Never update next to it on the IO Store page.</span> : null}
        {(ou.hold || []).map((wid) => (
          <div key={wid} className="card setrow"><span className="mono" style={{ flex: "1", minWidth: "0" }}>{wid}</span>
            <ActButton label="Allow updates" run={() => api("POST", "/api/admin/other-updates/hold", { winget_id: wid, hold: false }).then(() => {
              toast(wid + " can be updated again"); reload();
            })} /></div>
        ))}
      </div>
    </Card>
  </>;
}

// ---------------- IT accounts
const ROLES = [{ value: "owner", label: "IT owner" }, { value: "approver", label: "IT approver" }, { value: "viewer", label: "IT viewer" }];
interface ItUser {
  id: number; display_name: string; username: string; email?: string | null; role: string; role_text: string; password_login: boolean;
  microsoft_linked?: boolean; active: boolean; locked?: boolean; last_login_utc?: string | null;
}
function signInText(u: ItUser): string {
  if (!u.password_login) return "Microsoft only";
  return u.email ? "Microsoft or password" : "Password";
}

function EditRow({ u, self, onClose, onSaved }: { u: ItUser; self: boolean; onClose(): void; onSaved(): void }) {
  const { updateMe } = usePanel();
  const [v, set] = useFields({ name: u.display_name, user: u.username, email: u.email || "", role: u.role, pw: u.password_login, newPw: "" });
  return (
    <tr className="editrow"><td colSpan={5}>
      <SaveForm run={() => {
        const body: Record<string, unknown> = { display_name: v.name.trim(), username: v.user.trim(), email: v.email.trim(), password_login: v.pw };
        if (!self) body.role = v.role;
        let p: Promise<unknown> = api("POST", "/api/admin/it-users/" + u.id, body);
        if (!self && v.newPw) p = p.then(() => api("POST", "/api/admin/it-users/" + u.id, { password: v.newPw }));
        return p.then(() => {
          toast("IT account " + body.username + " saved");
          if (self) updateMe({ display_name: v.name.trim(), username: v.user.trim(), email: v.email.trim() } as Partial<Me>);
          onSaved();
        });
      }}>{(saving) => <>
        <div className="formgrid three">
          <Field label="Full name" hint={u.microsoft_linked ? "From Microsoft Entra ID" : undefined}>
            <Txt value={v.name} onChange={(x) => set({ name: x })} maxLength={100} disabled={u.microsoft_linked} /></Field>
          <Field label="Username (to sign in)"><Txt value={v.user} onChange={(x) => set({ user: x })} maxLength={64} /></Field>
          <Field label="Work email (Microsoft account)" hint={u.microsoft_linked ? "Linked. A different email unlinks the Microsoft account" : "Needed for Microsoft sign-in"}>
            <Txt type="email" value={v.email} onChange={(x) => set({ email: x })} maxLength={200} placeholder="name@infoorigin.com" /></Field>
          <Field label="Role" hint={self ? "You cannot change your own role" : undefined}>
            <Select options={ROLES} value={v.role} onChange={(x) => set({ role: x })} disabled={self} /></Field>
          <div className="field" role="group" aria-label="Password sign-in"><span className="lbl">Password sign-in</span>
            <label className="check"><Tick on={v.pw} onChange={(x) => set({ pw: x })} />{" Allowed, also when Microsoft sign-in is on"}</label></div>
          {self ? <div /> : <Field label="New password" hint="At least 12 characters. Give it to the person in person.">
            <Pwd value={v.newPw} onChange={(x) => set({ newPw: x })} placeholder="Leave empty to keep the password" /></Field>}
        </div>
        <Buttons>
          <button type="submit" className="btn primary" disabled={saving}>Save changes</button>
          <button type="button" className="btn quiet" onClick={onClose}>Cancel</button>
        </Buttons>
      </>}</SaveForm>
    </td></tr>
  );
}

export function Accounts({ s }: { s: Settings }) {
  const { me } = usePanel();
  const alive = useAlive();
  const msOn = s.microsoft_signin.on;
  const [users, setUsers] = useState<ItUser[] | null>(null);
  const [editing, setEditing] = useState<Record<number, boolean>>({});
  const [busySw, setBusySw] = useState<Record<number, boolean>>({});
  const [v, set] = useFields({ name: "", user: "", email: "", role: "viewer", method: msOn ? "ms" : "pw", pw: "" });
  const load = () => api<{ users: ItUser[] }>("GET", "/api/admin/it-users").then((d) => {
    if (!alive.current) return;
    setUsers(d.users);
    setEditing({});
  }).catch(failed);
  useEffect(() => { load(); /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, []);
  return <>
    <Card title="IT accounts" intro={"Everyone who can open this panel. Owner: everything. Approver: approves requests " +
      "and looks. Viewer: looks only. Accounts belong to the organization: usernames and work emails can be changed, " +
      "names too unless the account is linked to Microsoft (then the name comes from Entra ID). A turned-off account " +
      "keeps its history."}>
      <div className="tablebox flat">{!users ? <div className="empty">Loading...</div> : (
        // five columns, so the table fits next to the settings menu also on a small or zoomed screen
        <table className="t">
          <thead><tr><th scope="col">Account</th><th scope="col">Role, signs in with</th><th scope="col">Can sign in</th>
            <th scope="col">Last sign-in</th><th scope="col" className="act"><span className="sr">Change</span></th></tr></thead>
          <tbody>{users.map((u) => {
            const self = u.id === me.id;
            return (
              <Fragment key={u.id}>
                <tr>
                  <th scope="row" className="acct"><b style={{ fontWeight: 500, display: "block" }}>{u.display_name + (self ? " (you)" : "")}</b>
                    <span className="small mono" style={{ display: "block" }}>{u.username}</span>
                    <span className="small" style={{ display: "block" }}>{u.email || "No work email"}</span></th>
                  <td className="nw">{u.role_text}<span className="small" style={{ display: "block" }}>{signInText(u)}</span></td>
                  <td className="nw"><span style={{ display: "inline-flex", alignItems: "center", gap: "8px" }}>
                    <button type="button" className="switch" role="switch" aria-checked={u.active ? "true" : "false"} aria-label={"Account " + u.username + " can sign in"}
                      disabled={self || !!busySw[u.id]} onClick={() => {
                        const want = !u.active;
                        if (!want && !window.confirm("Turn off " + u.display_name + "? They are signed out and cannot sign in until turned on again. Their history is kept.")) return;
                        setBusySw((b) => ({ ...b, [u.id]: true }));
                        api("POST", "/api/admin/it-users/" + u.id, { active: want }).then(() => {
                          toast(u.display_name + (want ? " turned on" : " turned off")); return load();
                        }).catch(failed).then(() => setBusySw((b) => ({ ...b, [u.id]: false })));
                      }} />
                    {u.locked ? <span className="dot warn">Locked for a few minutes</span> : (u.active ? "On" : "Off")}</span></td>
                  <td className="nw">{u.last_login_utc ? when(u.last_login_utc) : <span className="muted">Never</span>}</td>
                  <td className="act"><button type="button" className="btn" onClick={() => setEditing((e) => ({ ...e, [u.id]: !e[u.id] }))}>Edit</button></td>
                </tr>
                {editing[u.id] ? <EditRow u={u} self={self} onClose={() => setEditing((e) => ({ ...e, [u.id]: false }))} onSaved={load} /> : null}
              </Fragment>
            );
          })}</tbody>
        </table>
      )}</div>
    </Card>
    <Card title="Add an IT account" intro={msOn ? "People in the Microsoft access group get an IT account at their first " +
      "sign-in, as IT viewer, so you do not need to add them. Add someone here to give a higher role before their first " +
      "sign-in (work email is enough), or to make a password account."
      : "Microsoft sign-in is off (Settings, Microsoft 365), so the account needs a password."}>
      <SaveForm run={() => {
        const body = { display_name: v.name.trim(), username: v.user.trim(), email: v.email.trim(), role: v.role,
          password_login: v.method !== "ms", password: v.method === "ms" ? "" : v.pw };
        return api("POST", "/api/admin/it-users", body).then(() => {
          toast("IT account " + body.username + " added"); set({ name: "", user: "", email: "", pw: "" }); load();
        });
      }}>{(saving) => <>
        <div className="formgrid three">
          <Field label="Full name"><Txt value={v.name} onChange={(x) => set({ name: x })} maxLength={100} placeholder="Priya Sharma" /></Field>
          <Field label="Username (to sign in)"><Txt value={v.user} onChange={(x) => set({ user: x })} maxLength={64} placeholder="priya.sharma" /></Field>
          <Field label="Work email (Microsoft account)"><Txt type="email" value={v.email} onChange={(x) => set({ email: x })} maxLength={200} placeholder="priya.sharma@infoorigin.com" /></Field>
          <Field label="Role"><Select options={ROLES} value={v.role} onChange={(x) => set({ role: x })} /></Field>
          <Field label="Signs in with"><Select options={[{ value: "both", label: "Microsoft or password" }, { value: "ms", label: "Microsoft only" },
            { value: "pw", label: "Password only" }]} value={v.method} onChange={(x) => set({ method: x })} /></Field>
          <Field label="Password" hint="At least 12 characters" hidden={v.method === "ms"}><Pwd value={v.pw} onChange={(x) => set({ pw: x })} /></Field>
        </div>
        <Buttons><button type="submit" className="btn primary" disabled={saving}>Add account</button></Buttons>
      </>}</SaveForm>
    </Card>
  </>;
}

export interface PanelNetworks { networks: string[]; standard: boolean; standard_networks: string[]; your_address: string;
  your_address_allowed: boolean; max: number }

// ---------------- My account
interface Session { browser: string; current?: boolean; ip?: string; method: string; started_utc: string; last_seen_utc: string; ref?: string }
export function MyAccount() {
  const { me, updateMe } = usePanel();
  const alive = useAlive();
  const [v, set] = useFields({ name: me.display_name, user: me.username, email: me.email || "", cur: "" });
  const [p, setP] = useFields({ c1: "", n1: "", n2: "" });
  const [sessions, setSessions] = useState<Session[] | null>(null);
  const loadSessions = () => api<{ sessions: Session[] }>("GET", "/api/auth/sessions").then((d) => { if (alive.current) setSessions(d.sessions); }).catch(failed);
  useEffect(() => { loadSessions(); /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, []);
  return <>
    <Card title="My account" intro={"Your role: " + me.role_text + ". An IT owner changes roles in IT accounts."}>
      <SaveForm run={() => api<{ user: Me }>("POST", "/api/auth/profile", { display_name: v.name.trim(), username: v.user.trim(),
        email: v.email.trim(), current_password: v.cur }).then((d) => {
        set({ cur: "" });
        updateMe({ display_name: d.user.display_name, username: d.user.username, email: d.user.email });
        toast("Your account was saved");
      })}>{(saving) => <>
        <div className="formgrid two">
          <Field label="Full name" hint={me.microsoft_linked ? "From Microsoft Entra ID; change it there" : undefined}>
            <Txt value={v.name} onChange={(x) => set({ name: x })} maxLength={100} disabled={me.microsoft_linked} /></Field>
          <Field label="Username (to sign in)"><Txt value={v.user} onChange={(x) => set({ user: x })} maxLength={64} /></Field>
          <Field label="Work email (Microsoft account)" hint={me.microsoft_linked ? "Linked to your Microsoft account" : "Lets you use Sign in with Microsoft"}>
            <Txt type="email" value={v.email} onChange={(x) => set({ email: x })} maxLength={200} placeholder="name@infoorigin.com" /></Field>
          {me.password_login ? <Field label="Current password" hint="Needed only to change the username or work email">
            <Pwd value={v.cur} onChange={(x) => set({ cur: x })} autoComplete="current-password" /></Field> : null}
        </div>
        <Buttons><button type="submit" className="btn primary" disabled={saving}>Save</button></Buttons>
      </>}</SaveForm>
    </Card>
    {me.password_login ? (
      <Card title="Password" intro="Changing it signs you out everywhere else.">
        <SaveForm run={() => {
          if (p.n1 !== p.n2) { toast("The two new passwords are not the same", true); return undefined; }
          return api<{ message?: string }>("POST", "/api/auth/password", { current: p.c1, new: p.n1 }).then((d) => {
            setP({ c1: "", n1: "", n2: "" });
            toast(d.message || "Password changed");
            loadSessions();
          });
        }}>{(saving) => <>
          <div className="formgrid three">
            <Field label="Current password"><Pwd value={p.c1} onChange={(x) => setP({ c1: x })} autoComplete="current-password" /></Field>
            <Field label="New password" hint="At least 12 characters"><Pwd value={p.n1} onChange={(x) => setP({ n1: x })} /></Field>
            <Field label="New password again"><Pwd value={p.n2} onChange={(x) => setP({ n2: x })} /></Field>
          </div>
          <Buttons><button type="submit" className="btn primary" disabled={saving}>Change my password</button></Buttons>
        </>}</SaveForm>
      </Card>
    ) : null}
    <Card title="Where you are signed in" intro="A sign-in you don't know, or a lost laptop or phone? Sign it out here, then change your password.">
      <div className="tablebox flat">{sessions ? (
        <table className="t">
          <thead><tr><th scope="col">Browser</th><th scope="col">Address</th><th scope="col">Signed in with</th><th scope="col">Since</th><th scope="col">Last active</th>
            <th scope="col"><span className="sr">Sign out</span></th></tr></thead>
          <tbody>{sessions.map((x, i) => (
            <tr key={x.ref || i}><th scope="row">{x.browser}{x.current ? <span className="small">{"  this one"}</span> : null}</th>
              <td className="mono small">{x.ip || "-"}</td><td>{x.method === "microsoft" ? "Microsoft" : "Password"}</td>
              <td>{when(x.started_utc)}</td><td>{when(x.last_seen_utc)}</td>
              <td className="nw">{x.current || !x.ref ? null : <ActButton className="btn small" label="Sign out"
                ariaLabel={"Sign out " + x.browser + (x.ip ? " at " + x.ip : "")}
                run={() => api("POST", "/api/auth/sessions/end", { ref: x.ref }).then(() => { toast("Signed out " + x.browser); loadSessions(); })} />}</td></tr>
          ))}</tbody>
        </table>
      ) : null}</div>
      <Buttons><ActButton className="btn" label="Sign out everywhere else" run={() => api("POST", "/api/auth/sessions/end-others").then(() => {
        toast("Signed out everywhere else"); loadSessions();
      })} /></Buttons>
    </Card>
  </>;
}

// One laptop, in tabs so nothing is a long scroll away: Overview (health, Intune, details), IO Store apps, Installed
// apps (by kind, searched, 20 at a time), Updates (of other apps), Admin rights (Administrators group, local accounts)
// and Activity. And a laptop known only from Intune.
import { useEffect, useRef, useState } from "react";
import { api, failed, toast } from "../lib/api";
import { AdminTimeActions, useGiveAdminTime, useInstallApp } from "../lib/admintime";
import { AppIcon, AppIconOrSet, plainName } from "../lib/apps";
import { Timeline } from "../lib/events";
import type { TimelineCtl } from "../lib/events";
import { installedText, plural, when } from "../lib/format";
import { Icon } from "../lib/icons";
import { useAlive, useNav, usePageRefresh, usePanel } from "../lib/panel";
import type { Health, IntuneInfo } from "../lib/types";
import { ActButton, BackButton, ChipGroup, Fact, HealthFacts, IntuneFacts, Pager, SearchBox, StatusDot, Tabs } from "../lib/ui";

interface StoreRow {
  app_id: number; name: string; icon_sha256?: string | null; in_store?: boolean; user_can_uninstall?: boolean;
  present?: boolean; since_utc?: string | null; busy?: string | null;
  last?: { kind: string; ok: boolean; result?: string | null } | null;
  update?: { available: string; installed?: string | null } | null;
}
interface OtherRow {
  winget_id: string; name: string; installed?: string | null; available: string; sid?: string | null; held?: boolean;
  icon_sha256?: string | null; busy?: string | null; last?: { ok: boolean; to: string; result?: string | null } | null;
}
interface DeviceData {
  id: number; name: string; status: string; model?: string | null; online?: boolean; offline_text?: string | null;
  removed_utc?: string | null; removed_text?: string | null; open_alerts?: number;
  old_problems?: string[]; fresh?: boolean; still_trying_utc?: string | null; can_bring_back?: boolean;
  not_reporting?: { since_utc: string; intune_utc: string; days: number } | null;
  last_seen_utc?: string | null; registered_utc?: string | null; last_ip?: string | null; apps_count: number;
  person?: { id: number; name: string } | null;
  signed_in?: { account?: string; upn?: string } | null;
  admin_session?: { id: number; ends_utc: string } | null;
  store_tester?: boolean;
  health?: Health | null; intune?: IntuneInfo | null;
  os_version?: string | null; windows?: string | null; agent_version?: string | null; serial?: string | null;
  admins: { name: string; sid: string; kind: string; flag?: boolean; text: string }[];
  accounts: { name: string; enabled: boolean; new?: boolean; it?: boolean }[];
  store?: { reported?: boolean; rows: StoreRow[]; updates_checked_utc?: string | null; updates_note?: string | null;
    auto?: { auto_updates: boolean; hold_metered: boolean; metered: boolean | null; by: string; utc: string; held: string; held_text: string } };
  other_updates?: { rows?: OtherRow[]; rule?: string };
}
interface AppRow {
  key: string; name: string; version?: string | null; publisher?: string | null; scope?: string; source?: string;
  source_text?: string; busy?: string | boolean | null; icon_sha256?: string | null; first_seen_utc?: string | null; install_date?: string | null;
  kept?: string; last?: { ok: boolean; result?: string | null; utc?: string | null } | null;
}

/** what IT is asked before an app (not from the IO Store) is uninstalled: how the laptop does it */
function uninstallQuestion(r: AppRow): string {
  const q = "Uninstall " + r.name + " from this laptop? ";
  if (r.scope === "store") return q + "It is a Microsoft Store app: Windows removes it for everyone on the laptop, as SYSTEM, without asking the person.";
  if (r.scope === "user") return q + "It is in the person\u2019s own profile: their IO Store app uninstalls it as them, silently, while they are signed in" +
    (r.key.indexOf(":pkg:") > 0 ? " (if they are not, Windows removes it for them)." : ".");
  return q + "It runs silently as SYSTEM, without asking the person.";
}

/** the reason of a failed uninstall, without the app's name in front */
function failedText(r: AppRow): string {
  const t = (r.last && r.last.result) || "no reason given";
  return "Uninstall failed: " + (t.indexOf(r.name + ": ") === 0 ? t.slice(r.name.length + 2) : t);
}

const TAB_KEYS = ["overview", "store", "apps", "updates", "admins", "activity"];
const APPS_PAGE = 20;          // installed apps shown at a time
const APP_KINDS = [
  { key: "all", label: "All" }, { key: "machine", label: "For everyone" },
  { key: "store", label: "Microsoft Store" }, { key: "user", label: "Own profile" },
];

const CATEGORIES = [
  { key: "all", label: "All" }, { key: "apps", label: "Apps" }, { key: "admin", label: "Admin time" },
  { key: "changes", label: "Changes" }, { key: "programs", label: "Programs opened" }, { key: "alerts", label: "Alerts" },
];
const OTHER_RULE: Record<string, string> = {
  person: "People update them in the IO Store app (Updates page).",
  auto: "They update by themselves: test laptops first, the other laptops a few days later.",
  it: "Only IT updates them, from here (people do not see them).",
};

function StoreState({ r }: { r: StoreRow }) {
  if (r.busy === "install") return <span className="dot warn">Installing...</span>;
  if (r.busy === "waiting") return <span className="dot warn" title="The app is open. Its update runs when it is closed.">Update waits until the app is closed</span>;
  if (r.busy === "uninstall") return <span className="dot warn">Uninstalling...</span>;
  if (r.last && r.last.kind === "uninstall" && !r.last.ok && r.present) {
    return <span className="dot bad" title={r.last.result || ""}>{"Uninstall failed: " + (r.last.result || "no reason given")}</span>;
  }
  if (r.present === false) return <span className="dot off">Removed outside the IO Store</span>;
  return (
    <span><span className="dot">{"Installed" + (r.since_utc ? " " + when(r.since_utc) : "")}</span>
      {r.update ? <span className="small" style={{ display: "block" }}>{"Version " + r.update.available + " is out" +
        (r.update.installed ? " (has " + r.update.installed + ")" : "")}</span> : null}</span>
  );
}

export function DevicePage({ did, tab: askedTab }: { did: number; tab?: string }) {
  useNav("devices");
  const first = TAB_KEYS.indexOf(askedTab || "") >= 0 ? (askedTab as string) : "overview";
  const [tab, setTab] = useState(first);
  const tabNow = useRef(tab);
  tabNow.current = tab;
  useEffect(() => { setTab(first); }, [first]);
  const [kind, setKind] = useState("all");
  const [appsAt, setAppsAt] = useState(0);
  const { me, refreshSummary, rerender } = usePanel();
  const alive = useAlive();
  const give = useGiveAdminTime();
  const installApp = useInstallApp();
  const [d, setD] = useState<DeviceData | null>(null);
  const [error, setError] = useState("");
  const [category, setCategory] = useState("all");
  const cat = useRef(category);
  cat.current = category;
  const log = useRef<TimelineCtl | null>(null);
  const [apps, setApps] = useState<{ rows: AppRow[]; total: number } | null>(null);
  const appsQ = useRef("");
  const [testerBusy, setTesterBusy] = useState(false);

  async function load(background: boolean): Promise<DeviceData | null> {
    const r = await api<DeviceData>("GET", "/api/admin/devices/" + did, undefined, background);
    if (!alive.current) return null;
    document.title = r.name + " \u00b7 IO Store + Admin Access";
    setD(r);
    return r;
  }
  async function loadApps(): Promise<void> {
    const r = await api<{ rows: AppRow[]; total: number }>("GET", "/api/admin/devices/" + did + "/apps?q=" + encodeURIComponent(appsQ.current));
    if (alive.current) setApps(r);
  }
  useEffect(() => {
    load(false).then((x) => { if (x) return loadApps(); return undefined; })
      .catch((e) => { if (alive.current) setError(e instanceof Error ? e.message : String(e)); });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [did]);
  usePageRefresh(() => Promise.all([load(true), refreshSummary(true),
    tabNow.current === "activity" && log.current ? log.current.update() : null]));
  function pickTab(key: string): void {
    setTab(key);
    if (key !== "activity") log.current = null;      // its list is not on the page any more
    history.replaceState(null, "", "#/device/" + did + (key === "overview" ? "" : "?tab=" + key));
  }

  if (error) return <div className="sect" style={{ gap: "28px" }}><div className="card empty">{error}{" "}<a href="#/devices">Back to Devices</a></div></div>;
  if (!d) return <div className="sect" style={{ gap: "28px" }} />;

  const reload = () => { load(true).catch(failed); };
  const mayAct = d.status === "active" && (me.role === "owner" || me.role === "approver");
  const st = d.store || { reported: false, rows: [] };
  const ou = d.other_updates || { rows: [] };
  const others = ou.rows || [];
  const free = others.filter((r) => !r.busy && !r.held);
  const si = d.signed_in;
  const mayUn = me.role === "owner" || me.role === "approver";
  const updatesN = others.length + st.rows.filter((r) => r.update).length;
  const flagged = d.admins.filter((m) => m.flag || m.kind === "user" || m.kind === "added").length + d.accounts.filter((a) => a.new).length;
  const tabs = [
    { key: "overview", label: "Overview" },
    { key: "store", label: "IO Store apps", count: st.rows.length || null },
    { key: "apps", label: "Installed apps", count: d.apps_count || null },
    { key: "updates", label: "Updates", count: updatesN || null },
    { key: "admins", label: "Admin rights", count: flagged ? flagged + " to check" : d.admins.length || null, warn: flagged > 0 },
    { key: "activity", label: "Activity" },
  ];
  const kindOf = (r: AppRow) => (r.scope === "store" || r.scope === "user" ? r.scope : "machine");
  const allRows = apps ? apps.rows : [];
  const kindRows = allRows.filter((r) => kind === "all" || kindOf(r) === kind);
  const pageRows = kindRows.slice(appsAt, appsAt + APPS_PAGE);
  const kindChips = APP_KINDS.map((k) => ({ key: k.key, label: k.label,
    count: k.key === "all" ? allRows.length : allRows.filter((r) => kindOf(r) === k.key).length }));
  return (
    <div className="sect" style={{ gap: "20px" }}>
      <div className="sect" style={{ gap: "12px" }}>
        <div className="crumbrow"><BackButton fallback="#/devices" /><div className="crumb"><a href="#/devices">Devices</a>{" / " + d.name}</div></div>
        <div className="head">
          <div className="headwho"><span className="av3" aria-hidden="true"><Icon name="laptop" size={24} /></span>
            <div><h1>{d.name}</h1>
              <div className="sub">{d.model || "Model not known"}{", "}
                {d.person ? <a href={"#/person/" + d.person.id}>{d.person.name}</a> : "no user yet"}</div></div></div>
          <div className="headright">
            {d.status === "active" && me.role === "owner" && !d.admin_session && si && si.upn ? (
              <button type="button" className="btn" title={"Admin rights for " + (si.account || "the person signed in") + ", without a request"}
                onClick={() => give({ deviceId: d.id, onDone: reload })}>Give admin time</button>
            ) : null}
            {mayAct ? <button type="button" className="btn primary" title="Install an IO Store app on this laptop, as SYSTEM, without the person asking"
              onClick={() => installApp({ deviceIds: [d.id], names: [d.name], onDone: reload })}>Install an app</button> : null}
            {mayAct ? <ActButton className="btn" label="Check the agent" title="Ask the agent to answer with its version, account and winget"
              run={() => api("POST", "/api/admin/devices/" + d.id + "/check", {}).then(() =>
                toast("Asked. The answer appears in this laptop's activity within a minute when it is online."))} /> : null}
            {d.open_alerts ? <a className="btn" href={"#/alerts?device=" + d.id}>{"Alerts (" + d.open_alerts + ")"}</a> : null}
            <a className="btn" href={"/api/admin/events.csv?device=" + d.id} download=""><Icon name="download" />Download log (CSV)</a>
            {me.role === "owner" && d.status === "active" ? <ActButton className="btn danger" label="Remove this laptop"
              confirm={"Remove " + d.name + "? Its agent stops reporting (Bring back undoes it). Use this when a laptop is replaced or the agent must register again. History is kept."}
              run={() => api("POST", "/api/admin/devices/" + d.id + "/remove").then(() => { toast(d.name + " removed"); rerender(); })} /> : null}
            {me.role === "owner" && d.can_bring_back ? <ActButton className="btn primary" label="Bring back"
              title="Undo Remove this laptop: its agent reports again at its next try (within 10 minutes)"
              confirm={"Bring " + d.name + " back? Its agent reports again within 10 minutes."}
              run={() => api("POST", "/api/admin/devices/" + d.id + "/bring-back").then(() => { toast(d.name + " brought back"); rerender(); })} /> : null}
          </div>
        </div>
        {d.status !== "active" && d.still_trying_utc ? (
          <div className="banner" role="status">{"IO Store is still installed on this laptop and tries to report (last " +
            when(d.still_trying_utc) + "). Bring it back to see it again, or remove IO Store from the laptop."}</div>
        ) : null}
        {d.status === "active" && d.not_reporting ? (
          <div className="banner" role="status">{"IO Store has not reported since " + when(d.not_reporting.since_utc) +
            ", but Intune saw the laptop " + when(d.not_reporting.intune_utc) + ". IO Store may be stopped, removed or " +
            "broken, or the laptop is away from the office network and the VPN. What this page shows is from its last report."}</div>
        ) : null}
        {d.admin_session ? (
          <div className="pass adminpass"><span><b style={{ fontWeight: 600 }}>Admin time on</b>{" until " + when(d.admin_session.ends_utc)}</span>
            <AdminTimeActions small sessionId={d.admin_session.id} who={(si && si.account) || d.name} onDone={reload} /></div>
        ) : null}
      </div>
      <Tabs label="Laptop" idBase="dev" items={tabs} selected={tab} onPick={pickTab} />
      <div className="sect" role="tabpanel" id="dev-panel" aria-labelledby={"dev-tab-" + tab} style={{ gap: "28px" }}>
      {tab === "overview" ? <>
        <section className="sect">
          <h2>Health</h2>
          <div className="card lap">
            <div className="top">{d.status === "active" ? <StatusDot online={d.online} offlineText={d.offline_text} />
              : <span className="dot off">{(d.removed_text || "Removed") + (d.removed_utc ? " " + when(d.removed_utc) : "")}</span>}
              {d.last_seen_utc ? <span className="small">{"Last report " + when(d.last_seen_utc)}</span> : null}</div>
            {d.status === "active" && d.fresh === false ? <p className="small muted" style={{ margin: "0 0 8px" }}>
              {"What is below is from the last report (" + when(d.last_seen_utc) + "): it may have changed since. It is checked again when the laptop reports."}</p> : null}
            <HealthFacts dv={d} />
          </div>
          {d.intune ? <><h2>Intune</h2><div className="card lap"><IntuneFacts i={d.intune} /></div></> : null}
        </section>
          <section className="card box"><h2>Details</h2>
            <div className="facts">
              <Fact k="Windows build">{d.os_version || d.windows || "-"}</Fact>
              <Fact k="Signed-in account">{si ? si.account || "-" : "Nobody"}</Fact>
              <Fact k="Work email">{si && si.upn ? si.upn : "-"}</Fact>
              <Fact k="Registered">{d.registered_utc ? when(d.registered_utc) : "-"}</Fact>
              <Fact k="Last report">{d.last_seen_utc ? when(d.last_seen_utc) : "Never"}</Fact>
              <Fact k="Last address"><span className="mono">{d.last_ip || "-"}</span></Fact>
              <Fact k="Installed apps">{String(d.apps_count)}</Fact>
            </div>
          </section>
      </> : null}
      {tab === "store" ? <>
        <section className="sect">
          <div className="sh"><h2>IO Store apps</h2><span className="small">Installed and uninstalled as SYSTEM, so nobody needs admin rights for it</span></div>
          {/* a test laptop (IT's own) also sees the IO Store apps IT is testing, before they are published */}
          <div>{d.status === "active" ? (
            <div className="card setrow">
              <span style={{ flex: "1", minWidth: "0" }}><b style={{ fontWeight: 500 }}>Test laptop</b>
                <span className="small" style={{ display: "block" }}>{me.role === "owner"
                  ? "Its IO Store also shows the apps IT is testing, before they are published. Turn it on for IT's own laptops only."
                  : "Only an IT owner can change this."}</span></span>
              <span style={{ display: "inline-flex", alignItems: "center", gap: "8px" }}>
                <button type="button" className="switch" role="switch" aria-checked={d.store_tester ? "true" : "false"}
                  aria-label="Test laptop for new IO Store apps" disabled={me.role !== "owner" || testerBusy} onClick={() => {
                    const want = !d.store_tester;
                    setTesterBusy(true);
                    api("POST", "/api/admin/devices/" + d.id + "/tester", { on: want }).then(() => {
                      toast(want ? d.name + " is a test laptop: its IO Store also shows the apps being tested" : d.name + " is no longer a test laptop");
                      reload();
                    }).catch(failed).then(() => setTesterBusy(false));
                  }} />
                <span>{d.store_tester ? "On" : "Off"}</span></span>
            </div>
          ) : null}</div>
          <div className="tablebox">{!st.rows.length ? (
            <div className="empty">{st.reported ? "No IO Store apps on this laptop" : "Not reported yet. The agent reports it from version 5.0.0-dev.15 on."}</div>
          ) : <>
            <table className="t">
              <thead><tr><th scope="col">App</th><th scope="col">State</th><th scope="col">Who may uninstall</th>
                <th scope="col"><span className="sr">Actions</span></th></tr></thead>
              <tbody>{st.rows.map((r) => (
                <tr key={r.app_id}>
                  <th scope="row"><div className="appcell"><AppIcon a={{ name: r.name, icon_sha256: r.icon_sha256 }} size={28} />
                    <span>{r.name}{r.in_store ? null : <span className="muted"> (taken out of the IO Store)</span>}</span></div></th>
                  <td><StoreState r={r} /></td>
                  <td>{r.user_can_uninstall ? <span className="muted">The person may uninstall it</span> : <span className="muted">Only IT may uninstall it</span>}</td>
                  <td className="act">{mayAct && r.present && !r.busy ? <ActButton label="Uninstall"
                    confirm={"Uninstall " + r.name + " from " + d.name + "? It runs as SYSTEM on the laptop, without asking " +
                      "the person. Anything they made with it outside the app's folder is kept."}
                    run={() => api("POST", "/api/admin/devices/" + d.id + "/uninstall", { app_id: r.app_id }).then(() => {
                      toast("Asked. The laptop uninstalls " + r.name + " now when it is online."); reload();
                    })} /> : null}</td>
                </tr>
              ))}</tbody>
            </table>
            <p className="small" style={{ margin: "0", padding: "10px 16px 12px" }}>{st.updates_checked_utc
              ? "Checked for newer versions " + when(st.updates_checked_utc) + (st.updates_note ? ". The check did not work: " + st.updates_note : "")
              : "Not checked for newer versions yet (the agent checks once a day)"}</p>
            {st.auto && (st.auto.held || !st.auto.hold_metered) ? <p className="small" style={{ margin: "0", padding: "0 16px 12px" }}>
              {st.auto.held === "auto_off"
                ? "Automatic updates are off on this laptop" + (st.auto.by ? ", turned off by " + st.auto.by : "") +
                  (st.auto.utc ? " " + when(st.auto.utc) : "") + " (IO Store app, Settings). IT can't update apps here; the person updates them."
                : st.auto.held === "metered"
                  ? "On a metered connection now: automatic updates wait until it is not."
                  : "Automatic updates also run on metered connections here (the person's choice)."}
            </p> : null}
          </>}</div>
        </section>
      </> : null}
      {tab === "apps" ? <>
        <section className="sect">
          <div className="sh"><h2>Installed apps<span className="muted" style={{ fontWeight: 400, marginLeft: "6px" }}>
            {apps ? (appsQ.current ? apps.total + " found" : apps.total) : ""}</span></h2>
            <SearchBox id="daq" label="Search installed apps" placeholder="Search apps" value=""
              onInput={(v) => { appsQ.current = v; setAppsAt(0); loadApps().catch(failed); }} /></div>
          <ChipGroup label="Kind of app" items={kindChips} selected={kind} onPick={(k) => { setKind(k); setAppsAt(0); }} />
          <div className="tablebox">{apps ? (!apps.rows.length ? (
            <div className="empty">{appsQ.current ? "No app matches \u201c" + appsQ.current + "\u201d" : "No apps reported yet"}</div>
          ) : !kindRows.length ? (
            <div className="empty">No app of this kind{appsQ.current ? " matches \u201c" + appsQ.current + "\u201d" : " on this laptop"}</div>
          ) : (
            <table className="t">
              <thead><tr><th scope="col">App</th><th scope="col">Version</th><th scope="col">Publisher</th><th scope="col">Installed</th>
                <th scope="col">How it got there</th><th scope="col" className="act"><span className="sr">Uninstall</span></th></tr></thead>
              <tbody>{pageRows.map((r) => (
                <tr key={r.key}>
                  <th scope="row"><div className="appcell"><AppIconOrSet name={r.name} sha={r.icon_sha256} size={28}
                    after={() => { loadApps().catch(failed); }} />
                    <span>{r.name}{r.scope === "user" ? <span className="small" style={{ display: "block" }}>Only for the person who installed it</span> : null}
                      {!r.busy && r.last && !r.last.ok ? <span className="dot bad" style={{ display: "block", marginTop: "4px" }}
                        title={r.last.result || ""}>{failedText(r)}</span> : null}</span></div></th>
                  <td>{r.version || ""}</td><td>{r.publisher || ""}</td><td>{installedText(r)}</td>
                  <td>{r.source === "admin_time" ? <span className="dot warn">{r.source_text}</span> : r.source_text}</td>
                  <td className="act">{r.busy ? <span className="dot warn">Uninstalling...</span>
                    : r.kept ? <span className="small">{r.kept}</span>
                    : mayUn ? <ActButton label={r.last && !r.last.ok ? "Try again" : "Uninstall"}
                      confirm={uninstallQuestion(r)}
                      run={() => api("POST", "/api/admin/devices/" + did + "/uninstall-other", { key: r.key }).then(() => {
                        toast("Asked. The laptop uninstalls " + r.name + " now when it is online."); loadApps().catch(failed);
                      })} /> : null}</td>
                </tr>
              ))}</tbody>
            </table>
          )) : null}</div>
          {kindRows.length > APPS_PAGE ? <Pager d={{ rows: pageRows, total: kindRows.length, offset: appsAt, limit: APPS_PAGE }}
            go={(o) => setAppsAt(o)} /> : null}
        </section>
      </> : null}
      {tab === "updates" ? <>
        {/* updates of the apps that are not in the IO Store (everything else winget knows on this laptop) */}
        <section className="sect">
          <div className="sh"><h2>Updates of other apps</h2>
            <span>{mayAct && free.length > 1 ? <ActButton className="btn" label={<><Icon name="refresh" size={16} />{"Update all " + free.length}</>}
              confirm={"Update " + free.length + " apps on " + d.name + " to their newest version? It runs in the background " +
                "(as SYSTEM for apps installed for everyone; apps in a person's own profile are updated by their IO Store app while they are signed in)."}
              run={() => api<{ jobs: number }>("POST", "/api/admin/devices/" + d.id + "/other-updates", { all: true }).then((r) => {
                toast(plural(r.jobs, "update") + " asked. The laptop does them when it is online."); reload();
              })} /> : null}</span></div>
          <div className="tablebox">{!others.length ? (
            <div className="empty">{st.updates_checked_utc ? "Every other app winget knows here is up to date"
              : "Not checked yet (the agent checks once a day, from version 5.0.0-rc.15 on)"}</div>
          ) : <>
            <table className="t">
              <thead><tr><th scope="col">App</th><th scope="col">Version</th><th scope="col">Installed for</th>
                <th scope="col">State</th><th scope="col"><span className="sr">Actions</span></th></tr></thead>
              <tbody>{others.map((r) => (
                <tr key={r.winget_id + "|" + (r.sid || "")}>
                  <th scope="row"><div className="appcell"><AppIconOrSet name={r.name} sha={r.icon_sha256} size={28} after={reload} />
                    <span>{plainName(r.name, [r.installed])}<span className="small mono" style={{ display: "block" }}>{r.winget_id}</span></span></div></th>
                  <td className="nw">{(r.installed || "?") + " \u2192 "}<b style={{ fontWeight: 500 }}>{r.available}</b></td>
                  <td>{r.sid ? <span className="muted">Only in the person&apos;s own profile</span> : <span className="muted">Everyone on the laptop</span>}</td>
                  <td>{r.busy ? <span className="dot warn">{r.busy === "sent" ? "Updating..." : r.busy === "waiting" ?
                      "Waits until the app is closed" : "Waiting for the laptop"}</span>
                    : r.held ? <span className="muted">Held by IT at its version</span>
                    : r.last && !r.last.ok && r.last.to === r.available ? <span className="dot bad" title={r.last.result || ""}>{"Last try failed: " +
                      ((r.last.result || "").indexOf(r.name + ": ") === 0 ? (r.last.result || "").slice(r.name.length + 2) : r.last.result || "no reason given")}</span>
                    : <span className="dot off">Not updated yet</span>}</td>
                  <td className="act">{mayAct && !r.busy && !r.held ? <ActButton label="Update"
                    run={() => api("POST", "/api/admin/devices/" + d.id + "/other-updates", { winget_ids: [r.winget_id] }).then(() => {
                      toast("Asked. The laptop updates " + r.name + " when it is online."); reload();
                    })} /> : null}</td>
                </tr>
              ))}</tbody>
            </table>
            <p className="small" style={{ margin: "0", padding: "10px 16px 12px" }}>{(OTHER_RULE[ou.rule || ""] || "") + " The rule is in Settings, App updates."}</p>
          </>}</div>
        </section>
      </> : null}
      {tab === "admins" ? <div className="setgrid">
          <section className="card box"><h2>Administrators group</h2>
            <p className="sub">Everyone with admin rights on this laptop. Red: the person using it, or someone added after the agent started.</p>
            {!d.admins.length ? <div className="muted">Not reported yet</div> : (
              <div className="tablebox" style={{ boxShadow: "none" }}><table className="t">
                <thead><tr><th scope="col" className="member">Member</th><th scope="col">What it is</th></tr></thead>
                <tbody>{d.admins.map((m, i) => {
                  const bad = m.flag || m.kind === "user" || m.kind === "added";
                  const raw = m.name === m.sid;
                  return <tr key={i}><th scope="row" className={raw ? "member sid" : "member"} title={raw ? m.sid : m.name}>{m.name}</th>
                    <td>{bad ? <span className="dot bad">{m.text}</span> : <span className="muted">{m.text}</span>}</td></tr>;
                })}</tbody>
              </table></div>
            )}
          </section>
          <section className="card box"><h2>Local accounts</h2>
            <p className="sub">Accounts that exist only on this laptop. A new one is a red alert.</p>
            {!d.accounts.length ? <div className="muted">Not reported yet</div> : (
              <div className="tablebox" style={{ boxShadow: "none" }}><table className="t">
                <thead><tr><th scope="col">Account</th><th scope="col">State</th><th scope="col"><span className="sr">New</span></th></tr></thead>
                <tbody>{d.accounts.map((a, i) => (
                  <tr key={i}><th scope="row">{a.name}</th>
                    <td>{a.enabled ? <span className="dot">Turned on</span> : <span className="dot off">Turned off</span>}</td>
                    <td>{a.new ? <span className="dot bad">New</span> : a.it ? <span className="muted">IT's own account</span> : ""}</td></tr>
                ))}</tbody>
              </table></div>
            )}
          </section>
      </div> : null}
      {tab === "activity" ? <>
        <section className="sect">
          <div className="sh"><h2>Activity</h2>
            <ChipGroup label="Show" items={CATEGORIES} selected={category}
              onPick={(key) => { cat.current = key; setCategory(key); window.setTimeout(() => log.current?.reload().catch(failed), 0); }} /></div>
          <div className="card">
            <Timeline ctl={log}
              load={(before, hid) => api("GET", "/api/admin/devices/" + did + "/events?category=" + cat.current + "&limit=20" +
                (before ? "&before=" + before : "") + (hid ? "&hidden=1" : ""))}
              emptyText={() => cat.current === "all" ? "Nothing recorded for this laptop yet" : "Nothing of this kind recorded"} />
          </div>
          <a href={"#/activity?tab=events&device=" + did + "&period=30d"} className="small">Search this laptop&apos;s activity by text or date</a>
          <a href={"#/alerts?view=all&device=" + did} className="small">This laptop&apos;s alerts</a>
        </section>
      </> : null}
      </div>
    </div>
  );
}

interface MdmData {
  name: string; agent_device_id?: number | null; model?: string | null; person?: { id: number; name: string } | null; intune: IntuneInfo;
}

/** a laptop known only from Intune */
export function MdmPage({ iid }: { iid: number }) {
  useNav("devices");
  const alive = useAlive();
  const [d, setD] = useState<MdmData | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    api<MdmData>("GET", "/api/admin/mdm/" + iid).then((r) => {
      if (!alive.current) return;
      if (r.agent_device_id) { location.replace("#/device/" + r.agent_device_id); return; }
      document.title = r.name + " \u00b7 IO Store + Admin Access";
      setD(r);
    }).catch((e) => { if (alive.current) setError(e instanceof Error ? e.message : String(e)); });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [iid]);
  if (error) return <div className="sect" style={{ gap: "24px" }}><div className="card empty">{error}{" "}<a href="#/devices">Back to Devices</a></div></div>;
  if (!d) return <div className="sect" style={{ gap: "24px" }}><div className="empty">Loading...</div></div>;
  return (
    <div className="sect" style={{ gap: "24px" }}>
      <div className="crumbrow"><BackButton fallback="#/devices" /><div className="crumb"><a href="#/devices">Devices</a>{" / " + d.name}</div></div>
      <div className="head"><div className="headwho"><span className="av3" aria-hidden="true"><Icon name="laptop" size={24} /></span>
        <div><h1>{d.name}</h1><div className="sub">{d.model || "Model not known"}{", "}
          {d.person ? <a href={"#/person/" + d.person.id}>{d.person.name}</a> : "no primary user in Intune"}</div></div></div></div>
      <div className="banner"><Icon name="alert" /><span>{"The agent is not installed on this laptop yet, so health, admin rights, " +
        "apps and activity are not known. This page shows what Intune knows. When the agent is installed it registers " +
        "itself and this page shows everything."}</span></div>
      <section className="sect"><h2>Intune</h2><div className="card lap"><IntuneFacts i={d.intune} /></div></section>
    </div>
  );
}

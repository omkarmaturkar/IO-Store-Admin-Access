// One person: admin time now and the rules for them, what waits for IT, their laptops and their activity log.
import { useEffect, useRef, useState } from "react";
import { api, failed, toast } from "../lib/api";
import { AdminTimeActions, useGiveAdminTime } from "../lib/admintime";
import { Timeline } from "../lib/events";
import type { TimelineCtl } from "../lib/events";
import { minText, minutesAgo, when } from "../lib/format";
import { Icon } from "../lib/icons";
import { useAlive, useNav, usePageRefresh, usePanel } from "../lib/panel";
import type { Health } from "../lib/types";
import { ChipGroup, LaptopTag, Select, StatusDot, BackButton } from "../lib/ui";

interface PersonData {
  id: number; name: string; initials: string; upn?: string; job_title?: string | null; department?: string | null;
  office?: string | null; account_enabled?: boolean | null;
  admin: { state: string; text?: string; ends_utc?: string | null; fraction_left?: number; device_name?: string | null; session_id?: number | null };
  admin_time_allowed?: boolean;
  admin_requests_standard?: number;
  admin_requests_choices?: number[];
  admin_today?: { limit: number; used: number; standard: boolean } | null;
  admin_rules?: { ask?: number[] } | null;
  waiting: { id?: number; text: string; created_utc: string }[];
  open_alerts?: number;
  devices: { id: number; name: string; model?: string | null; status?: string; online?: boolean; offline_text?: string | null; health?: Health | null }[];
  intune_devices?: { id: number; name: string; model?: string | null; compliance?: string | null }[];
}

const CATEGORIES = [
  { key: "all", label: "All" }, { key: "apps", label: "Apps" }, { key: "admin", label: "Admin time" },
  { key: "changes", label: "Changes" }, { key: "programs", label: "Programs opened" }, { key: "alerts", label: "Alerts" },
];

function LaptopCard({ dv }: { dv: PersonData["devices"][number] }) {
  const hl: Health & Record<string, unknown> = (dv.health || {}) as Health & Record<string, unknown>;
  const probs: string[] = [];
  (["defender", "bitlocker", "firewall"] as const).forEach((k) => {
    const v = hl[k];
    if (v && v.on === false) probs.push((k === "bitlocker" ? "BitLocker" : k.charAt(0).toUpperCase() + k.slice(1)) + " off");
  });
  if (hl.extra_admins && hl.extra_admins.length) probs.push("extra admin");
  if (hl.local_accounts_new && hl.local_accounts_new.length) probs.push("new local account");
  return (
    <a className="card laprow" href={"#/device/" + dv.id}>
      <LaptopTag name={dv.name} big />
      <span className="small">{hl.model || dv.model || ""}</span>
      {dv.status === "active" ? <StatusDot online={dv.online} offlineText={dv.offline_text} /> : <span className="dot off">Removed</span>}
      {dv.status === "active" ? (probs.length ? <span className="dot bad">{probs.join(", ")}</span> : <span className="dot">Health all good</span>) : null}
      <span className="go">{"Open laptop page \u203a"}</span>
    </a>
  );
}

export function PersonPage({ pid }: { pid: number }) {
  useNav("users");
  const { me, refreshSummary } = usePanel();
  const alive = useAlive();
  const give = useGiveAdminTime();
  const [p, setP] = useState<PersonData | null>(null);
  const [error, setError] = useState("");
  const [category, setCategory] = useState("all");
  const [swBusy, setSwBusy] = useState(false);
  const [perDayBusy, setPerDayBusy] = useState(false);
  const log = useRef<TimelineCtl | null>(null);
  const cat = useRef(category);
  cat.current = category;

  async function loadDetail(background: boolean): Promise<PersonData | null> {
    const d = await api<PersonData>("GET", "/api/admin/people/" + pid, undefined, background);
    if (!alive.current) return null;
    document.title = d.name + " \u00b7 IO Store + Admin Access";
    setP(d);
    return d;
  }
  useEffect(() => {
    loadDetail(false).catch((e) => { if (alive.current) setError(e instanceof Error ? e.message : String(e)); });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pid]);
  usePageRefresh(() => Promise.all([loadDetail(true), refreshSummary(true), log.current ? log.current.update() : null]));

  if (error) return <div className="sect" style={{ gap: "28px" }}><div className="card empty">{error}{" "}<a href="#/users">Back to Users</a></div></div>;
  if (!p) return <div className="sect" style={{ gap: "28px" }}><div className="sect" style={{ gap: "12px" }} /><div /><section className="sect" aria-labelledby="lapH" /></div>;

  const canSet = me.role === "owner" || me.role === "approver";
  const std = p.admin_requests_standard || 5;
  const today = p.admin_today || { limit: std, used: 0, standard: true };
  const nLaps = p.devices.length + (p.intune_devices || []).length;
  const asks = (p.admin_rules && p.admin_rules.ask) || [30];
  return (
    <div className="sect" style={{ gap: "28px" }}>
      <div className="sect" style={{ gap: "12px" }}>
        <div className="crumbrow"><BackButton fallback="#/users" /><div className="crumb"><a href="#/users">Users</a>{" / " + p.name}</div></div>
        <div className="head">
          <div className="headwho"><span className="av3" aria-hidden="true">{p.initials}</span>
            <div><h1>{p.name}</h1>
              <div className="sub">{[p.upn, p.job_title, p.department, p.office,
                p.account_enabled === false ? "account turned off in Entra ID" : null].filter(Boolean).join(", ")}</div></div></div>
          <div className="headright">
            {p.admin.state === "active" ? (
              <div className="pass adminpass">
                <div style={{ display: "flex", flexDirection: "column", gap: "6px" }}>
                  <span><b style={{ fontWeight: 600 }}>Admin time on</b>{", " + p.admin.text + ", ends " + when(p.admin.ends_utc)}</span>
                  <span className="bar" style={{ width: "100%" }}><i style={{ width: Math.round((p.admin.fraction_left || 0) * 100) + "%" }} /></span>
                </div>
                {p.admin.device_name ? <LaptopTag name={p.admin.device_name} /> : null}
                {p.admin.session_id ? <AdminTimeActions small sessionId={p.admin.session_id}
                  who={p.name + (p.admin.device_name ? " on " + p.admin.device_name : "")} onDone={() => { loadDetail(true).catch(failed); }} /> : null}
              </div>
            ) : null}
            {me.role === "owner" && p.admin.state !== "active" ? (
              <button type="button" className="btn" onClick={() => give({ personId: p.id, onDone: () => { loadDetail(true).catch(failed); } })}>
                Give admin time</button>
            ) : null}
            {p.open_alerts ? <a className="btn" href={"#/alerts?person=" + p.id}>{"Alerts (" + p.open_alerts + ")"}</a> : null}
            <a className="btn" href={"/api/admin/people/" + p.id + "/events.csv"} download=""><Icon name="download" />Download log (CSV)</a>
          </div>
        </div>
        {/* can this person ask for admin time? */}
        <div className="card setrow">
          <span style={{ flex: "1" }}><b style={{ fontWeight: 500 }}>Can ask for admin time</b>
            <span className="small" style={{ display: "block" }}>{canSet ? "Turn off to stop this person asking: a request that is waiting is " +
              "declined. Running admin time is not ended. An IT owner can still give admin time."
              : "Only an IT owner or approver can change this."}</span></span>
          <button type="button" className="switch" role="switch" aria-checked={p.admin_time_allowed ? "true" : "false"}
            aria-label="Can ask for admin time" disabled={!canSet || swBusy} onClick={() => {
              const want = !p.admin_time_allowed;
              setSwBusy(true);
              api("POST", "/api/admin/people/" + p.id + "/admin-time", { allowed: want }).then(() => {
                setP({ ...p, admin_time_allowed: want });
                toast(want ? "Admin time allowed for " + p.name : "Admin time turned off for " + p.name);
                log.current?.reload().catch(failed);
              }).catch(failed).then(() => setSwBusy(false));
            }} />
          <span>{p.admin_time_allowed ? "Yes, IT approves each request" : "No, turned off for this person"}</span>
        </div>
        {/* how many times a day this person may ask for admin time (IT can give one person more) */}
        <div className="card setrow">
          <span style={{ flex: "1" }}><b style={{ fontWeight: 500 }}>Admin time requests per day</b>
            <span className="small" style={{ display: "block" }}>{canSet
              ? "Up to " + minText(Math.max(...asks)) + " each (Settings, Admin time). " +
                "Every request counts, also cancelled or refused ones. A new day starts at midnight."
              : "Only an IT owner or approver can change this."}</span></span>
          <span className="small">{"Asked " + today.used + " of " + today.limit + " today"}</span>
          <Select label="Admin time requests per day" style={{ width: "150px" }} disabled={!canSet || perDayBusy}
            value={today.standard ? "" : today.limit}
            options={[{ value: "", label: std + " (standard)" } as { value: string | number; label: string }].concat(
              (p.admin_requests_choices || []).filter((n) => n !== std).map((n) => ({ value: n, label: String(n) })))}
            onChange={(val) => {
              const v = val === "" ? null : parseInt(val, 10);
              setPerDayBusy(true);
              api("POST", "/api/admin/people/" + p.id + "/admin-limit", { per_day: v }).then(() => {
                toast(p.name + " may now ask for admin time " + (v || std) + " times a day");
                loadDetail(true).catch(failed);
                log.current?.reload().catch(failed);
              }).catch(failed).then(() => setPerDayBusy(false));
            }} />
        </div>
      </div>
      <div>{p.waiting.length ? (
        <div className="sect"><div className="sh"><h2>Waiting for IT</h2><a href="#/approvals" className="small">Open Approvals</a></div>
          <div className="card" style={{ padding: "8px 20px" }}>
            {p.waiting.map((r, i) => (
              <div key={i} className={"waitrow" + (i ? " line" : "")}><span className="dot warn">{r.text}</span>
                <span className="small">{minutesAgo(r.created_utc)}</span>
                {r.id ? <a className="btn small" href={"#/approvals?r=" + r.id}>Decide</a> : null}</div>
            ))}
          </div></div>
      ) : null}</div>
      <section className="sect" aria-labelledby="lapH">
        <h2 id="lapH">{nLaps > 1 ? "Laptops" : "Laptop"}</h2>
        {!nLaps ? <div className="card empty">No laptop for this person yet</div> : null}
        {p.devices.map((dv) => <LaptopCard key={dv.id} dv={dv} />)}
        {(p.intune_devices || []).map((i) => (
          <a key={"i" + i.id} className="card laprow" href={"#/mdm/" + i.id}>
            <LaptopTag name={i.name} big /><span className="small">{i.model || ""}</span>
            <span className="dot off">Agent not installed</span>
            {i.compliance ? <span className={"dot" + (i.compliance === "noncompliant" ? " bad" : "")}>
              {"Intune: " + (i.compliance === "noncompliant" ? "not compliant" : i.compliance)}</span> : null}
            <span className="go">{"Open laptop page \u203a"}</span>
          </a>
        ))}
      </section>
      <section className="sect" aria-labelledby="logH">
        <div className="sh"><h2 id="logH">Activity log</h2>
          <ChipGroup label="Show" items={CATEGORIES} selected={category}
            onPick={(key) => { cat.current = key; setCategory(key); window.setTimeout(() => log.current?.reload().catch(failed), 0); }} /></div>
        <div className="card">
          <Timeline ctl={log}
            load={(before, hid) => api("GET", "/api/admin/people/" + pid + "/events?category=" + cat.current + "&limit=50" +
              (before ? "&before=" + before : "") + (hid ? "&hidden=1" : ""))}
            emptyText={() => cat.current === "all" ? "Nothing recorded for this person yet" : "Nothing of this kind recorded for this person"} />
        </div>
      </section>
    </div>
  );
}

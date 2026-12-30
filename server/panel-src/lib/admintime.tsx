// IT gives admin time to the person signed in on a laptop, without a request (Approvals, a laptop's page,
// a person's page). deviceId: chosen first; personId: only their laptops.
import { useEffect, useRef, useState } from "react";
import { api, failed, toast } from "./api";
import { minText, when } from "./format";
import { usePanel } from "./panel";
import { Field, MinutesBox, Modal, readMinutes } from "./ui";

interface Target {
  device: { id: number; name: string; online: boolean };
  person: { id?: number; name?: string; admin_time_allowed?: boolean };
  account?: string;
  running?: boolean;
  turning_on?: boolean;
  self?: boolean;                 // the person is you (the same work email)
}
interface Targets { rows?: Target[]; max?: number; choices?: number[]; self_until?: string }

export function useGiveAdminTime(): (opts: { deviceId?: number; personId?: number; onDone?: () => void }) => void {
  const { showModal } = usePanel();
  return (opts) => {
    api<Targets>("GET", "/api/admin/admin-time/targets").then((d) => {
      showModal(<GiveAdminTime d={d} opts={opts} onClose={() => showModal(null)} />);
    }).catch(failed);
  };
}

function GiveAdminTime({ d, opts, onClose }: {
  d: Targets; opts: { deviceId?: number; personId?: number; onDone?: () => void }; onClose(): void;
}) {
  const rank = (t: Target) => (t.running || t.turning_on ? 2 : 0) + (t.device.online ? 0 : 1);
  const rows = (d.rows || []).filter((t) => !opts.personId || t.person.id === opts.personId)
    .sort((a, b) => rank(a) - rank(b) || (a.device.name < b.device.name ? -1 : 1));
  const max = d.max || 60;
  const firstFree = rows.findIndex((t) => !(t.running || t.turning_on));
  const wanted = rows.find((t) => opts.deviceId && t.device.id === opts.deviceId);
  const start = wanted && !(wanted.running || wanted.turning_on) ? wanted : (firstFree >= 0 ? rows[firstFree] : rows[0]);
  const [pick, setPick] = useState(start ? String(start.device.id) : "");
  const [mins, setMins] = useState(String(Math.min(30, max)));
  const [why, setWhy] = useState("");
  const [isBusy, setBusy] = useState(false);
  const pickRef = useRef<HTMLSelectElement>(null);
  const whyRef = useRef<HTMLTextAreaElement>(null);
  useEffect(() => { pickRef.current?.focus(); }, []);

  if (!rows.length) {
    return (
      <Modal labelledBy="giveTitle" onClose={onClose}>
        <h2 id="giveTitle">Give admin time</h2>
        <p>{opts.personId ? "This person is not signed in on a laptop with the agent (at its last report). " +
          "Admin time is given to the person signed in on a laptop." :
          "Nobody with a work account is signed in on a laptop with the agent (at the last reports)."}</p>
        <div className="btnrow end"><button type="button" className="btn" onClick={onClose}>Close</button></div>
      </Modal>
    );
  }
  const t = rows.find((x) => String(x.device.id) === pick);
  // nobody gives admin time to themselves; said before the click (the server refuses it too, and logs the try)
  const selfBlocked = !!(t && t.self && !d.self_until);
  const bits: string[] = [];
  if (t) {
    bits.push((t.person.name || "The person") + " gets admin rights on " + t.device.name + " for this time. It works also when " +
      "their own admin time switch is off. Teams is told and it is saved in the activity log.");
    if (!t.device.online) bits.push("The laptop is offline: it starts when the laptop is back online (within 4 hours).");
    if (t.person.admin_time_allowed === false) bits.push("Their switch is off: they can't ask by themselves.");
  }
  return (
    <Modal labelledBy="giveTitle" onClose={onClose}>
      <h2 id="giveTitle">Give admin time</h2>
      <div className="field"><label htmlFor="givePick">Laptop and the person signed in</label>
        <select ref={pickRef} className="in" id="givePick" value={pick} aria-label="Laptop and the person signed in"
          onChange={(e) => setPick((e.currentTarget as HTMLSelectElement).value)}>
          {rows.map((x) => {
            const busyText = x.running ? " (admin time running)" : x.turning_on ? " (admin time turning on)" : "";
            return <option key={x.device.id} value={String(x.device.id)} disabled={!!(x.running || x.turning_on)}>
              {x.device.name + ": " + (x.person.name || x.account || "?") + (x.device.online ? "" : " (offline)") + busyText}</option>;
          })}
        </select>
      </div>
      <div className="field"><label htmlFor="giveMinutes">How long</label>
        <MinutesBox id="giveMinutes" value={mins} onChange={setMins} max={max} suggestions={d.choices || [15, 30, 60]} label="Minutes of admin time" />
        <span className="small">{"Type any number of minutes, up to " + minText(max) + " (Settings, Admin time)."}</span>
      </div>
      <Field label="Why (required, saved in the log)">
        <textarea ref={whyRef} className="in tall" rows={3} maxLength={300} placeholder="For example: VPN client repair for ticket 4512"
          value={why} onChange={(e) => setWhy((e.currentTarget as HTMLTextAreaElement).value)} />
      </Field>
      {t && t.self ? (
        <p className={selfBlocked ? "dot bad" : "dot warn"} role={selfBlocked ? "alert" : undefined}>
          {selfBlocked
            ? "This is you. Nobody gives admin time to themselves: another IT owner gives it to you (or approves your request). " +
              "While you test the IO Store alone, an IT owner can allow it for a few days in Settings, Admin time."
            : "This is you. Allowed for testing until " + when(d.self_until || "") + " (Settings, Admin time); it is saved in " +
              "the activity log as a warning."}
        </p>) : null}
      <p className="small">{bits.join(" ")}</p>
      <div className="btnrow end">
        <button type="button" className="btn quiet" onClick={onClose}>Cancel</button>
        <button type="button" className="btn primary" disabled={!t || !!t.running || !!t.turning_on || isBusy || selfBlocked} onClick={() => {
          const m = readMinutes(mins, max);
          if (!t || m === null) return;
          const note = why.trim();
          if (note.length < 5) {
            toast("Write why admin time is needed (at least 5 characters). It is saved in the log.", true);
            whyRef.current?.focus();
            return;
          }
          setBusy(true);
          api("POST", "/api/admin/admin-time/give", { device_id: t.device.id, minutes: m, note }).then(() => {
            onClose();
            toast("Admin time given to " + (t.person.name || "the person") + " on " + t.device.name + " for " + minText(m) +
              ". It starts within a minute when the laptop is online.");
            if (opts.onDone) opts.onDone();
          }).catch((e) => { setBusy(false); failed(e); });
        }}>Give admin time</button>
      </div>
    </Modal>
  );
}

// ---------------------------------------------------------------- rc.52: admin time is ended or changed where it is shown
/** End now and Change time, next to every place that shows running admin time (the person, the laptop, the quick
 * views, Users, the Overview). sessionId: the running admin time. */
export function AdminTimeActions({ sessionId, who, onDone, small }: {
  sessionId: number; who: string; onDone?: () => void; small?: boolean;
}) {
  const { me, showModal } = usePanel();
  const [busy, setBusy] = useState(false);
  if (me.role !== "owner" && me.role !== "approver") return null;
  const cls = small ? "btn small" : "btn";
  return (
    <span className="admacts">
      <button type="button" className={cls} disabled={busy} onClick={() => {
        api<{ rows?: { id: number; minutes_left?: number }[]; left_choices?: number[]; rules?: { max?: number } }>(
          "GET", "/api/admin/admin-time").then((d) => {
          const row = (d.rows || []).find((x) => x.id === sessionId);
          if (!row) { toast("This admin time has already ended."); if (onDone) onDone(); return; }
          showModal(<ChangeAdminTime sessionId={sessionId} who={who} left={row.minutes_left || 0}
            choices={d.left_choices || [5, 10, 15, 30]} max={(d.rules && d.rules.max) || 60}
            onClose={() => showModal(null)} onDone={onDone} />);
        }).catch(failed);
      }}>Change time</button>
      <button type="button" className={cls + " danger"} disabled={busy} onClick={() => {
        if (!window.confirm("End admin time for " + who + " now?")) return;
        setBusy(true);
        api("POST", "/api/admin/admin-time/" + sessionId + "/end", {}).then(() => {
          toast("Ending. The laptop does it within a minute when it is online.");
          if (onDone) onDone();
        }).catch(failed).then(() => setBusy(false));
      }}>End now</button>
    </span>
  );
}

function ChangeAdminTime({ sessionId, who, left, choices, max, onClose, onDone }: {
  sessionId: number; who: string; left: number; choices: number[]; max: number; onClose(): void; onDone?: () => void;
}) {
  const [mins, setMins] = useState(String(left || ""));
  const [isBusy, setBusy] = useState(false);
  return (
    <Modal labelledBy="chgTitle" onClose={onClose}>
      <h2 id="chgTitle">Change admin time</h2>
      <p className="small">{"For " + who + ". Now " + minText(left) + " left. Type how much is left from now: more, or less (up to " + minText(max) + ")."}</p>
      <MinutesBox value={mins} onChange={setMins} max={max} suggestions={choices} label="Minutes left from now" focus />
      <div className="btnrow end">
        <button type="button" className="btn quiet" onClick={onClose}>Cancel</button>
        <button type="button" className="btn primary" disabled={isBusy} onClick={() => {
          const m = readMinutes(mins, max);
          if (m === null) return;
          setBusy(true);
          api("POST", "/api/admin/admin-time/" + sessionId + "/change", { minutes_left: m }).then(() => {
            toast("Admin time changed: " + minText(m) + " left.");
            onClose();
            if (onDone) onDone();
          }).catch(failed).then(() => setBusy(false));
        }}>Set</button>
      </div>
    </Modal>
  );
}

/** End all admin time on every laptop (Users, Admin time now) */
export function EndAllAdminTime({ count, onDone }: { count: number; onDone?: () => void }) {
  const { me } = usePanel();
  const [busy, setBusy] = useState(false);
  if ((me.role !== "owner" && me.role !== "approver") || count < 1) return null;
  return (
    <button type="button" className="btn danger" disabled={busy} onClick={() => {
      if (!window.confirm("End admin time on every laptop now (" + count + ")?")) return;
      setBusy(true);
      api("POST", "/api/admin/admin-time/end-all", {}).then(() => {
        toast("Ending all admin time. Each laptop does it within a minute when it is online.");
        if (onDone) onDone();
      }).catch(failed).then(() => setBusy(false));
    }}>{"End all admin time (" + count + ")"}</button>
  );
}

// ---------------------------------------------------------------- rc.52: IT installs an app on laptops
interface PickApp { id: number; name: string; publisher?: string | null; active: boolean; stage: string; icon_sha256?: string | null;
  scope?: string; needs_approval?: boolean }

/** "Install an app": pick an IO Store app; deviceIds: one laptop (its page, the quick view) or the ticked ones */
export function useInstallApp(): (opts: { deviceIds: number[]; names?: string[]; onDone?: () => void }) => void {
  const { showModal } = usePanel();
  return (opts) => {
    api<{ apps?: PickApp[] }>("GET", "/api/admin/store").then((d) => {
      const apps = (d.apps || []).filter((a) => a.active).sort((a, b) => a.name.localeCompare(b.name));
      showModal(<InstallApp apps={apps} opts={opts} onClose={() => showModal(null)} />);
    }).catch(failed);
  };
}

function InstallApp({ apps, opts, onClose }: {
  apps: PickApp[]; opts: { deviceIds: number[]; names?: string[]; onDone?: () => void }; onClose(): void;
}) {
  const [q, setQ] = useState("");
  const [pick, setPick] = useState(0);
  const [isBusy, setBusy] = useState(false);
  const shown = apps.filter((a) => !q || (a.name + " " + (a.publisher || "")).toLowerCase().includes(q.toLowerCase())).slice(0, 60);
  const one = opts.deviceIds.length === 1;
  const target = one ? (opts.names && opts.names[0]) || "this laptop" : opts.deviceIds.length + " laptops";
  const chosen = apps.find((a) => a.id === pick);
  return (
    <Modal labelledBy="instTitle" onClose={onClose}>
      <h2 id="instTitle">{"Install an app on " + target}</h2>
      <p className="small">{"It installs as SYSTEM within a minute when the laptop is online (nobody needs admin rights), " +
        "like an install from the IO Store app, and is kept in the activity log. An app that installs only for one person goes to the person signed in."}</p>
      <Field label="Find the app">
        <input className="in" type="search" value={q} autoFocus placeholder="App name or publisher"
          onChange={(e) => setQ(e.currentTarget.value)} />
      </Field>
      <div className="picklist" role="listbox" aria-label="IO Store apps">
        {shown.length ? shown.map((a) => (
          <button key={a.id} type="button" role="option" aria-selected={a.id === pick ? "true" : "false"}
            className={"pickrow" + (a.id === pick ? " on" : "")} onClick={() => setPick(a.id)}
            onDoubleClick={() => setPick(a.id)}>
            <span className="pickname"><b>{a.name}</b>
              <span className="small">{[a.publisher, a.stage === "testing" ? "testing: only test laptops" : "",
                a.scope === "user" ? "for the person signed in" : ""].filter(Boolean).join(", ")}</span></span>
          </button>
        )) : <div className="empty">No app matches. Add it in IO Store first.</div>}
      </div>
      <div className="btnrow end">
        <button type="button" className="btn quiet" onClick={onClose}>Cancel</button>
        <button type="button" className="btn primary" disabled={!chosen || isBusy} onClick={() => {
          if (!chosen) return;
          setBusy(true);
          const done = (text: string) => { toast(text); onClose(); if (opts.onDone) opts.onDone(); };
          if (one) {
            api("POST", "/api/admin/devices/" + opts.deviceIds[0] + "/install", { app_id: chosen.id })
              .then(() => done(chosen.name + " is being installed on " + target + " (within a minute when online)."))
              .catch(failed).then(() => setBusy(false));
          } else {
            api<{ done: number[]; failed: { id: number; why: string }[] }>("POST", "/api/admin/devices/bulk",
              { action: "install", ids: opts.deviceIds, app_id: chosen.id }).then((r) => {
              done(chosen.name + ": installing on " + r.done.length + " of " + opts.deviceIds.length + " laptops" +
                (r.failed.length ? ". Not on: " + r.failed.map((f) => f.why).slice(0, 3).join("; ") : ""));
            }).catch(failed).then(() => setBusy(false));
          }
        }}>{chosen ? "Install " + chosen.name : "Install"}</button>
      </div>
    </Modal>
  );
}

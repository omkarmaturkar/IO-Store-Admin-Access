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

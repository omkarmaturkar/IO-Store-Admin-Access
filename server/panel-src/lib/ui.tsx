// Small pieces used on many pages. Text from the server is always shown as text (React never reads it as HTML).
import { cloneElement, isValidElement, useEffect, useId, useRef, useState } from "react";
import type { KeyboardEvent, ReactElement, ReactNode } from "react";
import { failed, toast, modalOpen, useToast } from "./api";
import { Icon } from "./icons";
import { goBack } from "./nav";
import { minText, minutesAgo, when } from "./format";
import type { AdminState, Health, IntuneInfo, OnOffValue, Summary } from "./types";

export function LaptopTag({ name, big }: { name: ReactNode; big?: boolean }) {
  return <span className={"tag" + (big ? " big" : "")}>{name}</span>;
}

/** rc.51: a column title that sorts its list (a second click: the other way) */
export function SortTh({ k, label, sort, desc, onSort, className }: {
  k: string; label: string; sort: string; desc: boolean; onSort(k: string, desc: boolean): void; className?: string;
}) {
  const on = sort === k;
  return (
    <th scope="col" className={className} aria-sort={on ? (desc ? "descending" : "ascending") : "none"}>
      <button type="button" className="sortbtn" onClick={() => onSort(k, on ? !desc : false)}
        title={"Sort by " + label.toLowerCase() + (on ? (desc ? " (A to Z, oldest first)" : " (the other way)") : "")}>
        {label}<span className="sortmark" aria-hidden="true">{on ? (desc ? "\u25BC" : "\u25B2") : ""}</span>
      </button>
    </th>
  );
}

export function StatusDot({ online, offlineText }: { online: boolean | undefined; offlineText?: string | null }) {
  return online ? <span className="dot">Online</span> : <span className="dot off">{offlineText || "Offline"}</span>;
}

export function DeviceLink({ id, name, kind }: { id: number; name: string; kind?: string }) {
  return <a href={(kind === "intune" ? "#/mdm/" : "#/device/") + id} title="Open the laptop page"><LaptopTag name={name} /></a>;
}

/** a search box that answers 250 ms after the last key */
export function SearchBox({ id, label, placeholder, value, onInput }: {
  id: string; label: string; placeholder: string; value?: string; onInput(v: string): void;
}) {
  const timer = useRef<number | undefined>(undefined);
  const latest = useRef(onInput);
  latest.current = onInput;
  useEffect(() => () => window.clearTimeout(timer.current), []);
  return (
    <div className="search">
      <label htmlFor={id} className="sr">{label}</label>
      <Icon name="search" />
      <input className="in" id={id} type="search" placeholder={placeholder} autoComplete="off" spellCheck="false"
        defaultValue={value || ""}
        onInput={(e) => {
          const v = (e.currentTarget as HTMLInputElement).value.trim();
          window.clearTimeout(timer.current);
          timer.current = window.setTimeout(() => latest.current(v), 250);
        }} />
    </div>
  );
}

/** Back: to the page you came from in the panel, or to "fallback" (the page above) when opened directly */
export function BackButton({ fallback }: { fallback: string }) {
  return <button type="button" className="btn quiet small backbtn" onClick={() => goBack(fallback)} title="Back to the page before">
    <Icon name="back" />Back</button>;
}

export interface TabItem { key: string; label: string; count?: number | string | null; warn?: boolean }

/** tabs of one page (role tablist); the arrow keys, Home and End move between them */
export function Tabs({ label, items, selected, onPick, idBase }: {
  label: string; items: TabItem[]; selected: string; onPick(key: string): void; idBase: string;
}) {
  function key(e: KeyboardEvent<HTMLButtonElement>, i: number): void {
    const n = items.length;
    const to = e.key === "ArrowRight" ? (i + 1) % n : e.key === "ArrowLeft" ? (i - 1 + n) % n
      : e.key === "Home" ? 0 : e.key === "End" ? n - 1 : -1;
    if (to < 0) return;
    e.preventDefault();
    onPick(items[to].key);
    const b = document.getElementById(idBase + "-tab-" + items[to].key);
    if (b) b.focus();
  }
  return (
    <div className="tabbar" role="tablist" aria-label={label}>
      {items.map((it, i) => (
        <button key={it.key} id={idBase + "-tab-" + it.key} type="button" role="tab" className="tab"
          aria-selected={it.key === selected ? "true" : "false"} aria-controls={idBase + "-panel"}
          tabIndex={it.key === selected ? 0 : -1} onClick={() => onPick(it.key)} onKeyDown={(e) => key(e, i)}>
          {it.label}{it.count !== undefined && it.count !== null && it.count !== ""
            ? <span className={it.warn ? "n warn" : "n"}>{it.count}</span> : null}
        </button>
      ))}
    </div>
  );
}

export interface Chip { key: string; label: string; count?: number | string | null }

export function ChipGroup({ label, items, selected, onPick }: {
  label: string; items: Chip[]; selected: string; onPick(key: string): void;
}) {
  const [on, setOn] = useState(selected);
  useEffect(() => { setOn(selected); }, [selected]);
  return (
    <div className="chips" role="group" aria-label={label}>
      {items.map((it) => (
        <button key={it.key} type="button" className="chip" aria-pressed={it.key === on ? "true" : "false"}
          onClick={() => { setOn(it.key); onPick(it.key); }}>
          {it.label}{it.count !== undefined && it.count !== null ? <span className="n">{it.count}</span> : null}
        </button>
      ))}
    </div>
  );
}

export function AdminCell({ a }: { a: AdminState | null | undefined }) {
  if (!a) return null;
  if (a.state === "active") {
    return (
      <div className="adm"><span>{a.text}</span>
        <span className="bar"><i style={{ width: Math.round((a.fraction_left || 0) * 100) + "%" }} /></span></div>
    );
  }
  if (a.state === "waiting") {
    return <span className="dot warn">{(a.count || 0) > 1 ? a.count + " waiting for you" : "Waiting for you"}</span>;
  }
  if (a.state === "ended") return <>{"Ended " + when(a.ended_utc)}</>;
  return <span className="muted">{a.text}</span>;
}

export function PageHead({ title, sub, right }: { title: ReactNode; sub?: ReactNode; right?: ReactNode }) {
  return (
    <div className="head">
      <div><h1>{title}</h1>{sub ? <div className="sub">{sub}</div> : null}</div>
      {right || null}
    </div>
  );
}

export function Fact({ k, children }: { k: ReactNode; children?: ReactNode }) {
  return <div className="fact"><span className="k">{k}</span><span>{children}</span></div>;
}

export function OnOff({ v, onText, offText }: { v: OnOffValue | null | undefined; onText?: string; offText?: string }) {
  if (!v || v.on === undefined || v.on === null) return <span className="muted">Not reported</span>;
  return v.on ? <span className="dot">{onText || "On"}</span> : <span className="dot bad">{offText || "Off"}</span>;
}

export interface HealthDevice {
  health?: Health | null;
  os_version?: string | null;
  agent_version?: string | null;
  model?: string | null;
  serial?: string | null;
}

export function HealthFacts({ dv }: { dv: HealthDevice }) {
  const hl: Health = dv.health || {};
  const disk = typeof hl.disk_free_gb === "number"
    ? hl.disk_free_gb + " GB free of " + hl.disk_total_gb + " GB" : <span className="muted">Not reported</span>;
  const admins = Array.isArray(hl.extra_admins)
    ? (hl.extra_admins.length ? <span className="dot bad">{hl.extra_admins.join(", ")}</span>
      : <span className="dot">No extra people</span>)
    : <span className="muted">Not reported</span>;
  const bl = hl.bitlocker;
  const si = hl.signed_in;
  return (
    <div className="facts">
      <Fact k="Windows">{hl.windows || dv.os_version || "Not reported"}</Fact>
      <Fact k="Agent">{dv.agent_version || "Not reported"}</Fact>
      <Fact k="Disk">{disk}</Fact>
      <Fact k="Last restart">{hl.last_boot_utc && when(hl.last_boot_utc) && !isNaN(new Date(hl.last_boot_utc).getTime())
        ? when(hl.last_boot_utc) : <span className="muted">Not reported</span>}</Fact>
      <Fact k="Model">{hl.model || dv.model || "Not reported"}</Fact>
      <Fact k="Defender">{hl.defender
        ? <OnOff v={hl.defender} onText={"On" + (hl.defender.updated ? ", updated " + hl.defender.updated : "")} offText="Off" />
        : <OnOff v={null} />}</Fact>
      <Fact k="BitLocker"><OnOff v={bl} onText={bl && bl.status && bl.status !== "on" ? "On (" + bl.status + ")" : "On"}
        offText={bl && bl.status ? "Off (" + bl.status + ")" : "Off"} /></Fact>
      <Fact k="Firewall"><OnOff v={hl.firewall} /></Fact>
      <Fact k="Administrators group">{admins}</Fact>
      <Fact k="Serial number"><span className="mono">{dv.serial || ""}</span></Fact>
      {Array.isArray(hl.local_accounts_new) && hl.local_accounts_new.length
        ? <Fact k="New local accounts"><span className="dot bad">{hl.local_accounts_new.join(", ")}</span></Fact> : null}
      {hl.signed_in !== undefined
        ? <Fact k="Signed in">{si ? (si.display_name || si.account || si.upn) : <span className="muted">Nobody</span>}</Fact> : null}
      {Array.isArray(hl.problems) && hl.problems.length
        ? <Fact k="Agent could not read"><span className="dot warn">
          {hl.problems.map((x) => String(x).split(":")[0]).join(", ")}</span></Fact> : null}
    </div>
  );
}

export function ComplianceCell({ i }: { i: IntuneInfo | null | undefined }) {
  if (!i) return <span className="muted">Not in Intune</span>;
  const bad = i.compliance === "noncompliant" || i.compliance === "error" || i.compliance === "conflict";
  return <span className={"dot" + (bad ? " bad" : i.compliance === "compliant" ? "" : " warn")}>{i.compliance_text}</span>;
}

export function IntuneFacts({ i }: { i: IntuneInfo }) {
  const storage = typeof i.storage_total_gb === "number"
    ? (i.storage_free_gb !== null && i.storage_free_gb !== undefined ? i.storage_free_gb + " GB free of " : "") + i.storage_total_gb + " GB" : "-";
  return (
    <div className="facts">
      <Fact k="Compliance"><ComplianceCell i={i} /></Fact>
      <Fact k="Last Intune check-in">{i.last_sync_utc ? when(i.last_sync_utc) : "-"}</Fact>
      <Fact k="Enrolled">{i.enrolled_utc ? when(i.enrolled_utc) : "-"}</Fact>
      <Fact k="Primary user">{i.user_name || i.upn || "-"}</Fact>
      <Fact k="Windows">{i.windows ? "Windows " + i.windows : "-"}</Fact>
      <Fact k="Encrypted">{i.encrypted === null || i.encrypted === undefined ? "-"
        : i.encrypted ? <span className="dot">Yes</span> : <span className="dot bad">No</span>}</Fact>
      <Fact k="Storage">{storage}</Fact>
      <Fact k="Ownership">{i.ownership === "company" ? "Company" : i.ownership === "personal" ? "Personal" : (i.ownership || "-")}</Fact>
      <Fact k="Serial number"><span className="mono">{i.serial || "-"}</span></Fact>
      <Fact k="Entra device ID"><span className="mono small">{i.entra_device_id || "-"}</span></Fact>
    </div>
  );
}

export function Pager({ d, go }: { d: { total: number; offset: number; limit: number; rows: unknown[] } | null; go(offset: number): void }) {
  if (!d || !d.total) return <div className="pager" />;
  const from = d.offset + 1, to = d.offset + d.rows.length;
  return (
    <div className="pager">
      <span>{"Showing " + from + "\u2013" + to + " of " + d.total}</span>
      {d.total > d.limit ? (
        <span style={{ display: "flex", gap: "8px" }}>
          <button type="button" className="btn" disabled={d.offset === 0} onClick={() => go(Math.max(0, d.offset - d.limit))}>Previous</button>
          <button type="button" className="btn" disabled={to >= d.total} onClick={() => go(d.offset + d.limit)}>Next</button>
        </span>
      ) : null}
    </div>
  );
}

export function StatCards({ s }: { s: Summary }) {
  const w = s.waiting;
  const a = s.admin_now;
  const ends = (a.ends_utc || []).map((u) => when(u));
  const endText = !a.count ? "Nobody right now" : ends.length <= 2 ? "Ends " + ends.join(" and ") : "First one ends " + ends[0];
  const i = s.installed;
  const diff = i.today - i.yesterday;
  const diffText = diff === 0 ? "Same as yesterday" : Math.abs(diff) + (diff > 0 ? " more" : " fewer") + " than yesterday";
  const al = s.alerts;
  const last = al.last;
  return (
    <section className="stats" aria-label="Today">
      <a className="pass stat" href="#/approvals">
        <span className="k">Waiting for you</span><span className="v">{w.count}</span>
        <span className="s">{w.count ? "Oldest asked " + minutesAgo(w.oldest_utc) : "Nothing to approve"}</span>
      </a>
      <a className="card stat" href="#/users?filter=admin_now">
        <span className="k">Admin time now</span><span className="v">{a.count}</span><span className="s">{endText}</span>
      </a>
      <a className="card stat" href="#/activity?tab=events&category=apps&period=today">
        <span className="k">Installed today</span><span className="v">{i.today}</span><span className="s">{diffText}</span>
      </a>
      {last ? (
        <a className="card stat alert" href="#/alerts">
          <span className="k"><Icon name="alert" />{(al.count ? al.count + " new" : "None new") +
            (al.acknowledged ? ", " + al.acknowledged + " being handled" : "") + ", last seen " + when(last.ts_utc)}</span>
          <span className="v txt">{last.summary}{last.device_name ? <>{" on "}<LaptopTag name={last.device_name} /></> : null}</span>
          <span className="s">{(last.person_name ? last.person_name + ", " : "") +
            (last.count > 1 ? "happened " + last.count + " times, " : "") + "Open the alerts"}</span>
        </a>
      ) : (
        <a className="card stat" href="#/alerts">
          <span className="k">Alerts</span><span className="v txt">Nothing needs action</span>
          <span className="s">A new local account, Defender turned off or someone added to Administrators shows here and goes to Teams</span>
        </a>
      )}
    </section>
  );
}

// ------------------------------------------------------------------ forms (Settings, IO Store, Approvals)
/** a labelled field: the label points at the input inside (its id and hint are set here) */
export function Field({ label, hint, children, hidden }: { label: ReactNode; hint?: ReactNode; children: ReactElement; hidden?: boolean }) {
  const id = "f" + useId().replace(/[^A-Za-z0-9]/g, "");
  const child = isValidElement<Record<string, unknown>>(children)
    ? cloneElement(children, hint ? { id, "aria-describedby": id + "h" } : { id }) : children;
  return (
    <div className="field" hidden={hidden}>
      <label htmlFor={id}>{label}</label>{child}{hint ? <span className="small" id={id + "h"}>{hint}</span> : null}
    </div>
  );
}

export function Buttons({ children, end }: { children?: ReactNode; end?: boolean }) {
  return <div className={"btnrow" + (end ? " end" : "")}>{children}</div>;
}

export function CopyButton({ value }: { value: string }) {
  return (
    <button type="button" className="btn" onClick={() => {
      if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(value).then(() => toast("Copied"), () => toast("Select it and press Ctrl+C", true));
      } else toast("Select it and press Ctrl+C", true);
    }}><Icon name="copy" />Copy</button>
  );
}

export type Option = string | number | { value: string | number; label: string };

export function Select({ options, value, onChange, disabled, label, style, id, ...rest }: {
  options: Option[]; value: string | number | null | undefined; onChange(v: string): void; disabled?: boolean;
  label?: string; style?: Record<string, string>; id?: string; "aria-describedby"?: string;
}) {
  return (
    <select className="in" id={id} value={value === null || value === undefined ? "" : String(value)} disabled={disabled}
      aria-label={label} aria-describedby={rest["aria-describedby"]} style={style}
      onChange={(e) => onChange((e.currentTarget as HTMLSelectElement).value)}>
      {options.map((o) => {
        const v = typeof o === "object" ? o.value : o;
        return <option key={String(v)} value={String(v)}>{typeof o === "object" ? o.label : String(o)}</option>;
      })}
    </select>
  );
}

interface TextProps {
  value: string; onChange(v: string): void; type?: string; maxLength?: number; placeholder?: string; disabled?: boolean;
  id?: string; "aria-describedby"?: string; "aria-label"?: string; autoComplete?: string; required?: boolean; min?: string;
  max?: string; className?: string; style?: Record<string, string>; list?: string;
}
/** a text box (class "in"; the browser does not suggest or spell-check) */
export function Txt({ value, onChange, className, ...rest }: TextProps) {
  return <input className={className || "in"} autoComplete="off" spellCheck="false" {...rest} value={value}
    onChange={(e) => onChange((e.currentTarget as HTMLInputElement).value)} />;
}
/** a password box */
export function Pwd({ value, onChange, autoComplete, ...rest }: Omit<TextProps, "type">) {
  return <input className="in" type="password" autoComplete={autoComplete || "new-password"} {...rest} value={value}
    onChange={(e) => onChange((e.currentTarget as HTMLInputElement).value)} />;
}
/** a box for several lines */
export function Area({ value, onChange, className, rows, spellCheck, ...rest }: Omit<TextProps, "type" | "list" | "min" | "max"> & {
  rows?: number; spellCheck?: "true" | "false";
}) {
  return <textarea className={className || "in"} rows={rows} spellCheck={spellCheck} {...rest} value={value}
    onChange={(e) => onChange((e.currentTarget as HTMLTextAreaElement).value)} />;
}
/** a tick box */
export function Tick({ on, onChange, disabled }: { on: boolean; onChange(v: boolean): void; disabled?: boolean }) {
  return <input type="checkbox" checked={on} disabled={disabled} onChange={(e) => onChange((e.currentTarget as HTMLInputElement).checked)} />;
}

/** a minutes box: IT types any whole number of minutes (1 to max), with the usual lengths as suggestions */
export function MinutesBox({ value, onChange, max, suggestions, label, id, title, focus, placeholder, onEnter }: {
  value: string; onChange(v: string): void; max: number; suggestions?: number[]; label?: string; id?: string;
  title?: string; focus?: boolean; placeholder?: string; onEnter?: () => void;
}) {
  const list = "minlist" + useId().replace(/[^A-Za-z0-9]/g, "");
  const box = useRef<HTMLInputElement>(null);
  useEffect(() => {
    if (focus && box.current) { box.current.focus(); box.current.select(); }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  const m = parseInt(value, 10);
  return (
    <span className="minwrap">
      <input ref={box} className="in minbox" id={id} type="number" min="1" max={String(max)} step="1" inputMode="numeric" list={list}
        value={value} aria-label={label || "Minutes"} title={title} placeholder={placeholder}
        onKeyDown={onEnter ? (e) => { if (e.key === "Enter") { e.preventDefault(); onEnter(); } } : undefined}
        onChange={(e) => onChange((e.currentTarget as HTMLInputElement).value)} />
      <span className="small">min</span>
      <span className="small minhint">{m >= 60 ? "= " + minText(m) : ""}</span>
      <datalist id={list}>
        {(suggestions || []).filter((x) => x <= max).map((x) => <option key={x} value={String(x)} label={minText(x)} />)}
      </datalist>
    </span>
  );
}

/** the minutes typed, or null (with a message) when they are not 1 to max */
export function readMinutes(raw: string, max: number): number | null {
  const t = String(raw || "").trim();
  const m = /^\d{1,3}$/.test(t) ? parseInt(t, 10) : NaN;
  if (!(m >= 1 && m <= max)) {
    toast("Type a number of minutes from 1 to " + max + ".", true);
    return null;
  }
  return m;
}

export function Empty({ children, card }: { children?: ReactNode; card?: boolean }) {
  return <div className={card ? "card empty" : "empty"}>{children}</div>;
}

/** a <dialog class="modal"> shown over the page (Escape and Cancel close it) */
export function Modal({ labelledBy, onClose, children, className }: {
  labelledBy: string; onClose(): void; children?: ReactNode; className?: string;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const closer = useRef(onClose);
  closer.current = onClose;
  useEffect(() => {
    const dlg = ref.current;
    if (!dlg) return undefined;
    if (!dlg.open) dlg.showModal();
    modalOpen(true);
    const onCloseEvent = () => closer.current();
    dlg.addEventListener("close", onCloseEvent);
    return () => {
      dlg.removeEventListener("close", onCloseEvent);
      if (dlg.open) dlg.close();
      modalOpen(false);
    };
  }, []);
  return <dialog ref={ref} className={className || "modal"} aria-labelledby={labelledBy}>{children}<ModalMessage /></dialog>;
}

/** the panel's message (a refusal from the server, a missing field) shown inside the open dialog, not under it */
function ModalMessage() {
  const t = useToast();
  if (!t.show) return null;
  return <div className={"toast inmodal show" + (t.bad ? " bad" : "")} role={t.bad ? "alert" : "status"}>{t.text}</div>;
}

/** a button that asks the server: confirm first (when asked), disabled while it works, errors shown as a message */
export function ActButton({ label, className, title, confirm, run, disabled, ariaLabel, style }: {
  label: ReactNode; className?: string; title?: string; confirm?: string; run(): Promise<unknown> | undefined;
  disabled?: boolean; ariaLabel?: string; style?: Record<string, string>;
}) {
  const [isBusy, setBusy] = useState(false);
  const alive = useRef(true);
  useEffect(() => () => { alive.current = false; }, []);
  return (
    <button type="button" className={className || "btn small"} title={title} aria-label={ariaLabel} style={style} disabled={disabled || isBusy}
      onClick={() => {
        if (confirm && !window.confirm(confirm)) return;
        const p = run();
        if (!p) return;
        setBusy(true);
        p.catch(failed).then(() => { if (alive.current) setBusy(false); });
      }}>{label}</button>
  );
}

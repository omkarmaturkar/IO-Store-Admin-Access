// The IO Store form: add an app or change one (where it comes from, winget's Check, the installer file, the words
// people see, the icon, updates, uninstall).
import { useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import type { ReactNode, Ref } from "react";
import { api, csrfToken, failed, toast } from "../lib/api";
import { AppIcon, commandText, cutText, guessCategory, notesText, uploadIcon } from "../lib/apps";
import { plural, sizeText } from "../lib/format";
import { Icon } from "../lib/icons";
import { usePanel } from "../lib/panel";
import { ActButton, Buttons, Fact, Field, Select } from "../lib/ui";

export interface StoreApp {
  id?: number; name?: string; publisher?: string | null; category?: string | null; description?: string | null;
  version?: string | null; whats_new?: string | null; source?: string; winget_id?: string | null; install_args?: string | null;
  setup_commands?: string | null; cleanup_commands?: string | null; uninstall_commands?: string | null; detect_names?: string | null;
  detect_auto?: boolean; update_rule?: string; needs_approval?: boolean; user_can_uninstall?: boolean; file_name?: string | null;
  licences?: number | null; licences_used?: number;
  file_size?: number | null; file_sha256?: string | null; scope?: string; icon_sha256?: string | null; icon_from?: string; active?: boolean; stage?: string;
}
export interface StoreData {
  categories: string[]; max_upload_mb: number; update_wait_days: number;
}

interface CheckDetails {
  found?: boolean; problem?: string; suggestions?: { id: string; name?: string }[]; id?: string; name?: string; version?: string;
  publisher?: string; author?: string; description?: string; release_notes?: string; tags?: string[]; installed_name?: string;
  everyone?: boolean | null; person?: boolean | null; homepage?: string; license?: string; installer_type?: string;
  installed_version?: string; seconds?: number;
}
interface Job {
  status: string; result?: string; device: { name: string; online?: boolean }; details?: CheckDetails;
  logo?: { b64: string; mime: string; from?: string } | null;
}
type CheckView = { kind: "wait"; line: string } | { kind: "error"; text: string } | { kind: "job"; job: Job } | null;

const DESC_MAX = 2000;
const MONO = { height: "auto", minHeight: "84px", padding: "10px 12px", fontFamily: "\"Cascadia Mono\", Consolas, monospace", fontSize: "13px" };

/** a box grows with what is in it (up to about 16 lines), so filled-in text is seen whole */
function useFit(value: string) {
  const ref = useRef<HTMLTextAreaElement>(null);
  useLayoutEffect(() => {
    const t = ref.current;
    if (!t) return;
    t.style.height = "auto";
    t.style.height = Math.min(Math.max(t.scrollHeight + 2, 128), 380) + "px";
  }, [value]);
  return ref;
}

function linesOf(t: string): string[] { return t.split("\n").map((x) => x.trim()).filter(Boolean); }
function yesNo(v: boolean | null | undefined): string { return v === true ? "Yes" : v === false ? "No" : "Not known"; }

export function StoreForm({ app, suggestName, data, onClose, onSaved, request }: {
  app: StoreApp | null; suggestName?: string; data: StoreData; onClose(): void; onSaved(): void; request?: string;
}) {
  const { refreshSummary } = usePanel();
  const a: StoreApp = app || {};
  const uid = useId().replace(/[^A-Za-z0-9]/g, "");
  const alive = useRef(true);
  useEffect(() => () => { alive.current = false; }, []);
  const [v, setV] = useState({
    source: a.source || "winget",
    name: a.name || suggestName || "", publisher: a.publisher || "", category: a.category || "Other",
    description: a.description || "", version: a.version || "", news: a.whats_new || "",
    wid: a.winget_id || "", args: a.install_args || "", fileArgs: a.install_args || "",
    setup: a.setup_commands || "", cleanup: a.cleanup_commands || "", unin: a.uninstall_commands || "", detect: a.detect_names || "",
    rule: a.update_rule || "auto", needs: a.id ? !!a.needs_approval : true, canUn: a.id ? a.user_can_uninstall !== false : true,
    scope: a.scope === "user" ? "user" : "machine", iconSha: a.icon_sha256 || "", iconFrom: a.icon_from || "", retest: "yes",
    lic: a.licences === null || a.licences === undefined ? "" : String(a.licences),
  });
  const cur = useRef(v);
  cur.current = v;
  const set = (patch: Partial<typeof v>) => setV((old) => ({ ...old, ...patch }));
  const [sha, setSha] = useState(a.file_sha256 || "");
  const [fileName, setFileName] = useState(a.file_name || "");
  const [fileInfo, setFileInfo] = useState(a.file_name ? "Uploaded: " + a.file_name + " (" + sizeText(a.file_size || 0) + ")" : "No file uploaded yet");
  const [progress, setProgress] = useState<number | null>(null);
  const [look, setLook] = useState("");
  const [lookNames, setLookNames] = useState<{ name: string; publisher?: string; laptops: number }[]>([]);
  const lookTimer = useRef<number | undefined>(undefined);
  const [laptops, setLaptops] = useState<{ id: number; name: string; tester?: boolean; online?: boolean }[] | null>(null);
  const [laptopsBad, setLaptopsBad] = useState(false);
  const [checkOn, setCheckOn] = useState("");
  const [check, setCheck] = useState<CheckView>(null);
  const [checking, setChecking] = useState(false);
  const [filledLine, setFilledLine] = useState("");
  const [pickShown, setPickShown] = useState(true);
  const [saving, setSaving] = useState(false);
  const descRef = useFit(v.description);
  const newsRef = useFit(v.news);
  const widRef = useRef<HTMLInputElement>(null);
  const nameRef = useRef<HTMLInputElement>(null);
  const formRef = useRef<HTMLFormElement>(null);
  const fileRef = useRef<HTMLInputElement>(null);
  const iconRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    api<{ laptops?: { id: number; name: string; tester?: boolean; online?: boolean }[] }>("GET", "/api/admin/store/check-laptops", undefined, true)
      .then((d) => {
        if (!alive.current) return;
        const laps = d.laptops || [];
        setLaptops(laps);
        setCheckOn(laps.length ? String(laps[0].id) : "");
      }).catch(() => { if (alive.current) setLaptopsBad(true); });
    // the form opens at its top (Where it comes from, then the winget ID or the installer file), with the cursor in
    // its first box: the winget ID for a winget app, else the name (the file is chosen with its own button)
    const first = cur.current.source === "winget" ? widRef.current : nameRef.current;
    if (first) { try { first.focus({ preventScroll: true }); } catch { first.focus(); } }
    const box = formRef.current ? formRef.current.parentElement : null;
    if (box) box.scrollIntoView({ block: "start" });
    return () => window.clearTimeout(lookTimer.current);
  }, []);

  const isW = v.source === "winget";
  const forOne = isW && v.scope === "user";       // runs as the person: IT's SYSTEM commands are not used
  const setupLines = linesOf(v.setup);
  const cmd = (isW ? commandText("winget", v.wid.trim(), "", v.args, v.scope === "user" ? "user" : "machine")
    : commandText("file", "", fileName, v.fileArgs, "machine")) +
    (setupLines.length ? "\nthen, only when the install worked:\n" + setupLines.join("\n") : "");
  const before = linesOf(v.cleanup), own = linesOf(v.unin);
  const cmdOff = (before.length ? before.join("\n") + "\nthen:\n" : "") + (own.length ? own.join("\n") :
    (isW ? "winget uninstall --id " + (v.wid.trim() || "<ID>") + " --exact --silent\n" +
      "(if winget does not find it: msiexec /x for an .msi, or the app's own quiet uninstall command)" :
      "the app's own silent uninstaller from Windows' list of installed apps:\n" +
      "msiexec /x {product code} /qn /norestart for an .msi, or its quiet uninstall command") +
    "\nthen the laptop checks the app is really gone");
  const descLen = v.description.length;

  // winget's details into the form. all: replace what is there too (else only empty fields; the version of a winget
  // app always). The logo: the installed app's own icon or its website's picture, fitted into a square. Resolves to
  // the list of what was filled in.
  function fillFromCheck(dt: CheckDetails, logo: Job["logo"], all: boolean): Promise<string[]> {
    const now = { ...cur.current };
    const filled: string[] = [];
    const put = (key: "name" | "publisher" | "description" | "news" | "detect", raw: string, label: string) => {
      const val = (raw || "").trim();
      if (!val || now[key] === val || (!all && now[key].trim())) return;
      now[key] = val;
      filled.push(label);
    };
    put("name", (dt.name || "").slice(0, 80), "name");
    put("publisher", (dt.publisher || dt.author || "").slice(0, 80), "publisher");
    if (dt.version && now.version.trim() !== dt.version) { now.version = dt.version.slice(0, 40); filled.push("version"); }
    put("description", cutText(dt.description || "", DESC_MAX), "description");
    put("news", notesText(dt.release_notes || ""), "what's new");
    const c = guessCategory(dt);
    if (c && (all || now.category === "Other") && now.category !== c) { now.category = c; filled.push("category (" + c + ")"); }
    if (dt.installed_name) put("detect", dt.installed_name, "how Windows lists it");
    if (dt.id && dt.id !== now.wid.trim()) { now.wid = dt.id; filled.push("the exact winget ID"); }
    if (!a.id && dt.everyone === false && dt.person === true && now.scope !== "user") {
      now.scope = "user"; filled.push("install for: only the person who asks");
    }
    setV(now);
    // the app's own icon (as Windows shows the installed app) or its Microsoft Store logo replaces any picture but a
    // file IT chose, the own icon and a Store logo it has; a website's picture (often the company's logo) only fills an
    // empty icon
    const web = !!logo && /website|https?:/i.test(logo.from || "");
    const fromStore = !!logo && /Microsoft Store/i.test(logo.from || "");
    const take = !!logo && !!logo.b64 && (all || !now.iconSha ||
      (!web && now.iconFrom !== "it" && now.iconFrom !== "laptop" && now.iconFrom !== "store"));
    if (!logo || !take) return Promise.resolve(filled);
    const raw = atob(logo.b64), bytes = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
    return uploadIcon(new Blob([bytes], { type: logo.mime })).then((s) => {
      if (alive.current) set({ iconSha: s, iconFrom: web ? "website" : fromStore ? "store" : "laptop" });
      filled.push("logo (from " + (logo.from || "winget") + ")");
      return filled;
    }).catch(() => filled);
  }
  function sayFilled(list: string[]): void {
    if (!alive.current) return;
    setFilledLine(list.length ? "Filled in from winget: " + list.join(", ") + ". Check them before you save." :
      "Every field already had a value. Use winget's details for every field to replace them.");
  }

  function runCheck(): void {
    const id = cur.current.wid.trim();
    if (!id) { toast("Write the winget package ID first", true); widRef.current?.focus(); return; }
    if (!checkOn) { toast("Choose a laptop to check it on", true); return; }
    const started = Date.now();
    setCheck({ kind: "wait", line: "Asking winget on the laptop..." });
    setChecking(true);
    api<{ job_id: number }>("POST", "/api/admin/store/check", { winget_id: id, device_id: Number(checkOn) }).then((d) => new Promise<Job>((resolve, reject) => {
      const poll = () => {
        if (!alive.current) return;
        api<{ job: Job }>("GET", "/api/admin/jobs/" + d.job_id, undefined, true).then((r) => {
          const job = r.job;
          if (job.status === "done" || job.status === "failed" || job.status === "cancelled") { resolve(job); return; }
          const secs = Math.round((Date.now() - started) / 1000);
          if (alive.current) {
            setCheck({ kind: "wait", line: (job.status === "queued" ? (job.device.online ? "Waiting for " + job.device.name + " to pick it up" :
              job.device.name + " is offline: it checks when it is back") : "Asking winget on " + job.device.name) + "... " + secs + " s" });
          }
          if (Date.now() - started > 15 * 60000) { reject(new Error("No answer after 15 minutes. Is the laptop on?")); return; }
          window.setTimeout(poll, 2000);
        }).catch(reject);
      };
      poll();
    })).then((job) => {
      if (!alive.current) return;
      setChecking(false);
      setPickShown(true);
      setCheck({ kind: "job", job });
      if (job.status === "done" && job.details && job.details.found) {
        setFilledLine("Filling in the form...");
        fillFromCheck(job.details, job.logo, false).then(sayFilled);
      }
    }).catch((e: unknown) => {
      if (!alive.current) return;
      setChecking(false);
      setCheck({ kind: "error", text: e instanceof Error ? e.message : String(e) });
    });
  }

  function checkCard(): ReactNode {
    if (!check) return null;
    if (check.kind === "wait") {
      return <div className="card note"><span>{check.line}</span>
        <span className="small" style={{ display: "block" }}>The first check of the day can take a few minutes while winget gets its package list.</span></div>;
    }
    if (check.kind === "error") return <div className="card note bad">{check.text}</div>;
    const job = check.job;
    const dt = job.details || {};
    if (job.status !== "done") {
      return <div className="card note bad">{"The check did not finish: " + (job.result || job.status) + ". Make sure the laptop is online, then press Check again."}</div>;
    }
    if (!dt.found) {
      const sug = dt.suggestions || [];
      return (
        <div className="card note bad">
          <b>{dt.problem === "no_winget" ? "winget is not on " + job.device.name + "." : "winget has no package with the ID " + v.wid.trim() + "."}</b>
          {sug.length ? <span style={{ display: "block", margin: "6px 0" }}>winget knows these. Click one to use it:</span>
            : <span style={{ display: "block" }}>Search for the app in PowerShell: winget search &lt;name&gt;, and copy the Id column.</span>}
          {sug.length ? <div className="btnrow">{sug.map((sg) => (
            <button key={sg.id} type="button" className="btn small" onClick={() => {
              set({ wid: sg.id }); toast("winget ID set to " + sg.id + ". Press Check to confirm it.");
            }}>{sg.id + (sg.name ? " (" + sg.name + ")" : "")}</button>
          ))}</div> : null}
        </div>
      );
    }
    let advice: string, cls = "note ok";
    if (dt.everyone === true) advice = "It installs for everyone on a laptop: choose Install for: Everyone on the laptop.";
    else if (dt.everyone === false && dt.person === true) { advice = "Its winget package installs only into one person's profile: choose Install for: Only the person who asks."; cls = "note warn"; }
    else if (dt.everyone === false && dt.person === false) { advice = "winget has no installer of it for this kind of laptop. Upload an installer file instead."; cls = "note bad"; }
    else { advice = "winget did not say who it installs for (the laptop's Windows may not be in English). Try Everyone on the laptop on a test laptop; if History says it can't, choose Only the person who asks."; cls = "note warn"; }
    const homepage = dt.homepage || "";
    const site = /^https?:\/\//i.test(homepage) ? <a href={homepage} target="_blank" rel="noopener noreferrer">{homepage.replace(/^https?:\/\//i, "").replace(/\/$/, "")}</a> : "Not given";
    const showPick = dt.everyone === false && dt.person === true && v.scope !== "user" && pickShown;
    return (
      <div className={"card " + cls}>
        <b>{"Found: " + (dt.name || dt.id || v.wid.trim()) + (dt.version ? " " + dt.version : "") + (dt.publisher ? ", by " + dt.publisher : "")}</b>
        <div className="facts two" style={{ margin: "8px 0" }}>
          <Fact k="Exact ID"><span className="mono">{dt.id || v.wid.trim()}</span></Fact>
          <Fact k="Newest version">{dt.version || "Not known"}</Fact>
          <Fact k="Installer">{dt.installer_type || "Not known"}</Fact>
          <Fact k={"On " + job.device.name}>{dt.installed_version ? "Installed, version " + dt.installed_version : "Not installed"}</Fact>
          <Fact k="For everyone on a laptop">{yesNo(dt.everyone)}</Fact>
          <Fact k="For one person">{yesNo(dt.person)}</Fact>
          <Fact k="Website">{site}</Fact>
          <Fact k="License">{dt.license || "Not given"}</Fact>
        </div>
        <span style={{ display: "block", marginBottom: "8px" }}>{advice}</span>
        <div className="btnrow">
          {showPick ? <button type="button" className="btn small primary" onClick={() => { set({ scope: "user" }); setPickShown(false); }}>Choose Only the person who asks</button> : null}
          <ActButton label="Use winget's details for every field" run={() => fillFromCheck(dt, job.logo, true).then((list) => {
            sayFilled(list); toast("Every field now has winget's details");
          })} />
        </div>
        <span className="small" style={{ display: "block", marginTop: "6px" }}>{filledLine}</span>
        <span className="small" style={{ display: "block", marginTop: "6px" }}>{"Checked on " + job.device.name + " in " + (dt.seconds || 0) + " s."}</span>
      </div>
    );
  }

  function uploadFile(): void {
    const el = fileRef.current;
    const f = el && el.files ? el.files[0] : null;
    if (!f) return;
    if (f.size > data.max_upload_mb * 1048576) { toast("The file is larger than " + data.max_upload_mb + " MB", true); return; }
    const xhr = new XMLHttpRequest();
    setProgress(0);
    setFileInfo("Uploading " + f.name + "...");
    xhr.open("POST", "/api/admin/store/files");
    xhr.setRequestHeader("Content-Type", "application/octet-stream");
    xhr.setRequestHeader("X-File-Name", encodeURIComponent(f.name));
    xhr.setRequestHeader("X-CSRF-Token", csrfToken());
    xhr.upload.onprogress = (e) => { if (e.lengthComputable && alive.current) setProgress(Math.round(100 * e.loaded / e.total)); };
    xhr.onload = () => {
      if (!alive.current) return;
      setProgress(null);
      let res: { ok?: boolean; sha256?: string; file_name?: string; size?: number; error?: string } = {};
      try { res = JSON.parse(xhr.responseText); } catch { res = {}; }
      if (xhr.status === 200 && res.ok && res.sha256 && res.file_name) {
        setSha(res.sha256);
        setFileName(res.file_name);
        setFileInfo("Uploaded: " + res.file_name + " (" + sizeText(res.size || 0) + "), fingerprint " + res.sha256.slice(0, 12) + "...");
        if (!cur.current.name.trim()) set({ name: res.file_name.replace(/\.(msi|exe)$/i, "") });
      } else {
        setFileInfo("Not uploaded");
        toast(res.error || "The upload did not work (" + xhr.status + ")", true);
      }
    };
    xhr.onerror = () => { if (!alive.current) return; setProgress(null); setFileInfo("Not uploaded"); toast("The upload did not work", true); };
    xhr.send(f);
  }

  function save(): void {
    const s = cur.current;
    const w = s.source === "winget";
    const body: Record<string, unknown> = {
      name: s.name.trim(), publisher: s.publisher.trim(), category: s.category, description: s.description.trim(),
      version: s.version.trim(), source: w ? "winget" : "file", needs_approval: s.needs,
      winget_id: w ? s.wid.trim() : "", file_sha256: w ? "" : sha, install_args: (w ? s.args : s.fileArgs).trim(),
      icon_sha256: s.iconSha, icon_from: s.iconSha ? s.iconFrom : "", setup_commands: s.setup, cleanup_commands: s.cleanup,
      uninstall_commands: s.unin, user_can_uninstall: s.canUn, detect_names: s.detect,
      whats_new: s.news, scope: w && s.scope === "user" ? "user" : "machine", update_rule: s.rule || "auto",
      licences: s.lic.trim() === "" ? null : +s.lic.trim(),
    };
    if (body.scope === "user") { body.setup_commands = ""; body.cleanup_commands = ""; body.uninstall_commands = ""; }
    if (a.id && a.stage === "live") body.retest = s.retest === "yes";
    setSaving(true);
    api<{ app: { name: string; stage: string } }>("POST", a.id ? "/api/admin/store/apps/" + a.id : "/api/admin/store/apps", body).then((d) => {
      toast(a.id ? d.app.name + " saved" + (d.app.stage === "testing" && a.stage === "live" ? ": back in testing until you publish it again" : "")
        : d.app.name + " added for testing. Install it from the IO Store app on a test laptop, then click Publish.");
      onClose();
      onSaved();
      // added because someone suggested it: that suggestion is answered
      if (!a.id && request && /^\d+$/.test(request)) {
        return api("POST", "/api/admin/requests/" + request + "/approve", { note: "Added to the IO Store as " + d.app.name })
          .then(() => { refreshSummary(true).catch(() => undefined); });
      }
      return undefined;
    }).catch(failed).then(() => { if (alive.current) setSaving(false); });
  }

  const listId = "kn" + uid;
  const widId = "f" + uid + "w";
  const radio = (name: string, value: string, on: boolean, change: () => void) => (
    <input type="radio" name={name + uid} value={value} checked={on} onChange={change} />
  );
  const textIn = (key: keyof typeof v, attrs: { maxLength: number; placeholder?: string; id?: string }, ref?: Ref<HTMLInputElement>) => (
    <input ref={ref} className="in" autoComplete="off" spellCheck="false" value={String(v[key])} {...attrs}
      onChange={(e) => set({ [key]: (e.currentTarget as HTMLInputElement).value } as Partial<typeof v>)} />
  );
  const cmdBox = (key: "setup" | "cleanup" | "unin" | "detect", placeholder: string, style: Record<string, string>) => (
    <textarea className="in" rows={3} maxLength={5000} spellCheck="false" placeholder={placeholder} style={style} value={v[key]}
      onChange={(e) => set({ [key]: (e.currentTarget as HTMLTextAreaElement).value } as Partial<typeof v>)} />
  );
  const setupField = (
    <Field hidden={forOne} label="Setup after install (optional)" hint={"Runs as SYSTEM on the laptop right after a successful install, one " +
      "command per line, in order; it stops at the first command that fails. For set-up that needs admin rights once, " +
      "such as a local database service. Install again runs it again. Do not put passwords here: every IT account can read it."}>
      {cmdBox("setup", "Optional. One command per line, for example:\n\"%ProgramFiles%\\MySQL\\MySQL Server 8.4\\bin\\mysqld.exe\" --install MySQL84\nnet start MySQL84", MONO)}
    </Field>
  );
  const rules: [string, string][] = [
    ["auto", "It updates by itself: test laptops first, the other laptops " + data.update_wait_days + " day" +
      (data.update_wait_days === 1 ? "" : "s") + " later (Settings, App updates)"],
    ["person", "The person clicks Update in the IO Store app (no approval needed)"],
    ["hold", "Hold: keep the version that is installed"],
    ["self", "The app updates itself (Chrome, Edge, Zoom, Teams ...): the IO Store leaves it alone"]];
  return (
    <form ref={formRef} className="card box sect" style={{ gap: "16px" }} onSubmit={(e) => { e.preventDefault(); save(); }}>
      <h2>{a.id ? "Change " + a.name : "Add an app"}</h2>
      <div className="field" role="radiogroup" aria-label="Where the app comes from">
        <span className="lbl">Where it comes from</span>
        <div className="btnrow">
          <label className="check">{radio("src", "winget", isW, () => set({ source: "winget" }))}{" winget (Windows Package Manager, free from Microsoft)"}</label>
          <label className="check">{radio("src", "file", !isW, () => set({ source: "file" }))}{" An installer file I upload"}</label>
        </div>
      </div>
      <div className="sect" style={{ gap: "12px" }} hidden={!isW}>
        <div className="formgrid two">
          <div className="field"><label htmlFor={widId}>winget package ID</label>
            <div className="btnrow" style={{ flexWrap: "nowrap" }}>{textIn("wid", { maxLength: 128, placeholder: "7zip.7zip", id: widId }, widRef)}
              <button type="button" className="btn" disabled={checking} onClick={runCheck}><Icon name="search" size={16} />Check</button></div>
            <span className="small">{"Copy the Id column of: winget search <name>, with the same capital letters (Citrix.Workspace, " +
              "not Citrix.workspace). Then press Check: a laptop asks winget whether it knows the ID and who it installs for."}</span></div>
          <Field label="Extra winget options (optional)" hint="For example: --version 24.08">{textIn("args", { maxLength: 400, placeholder: "" })}</Field>
        </div>
        <div className="field"><span className="lbl">Check it on</span>
          <select className="in" aria-label="Laptop to check it on" value={checkOn} onChange={(e) => setCheckOn((e.currentTarget as HTMLSelectElement).value)}>
            {laptopsBad ? <option value="">The laptops could not be loaded</option>
              : !laptops ? <option value="">Loading laptops...</option>
              : !laptops.length ? <option value="">No laptop has the agent yet</option>
              : laptops.map((l) => <option key={l.id} value={String(l.id)}>{l.name + (l.tester ? ", test laptop" : "") + (l.online ? ", online" : ", offline")}</option>)}
          </select></div>
        <div className="checkout" role="status" aria-live="polite">{checkCard()}</div>
        <div className="field" role="radiogroup" aria-label="Who it installs for">
          <span className="lbl">Install for</span>
          <label className="check">{radio("scope", "machine", v.scope !== "user", () => set({ scope: "machine" }))}{" Everyone on the laptop (the agent installs it as SYSTEM; most apps)"}</label>
          <label className="check">{radio("scope", "user", v.scope === "user", () => set({ scope: "user" }))}{" Only the person who asks (installs into their own profile, as them, without admin " +
            "rights; for apps like Postman whose winget package has no installer for everyone)"}</label>
          <span className="small">{"Nothing the IO Store installs, updates or uninstalls ever shows Windows' admin window. When winget " +
            "also has an installer for everyone, the laptop installs the app for everyone instead, as SYSTEM."}</span>
        </div>
      </div>
      <div className="formgrid two" hidden={isW}>
        <div className="field"><span className="lbl">{"Installer file (.msi or .exe, up to " + data.max_upload_mb + " MB)"}</span>
          <input ref={fileRef} type="file" accept=".msi,.exe" className="in" onChange={uploadFile} />
          <div className="bar" hidden={progress === null}><span style={{ width: (progress || 0) + "%" }} /></div>
          <div className="small">{fileInfo}</div></div>
        <Field label="Silent install options" hint="For .exe: needed, for example /S or /quiet /norestart. For .msi: leave empty (/qn /norestart are added), or only properties like ALLUSERS=1.">
          {textIn("fileArgs", { maxLength: 400, placeholder: "" })}</Field>
      </div>
      {setupField}
      <div className="field"><span className="lbl">{forOne ? "To install, the person's IO Store app runs (as them)" : "To install, the laptop runs (as SYSTEM)"}</span>
        <code className="code cmd">{cmd}</code></div>
      <div className="formgrid three">
        <Field label="Name people see">{textIn("name", { maxLength: 80, placeholder: "7-Zip" }, nameRef)}</Field>
        <Field label="Publisher">{textIn("publisher", { maxLength: 80, placeholder: "Igor Pavlov" })}</Field>
        <Field label="Category"><Select options={data.categories} value={v.category} onChange={(x) => set({ category: x })} /></Field>
      </div>
      <div className="field">
        <label htmlFor={"f" + uid + "d"}>Description</label>
        <textarea ref={descRef} id={"f" + uid + "d"} className="in taller" rows={6} maxLength={DESC_MAX} value={v.description}
          placeholder="What it is for, and what people do with it. A few sentences or short paragraphs."
          onChange={(e) => set({ description: (e.currentTarget as HTMLTextAreaElement).value })} />
        <span className={"small" + (descLen > DESC_MAX - 100 ? " bad" : "")}>{"People see the start on the app's card and all of it on the app's page. " + descLen + " of " + DESC_MAX + " characters."}</span>
      </div>
      <div className="formgrid two">
        <Field label="Version" hint={"Shown to people. For an installer file it also counts: when it is newer than the version on a laptop, that laptop " +
          "gets the update (see Updates below). For winget apps the laptops find new versions by themselves."}>
          {textIn("version", { maxLength: 40, placeholder: "Optional, for example 24.08" })}</Field>
      </div>
      <Field label="What's new in this version" hint="People see it on the Updates page of the IO Store app. A few short lines.">
        <textarea ref={newsRef} className="in taller" rows={5} maxLength={2000} value={v.news}
          placeholder="Optional, for example: Fixes the crash when printing. Opens files faster."
          onChange={(e) => set({ news: (e.currentTarget as HTMLTextAreaElement).value })} />
      </Field>
      <div className="formgrid two">
        <Field label="How Windows lists it (one per line)" hint={(a.detect_auto ? "Found by the IO Store itself: check it. " : "") +
          "The name in Windows' list of installed apps (Settings, Apps). With it the IO Store also shows the app as installed, " +
          "and can uninstall it, when it was installed another way. Leave it empty and the IO Store finds it by itself from " +
          "the laptops, and learns it after each install."}>
          {cmdBox("detect", "For example:\nGoogle Chrome", { ...MONO, fontFamily: "inherit", minHeight: "64px" })}</Field>
        <div className="field"><label htmlFor={listId + "i"}>Find the name on your laptops</label>
          <div className="btnrow" style={{ flexWrap: "nowrap" }}>
            <input className="in" autoComplete="off" spellCheck="false" maxLength={120} placeholder="Type a part of the name, for example chrome"
              list={listId} id={listId + "i"} value={look} onChange={(e) => {
                const q = (e.currentTarget as HTMLInputElement).value;
                setLook(q);
                window.clearTimeout(lookTimer.current);
                if (q.trim().length < 2) return;
                lookTimer.current = window.setTimeout(() => {
                  api<{ names?: { name: string; publisher?: string; laptops: number }[] }>("GET", "/api/admin/store/known-names?q=" + encodeURIComponent(q.trim()), undefined, true)
                    .then((d) => { if (alive.current) setLookNames(d.names || []); }).catch(() => undefined);
                }, 250);
              }} />
            <button type="button" className="btn" onClick={() => {
              const val = look.trim();
              if (val.length < 3) { toast("Type at least 3 characters of the name", true); return; }
              const lines = linesOf(v.detect);
              if (lines.map((x) => x.toLowerCase()).indexOf(val.toLowerCase()) < 0) lines.push(val);
              set({ detect: lines.join("\n") });
              setLook("");
            }}>Add</button></div>
          <datalist id={listId}>{lookNames.map((n) => (
            <option key={n.name} value={n.name}>{n.name + (n.publisher ? ", " + n.publisher : "") + " (" + plural(n.laptops, "laptop") + ")"}</option>
          ))}</datalist>
          <span className="small">Names from the laptops&apos; installed apps; pick one, then Add.</span></div>
      </div>
      <div className="field"><span className="lbl">Icon people see (any logo picture: PNG, JPG, WEBP, GIF, SVG or ICO; it is fitted into a square for you)</span>
        <div className="iconrow">
          <span className="iconprev"><AppIcon a={{ name: v.name || a.name || "?", icon_sha256: v.iconSha }} size={48} /></span>
          <input ref={iconRef} type="file" accept=".png,.jpg,.jpeg,.webp,.gif,.bmp,.ico,.svg,image/*" className="in" onChange={() => {
            const el = iconRef.current;
            const f = el && el.files ? el.files[0] : null;
            if (!el || !f) return;
            if (f.size > 20 * 1048576) { toast("The picture is larger than 20 MB", true); el.value = ""; return; }
            uploadIcon(f, "The icon was not taken").then((s) => { el.value = ""; if (alive.current) set({ iconSha: s, iconFrom: "it" }); })
              .catch((e: unknown) => { el.value = ""; toast(e instanceof Error && e.message ? e.message : "The icon was not uploaded", true); });
          }} />
          <button type="button" className="btn quiet" hidden={!v.iconSha} onClick={() => set({ iconSha: "", iconFrom: "" })}>Remove icon</button>
        </div>
        {v.iconSha && v.iconFrom === "website" ? <span className="small">From the app&apos;s website. A big company&apos;s website
          often gives its company logo (Microsoft&apos;s four squares): after the first install on a laptop, the app&apos;s own icon
          from Windows replaces it by itself. Choose a file to use your own (it is never replaced).</span> : null}
        {v.iconSha && v.iconFrom === "laptop" ? <span className="small">The app&apos;s own icon, as Windows shows it.</span> : null}
        {v.iconSha && v.iconFrom === "store" ? <span className="small">The app&apos;s logo from the Microsoft Store.</span> : null}
        {v.iconSha && !v.iconFrom ? <span className="small">A picture from before: the app&apos;s own icon from Windows replaces it
          by itself as soon as a laptop has the app. Choose a file to keep your own (it is never replaced).</span> : null}
        {!v.iconSha ? <span className="small">No icon yet: press Check. After you save, the IO Store also looks for the app&apos;s
          logo in the Microsoft Store, and its own icon comes as soon as a laptop has the app.</span> : null}
      </div>
      <label className="check"><input type="checkbox" checked={v.needs} onChange={(e) => set({ needs: (e.currentTarget as HTMLInputElement).checked })} />
        {" Needs IT approval for each request (leave off for apps anyone may install)"}</label>
      <div className="formgrid three">
        <Field label="Licences bought (optional)" hint={"Counted on the laptops that have it" + (a.id ? ": now " + (a.licences_used || 0) : "") +
          ". When all are in use, new installs need IT approval. Empty: not counted."}>
          <input className="in" type="number" min="0" max="100000" value={v.lic}
            onChange={(e) => set({ lic: (e.currentTarget as HTMLInputElement).value })} /></Field>
      </div>
      <h3 className="part">Updates</h3>
      <div className="field" role="radiogroup" aria-label="Updates">
        <span className="lbl">When a newer version comes out</span>
        {rules.map((x) => <label key={x[0]} className="check">{radio("urule", x[0], v.rule === x[0], () => set({ rule: x[0] }))}{" " + x[1]}</label>)}
        <span className="small">{"winget apps: the laptops find new versions by themselves. Installer file: upload the new " +
          "installer and type its version above; the laptops then find it newer. Setup after install is not run again for an update."}</span>
      </div>
      <h3 className="part">Uninstall</h3>
      <label className="check"><input type="checkbox" checked={v.canUn} onChange={(e) => set({ canUn: (e.currentTarget as HTMLInputElement).checked })} />
        {" People may uninstall it themselves in the IO Store app (turn off for apps " +
          "everyone must keep, such as a VPN client; IT can always uninstall it from the laptop's page)"}</label>
      <div className="formgrid two">
        <Field hidden={forOne} label="Before uninstall (optional)" hint={"Runs as SYSTEM first, one command per line, for example to stop " +
          "and remove a service the setup made. A command that fails is noted, and the uninstall goes on."}>
          {cmdBox("cleanup", "Optional. For example:\nnet stop MySQL84\nsc delete MySQL84", MONO)}</Field>
        <Field hidden={forOne} label="Uninstall command (optional)" hint={"Only when the usual way does not work for this app (for example an " +
          ".exe with no silent uninstaller). Runs as SYSTEM instead of the usual way; it stops at the first command that fails."}>
          {cmdBox("unin", "Optional. Leave empty to uninstall the usual way. For example:\n\"%ProgramFiles%\\Tool\\uninstall.exe\" /S", MONO)}</Field>
      </div>
      <div className="field" hidden={forOne}><span className="lbl">To uninstall, the laptop runs (as SYSTEM)</span><code className="code cmd">{cmdOff}</code></div>
      {a.id && a.stage === "live" ? (
        // a published app whose install changes: test the change first (default), or give it to everyone at once
        <div className="field" role="radiogroup" aria-label="When how it installs changes">
          <span className="lbl">If you change how it installs or uninstalls (source, ID, file, options or commands)</span>
          <label className="check">{radio("retest", "yes", v.retest === "yes", () => set({ retest: "yes" }))}{" Test it first: take it back to testing, people don't see it until I publish it again"}</label>
          <label className="check">{radio("retest", "no", v.retest === "no", () => set({ retest: "no" }))}{" Give the change to everyone at once"}</label>
        </div>
      ) : null}
      {a.id ? null : <p className="small">A new app is seen only on test laptops until you publish it.</p>}
      <Buttons>
        <button type="submit" className="btn primary" disabled={saving}>{a.id ? "Save changes" : "Add for testing"}</button>
        <button type="button" className="btn quiet" onClick={onClose}>Cancel</button>
        {a.id && a.active && a.stage === "live" ? <ActButton className="btn" style={{ marginLeft: "auto" }} label="Back to testing"
          confirm={"Take " + a.name + " back to testing? Only test laptops see it until you publish it again. Apps already installed stay."}
          run={() => api("POST", "/api/admin/store/apps/" + a.id + "/stage", { stage: "testing" }).then(() => {
            toast(a.name + " is back in testing"); onClose(); onSaved();
          })} /> : null}
        {a.id && a.active ? <ActButton className="btn danger" style={a.stage === "live" ? undefined : { marginLeft: "auto" }} label="Take it out of the IO Store"
          confirm={"Take " + a.name + " out of the IO Store? People can no longer ask for it. Apps already installed stay."}
          run={() => api("POST", "/api/admin/store/apps/" + a.id, { active: false }).then(() => {
            toast(a.name + " taken out of the store"); onClose(); onSaved();
          })} /> : null}
      </Buttons>
    </form>
  );
}

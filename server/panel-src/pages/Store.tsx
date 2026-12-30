// IO Store: the apps people can install from the IO Store app, testing first, and the other apps with a newer version.
import { useEffect, useRef, useState } from "react";
import { api, failed, toast } from "../lib/api";
import { AppIcon, AppIconOrSet, plainName } from "../lib/apps";
import { plural, sizeText, when } from "../lib/format";
import { Icon } from "../lib/icons";
import { useAlive, useNav, usePanel } from "../lib/panel";
import { ActButton, ChipGroup, SearchBox } from "../lib/ui";
import { StoreForm } from "./StoreForm";
import type { StoreApp, StoreData } from "./StoreForm";

interface ListApp extends StoreApp {
  id: number; name: string; installs: number; active: boolean; licences?: number | null; licences_used?: number; stage: string; stage_note?: string | null; stage_by?: string | null;
  stage_utc?: string | null; tests?: { state: string; device: string; when_utc?: string; result?: string }[];
  update_found?: { version?: string; laptops: number; updated?: number; everyone_utc?: string | null; stopped_utc?: string | null;
    stopped_note?: string | null; released_by?: string | null } | null;
}
interface OtherApp {
  winget_id: string; name: string; version: string; laptops: number; installed?: Record<string, number>; held?: boolean;
  updating?: number; stopped_utc?: string | null; stopped_note?: string | null; everyone_utc?: string | null; store_app?: string | null;
  icon_sha256?: string | null; devices?: { id: number; name: string; person: string; installed: string }[];
}
interface StoreAnswer extends StoreData {
  apps: ListApp[]; testers?: { id: number; name: string }[]; others?: { apps: OtherApp[]; rule: string };
}

// a newer version the laptops found, and how far it went (automatic updates: test laptops first)
const RULE_TEXT: Record<string, string> = { auto: "Updates by itself, test laptops first", person: "The person clicks Update",
  hold: "Held at the installed version", self: "Updates itself (the IO Store leaves it alone)" };
// apps that are not in the IO Store: each laptop's update check lists every app winget knows there with a newer
// version; people update them in the IO Store app (or they update by themselves), IT can do it for everyone here
const OTHER_RULES: Record<string, string> = { person: "People update them in the IO Store app", auto: "They update by themselves, test laptops first",
  it: "Only IT updates them, from the panel" };

function TestText({ a }: { a: ListApp }) {
  const tests = a.tests || [];
  const ok = tests.filter((x) => x.state === "ok")[0];
  const last = tests[0];
  if (ok) return <span className="small" style={{ display: "block" }}>{"Installed fine on " + ok.device + ", " + when(ok.when_utc)}</span>;
  if (last && last.state === "failed") return <span className="small bad" style={{ display: "block" }}>{"Failed on " + last.device + ": " + last.result}</span>;
  if (last) return <span className="small" style={{ display: "block" }}>{"Installing on " + last.device + "..."}</span>;
  return <span className="small" style={{ display: "block" }}>Not installed on a laptop yet</span>;
}

function UpdateLines({ a, owner, load }: { a: ListApp; owner: boolean; load(): void }) {
  const f = a.update_found, rule = a.update_rule || "auto";
  const soon = !!(f && f.everyone_utc && new Date(f.everyone_utc).getTime() > Date.now());
  return (
    <div className="small" style={{ marginTop: "10px", paddingTop: "8px", borderTop: "1px solid var(--line)", maxWidth: "340px" }}>
      <span style={{ display: "block" }}>{RULE_TEXT[rule]}</span>
      {f && f.version ? <>
        <span style={{ display: "block" }}>{f.version + " is out: " + plural(f.laptops, "laptop") + " still need" +
          (f.laptops === 1 ? "s" : "") + " it" + (f.updated ? ", " + plural(f.updated, "laptop") + " updated" : "")}</span>
        {rule !== "auto" ? null : f.stopped_utc ? <span className="bad" style={{ display: "block" }}>{"Stopped: " + f.stopped_note}</span>
          : <span style={{ display: "block" }}>{soon ? "Test laptops now, the other laptops " + when(f.everyone_utc)
            : "Going to every laptop" + (f.released_by ? " (given by " + f.released_by + ")" : "")}</span>}
        {rule === "auto" && owner && (f.stopped_utc || soon) ? (
          <span style={{ display: "block", marginTop: "2px" }}><ActButton className="linkbtn small" label="Give to everyone now"
            confirm={"Give " + a.name + " " + f.version + " to every laptop now?" + (f.stopped_utc ? "\n\nIt did not work on a test laptop: " + f.stopped_note : "")}
            run={() => api("POST", "/api/admin/store/apps/" + a.id + "/release", { version: f.version }).then(() => {
              toast(a.name + " " + f.version + " goes to every laptop when it is online"); load();
            })} /></span>
        ) : null}
      </> : null}
    </div>
  );
}

function StageCell({ a, owner, load }: { a: ListApp; owner: boolean; load(): void }) {
  if (!a.active) return <td><span className="muted">Taken out</span><UpdateLines a={a} owner={owner} load={load} /></td>;
  if (a.stage === "testing") {
    return (
      <td><span className="dot warn">Testing</span><TestText a={a} />
        {a.stage_note ? <span className="small" style={{ display: "block", maxWidth: "360px" }}>{a.stage_note}</span> : null}
        <UpdateLines a={a} owner={owner} load={load} /></td>
    );
  }
  return (
    <td><span className="dot">Published</span>
      {a.stage_by ? <span className="small" style={{ display: "block" }}>{"by " + a.stage_by + ", " + when(a.stage_utc)}</span> : null}
      <UpdateLines a={a} owner={owner} load={load} /></td>
  );
}

function OthersRow({ x, rule, owner, mayRun, load, openForm }: {
  x: OtherApp; rule: string; owner: boolean; mayRun: boolean; load(): void; openForm(a: StoreApp): void;
}) {
  const soon = !!(x.everyone_utc && new Date(x.everyone_utc).getTime() > Date.now());
  const st = x.held ? <span className="muted">Held by IT</span>
    : x.updating ? <span className="dot warn">{plural(x.updating, "update") + " running"}</span>
    : rule === "auto" && x.stopped_utc ? <span className="dot bad" title={x.stopped_note || ""}>{"Stopped: " + x.stopped_note}</span>
    : rule === "auto" ? <span className="dot">{soon ? "Test laptops now, the others " + when(x.everyone_utc) : "Going to every laptop"}</span>
    : <span className="dot off">{rule === "it" ? "Waiting for IT" : "People update it"}</span>;
  const installed = x.installed || {};
  const have = Object.keys(installed).map((ver) => ver + " (" + installed[ver] + ")").join(", ");
  const [open, setOpen] = useState(false);
  const devs = x.devices || [];
  const listId = "older-" + x.winget_id.replace(/[^A-Za-z0-9]/g, "-");
  return (<>
    <tr>
      <th scope="row"><div className="appcell"><AppIconOrSet name={x.name} sha={x.icon_sha256} size={32} after={load} />
        <span><b style={{ fontWeight: 500, display: "block" }}>{plainName(x.name, Object.keys(installed))}</b><span className="small mono">{x.winget_id}</span>
          {x.store_app ? <span className="small" style={{ display: "block" }}>{"In the IO Store as " + x.store_app +
            ", but installed another way on these laptops (for example only in a person's own profile)"}</span> : null}</span></div></th>
      <td className="nw"><b style={{ fontWeight: 500 }}>{x.version}</b></td>
      <td>{devs.length ? <button type="button" className="linkbtn" aria-expanded={open} aria-controls={listId}
          onClick={() => setOpen(!open)}>{plural(x.laptops, "laptop")}<Icon name="down" size={14}
            style={{ marginLeft: "4px", verticalAlign: "-2px", transform: open ? "rotate(180deg)" : "none" }} /></button>
        : plural(x.laptops, "laptop")}{have ? <span className="small" style={{ display: "block" }}>{"Have " + have}</span> : null}</td>
      <td style={{ minWidth: "170px" }}>{owner && rule === "auto" && !x.held && (x.stopped_utc || soon) ? (
        <span>{st}<span style={{ display: "block" }}><ActButton className="linkbtn small" label="Give to everyone now"
          run={() => api("POST", "/api/admin/other-updates/release", { winget_id: x.winget_id, version: x.version }).then(() => {
            toast(x.name + " " + x.version + " goes to every laptop"); load();
          })} /></span></span>
      ) : st}</td>
      <td className="acts"><div style={{ display: "flex", flexDirection: "column", alignItems: "flex-end", gap: "6px" }}>
        {mayRun && !x.held ? <ActButton label="Update on every laptop"
          confirm={"Update " + x.name + " to " + x.version + " on the " + plural(x.laptops, "laptop") + " that have an older version? " +
            "Each laptop does it when it is online; apps in a person's own profile while that person is signed in."}
          run={() => api<{ jobs: number; laptops: number }>("POST", "/api/admin/other-updates/everywhere", { winget_id: x.winget_id }).then((r) => {
            toast(plural(r.jobs, "update") + " asked on " + plural(r.laptops, "laptop")); load();
          })} /> : null}
        {owner ? (
          <div className="btnrow" style={{ justifyContent: "flex-end", gap: "14px" }}>
            <ActButton className="linkbtn small" label={x.held ? "Allow updates" : "Never update"}
              confirm={x.held ? undefined : "Keep " + x.name + " at the version each laptop has? People no longer see its updates, and it is not updated by itself."}
              run={() => api("POST", "/api/admin/other-updates/hold", { winget_id: x.winget_id, hold: !x.held }).then(() => {
                toast(x.held ? x.name + " can be updated again" : x.name + " is held at its version"); load();
              })} />
            {!x.store_app ? <button type="button" className="linkbtn small"
              onClick={() => openForm({ source: "winget", winget_id: x.winget_id, name: x.name })}>Add to the IO Store</button> : null}
          </div>
        ) : null}
      </div></td>
    </tr>
    {open && devs.length ? <tr id={listId} className="subrow"><td colSpan={5}>
      <table className="t sublist">
        <thead><tr><th scope="col">Laptop</th><th scope="col">Person</th><th scope="col">Has</th><th scope="col"><span className="sr">Update</span></th></tr></thead>
        <tbody>{devs.map((d) => <tr key={d.id}>
          <th scope="row"><a href={"#/device/" + d.id}>{d.name || "Laptop " + d.id}</a></th>
          <td>{d.person || <span className="muted">{"\u2013"}</span>}</td>
          <td className="mono">{d.installed}</td>
          <td className="acts">{mayRun && !x.held ? <ActButton className="linkbtn small" label="Update here"
            ariaLabel={"Update " + x.name + " on " + d.name}
            run={() => api<{ jobs: number }>("POST", "/api/admin/devices/" + d.id + "/other-updates", { winget_ids: [x.winget_id] }).then((r) => {
              toast(r.jobs ? x.name + " update asked on " + d.name : x.name + " is already being updated on " + d.name); load();
            })} /> : null}</td>
        </tr>)}</tbody>
      </table>
      {x.laptops > devs.length ? <p className="small muted">{"The first " + devs.length + " of " + x.laptops + " laptops."}</p> : null}
    </td></tr> : null}
  </>);
}

// rc.53: find an app quickly: a search and a few filters over the list (the list is all on one page)
type StoreView = "all" | "testing" | "approval" | "update" | "out";
function inView(a: ListApp, view: StoreView): boolean {
  if (view === "testing") return a.active && a.stage === "testing";
  if (view === "approval") return a.active && !!a.needs_approval;
  if (view === "update") return a.active && !!(a.update_found && a.update_found.version && a.update_found.laptops > 0);
  if (view === "out") return !a.active;
  return true;
}
function matches(a: ListApp, q: string): boolean {
  if (!q) return true;
  const t = q.toLowerCase();
  return [a.name, a.publisher, a.category, a.winget_id, a.file_name].some((x) => !!x && String(x).toLowerCase().indexOf(t) >= 0);
}

export function StorePage({ params }: { params: Record<string, string> }) {
  useNav("store");
  const { me, openDrawer } = usePanel();
  const alive = useAlive();
  const owner = me.role === "owner";
  const mayRun = me.role === "owner" || me.role === "approver";
  const [data, setData] = useState<StoreAnswer | null>(null);
  const [form, setForm] = useState<{ app: StoreApp | null; suggest?: string; n: number } | null>(null);
  const request = useRef(params.request || "");
  const flashed = useRef(false);
  const [q, setQ] = useState(params.q || "");
  const [view, setView] = useState<StoreView>(() => (["testing", "approval", "update", "out"].indexOf(params.view || "") >= 0
    ? params.view as StoreView : "all"));

  async function load(): Promise<void> {
    const d = await api<StoreAnswer>("GET", "/api/admin/store");
    if (alive.current) setData(d);
  }
  const reload = () => { load().catch(failed); };
  const openForm = (app: StoreApp | null, suggest?: string) => setForm((old) => ({ app, suggest, n: (old ? old.n : 0) + 1 }));
  useEffect(() => {
    load().then(() => {
      if (!alive.current) return;
      if (owner && params.suggest) openForm(null, params.suggest);
    }).catch(failed);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  // picked in the search at the top: show that app's row
  useEffect(() => {
    if (!data || flashed.current) return undefined;
    flashed.current = true;
    const row = params.app && /^\d+$/.test(params.app) ? document.getElementById("app-" + params.app) : null;
    if (!row) return undefined;
    row.classList.add("flash");
    row.scrollIntoView({ block: "center" });
    const t = window.setTimeout(() => row.classList.remove("flash"), 2600);
    return () => window.clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [data]);

  const t = data ? data.testers || [] : [];
  const others = data ? data.others || { apps: [], rule: "person" } : null;
  const all = data ? data.apps : [];
  const shown = all.filter((a) => inView(a, view) && matches(a, q));
  const n = (v: StoreView) => all.filter((a) => inView(a, v)).length;
  return (
    <div className="sect" style={{ gap: "24px" }}>
      <div className="head"><div><h1>IO Store</h1>
        <div className="sub">The apps people install from the IO Store app, in the background, without admin rights.</div></div>
        <div className="headright">
          <SearchBox id="sq" label="Search the IO Store apps" placeholder="Search app, publisher or winget ID" value={q} onInput={setQ} />
          {owner ? <button type="button" className="btn primary" onClick={() => openForm(null)}><Icon name="plus" />Add an app</button> : null}
        </div></div>
      {/* New apps are tried on IT's test laptops first; people see them only after IT publishes them. */}
      <div>{data ? (
        <div className="card setrow testinfo">
          <span style={{ flex: "1", minWidth: "0" }}><b style={{ fontWeight: 500 }}>Testing first</b>
            <span className="small" style={{ display: "block" }}>{"A new app is seen only on test laptops. Install it there from the " +
              "IO Store app, check that it works, then click Publish: only then do people see it."}</span></span>
          {t.length ? <span className="small">{"Test laptops: "}{t.map((d, i) => <span key={d.id}>{i ? ", " : ""}<a href={"#/device/" + d.id}>{d.name}</a></span>)}</span>
            : <span className="dot warn">No test laptop yet: open your own laptop in Devices and turn on Test laptop</span>}
        </div>
      ) : null}</div>
      <div>{form && data ? <StoreForm key={form.n} app={form.app} suggestName={form.suggest} data={data} request={request.current}
        onClose={() => setForm(null)} onSaved={() => { if (!form.app || !form.app.id) request.current = ""; reload(); }} /> : null}</div>
      {data && all.length ? (
        <ChipGroup label="Show" selected={view} onPick={(k) => setView(k as StoreView)} items={[
          { key: "all", label: "All", count: all.length }, { key: "testing", label: "Testing", count: n("testing") },
          { key: "approval", label: "IT approves", count: n("approval") },
          { key: "update", label: "New version going out", count: n("update") },
          { key: "out", label: "Taken out", count: n("out") },
        ]} />
      ) : null}
      <section className="sect"><div className="tablebox">{!data ? <div className="empty">Loading...</div>
        : !data.apps.length ? <div className="empty">{owner ? "No apps yet. Add the first one with Add an app." : "No apps yet."}</div>
        : !shown.length ? <div className="empty">{"No app matches" + (q ? " \u201c" + q + "\u201d" : "") + ". "}
          <button type="button" className="linkbtn" onClick={() => { setView("all"); setQ(""); const b = document.getElementById("sq") as HTMLInputElement | null; if (b) b.value = ""; }}>Show every app</button></div> : (
          <table className="t storet">
            <thead><tr><th scope="col">App</th><th scope="col">Comes from</th><th scope="col" className="num opt">Installs</th>
              <th scope="col">State</th><th scope="col"><span className="sr">Change</span></th></tr></thead>
            <tbody>{shown.map((a) => (
              <tr key={a.id} className={a.active ? undefined : "dim"} id={"app-" + a.id}>
                <th scope="row"><div className="appcell"><AppIcon a={a} size={36} />
                  <span><b style={{ fontWeight: 500, display: "block" }}>{a.name}</b>
                    <span className="small">{[a.publisher, a.version, a.category].filter(Boolean).join(", ") || ""}</span></span></div></th>
                <td>{a.source === "winget" ? <span>{"winget "}<span className="mono small">{a.winget_id}</span>
                  {a.file_size ? <span className="small" style={{ display: "block" }}>{"Download " + sizeText(a.file_size)}</span> : null}</span>
                  : <span>{a.file_name || "file"}<span className="small" style={{ display: "block" }}>{a.file_size ? sizeText(a.file_size) : ""}</span></span>}
                  <span style={{ display: "block", marginTop: "4px" }}>{a.needs_approval ? <span className="dot warn">IT approves each request</span>
                    : <span className="dot">Installs at once</span>}</span>
                  {a.scope === "user" ? <span className="small" style={{ display: "block", marginTop: "4px" }}>Only for the person who asks (as them)</span> : null}
                  {a.detect_names ? <span className="small" style={{ display: "block", marginTop: "4px" }}
                    title={a.detect_auto ? "Found by the IO Store itself, from the laptops' installed apps. Change it if it is wrong." : "Written by IT"}>
                    {"Windows lists it as " + a.detect_names.split("\n").join(" or ") + (a.detect_auto ? " (found by itself)" : "")}</span>
                    : <span className="small" style={{ display: "block", marginTop: "4px" }}>How Windows lists it: not known yet</span>}</td>
                <td className="num opt">{String(a.installs)}{a.licences !== null && a.licences !== undefined
                  ? <div className={"small" + ((a.licences_used || 0) > a.licences ? " bad" : "")}
                    title="Laptops that have it, of the licences bought">{(a.licences_used || 0) + " of " + a.licences + " licences"}</div> : null}</td>
                <StageCell a={a} owner={owner} load={reload} />
                <td className="acts">
                  {owner ? (
                    // "Back to testing" and "Take it out" are in the Change form: a row has Publish, Change and History at most
                    <div className="btnrow">
                      {a.active && a.stage === "testing" ? <ActButton className="btn primary" label="Publish" run={() => {
                        const tried = (a.tests || []).some((x) => x.state === "ok");
                        let untested = false;
                        if (!tried) {
                          if (!window.confirm(a.name + " was not installed on a laptop yet since how it installs last changed.\n\n" +
                            "Publish it to everyone anyway? A mistake in it would reach people's IO Store.")) return undefined;
                          untested = true;
                        }
                        return api("POST", "/api/admin/store/apps/" + a.id + "/stage", { stage: "live", untested_ok: untested }).then(() => {
                          toast(a.name + " is published: everyone sees it in the IO Store now"); reload();
                        });
                      }} /> : null}
                      <button type="button" className="btn" onClick={() => openForm(a)}>Change</button>
                      {a.active ? null : <ActButton className="btn quiet" label="Show again" run={() => api("POST", "/api/admin/store/apps/" + a.id, { active: true })
                        .then(() => { toast(a.name + " is in the store again"); reload(); })} />}
                      <button type="button" className="btn quiet" title="The last installs and uninstalls, and why one failed"
                        onClick={() => openDrawer("apphistory", a.id)}>History</button>
                    </div>
                  ) : (
                    <button type="button" className="btn quiet" title="The last installs and uninstalls, and why one failed"
                      onClick={() => openDrawer("apphistory", a.id)}>History</button>
                  )}
                </td>
              </tr>
            ))}</tbody>
          </table>
        )}</div></section>
      <section className="sect">
        <div className="sh"><h2>Other apps with a newer version</h2>
          <span className="small">{others ? OTHER_RULES[others.rule] + " (Settings, App updates)" : ""}</span></div>
        <div className="tablebox">{!others ? null : !others.apps.length ? (
          <div className="empty">Every other app winget knows on the laptops is up to date (or no laptop has checked yet).</div>
        ) : (
          <table className="t">
            <thead><tr><th scope="col">App</th><th scope="col">Newest</th><th scope="col">Laptops with an older one</th>
              <th scope="col">State</th><th scope="col"><span className="sr">Actions</span></th></tr></thead>
            <tbody>{others.apps.map((x) => <OthersRow key={x.winget_id} x={x} rule={others.rule} owner={owner} mayRun={mayRun}
              load={reload} openForm={(a) => openForm(a)} />)}</tbody>
          </table>
        )}</div>
      </section>
    </div>
  );
}

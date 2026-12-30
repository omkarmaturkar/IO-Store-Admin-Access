// The panel: the menu, the top bar, the page on screen, the side panel and the messages.
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { ReactNode } from "react";
import { api, failed, quietly, setCsrf, useToast, inModal } from "../lib/api";
import { hm, two, when } from "../lib/format";
import { Icon } from "../lib/icons";
import type { IconName } from "../lib/icons";
import { PanelContext, RefreshContext } from "../lib/panel";
import type { DrawerKind, PanelState, RefreshHost } from "../lib/panel";
import type { Me, MeAnswer, SafetyItem, Summary } from "../lib/types";
import { Modal } from "../lib/ui";
import { Drawer } from "./Drawer";
import { Search } from "./Search";
import { ActivityPage } from "../pages/Activity";
import { AlertsPage } from "../pages/Alerts";
import { ApprovalsPage } from "../pages/Approvals";
import { DevicePage, MdmPage } from "../pages/Device";
import { DevicesPage } from "../pages/Devices";
import { OverviewPage } from "../pages/Overview";
import { PersonPage } from "../pages/Person";
import { SettingsPage } from "../pages/Settings";
import { ItActivityPage } from "../pages/ItActivity";
import { StorePage } from "../pages/Store";
import { UsersPage } from "../pages/Users";

export interface Route { parts: string[]; params: Record<string, string> }

export function parseHash(): Route {
  const raw = (location.hash || "").replace(/^#\/?/, "");
  const q = raw.indexOf("?");
  const path = q >= 0 ? raw.slice(0, q) : raw;
  const params: Record<string, string> = {};
  if (q >= 0) {
    raw.slice(q + 1).split("&").forEach((kv) => {
      const i = kv.indexOf("=");
      if (i > 0) params[decodeURIComponent(kv.slice(0, i))] = decodeURIComponent(kv.slice(i + 1).replace(/\+/g, " "));
    });
  }
  return { parts: path.split("/").filter(Boolean), params };
}

const NAV: { group?: string; key: string; href: string; icon: IconName; label: string; count?: "waiting" | "admin" | "alerts";
  owner?: boolean }[] = [
  { group: "Daily work", key: "overview", href: "#/overview", icon: "overview", label: "Overview" },
  { key: "approvals", href: "#/approvals", icon: "inbox", label: "Approvals", count: "waiting" },
  { key: "adminnow", href: "#/users?filter=admin_now", icon: "clock", label: "Admin time now", count: "admin" },
  { key: "alerts", href: "#/alerts", icon: "alert", label: "Alerts", count: "alerts" },
  { group: "People and laptops", key: "users", href: "#/users", icon: "users", label: "Users" },
  { key: "devices", href: "#/devices", icon: "laptop", label: "Devices" },
  { key: "activity", href: "#/activity", icon: "activity", label: "Activity" },
  { group: "IO Store", key: "store", href: "#/store", icon: "store", label: "IO Store" },
  { group: "Setup", key: "settings", href: "#/settings", icon: "changes", label: "Settings" },
  { key: "itactivity", href: "#/itactivity", icon: "key", label: "IT activity", owner: true },   // IT owners only (rc.44)
];

function Page({ route }: { route: Route }) {
  const name = route.parts[0] || "overview";
  const num = route.parts[1] || "";
  if (name === "person" && /^\d+$/.test(num)) return <PersonPage pid={+num} />;
  if (name === "device" && /^\d+$/.test(num)) return <DevicePage did={+num} tab={route.params.tab} />;
  if (name === "users" || name === "people") return <UsersPage params={route.params} />;
  if (name === "devices") return <DevicesPage params={route.params} />;
  if (name === "mdm" && /^\d+$/.test(num)) return <MdmPage iid={+num} />;
  if (name === "activity") return <ActivityPage params={route.params} />;
  if (name === "alerts") return <AlertsPage params={route.params} />;
  if (name === "approvals") return <ApprovalsPage params={route.params} />;
  if (name === "store") return <StorePage params={route.params} />;
  if (name === "settings") return <SettingsPage section={route.parts[1] || ""} />;
  if (name === "itactivity") return <ItActivityPage params={route.params} />;
  return <OverviewPage />;
}

function MeMenu({ me }: { me: Me }) {
  const [open, setOpen] = useState(false);
  const btn = useRef<HTMLButtonElement>(null);
  const menu = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return undefined;
    const first = menu.current?.querySelector("a");
    if (first) first.focus();
    const onClick = (e: MouseEvent) => {
      const t = e.target as Element | null;
      if (!(t && t.closest && t.closest(".memenu"))) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") { setOpen(false); btn.current?.focus(); } };
    document.addEventListener("click", onClick);
    document.addEventListener("keydown", onKey);
    return () => { document.removeEventListener("click", onClick); document.removeEventListener("keydown", onKey); };
  }, [open]);
  const parts = (me.display_name || me.username).split(/\s+/).filter(Boolean);
  const initials = ((parts[0] || "?")[0] + (parts.length > 1 ? parts[parts.length - 1][0] : "")).toUpperCase();
  return (
    <div className="memenu">
      <button ref={btn} type="button" className="mebtn card" id="meBtn" aria-haspopup="menu" aria-expanded={open ? "true" : "false"}
        aria-controls="meMenu" onClick={(e) => { e.stopPropagation(); setOpen(!open); }}>
        <span className="av" id="initials">{initials}</span>
        <span className="mewho"><span id="meName">{me.display_name}</span><span id="meRole">{me.role_text}</span></span>
        <Icon name="down" size={14} width={2} />
      </button>
      <div ref={menu} className="menu" id="meMenu" role="menu" hidden={!open} onClick={() => setOpen(false)}>
        <a href="#/settings/account" role="menuitem">My IT account</a>
        <a href="#" id="signout" role="menuitem" onClick={(e) => {
          e.preventDefault();
          api("POST", "/api/auth/logout").catch(() => undefined).then(() => window.location.replace("/signin"));
        }}>Sign out</a>
      </div>
    </div>
  );
}

// rc.51: keyboard shortcuts. G then a letter opens a page; / or Ctrl K searches; ? shows this list.
const GO_KEYS: { letter: string; href: string; label: string; owner?: boolean }[] = [
  { letter: "o", href: "#/overview", label: "Overview" },
  { letter: "a", href: "#/approvals", label: "Approvals" },
  { letter: "t", href: "#/users?filter=admin_now", label: "Admin time now" },
  { letter: "l", href: "#/alerts", label: "Alerts" },
  { letter: "u", href: "#/users", label: "Users" },
  { letter: "d", href: "#/devices", label: "Devices" },
  { letter: "y", href: "#/activity", label: "Activity" },
  { letter: "s", href: "#/store", label: "IO Store" },
  { letter: "e", href: "#/settings", label: "Settings" },
  { letter: "i", href: "#/itactivity", label: "IT activity", owner: true },
];

function typingIn(t: EventTarget | null): boolean {
  const el = t as HTMLElement | null;
  if (!el || !el.tagName) return false;
  return el.isContentEditable || ["INPUT", "TEXTAREA", "SELECT"].indexOf(el.tagName) >= 0;
}

function ShortcutHelp({ owner, onClose }: { owner: boolean; onClose(): void }) {
  const rows: [string, string][] = [
    ["/  or  Ctrl K", "Search people, laptops and apps"],
    ...GO_KEYS.filter((g) => !g.owner || owner).map((g) => ["G then " + g.letter.toUpperCase(), g.label] as [string, string]),
    ["R", "Refresh this page"],
    ["J  /  K", "Approvals: the next or the previous request"],
    ["A  /  N", "Approvals: approve (asks first) or say no to the request shown"],
    ["Esc", "Close a side panel or a window"],
    ["?", "This list"],
  ];
  return (
    <Modal labelledBy="keysTitle" onClose={onClose} className="modal keyhelp">
      <h2 id="keysTitle">Keyboard shortcuts</h2>
      <table className="t keys"><tbody>{rows.map(([k, v]) => (
        <tr key={k}><th scope="row"><span className="kbd">{k}</span></th><td>{v}</td></tr>))}</tbody></table>
      <div className="btnrow end"><button type="button" className="btn primary" onClick={onClose}>Close</button></div>
    </Modal>
  );
}

/** rc.51: what still leaves the panel or the data unsafe, for IT owners on every page until it is done */
function SafetyBanner({ items }: { items: SafetyItem[] }) {
  const [hidden, setHidden] = useState(() => {
    try { return sessionStorage.getItem("io-safety-hidden") === "1"; } catch { return false; }
  });
  if (!items.length || hidden) return null;
  return (
    <div className="banner safety" role="status">
      <Icon name="info" width={2} style={{ color: "var(--warn)", flex: "none" }} />
      <span><b style={{ fontWeight: 600 }}>{"Before go-live, " + items.length + (items.length === 1 ? " thing is" : " things are") + " not safe yet: "}</b>
        {items.map((i) => i.title).join("; ") + ". "}
        <a href="#/settings/security">Open the go-live checks</a></span>
      <button type="button" className="btn quiet small" onClick={() => {
        setHidden(true);
        try { sessionStorage.setItem("io-safety-hidden", "1"); } catch { /* not kept */ }
      }}>Hide until next sign-in</button>
    </div>
  );
}

function Toast() {
  const t = useToast();
  const show = t.show && !inModal();          // while a dialog is open, it shows the message itself
  return <div className={"toast" + (show ? " show" : "") + (show && t.bad ? " bad" : "")} id="toast" role="status" aria-live="polite">{show ? t.text : ""}</div>;
}

export function App() {
  const [me, setMe] = useState<Me | null>(null);
  const [demo, setDemo] = useState(false);
  const [selfUntil, setSelfUntil] = useState("");
  const [summary, setSummary] = useState<Summary | null>(null);
  const [route, setRoute] = useState<Route>(parseHash);
  const [routeKey, setRouteKey] = useState(0);
  const [nav, setNav] = useState("overview");
  const [light, setLight] = useState(() => { try { return localStorage.getItem("io-theme") === "light"; } catch { return false; } });
  const [drawer, setDrawer] = useState<{ kind: DrawerKind; id: number } | null>(null);
  const [modal, setModal] = useState<ReactNode | null>(null);
  const [updated, setUpdated] = useState<Date>(() => new Date());
  const [turning, setTurning] = useState(false);
  const [newVersion, setNewVersion] = useState("");
  const [safety, setSafety] = useState<SafetyItem[]>([]);
  const [keysOpen, setKeysOpen] = useState(false);
  const [menuOpen, setMenuOpen] = useState(false);       // rc.51: the main menu on a phone

  const pageRefresh = useRef<(() => Promise<unknown>) | null>(null);
  const formDirty = useRef(false);               // something typed in a form on this page that is not saved yet
  const drawerBack = useRef<Element | null>(null);
  const loadedVersion = useRef("");

  const refreshSummary = useCallback((background: boolean) =>
    api<Summary>("GET", "/api/admin/summary", undefined, background).then((s) => { setSummary(s); return s; }), []);

  const markUpdated = useCallback(() => setUpdated(new Date()), []);

  const closeDrawer = useCallback(() => {
    setDrawer((cur) => {
      if (cur && drawerBack.current && (drawerBack.current as HTMLElement).focus) {
        const back = drawerBack.current as HTMLElement;
        window.setTimeout(() => back.focus(), 0);
      }
      return null;
    });
  }, []);

  const openDrawer = useCallback((kind: DrawerKind, id: number) => {
    drawerBack.current = document.activeElement;
    setDrawer({ kind, id });
  }, []);

  // the page again from the start: on a new address, or when a page asks for it
  const rerender = useCallback(() => {
    const r = parseHash();
    setRoute(r);
    setRouteKey((k) => k + 1);
    const name = r.parts[0] || "overview";
    if (name !== "users" && name !== "people" && name !== "overview" && name !== "") {
      refreshSummary(false).catch(() => undefined);     // counts come back on the next refresh
    }
    formDirty.current = false;
    setDrawer(null);
    setMenuOpen(false);
    setUpdated(new Date());
    window.scrollTo(0, 0);
    document.title = "IO Store + Admin Access";
  }, [refreshSummary]);

  const refreshHost = useMemo<RefreshHost>(() => ({ set: (fn) => { pageRefresh.current = fn; } }), []);

  const state = useMemo<PanelState | null>(() => (me ? {
    me, demo, summary, refreshSummary, setCounts: setSummary, rerender, markNav: setNav, openDrawer, closeDrawer,
    showModal: setModal, setSelfApproval: setSelfUntil,
    updateMe: (patch) => setMe((old) => (old ? { ...old, ...patch } : old)),
  } : null), [me, demo, summary, refreshSummary, rerender, openDrawer, closeDrawer]);

  // theme switch (remembered on this computer); the page's <div class="io" id="root"> holds the panel
  useEffect(() => {
    const root = document.getElementById("root");
    if (root) root.classList.toggle("day", light);
    try { localStorage.setItem("io-theme", light ? "light" : "dark"); } catch { /* not kept */ }
  }, [light]);

  // the side panel: a click on a laptop or a person link on a list page opens it instead of leaving the list
  useEffect(() => {
    if (!me) return undefined;
    const onClick = (e: MouseEvent) => {
      if (e.defaultPrevented || e.button !== 0 || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
      const t = e.target as Element | null;
      const a = t && t.closest ? t.closest("a[href]") : null;
      const root = document.getElementById("root");
      if (!a || !root || !root.contains(a) || a.closest(".gresults") || a.closest(".side") || a.classList.contains("dopen")) return;
      const m = /^#\/(device|person)\/(\d+)$/.exec(a.getAttribute("href") || "");
      if (!m) return;
      const page = parseHash().parts[0] || "overview";
      const inDrawer = !!a.closest(".drawer");
      if (!inDrawer && ["overview", "approvals", "users", "people", "devices", "activity", "alerts"].indexOf(page) < 0) return;
      e.preventDefault();
      openDrawer(m[1] as DrawerKind, +m[2]);
    };
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") closeDrawer(); };
    document.addEventListener("click", onClick);
    document.addEventListener("keydown", onKey);
    return () => { document.removeEventListener("click", onClick); document.removeEventListener("keydown", onKey); };
  }, [me, openDrawer, closeDrawer]);

  useEffect(() => {
    document.body.classList.toggle("drawer-open", !!drawer);
  }, [drawer]);

  // rc.51: keyboard shortcuts (? shows them). Not while typing, nor with Ctrl, Alt or the Windows key.
  useEffect(() => {
    if (!me) return undefined;
    let goUntil = 0;
    const onKey = (e: KeyboardEvent) => {
      if (e.ctrlKey || e.metaKey || e.altKey || typingIn(e.target)) return;
      if (document.querySelector("dialog[open]")) return;            // a dialog has the keys
      const k = e.key;
      if (Date.now() < goUntil) {
        goUntil = 0;
        e.stopPropagation();          // the letter after G belongs to G (not to Approvals' A, N, J, K)
        const g = GO_KEYS.find((x) => x.letter === k.toLowerCase() && (!x.owner || me.role === "owner"));
        if (g) { e.preventDefault(); window.location.hash = g.href; }
        return;
      }
      if (k === "?") { e.preventDefault(); setKeysOpen(true); }
      else if (k === "/") {
        const box = document.getElementById("gsearch") as HTMLInputElement | null;
        if (box) { e.preventDefault(); box.focus(); }
      } else if (k === "g" || k === "G") { goUntil = Date.now() + 1500; }
      else if (k === "r" || k === "R") {
        const b = document.querySelector(".refreshbar button") as HTMLButtonElement | null;
        if (b && !b.disabled) { e.preventDefault(); b.click(); }
      }
    };
    document.addEventListener("keydown", onKey, true);       // first, before a page's own keys
    return () => document.removeEventListener("keydown", onKey, true);
  }, [me]);

  // after an update the server restarts with a new version: an open page reloads itself (or asks first, when
  // something typed in a form is not saved yet)
  const checkVersion = useCallback(() => api<{ version?: string }>("GET", "/api/health", undefined, true).then((r) => {
    if (!loadedVersion.current || !r.version || r.version === loadedVersion.current) return;
    if (!formDirty.current) { window.location.reload(); return; }
    setNewVersion(r.version);
  }).catch(() => undefined), []);

  // start: who is signed in, then the page, the 30-second refresh and the live updates
  useEffect(() => {
    let liveTimer: number | undefined;
    let interval: number | undefined;
    let safetyTimer: number | undefined;
    let stopped = false;
    const live = { epoch: "", since: 0, last: 0, timer: 0 as number | undefined };
    function refreshPage(): void {
      const fn = pageRefresh.current;
      if (fn) quietly(() => fn()).then(markUpdated).catch(() => undefined);    // shown on the next action
    }
    // Live: the server answers /api/admin/live as soon as anything new is in the activity log (a request, an
    // alert, a laptop change), so the page on screen updates within a second or two. At most one refresh every
    // 2 seconds; these calls do not count as activity, so the idle sign-out still works.
    function liveRefresh(): void {
      if (live.timer) return;
      live.timer = window.setTimeout(() => {
        live.timer = undefined;
        live.last = Date.now();
        if (document.hidden) return;
        refreshSummary(true).catch(() => undefined);
        refreshPage();
      }, Math.max(300, 2000 - (Date.now() - live.last)));
    }
    function liveLoop(): void {
      if (stopped) return;
      api<{ epoch?: string; version?: number; changed?: boolean }>("GET", "/api/admin/live?since=" + live.since + "&epoch=" +
        encodeURIComponent(live.epoch), undefined, true).then((r) => {
        if (live.epoch && r.epoch && r.epoch !== live.epoch) checkVersion();      // the server restarted
        if (r.changed && live.epoch) liveRefresh();
        live.epoch = r.epoch || "";
        live.since = r.version || 0;
        liveTimer = window.setTimeout(liveLoop, 100);
      }, () => { liveTimer = window.setTimeout(liveLoop, 10000); });
    }
    const onVisible = () => { if (!document.hidden) { liveRefresh(); checkVersion(); } };
    // rc.53: a new address (a link, the browser's Back) closes an open window and the shortcut list too
    const onHash = () => { setModal(null); setKeysOpen(false); rerender(); };
    api<{ version?: string }>("GET", "/api/health", undefined, true).then((r) => { loadedVersion.current = r.version || ""; })
      .catch(() => undefined);
    api<MeAnswer>("GET", "/api/auth/me").then((d) => {
      setCsrf(d.csrf);
      setDemo(!!d.demo);
      setSelfUntil(d.self_approval_until || "");
      setSafety(d.safety_todo || []);
      if (!location.hash) history.replaceState(null, "", "#/overview");
      const first = parseHash();
      setRoute(first);
      setMe(d.user);
      // rc.53: the counts in the menu and the top bar also when a page is opened straight from a link (Teams, an
      // email) or reloaded; the Overview and Users load them with their own data
      const firstName = first.parts[0] || "overview";
      if (firstName !== "users" && firstName !== "people" && firstName !== "overview") refreshSummary(true).catch(() => undefined);
      window.addEventListener("hashchange", onHash);
      // refresh what is on screen every 30 seconds; this does not count as activity,
      // so the idle sign-out still happens after 30 minutes of nobody using the page
      interval = window.setInterval(() => {
        if (document.hidden || !pageRefresh.current) {
          api("GET", "/api/auth/me?touch=0").catch(() => undefined);    // 401 sends to sign-in
          return;
        }
        refreshPage();
      }, 30000);
      safetyTimer = window.setInterval(() => {         // rc.51: the go-live safety items, every 5 minutes
        api<MeAnswer>("GET", "/api/auth/me?touch=0", undefined, true).then((m) => setSafety(m.safety_todo || []))
          .catch(() => undefined);
      }, 300000);
      liveLoop();
      document.addEventListener("visibilitychange", onVisible);
    }).catch(failed);
    return () => {
      stopped = true;
      window.clearTimeout(liveTimer);
      window.clearInterval(interval);
      window.clearInterval(safetyTimer);
      window.removeEventListener("hashchange", onHash);
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, [rerender, refreshSummary, checkVersion, markUpdated]);

  const counts = summary ? {
    waiting: summary.waiting.count || "", admin: summary.admin_now.count || "", alerts: summary.alerts.count || "",
  } : { waiting: "", admin: "", alerts: "" };

  return (
    <>
      <div className="backdrop" aria-hidden="true"><i /><i /><i /><i /><i /><i /><i /><i /></div>
      <div className="shell">
        <nav className="side" aria-label="Main">
          <div className="sidein">
            <button type="button" className="btn quiet small menubtn" aria-expanded={menuOpen ? "true" : "false"} aria-controls="nav"
              onClick={() => setMenuOpen(!menuOpen)}><Icon name={menuOpen ? "x" : "menu"} size={18} />{menuOpen ? "Close" : "Menu"}</button>
            <a className="brand" href="#/overview" title="Overview" aria-label="IO Store + Admin Access: go to the Overview">
              <img className="night-only" src="/assets/logo-white.png" alt="" />
              <img className="day-only" src="/assets/logo-navy.png" alt="" /><span>IO Store + Admin Access</span></a>
            <div className={"nav" + (menuOpen ? " open" : "")} id="nav">
              {NAV.filter((n) => !n.owner || (me && me.role === "owner")).map((n) => [
                n.group ? <div key={"g" + n.group} className="navgrp" aria-hidden="true">{n.group}</div> : null,
                <a key={n.key} className={"nv" + (nav === n.key ? " on" : "")} href={n.href} data-nav={n.key}
                  aria-current={nav === n.key ? "page" : undefined}>
                  <span className="gem"><Icon name={n.icon} /></span>
                  {n.count ? <>
                    <span style={{ flex: "1" }}>{n.label}</span>
                    <span className={"pill " + (n.count === "waiting" ? "amber" : n.count === "admin" ? "soft" : "red")}
                      id={n.count === "waiting" ? "nWaiting" : n.count === "admin" ? "nAdmin" : "nAlerts"}>{counts[n.count]}</span>
                  </> : n.label}
                </a>,
              ])}
            </div>
            <div className={"foot" + (menuOpen ? " open" : "")}>
              <div className="mode" role="group" aria-label="Theme">
                <button type="button" id="darkBtn" aria-pressed={light ? "false" : "true"} onClick={() => setLight(false)}>
                  <Icon name="moon" size={14} width={2} />Dark</button>
                <button type="button" id="lightBtn" aria-pressed={light ? "true" : "false"} onClick={() => setLight(true)}>
                  <Icon name="sun" size={14} width={2} />Light</button>
              </div>
            </div>
          </div>
        </nav>

        <main className="main" id="main">
          {newVersion ? (
            <div className="banner">{"IO Store was updated to " + newVersion + ". Save what you are typing, then reload this page to use the new version."}
              <button type="button" className="btn small" onClick={() => window.location.reload()}>Reload now</button></div>
          ) : null}
          <header className="topbar">
            <Search />
            <div className="topright">
              <div id="topRefresh">
                {me ? (
                  <div className="refreshbar">
                    <span className="live" title="New activity shows by itself within a second or two">Live</span>
                    <span className="small muted updtime">{"Updated " + hm(updated) + ":" + two(updated.getSeconds())}</span>
                    <button type="button" className={"btn quiet small" + (turning ? " turning" : "")} title="Load the newest data now"
                      disabled={turning} onClick={() => {
                        const fn = pageRefresh.current;
                        if (!fn) {
                          if (formDirty.current && !window.confirm("Reload this page? What you typed and did not save is lost.")) return;
                          rerender();
                          return;
                        }
                        setTurning(true);
                        Promise.all([refreshSummary(false), fn()]).then(markUpdated).catch(failed).then(() => setTurning(false));
                      }}><Icon name="refresh" /><span className="rlabel">Refresh</span></button>
                  </div>
                ) : null}
              </div>
              <a className="iconbtn" href="#/approvals" title="Waiting for you"><Icon name="inbox" size={18} />
                <span className="sr">Waiting for you</span><span className="pill amber" id="tWaiting">{counts.waiting}</span></a>
              <a className="iconbtn" href="#/alerts" title="Alerts"><Icon name="bell" size={18} />
                <span className="sr">Alerts</span><span className="pill red" id="tAlerts">{counts.alerts}</span></a>
              {me ? <MeMenu me={me} /> : (
                <div className="memenu"><button type="button" className="mebtn card" id="meBtn"><span className="av" id="initials">..</span>
                  <span className="mewho"><span id="meName">...</span><span id="meRole">...</span></span>
                  <Icon name="down" size={14} width={2} /></button></div>
              )}
            </div>
          </header>
          {me && me.role === "owner" ? <SafetyBanner items={safety} /> : null}
          <div className="banner" id="demoBanner" style={{ display: demo ? "" : "none" }}>
            <Icon name="info" width={2} style={{ color: "var(--warn)", flex: "none" }} />
            <span>Demo data: made-up people and laptops, only for checking the screens. Your real server is at <span className="mono">http://127.0.0.1:8600</span>.</span>
          </div>
          {selfUntil ? (
            <div className="banner" id="selfBanner" role="status">
              <span>{"Testing: IT can approve their own requests until " + when(selfUntil) +
                ". Turn it off in Settings, Admin time, before people use the IO Store."}</span>
            </div>
          ) : null}
          <div id="view" onInputCapture={(e) => {
            const t = e.target as Element | null;
            if (t && t.closest && !t.closest(".search") && t.closest(".box, .formgrid, form")) formDirty.current = true;
          }}>
            {state ? (
              <PanelContext.Provider value={state}>
                <RefreshContext.Provider value={refreshHost}>
                  <Page key={routeKey} route={route} />
                </RefreshContext.Provider>
              </PanelContext.Provider>
            ) : <div className="empty">Loading...</div>}
          </div>
        </main>
      </div>
      <Toast />
      {drawer && state ? (
        <PanelContext.Provider value={state}>
          <Drawer kind={drawer.kind} id={drawer.id} onClose={closeDrawer} />
        </PanelContext.Provider>
      ) : null}
      {modal && state ? <PanelContext.Provider value={state}>{modal}</PanelContext.Provider> : null}
      {keysOpen ? <ShortcutHelp owner={!!me && me.role === "owner"} onClose={() => setKeysOpen(false)} /> : null}
    </>
  );
}

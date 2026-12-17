// One search for people, laptops and IO Store apps (Ctrl K). It asks the same lists as the Users, Devices and IO
// Store pages; the last line searches the whole activity log.
import { useEffect, useRef, useState } from "react";
import type { ReactNode } from "react";
import { api } from "../lib/api";
import { AppIcon } from "../lib/apps";
import { Icon } from "../lib/icons";

interface Hit { href: string; lead: ReactNode; title: string; sub: string; group: string }
interface PersonHit { id: number; initials?: string; name: string; upn?: string; department?: string | null }
interface LaptopHit { id: number; kind?: string; name: string; person?: { name?: string } | null; model?: string | null; online?: boolean; offline_text?: string | null }
interface AppHit { id: number; name: string; publisher?: string | null; active?: boolean; stage?: string; icon_sha256?: string | null }

let storeCache: { apps: AppHit[]; at: number } | null = null;
function searchStore(): Promise<AppHit[]> {
  if (storeCache && Date.now() - storeCache.at < 60000) return Promise.resolve(storeCache.apps);
  return api<{ apps?: AppHit[] }>("GET", "/api/admin/store", undefined, true).then((d) => {
    storeCache = { apps: d.apps || [], at: Date.now() };
    return storeCache.apps;
  });
}

export function Search() {
  const input = useRef<HTMLInputElement>(null);
  const [hits, setHits] = useState<Hit[] | null>(null);       // null: the list is closed
  const [query, setQuery] = useState("");
  const [active, setActive] = useState(-1);
  const seq = useRef(0);
  const timer = useRef<number | undefined>(undefined);

  function closeSearch(): void { setHits(null); setActive(-1); }

  function runSearch(): void {
    const el = input.current;
    if (!el) return;
    const q = el.value.trim();
    if (q.length < 2) { closeSearch(); return; }
    const mine = ++seq.current;
    const enc = encodeURIComponent(q);
    Promise.all([
      api<{ rows?: PersonHit[] }>("GET", "/api/admin/people?q=" + enc + "&limit=5", undefined, true).then((d) => d.rows || [], () => []),
      api<{ rows?: LaptopHit[] }>("GET", "/api/admin/devices?filter=all&q=" + enc + "&limit=5", undefined, true).then((d) => d.rows || [], () => []),
      searchStore().then((list) => {
        const low = q.toLowerCase();
        return list.filter((a) => (a.name + " " + (a.publisher || "")).toLowerCase().indexOf(low) >= 0).slice(0, 5);
      }, () => []),
    ]).then(([people, laptops, apps]) => {
      if (mine !== seq.current || document.activeElement !== input.current) return;
      const out: Hit[] = [];
      people.forEach((p) => out.push({ group: "People", href: "#/person/" + p.id, lead: <span className="av2">{p.initials || "?"}</span>,
        title: p.name, sub: [p.upn, p.department].filter(Boolean).join(", ") }));
      laptops.forEach((d) => out.push({ group: "Laptops", href: (d.kind === "intune" ? "#/mdm/" : "#/device/") + d.id,
        lead: <span className="gico"><Icon name="laptop" size={16} /></span>, title: d.name,
        sub: [d.person && d.person.name, d.model, d.online ? "Online" : d.offline_text].filter(Boolean).join(", ") }));
      apps.forEach((a) => out.push({ group: "IO Store apps", href: "#/store?app=" + a.id, lead: <AppIcon a={a} size={28} />,
        title: a.name, sub: [a.publisher, a.active ? (a.stage === "testing" ? "Testing" : "In the store") : "Taken out"].filter(Boolean).join(", ") }));
      out.push({ group: "Everything else", href: "#/activity?q=" + encodeURIComponent(q) + "&period=30d",
        lead: <span className="gico"><Icon name="activity" size={16} /></span>,
        title: "Search the activity log for \u201c" + q + "\u201d", sub: "The last 30 days, every laptop" });
      setQuery(q);
      setHits(out);
      setActive(-1);
    });
  }

  function moveSearch(step: number): void {
    if (!hits || !hits.length) return;
    const next = (active + step + hits.length) % hits.length;
    setActive(next);
    const el = document.getElementById("gopt" + next);
    if (el) el.scrollIntoView({ block: "nearest" });
  }

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && (e.key === "k" || e.key === "K")) {
        e.preventDefault();
        input.current?.focus();
        input.current?.select();
      }
    };
    document.addEventListener("keydown", onKey);
    const onHash = () => closeSearch();
    window.addEventListener("hashchange", onHash);
    return () => {
      document.removeEventListener("keydown", onKey);
      window.removeEventListener("hashchange", onHash);
      window.clearTimeout(timer.current);
    };
  }, []);

  const groups: ReactNode[] = [];
  if (hits) {
    if (hits.length === 1) groups.push(<div key="none" className="gnone">{"No person, laptop or app matches \u201c" + query + "\u201d."}</div>);
    let last = "";
    hits.forEach((r, i) => {
      if (r.group !== last) { groups.push(<div key={"g" + r.group} className="ggrp" role="presentation">{r.group}</div>); last = r.group; }
      groups.push(
        <a key={"o" + i} className="gopt" id={"gopt" + i} href={r.href} role="option" aria-selected={i === active ? "true" : "false"}
          tabIndex={-1} onMouseDown={(e) => e.preventDefault()}
          onClick={() => { closeSearch(); input.current?.blur(); }}>
          {r.lead}<span className="gtext"><b>{r.title}</b><span className="small">{r.sub || ""}</span></span>
        </a>);
    });
  }
  return (
    <div className="gsearch card" id="gsearchBox">
      <Icon name="search" size={18} />
      <input ref={input} id="gsearch" type="search" placeholder="Search people, laptops and apps" autoComplete="off" spellCheck="false"
        role="combobox" aria-label="Search people, laptops and apps" aria-expanded={hits ? "true" : "false"} aria-controls="gresults"
        aria-autocomplete="list" aria-activedescendant={hits && active >= 0 ? "gopt" + active : undefined}
        onInput={() => { window.clearTimeout(timer.current); timer.current = window.setTimeout(runSearch, 220); }}
        onFocus={() => { if ((input.current?.value || "").trim().length >= 2) runSearch(); }}
        onBlur={() => { window.setTimeout(closeSearch, 150); }}
        onKeyDown={(e) => {
          if (e.key === "ArrowDown") { e.preventDefault(); moveSearch(1); }
          else if (e.key === "ArrowUp") { e.preventDefault(); moveSearch(-1); }
          else if (e.key === "Enter") {
            const r = hits ? hits[active >= 0 ? active : 0] : null;
            if (r) { e.preventDefault(); location.hash = r.href; closeSearch(); input.current?.blur(); }
          } else if (e.key === "Escape") {
            if (hits) closeSearch();
            else if (input.current) { input.current.value = ""; input.current.blur(); }
          }
        }} />
      <kbd>Ctrl K</kbd>
      <div className="gresults" id="gresults" role="listbox" aria-label="Search results" hidden={!hits}>{groups}</div>
    </div>
  );
}

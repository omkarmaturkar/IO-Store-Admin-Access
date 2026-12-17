// What every page of the panel shares: who is signed in, the menu counts, the side panel, dialogs, and the refresh
// of the page on screen (by the Refresh button, every 30 seconds, and live when something new happens).
import { createContext, useContext, useEffect, useRef } from "react";
import type { ReactNode } from "react";
import type { Me, Summary } from "./types";

export type DrawerKind = "device" | "person" | "apphistory";

export interface PanelState {
  me: Me;
  demo: boolean;
  summary: Summary | null;
  /** the menu counts and the Overview numbers */
  refreshSummary(background: boolean): Promise<Summary>;
  /** the menu counts from an answer that has them already */
  setCounts(s: Summary): void;
  /** load the page on screen again, from the start (the old page's "render") */
  rerender(): void;
  /** the menu entry that is marked */
  markNav(key: string): void;
  openDrawer(kind: DrawerKind, id: number): void;
  closeDrawer(): void;
  /** a dialog (a <dialog class="modal">) over the page; null closes it */
  showModal(node: ReactNode | null): void;
  /** testing only: IT may approve their own requests until then ("" = off) */
  setSelfApproval(until: string): void;
  /** my name, username or email changed (My account, IT accounts) */
  updateMe(patch: Partial<Me>): void;
}

export const PanelContext = createContext<PanelState | null>(null);

export function usePanel(): PanelState {
  const p = useContext(PanelContext);
  if (!p) throw new Error("usePanel outside the panel");
  return p;
}

export interface RefreshHost { set(fn: (() => Promise<unknown>) | null): void }
export const RefreshContext = createContext<RefreshHost>({ set: () => undefined });

/** The page's refresh: the newest data, quietly (not counted as activity). */
export function usePageRefresh(fn: () => Promise<unknown>): void {
  const host = useContext(RefreshContext);
  const latest = useRef(fn);
  latest.current = fn;
  useEffect(() => {
    host.set(() => latest.current());
    return () => host.set(null);
  }, [host]);
}

/** marks the page's menu entry while the page is on screen */
export function useNav(key: string): void {
  const { markNav } = usePanel();
  useEffect(() => { markNav(key); }, [key, markNav]);
}

/** a result that arrives after the page changed is dropped: the page is still mounted */
export function useAlive(): { current: boolean } {
  const alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    return () => { alive.current = false; };
  }, []);
  return alive;
}

/** the address of the page, without a new step in the browser's history (filters, search, tabs) */
export function keepAddress(path: string, params: Record<string, string | number | null | undefined | false>): void {
  const q = Object.keys(params)
    .filter((k) => params[k] !== null && params[k] !== undefined && params[k] !== "" && params[k] !== false)
    .map((k) => encodeURIComponent(k) + "=" + encodeURIComponent(String(params[k]))).join("&");
  history.replaceState(null, "", "#/" + path + (q ? "?" + q : ""));
}

// Talking to the server, and the short messages at the bottom of the screen.
import { useEffect, useState } from "react";

let csrf = "";
let quiet = 0;       // > 0 while the page refreshes itself (those calls are not activity)

export function setCsrf(token: string): void { csrf = token; }
export function csrfToken(): string { return csrf; }

/** a call to the panel's API; a 401 sends to the sign-in page */
export async function api<T>(method: string, url: string, body?: unknown, background?: boolean): Promise<T> {
  const headers: Record<string, string> = {};
  if (csrf) headers["X-CSRF-Token"] = csrf;
  if (background || quiet) headers["X-IO-Background"] = "1";
  const opts: RequestInit = { method, credentials: "same-origin", headers };
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  const r = await fetch(url, opts);
  if (r.status === 401) {
    window.location.replace("/signin");
    throw new Error("Signed out");
  }
  let data: Record<string, unknown> = {};
  try { data = await r.json() as Record<string, unknown>; } catch { data = {}; }
  if (!r.ok) throw new Error(typeof data.error === "string" && data.error ? data.error : "The server answered " + r.status);
  return data as T;
}

/** calls started inside fn are the page refreshing itself (not activity, for the idle sign-out) */
export function quietly<T>(fn: () => T): T {
  quiet++;
  try { return fn(); } finally { quiet--; }
}

// ------------------------------------------------------------------ the message at the bottom
export interface ToastState { text: string; bad: boolean; show: boolean }
let toastState: ToastState = { text: "", bad: false, show: false };
const toastListeners = new Set<(t: ToastState) => void>();
let toastTimer: number | undefined;

export function toast(text: string, bad?: boolean): void {
  toastState = { text, bad: !!bad, show: true };
  toastListeners.forEach((f) => f(toastState));
  window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => {
    toastState = { ...toastState, show: false };
    toastListeners.forEach((f) => f(toastState));
  }, bad ? 7000 : 4000);
}

// A dialog (showModal) sits in the browser's top layer, above everything else on the page: a message shown in the
// corner would be hidden under it. While a dialog is open its messages are shown inside it (Modal).
let modalCount = 0;
export function modalOpen(on: boolean): void {
  modalCount = Math.max(0, modalCount + (on ? 1 : -1));
  toastListeners.forEach((f) => f({ ...toastState }));
}
export function inModal(): boolean { return modalCount > 0; }

export function failed(err: unknown): void {
  const msg = err instanceof Error ? err.message : String(err);
  if (msg !== "Signed out") toast(msg, true);
}

export function useToast(): ToastState {
  const [t, setT] = useState(toastState);
  useEffect(() => {
    toastListeners.add(setT);
    return () => { toastListeners.delete(setT); };
  }, []);
  return t;
}

/** a button's work: disabled until the promise settles */
export async function busy<T>(setBusy: (b: boolean) => void, promise: Promise<T>): Promise<T> {
  setBusy(true);
  try { return await promise; } finally { setBusy(false); }
}

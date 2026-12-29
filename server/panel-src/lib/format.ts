// Times are stored in UTC and shown in this computer's time; numbers and words as the panel writes them.

export function toDate(utc: string | null | undefined): Date | null {
  if (!utc) return null;
  const d = new Date(utc);
  return isNaN(d.getTime()) ? null : d;
}

export function two(n: number): string { return (n < 10 ? "0" : "") + n; }
export function hm(d: Date): string { return two(d.getHours()) + ":" + two(d.getMinutes()); }
export function sameDay(a: Date, b: Date): boolean {
  return a.getFullYear() === b.getFullYear() && a.getMonth() === b.getMonth() && a.getDate() === b.getDate();
}
export const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const DAYS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

export function dateText(d: Date): string {
  const now = new Date();
  const text = d.getDate() + " " + MONTHS[d.getMonth()];
  return d.getFullYear() === now.getFullYear() ? text : text + " " + d.getFullYear();
}

/** "10:48" today, "Yesterday 16:02", "8 Dec 09:30" before that */
export function when(utc: string | null | undefined): string {
  const d = toDate(utc);
  if (!d) return utc || "";
  const now = new Date();
  if (sameDay(d, now)) return hm(d);
  const y = new Date(now.getTime() - 86400000);
  if (sameDay(d, y)) return "Yesterday " + hm(d);
  return dateText(d) + " " + hm(d);
}

export function dayLabel(d: Date): string {
  const now = new Date();
  const y = new Date(now.getTime() - 86400000);
  if (sameDay(d, now)) return "Today, " + d.getDate() + " " + MONTHS[d.getMonth()];
  if (sameDay(d, y)) return "Yesterday, " + d.getDate() + " " + MONTHS[d.getMonth()];
  return DAYS[d.getDay()] + ", " + dateText(d);
}

export function minutesAgo(utc: string | null | undefined): string {
  const d = toDate(utc);
  if (!d) return "";
  const m = Math.max(0, Math.round((Date.now() - d.getTime()) / 60000));
  if (m < 1) return "just now";
  if (m < 60) return m + " min ago";
  const hrs = Math.round(m / 60);
  if (hrs < 48) return hrs + " h ago";
  return Math.round(hrs / 24) + " days ago";
}

export function plural(n: number, one: string, many?: string): string {
  return n + " " + (n === 1 ? one : (many || one + "s"));
}

/** 15 min, 1 hour, 1 hour 30 min, 8 hours (admin time lengths) */
export function minText(m: number): string {
  if (m < 60) return m + " min";
  const hrs = Math.floor(m / 60), rest = m % 60;
  return hrs + (hrs === 1 ? " hour" : " hours") + (rest ? " " + rest + " min" : "");
}

/** an app's install date as Windows keeps it (2026-12-08 or 20261208), else when the agent first saw it */
export function installedText(r: { first_seen_utc?: string | null; install_date?: string | null }): string {
  const first = toDate(r.first_seen_utc);
  const today = new Date();
  const inst = r.install_date || "";
  if (/^\d{4}-\d{2}-\d{2}$/.test(inst)) {
    const p = inst.split("-");
    const d = new Date(+p[0], +p[1] - 1, +p[2]);
    if (sameDay(d, today)) return first && sameDay(first, today) ? "Today " + hm(first) : "Today";
    return dateText(d);
  }
  if (/^\d{8}$/.test(inst)) return dateText(new Date(+inst.slice(0, 4), +inst.slice(4, 6) - 1, +inst.slice(6, 8)));
  return first ? "Seen " + dateText(first) : "Not known";
}

export function initialsOf(name: string | null | undefined): string {
  const parts = String(name || "?").replace(/\(.*?\)/g, "").trim().split(/\s+/).filter(Boolean);
  return ((parts[0] || "?").charAt(0) + (parts.length > 1 ? parts[parts.length - 1].charAt(0) : "")).toUpperCase();
}

export function secText(s: number | null | undefined): string {
  if (s === null || s === undefined) return "";
  return s >= 60 ? Math.floor(s / 60) + " min " + (s % 60) + " s" : s + " s";
}

export function sizeText(bytes: number): string {
  if (bytes >= 1073741824) return (bytes / 1073741824).toFixed(1) + " GB";
  return bytes >= 1048576 ? (bytes / 1048576).toFixed(1) + " MB" : Math.max(1, Math.round(bytes / 1024)) + " KB";
}

export function localDay(d: Date): string { return d.getFullYear() + "-" + two(d.getMonth() + 1) + "-" + two(d.getDate()); }
export function fmtNum(n: number | null | undefined): string { return (n || 0).toLocaleString("en-IN"); }

/** the start of a local day ("2026-12-08", plus some days) as a UTC time for the server */
export function isoDay(text: string, addDays: number): string {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(text || "")) return "";
  const p = text.split("-");
  const d = new Date(+p[0], +p[1] - 1, +p[2] + (addDays || 0));
  return d.toISOString().replace(/\.\d{3}Z$/, "Z");
}

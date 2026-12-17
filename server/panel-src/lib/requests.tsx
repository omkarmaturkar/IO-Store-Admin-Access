// Requests to IT (admin time, an app, an uninstall, a suggestion), as Overview and Approvals show them.
import { AppIcon } from "./apps";
import { minText } from "./format";
import type { ReactNode } from "react";

export interface PersonRef { id?: number | null; name?: string | null; upn?: string | null; admin_time_allowed?: boolean }
export interface DeviceRef { id?: number | null; name?: string | null; online?: boolean }

export interface RequestRow {
  id: number;
  kind: "admin_time" | "app" | "uninstall" | "suggestion" | string;
  status?: string;
  status_text?: string;
  person?: PersonRef | null;
  device?: DeviceRef | null;
  created_utc: string;
  decided_utc?: string | null;
  decided_by?: string | null;
  decision_note?: string | null;
  reason?: string | null;
  minutes_asked?: number | null;
  minutes_given?: number | null;
  source?: string | null;
  ticket?: string | null;
  app_name?: string | null;
  app_icon?: string | null;
  store_app_id?: number | null;
  needs_approval?: boolean | null;
  flags_text?: string[];
  [more: string]: unknown;
}

export function PersonCell({ p, sub }: { p: PersonRef | null | undefined; sub?: string }) {
  if (!p || !p.id) return <span className="muted">Unknown person</span>;
  return <a className="who" href={"#/person/" + p.id}><span><b>{p.name || "?"}</b><span className="small">{sub || p.upn || ""}</span></span></a>;
}

export function RequestWhat({ r }: { r: RequestRow }) {
  if (r.kind === "admin_time") {
    return (
      <span><b>{minText((r.minutes_given || r.minutes_asked || 0))}</b>{" of admin time"}
        {r.source === "it" ? <span className="small" style={{ display: "block" }}>Given by IT without a request</span>
          : r.minutes_given && r.minutes_asked && r.minutes_given !== r.minutes_asked
            ? <span className="small" style={{ display: "block" }}>{"Asked for " + minText(r.minutes_asked)}</span> : null}
        {r.ticket ? <span className="small" style={{ display: "block" }}>{"Ticket " + r.ticket}</span> : null}
      </span>
    );
  }
  // an app request with the app's icon: the IO Store app's own, or the one Windows shows for it on the laptops
  const withIcon = (text: ReactNode) => (
    <span className="appcell" style={{ display: "inline-flex" }}><AppIcon a={{ name: r.app_name || "?", icon_sha256: r.app_icon }} size={28} />{text}</span>
  );
  if (r.kind === "uninstall") {
    return withIcon(<span>{"Uninstall "}<b>{r.app_name || "an app"}</b>
      <span className="small" style={{ display: "block" }}>Not from the IO Store, installed for everyone on the laptop</span></span>);
  }
  if (r.kind === "app") {
    return withIcon(<span><b>{r.app_name || "an app"}</b>
      {r.needs_approval === false ? <span className="small" style={{ display: "block" }}>No approval needed</span> : null}</span>);
  }
  return withIcon(<span>{"Suggested "}<b>{r.app_name || "?"}</b>
    <span className="small" style={{ display: "block" }}>Not in the store yet</span></span>);
}

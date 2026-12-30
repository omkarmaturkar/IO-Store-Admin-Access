// Activity-log rows, and a list of them with day headings, "Show older activity" and "Show hidden".
import { useEffect, useRef, useState } from "react";
import type { MutableRefObject, ReactNode } from "react";
import { failed, quietly, toast } from "./api";
import { dayLabel, hm, plural, toDate } from "./format";
import { Icon } from "./icons";
import type { IconName } from "./icons";
import type { EventRow, EventsAnswer } from "./types";

export function eventIcon(ev: EventRow): IconName {
  if (ev.severity === "alert") return "alert";
  const t = ev.type || "";
  if (t === "SOFTWARE_REMOVED") return "removed";
  if (t.indexOf("SOFTWARE_") === 0 || t.indexOf("STORE_") === 0) return "apps";
  if (t.indexOf("REQUEST_") === 0) return "key";
  if (t.indexOf("ADMIN_TIME_") === 0) return "clock";
  if (t.indexOf("CHANGE_") === 0) return "changes";
  if (t.indexOf("PROGRAM_") === 0) return "program";
  if (t.indexOf("LAPTOP_") === 0 || t.indexOf("HEALTH_") === 0) return "laptop";
  return "person";
}

export function eventDetail(ev: EventRow): string {
  const d = (ev.details || {}) as Record<string, unknown>;
  const parts: string[] = [];
  if (typeof d.how === "string" && d.how) parts.push(/^from /i.test(d.how) ? d.how : "From " + d.how);
  if (typeof d.also === "string" && d.also) parts.push("Also opened: " + d.also);
  if (typeof d.approved_by === "string" && d.approved_by) parts.push("Approved by " + d.approved_by);
  if (typeof d.reason === "string" && d.reason) parts.push("Reason: \u201c" + d.reason + "\u201d");
  if (typeof d.changes === "number") parts.push(plural(d.changes, "change") + " recorded");
  if (d.needed_admin === false) parts.push("No admin rights needed, so no approval");
  if (ev.category === "it" && ev.actor && ev.actor !== "system") parts.push("By " + ev.actor);
  if (ev.type === "CHANGE_TASK" && typeof d.runs === "string" && d.runs) parts.push("Runs: " + d.runs);
  if (d.self_test === true) parts.push("Expected result of a self-test: not counted as an alert and not sent to Teams");
  if (typeof d.what_to_check === "string" && d.what_to_check) parts.push(d.what_to_check);   // rc.53: IO Store not reporting
  return parts.join(". ");
}

export function isAdminTime(ev: EventRow): boolean {
  return !!(ev.details && ev.details.admin_time === true) || (ev.type || "").indexOf("ADMIN_TIME_") === 0;
}

/** withWho: also show the person and laptop (used on the Alerts page) */
export function EventLine({ ev, withWho, dataI }: { ev: EventRow; withWho?: boolean; dataI?: number }) {
  const detail = eventDetail(ev);
  const d = toDate(ev.ts_utc);
  const selfTest = !!(ev.details && ev.details.self_test === true);
  return (
    <div className={"ev" + (ev.severity === "alert" ? (selfTest ? " alert selftest" : " alert") : "") + (ev.hidden ? " hid" : "")}
      data-i={dataI}>
      <span className="tm" title={ev.ts_utc + " UTC"}>{d ? hm(d) : ""}</span>
      <Icon name={eventIcon(ev)} />
      <div className="what">
        <span>{ev.summary}</span>
        {withWho && (ev.person_name || ev.device_name) ? (
          <span className="d">
            {ev.person_id ? <a href={"#/person/" + ev.person_id}>{ev.person_name || "Open person"}</a> : (ev.person_name || "")}
            {ev.person_name && ev.device_name ? ", " : ""}{ev.device_name || ""}
          </span>
        ) : null}
        {detail ? <span className="d">{detail}</span> : null}
      </div>
      <span className="tags">
        {selfTest ? <span className="lbl test">self-test</span> : null}
        {isAdminTime(ev) ? <span className="lbl">admin time</span> : null}
        {ev.hidden ? <span className="lbl hid" title={ev.hidden}>hidden</span> : null}
      </span>
    </div>
  );
}

export interface TimelineCtl { reload(): Promise<void>; update(): Promise<void> }

type LoadEvents = (before: number | null, withHidden: boolean) => Promise<EventsAnswer | EventRow[]>;

const PAGE = 50;

/** A list of events with day headings, a "Show older" button, and a "Show hidden" button for Windows' own
 *  changes (kept in the log, left out by default). load(before, withHidden) answers the API's
 *  { events: [...newest first], hidden_count: n } (hidden_count on the first page only). */
export function Timeline({ load, withWho, emptyText, ctl, autoload }: {
  load: LoadEvents; withWho?: boolean; emptyText?: string | (() => string);
  ctl?: MutableRefObject<TimelineCtl | null>; autoload?: boolean;
}) {
  const [rows, setRows] = useState<EventRow[] | null>(null);
  const [more, setMore] = useState(false);
  const [moreBusy, setMoreBusy] = useState(false);
  const [showHidden, setShowHidden] = useState(false);
  const [hiddenCount, setHiddenCount] = useState(0);
  const [hideBusy, setHideBusy] = useState(false);
  const st = useRef({ expanded: false, showHidden: false, rows: [] as EventRow[] });
  const loader = useRef(load);
  loader.current = load;

  async function fetchPage(before: number | null): Promise<EventRow[]> {
    const r = await loader.current(before, st.current.showHidden);
    if (Array.isArray(r)) return r;
    if (!before && typeof r.hidden_count === "number") setHiddenCount(r.hidden_count);
    return r.events || [];
  }
  function fill(events: EventRow[]): void {
    st.current.expanded = false;
    st.current.rows = events;
    setRows(events);
    setMore(events.length >= PAGE);
  }
  const api: TimelineCtl = {
    reload: async () => { fill(await fetchPage(null)); },
    // new events at the top; when older pages are open they stay
    update: async () => {
      const events = await quietly(() => fetchPage(null));
      const cur = st.current.rows;
      const topSeq = cur.length ? cur[0].seq : null;
      const fresh = events.filter((ev) => topSeq === null || ev.seq > topSeq);
      if (!fresh.length) return;
      if (!st.current.expanded || topSeq === null) { fill(events); return; }
      st.current.rows = fresh.concat(cur);
      setRows(st.current.rows);
    },
  };
  if (ctl) ctl.current = api;

  useEffect(() => {
    if (autoload !== false) api.reload().catch(failed);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const lines: ReactNode[] = [];
  if (rows && rows.length) {
    let lastDay = "";
    rows.forEach((ev) => {
      const d = toDate(ev.ts_utc);
      const label = d ? dayLabel(d) : "";
      if (label !== lastDay) { lines.push(<div key={"d" + ev.seq} className="dayl">{label}</div>); lastDay = label; }
      lines.push(<EventLine key={ev.seq} ev={ev} withWho={withWho} />);
    });
  }
  const none = typeof emptyText === "function" ? emptyText() : emptyText;
  return (
    <div>
      <div className="tlbar">
        {showHidden || hiddenCount ? (
          <>
            <span>{showHidden
              ? "Showing hidden entries too (" + hiddenCount + "): changes Windows makes by itself, marked \u201chidden\u201d."
              : hiddenCount + (hiddenCount === 1 ? " entry is" : " entries are") +
                " hidden: changes Windows makes by itself, such as its tips and suggestions."}</span>
            <button type="button" className="btn quiet small" disabled={hideBusy} onClick={() => {
              st.current.showHidden = !st.current.showHidden;
              setShowHidden(st.current.showHidden);
              setHideBusy(true);
              api.reload().catch(failed).then(() => setHideBusy(false));
            }}>{showHidden ? "Hide them" : "Show hidden"}</button>
          </>
        ) : null}
      </div>
      <div className="timeline">
        {rows && !rows.length ? <div className="empty">{none || "Nothing recorded yet"}</div> : lines}
        {rows && rows.length && more ? (
          <button type="button" className="btn quiet" style={{ alignSelf: "flex-start", marginTop: "8px" }} disabled={moreBusy}
            onClick={() => {
              const cur = st.current.rows;
              setMoreBusy(true);
              fetchPage(cur.length ? cur[cur.length - 1].seq : null).then((events) => {
                setMoreBusy(false);
                st.current.expanded = true;
                st.current.rows = cur.concat(events);
                setRows(st.current.rows);
                setMore(events.length >= PAGE);
                if (!events.length) toast("There is no older activity");
              }).catch((e) => { setMoreBusy(false); failed(e); });
            }}>Show older activity</button>
        ) : null}
      </div>
    </div>
  );
}

// What the panel's API answers (the fields the pages use).

export interface Me {
  id: number;
  username: string;
  display_name: string;
  role: "owner" | "approver" | "viewer";
  role_text: string;
  email?: string | null;
  microsoft_linked?: boolean;
  password_login?: boolean;
}

export interface SafetyItem { key: string; title: string; text: string }
export interface MeAnswer {
  user: Me; csrf: string; demo?: boolean; self_approval_until?: string | null;
  safety_todo?: SafetyItem[];       // rc.51: what still leaves the panel or the data unsafe (IT owners)
}

export interface Summary {
  waiting: { count: number; oldest_utc?: string | null };
  admin_now: { count: number; ends_utc?: string[] };
  installed: { today: number; yesterday: number };
  alerts: {
    count: number;
    acknowledged?: number;
    last?: {
      id: number; ts_utc: string; summary: string; device_name?: string | null; person_name?: string | null;
      person_id?: number | null; count: number;
    } | null;
  };
  people?: number;
  laptops?: number;
}

export interface EventRow {
  seq: number;
  ts_utc: string;
  type?: string;
  severity?: string;
  category?: string;
  summary: string;
  actor?: string | null;
  person_id?: number | null;
  person_name?: string | null;
  device_id?: number | null;
  device_name?: string | null;
  hidden?: string | null;
  details?: Record<string, unknown> | null;
}

export interface EventsAnswer { events?: EventRow[]; hidden_count?: number }

export interface AdminState {
  state: "active" | "waiting" | "ended" | string;
  text?: string;
  session_id?: number | null;       // rc.52: End now and Change time where admin time is shown
  device_name?: string | null;
  ends_utc?: string | null;
  request_id?: number | null;       // rc.52: Decide, one click to the request
  fraction_left?: number;
  count?: number;
  ended_utc?: string | null;
}

export interface OnOffValue { on?: boolean | null; status?: string; updated?: string }

export interface Health {
  windows?: string;
  disk_free_gb?: number;
  disk_total_gb?: number;
  last_boot_utc?: string | null;
  extra_admins?: string[];
  bitlocker?: OnOffValue | null;
  defender?: OnOffValue | null;
  firewall?: OnOffValue | null;
  model?: string;
  local_accounts_new?: string[];
  signed_in?: { display_name?: string; account?: string; upn?: string } | null;
  problems?: string[];
}

export interface IntuneInfo {
  compliance?: string;
  compliance_text?: string;
  last_sync_utc?: string | null;
  enrolled_utc?: string | null;
  user_name?: string | null;
  upn?: string | null;
  windows?: string | null;
  encrypted?: boolean | null;
  storage_total_gb?: number | null;
  storage_free_gb?: number | null;
  ownership?: string | null;
  serial?: string | null;
  entra_device_id?: string | null;
}

export interface Paged<T> { rows: T[]; total: number; offset: number; limit: number }

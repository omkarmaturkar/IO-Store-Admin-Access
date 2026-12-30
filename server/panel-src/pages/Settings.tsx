// Settings: one section at a time (#/settings/<section>), chosen from the menu on the left.
import { useEffect, useState } from "react";
import type { ReactNode } from "react";
import { api, failed, toast } from "../lib/api";
import { plural, toDate, when } from "../lib/format";
import { useAlive, useNav, usePanel } from "../lib/panel";
import { ActButton, Area, Buttons, CopyButton, Field, PageHead, Pwd, Select, Tick, Txt } from "../lib/ui";
import { Accounts, AdminTime, AppUpdates, MyAccount, OtherApps, RequestRules } from "./SettingsMore";
import { Card, SaveForm, useFields } from "./settingsKit";
import { SelfUpdateSection } from "./SelfUpdate";
import type { PanelNetworks, Settings } from "./SettingsMore";

const SETTINGS_SECTIONS: { key: string; label: string; owner?: boolean; approver?: boolean }[] = [
  { key: "organization", label: "Organization", owner: true },
  { key: "microsoft", label: "Microsoft 365", owner: true },
  { key: "teams", label: "Teams and email alerts", owner: true },
  { key: "admintime", label: "Admin time", owner: true },
  { key: "requests", label: "Requests", owner: true },
  { key: "otherapps", label: "Installed apps", owner: true },
  { key: "updates", label: "App updates", owner: true },
  { key: "selfupdate", label: "IO Store updates", owner: true },
  { key: "accounts", label: "IT accounts", owner: true },
  { key: "backups", label: "Backups", owner: true },
  { key: "security", label: "Security", approver: true },
  { key: "account", label: "My account" },
  { key: "about", label: "About", owner: true },
];

// ---------------- Organization
function Organization({ s, reload }: { s: Settings; reload(): void }) {
  const o = s.org;
  const [v, set] = useFields({ name: o.org_name || "", email: o.support_email || "", phone: o.support_phone || "",
    url: o.support_url || "", offline: o.offline_message || "" });
  return <>
    <Card title="Organization" intro="Details of the organization that uses this panel.">
      <SaveForm run={() => api("POST", "/api/admin/settings/org", { org_name: v.name.trim(), support_email: v.email.trim(),
        support_phone: v.phone.trim(), support_url: v.url.trim(), offline_message: v.offline.trim() }).then(() => {
        toast("Organization details saved"); reload();
      })}>{(saving) => <>
        <div className="formgrid two">
          <Field label="Organization name" hint="Shown in the panel and on Teams alerts"><Txt value={v.name} onChange={(x) => set({ name: x })} maxLength={80} /></Field>
          <Field label="IT support email" hint="Employees see this in the IO Store app">
            <Txt type="email" value={v.email} onChange={(x) => set({ email: x })} maxLength={200} placeholder="it.support@infoorigin.com" /></Field>
          <Field label="IT support phone" hint="Optional"><Txt value={v.phone} onChange={(x) => set({ phone: x })} maxLength={40} placeholder="+91 20 1234 5678" /></Field>
          <Field label="IT help link" hint="Optional: a Teams channel or help page (https://)">
            <Txt type="url" value={v.url} onChange={(x) => set({ url: x })} maxLength={300} placeholder="https://teams.microsoft.com/l/channel/..." /></Field>
        </div>
        {/* shown in the IO Store app when a laptop can't reach this server (it is on the office network only) */}
        <Field label="Message outside the office network" hint={"Shown in the IO Store app when a laptop can't reach this server, for example at home without the VPN. " +
          "Leave it empty to use the standard message shown in grey. Laptops get a change with their next report."}>
          <Area rows={3} maxLength={o.offline_message_max || 300} placeholder={o.offline_message_default || ""}
            style={{ height: "auto", minHeight: "84px", resize: "vertical" }} value={v.offline} onChange={(x) => set({ offline: x })} /></Field>
        <Buttons><button type="submit" className="btn primary" disabled={saving}>Save</button></Buttons>
      </>}</SaveForm>
    </Card>
    <Card title="Panel address" intro={"The address IT uses to open this panel. Links in Teams alerts point here. " +
      "It is set on the server when the panel is installed."}>
      <dl className="kv"><dt>Address</dt><dd className="mono">{s.server.base_url}</dd></dl>
    </Card>
  </>;
}

// ---------------- Microsoft 365
function Microsoft({ s, reload }: { s: Settings; reload(): void }) {
  const g = s.graph;
  const lr = g.last_result;
  const ms = s.microsoft_signin;
  const [v, set] = useFields({ tenant: g.tenant_id || "", client: g.client_id || "", secret: "" });
  const [swBusy, setSwBusy] = useState(false);
  const next = toDate(g.next_try_utc);
  return <>
    <Card title="Microsoft Graph connection" intro={"One app registration in Entra ID is used for three things: " +
      "reading the company's laptops from Intune, reading each person's department and job title from Entra ID, " +
      "and Microsoft sign-in for IT accounts. Everything is read only."}>
      <dl className="kv">
        <dt>Connection</dt><dd>{g.configured ? <span className="dot">Set</span> : <span className="dot off">Not set</span>}</dd>
        <dt>Last read</dt><dd>{!g.last_sync_utc ? "Not yet" : when(g.last_sync_utc) +
          (g.configured ? " (every " + g.sync_minutes + " minutes)" : " (not read again until the connection is set)")}</dd>
        {lr ? <><dt>Found</dt><dd>{plural(lr.laptops, "Windows laptop") + ": " + lr.with_agent + " with the agent, " + lr.without_agent + " without"}</dd></> : null}
        {g.last_error ? <><dt>Last problem</dt><dd><span className="dot warn">{(g.last_error_utc ? when(g.last_error_utc) + ": " : "") + g.last_error}</span>
          {g.error_since_utc && g.error_since_utc !== g.last_error_utc ? <span className="small" style={{ display: "block", marginTop: "4px" }}>
            {"Failing since " + when(g.error_since_utc) + "."}</span> : null}</dd></> : null}
        {g.configured && g.next_try_utc ? <><dt>Next read</dt><dd>{next && next.getTime() > Date.now()
          ? when(g.next_try_utc) + (g.error_network ? " (after a network problem the next try comes after 5 minutes)" : "") : "Within a minute"}</dd></> : null}
      </dl>
      <SaveForm run={() => api("POST", "/api/admin/settings/graph", { tenant_id: v.tenant.trim(), client_id: v.client.trim(),
        client_secret: v.secret.trim() }).then(() => { toast("Saved. Click Test connection."); reload(); })}>{(saving) => <>
        <div className="formgrid three">
          <Field label="Directory (tenant) ID"><Txt value={v.tenant} onChange={(x) => set({ tenant: x })} placeholder="12345678-abcd-..." /></Field>
          <Field label="Application (client) ID"><Txt value={v.client} onChange={(x) => set({ client: x })} placeholder="12345678-abcd-..." /></Field>
          <Field label="Client secret" hint="Never shown again after saving">
            <Pwd value={v.secret} onChange={(x) => set({ secret: x })} placeholder={g.secret_set ? "Saved. Paste a new one only to change it" : "The secret Value"} /></Field>
        </div>
        <Buttons>
          <button type="submit" className="btn primary" disabled={saving}>Save</button>
          <ActButton className="btn" label="Test connection" disabled={!g.configured}
            run={() => api<{ ok: boolean; message: string }>("POST", "/api/admin/settings/graph/test").then((r) => toast(r.message, !r.ok))} />
          <ActButton className="btn" label="Read Intune now" disabled={!g.configured}
            run={() => api<{ ok: boolean; message: string; result: { laptops: number; without_agent: number } }>("POST", "/api/admin/settings/graph/sync").then((r) => {
              if (!r.ok) { toast(r.message, true); reload(); return; }
              toast("Intune read: " + plural(r.result.laptops, "Windows laptop") + " (" + r.result.without_agent + " without the agent)");
              reload();
            })} />
          <ActButton className="btn danger" label="Remove" disabled={!(g.tenant_id || g.secret_set)}
            confirm="Remove the Microsoft Graph connection? Intune is no longer read and Microsoft sign-in stops. Laptops already read stay in the list."
            run={() => api("POST", "/api/admin/settings/graph/remove").then(() => { toast("Connection removed"); reload(); })} />
        </Buttons>
      </>}</SaveForm>
      <details className="how"><summary>How to make the app registration</summary>
        <ol>
          <li>{"entra.microsoft.com \u2192 App registrations \u2192 New registration. Name: IO Store Admin Access. " +
            "Accounts in this organizational directory only. Redirect URI: Web, " + ms.redirect_uri + ". Register."}</li>
          <li>{"API permissions \u2192 Add a permission \u2192 Microsoft Graph \u2192 Application permissions: " +
            "DeviceManagementManagedDevices.Read.All, User.Read.All and Device.Read.All (with it, new laptops join " +
            "by themselves: the IO Store checks each laptop's Windows device certificate with Microsoft). Then " +
            "Grant admin consent."}</li>
          <li>{"App roles \u2192 Create app role. Display name: IO Admin panel access. Allowed member types: " +
            "Users/Groups. Value: " + ms.access_role + ". Apply."}</li>
          <li>{"Certificates & secrets \u2192 New client secret (24 months). Copy the Value at once."}</li>
          <li>{"Enterprise applications \u2192 IO Store Admin Access \u2192 Properties: Assignment required = Yes. " +
            "Then Users and groups \u2192 Add user/group: your security group, role IO Admin panel access."}</li>
          <li>Copy the Directory (tenant) ID and Application (client) ID from Overview, and paste all three here.</li>
        </ol>
      </details>
    </Card>
    <Card title="Microsoft sign-in for IT accounts" intro={"IT staff sign in with their Microsoft work account, with the " +
      "multi-factor authentication and Conditional Access of Entra ID. Who may sign in is decided by one security group " +
      "in Entra ID: the group has the " + ms.access_role + " role on the app."}>
      <ul className="plain">
        <li>Someone in the group gets an IT account at their first sign-in, as IT viewer. An IT owner can give a higher role in IT accounts.</li>
        <li>{"Someone not in the group cannot sign in, even with a work account of " + (s.org.org_name || "your organization") + "."}</li>
        <li>Removed from the group: they cannot sign in again. Microsoft account turned off or deleted: their open sign-ins end within 30 minutes.</li>
        <li>Full name and work email of these accounts come from Entra ID and are updated at each sign-in.</li>
      </ul>
      <div className="setrow" style={{ padding: "0" }}>
        <span style={{ flex: "1" }}><b style={{ fontWeight: 500 }}>Allow Microsoft sign-in</b>
          <span className="small" style={{ display: "block" }}>{g.configured ? "The sign-in page shows a Sign in with Microsoft button." : "Set the Microsoft Graph connection first."}</span></span>
        <button type="button" className="switch" role="switch" aria-checked={ms.on ? "true" : "false"} aria-label="Microsoft sign-in for IT accounts"
          disabled={!g.configured || swBusy} onClick={() => {
            const want = !ms.on;
            setSwBusy(true);
            api("POST", "/api/admin/settings/microsoft-signin", { on: want }).then(() => {
              toast(want ? "Microsoft sign-in turned on" : "Microsoft sign-in turned off"); reload();
            }).catch(failed).then(() => setSwBusy(false));
          }} />
        <span>{ms.on ? "On" : "Off"}</span>
      </div>
      <div className="field"><span className="k small">{"Add this redirect URI to the app registration " +
        "(Authentication \u2192 Add a platform \u2192 Web):"}</span>
        <div className="btnrow"><code className="code" style={{ userSelect: "all", fontSize: "14px" }}>{ms.redirect_uri}</code><CopyButton value={ms.redirect_uri} /></div></div>
      <p className="small">{"At least one IT owner keeps password sign-in, so the panel can still be " +
        "reached if Microsoft sign-in is not working."}</p>
    </Card>
  </>;
}

// ---------------- Teams alerts
function Teams({ s, reload }: { s: Settings; reload(): void }) {
  const t = s.teams;
  const o = t.outbox;
  const [url, setUrl] = useState("");
  return <>
    <Card title="Teams alerts" intro={"Red alerts are posted to a Teams channel through a Workflows link. Alerts made while " +
      "Teams cannot be reached are kept and sent later."}>
      <dl className="kv">
        <dt>Link</dt><dd>{t.set ? <span className="dot">{"Set (" + t.host + ")"}</span> : <span className="dot off">Not set</span>}</dd>
        <dt>Messages</dt><dd>{o.sent + " sent, " + o.waiting + " waiting, " + o.failed + " gave up"}</dd>
        {o.last_error ? <><dt>Last problem</dt><dd>{o.last_error}</dd></> : null}
      </dl>
      <SaveForm run={() => {
        if (!url.trim()) { toast("Paste the Workflows link first", true); return undefined; }
        return api("POST", "/api/admin/settings/teams", { url: url.trim() }).then(() => {
          toast("Teams link saved. Send a test message to check it."); reload();
        });
      }}>{(saving) => <>
        <Field label="Workflows link" hint={"In Teams: channel \u2192 Workflows \u2192 \u201cPost to a channel when a webhook request is received\u201d \u2192 copy the link"}>
          <Txt type="url" value={url} onChange={setUrl} placeholder="https://....logic.azure.com/... or ...powerplatform.com/..." /></Field>
        <Buttons>
          <button type="submit" className="btn primary" disabled={saving}>{t.set ? "Change link" : "Save link"}</button>
          <ActButton className="btn" label="Send a test message" disabled={!t.set}
            run={() => api<{ message: string }>("POST", "/api/admin/settings/teams/test").then((d) => toast(d.message))} />
          <ActButton className="btn danger" label="Remove link" disabled={!t.set}
            confirm="Remove the Teams link? Red alerts will then only be shown in the panel."
            run={() => api("POST", "/api/admin/settings/teams", { url: "" }).then(() => { toast("Teams link removed"); reload(); })} />
        </Buttons>
      </>}</SaveForm>
    </Card>
    <MailAlerts s={s} reload={reload} />
    <Card title="What is sent to Teams and by email" intro="Only red alerts, so the channel stays readable. Everything else is in Activity.">
      <ul className="plain">
        <li>A new local account on a laptop, or a local account turned on</li>
        <li>Someone added to the Administrators group outside admin time</li>
        <li>Defender, BitLocker or the firewall turned off; a new Defender exclusion</li>
        <li>The activity log damaged; a nightly backup or the Intune read failing (once a day)</li>
      </ul>
    </Card>
  </>;
}

// ---------------- Email alerts: the same alerts by email, through an SMTP server or Microsoft 365 (Microsoft Graph)
const SECURITY_OPTIONS = [
  { value: "starttls", label: "STARTTLS (port 587)" },
  { value: "ssl", label: "SSL/TLS (port 465)" },
  { value: "none", label: "None (only a mail relay inside your network)" },
];
const SECURITY_PORT: Record<string, string> = { starttls: "587", ssl: "465", none: "25" };

function sentWith(m: Settings["mail"]): string {
  if (m.method === "graph") return "Microsoft 365 (Microsoft Graph), from " + m.sender;
  const enc = m.smtp_security === "ssl" ? "SSL/TLS" : m.smtp_security === "none" ? "no encryption" : "STARTTLS";
  return "SMTP server " + m.smtp_host + ":" + m.smtp_port + " (" + enc + (m.smtp_username ? ", signed in as " + m.smtp_username : "") +
    "), from " + (m.from_name ? m.from_name + " <" + m.sender + ">" : m.sender);
}

function MailAlerts({ s, reload }: { s: Settings; reload(): void }) {
  const m = s.mail;
  const o = m.outbox;
  const [v, set] = useFields({
    method: (m.method || "smtp") as string, sender: m.sender, fromName: m.from_name, to: m.to.join("\n"), alerts: m.alerts, requests: m.requests,
    summary: !!m.summary,
    host: m.smtp_host, port: String(m.smtp_port || 587), security: (m.smtp_security || "starttls") as string, username: m.smtp_username, password: "",
  });
  const smtp = v.method === "smtp";
  const body = (on: boolean) => ({
    on, method: v.method, sender: v.sender.trim(), from_name: v.fromName.trim(), to: v.to, alerts: v.alerts, requests: v.requests,
    summary: v.summary,
    smtp_host: v.host.trim(), smtp_port: v.port.trim(), smtp_security: v.security, smtp_username: v.username.trim(), smtp_password: v.password,
  });
  const box = v.sender.trim() || "it-alerts@infoorigin.com";
  return (
    <Card title="Email alerts" intro={"The same alerts by email, through your mail server (SMTP) or Microsoft 365. Emails made while the " +
      "mail server cannot be reached are kept and sent later."}>
      <dl className="kv">
        <dt>Email</dt><dd>{m.on ? <span className="dot">On</span> : <span className="dot off">Off</span>}</dd>
        {m.on ? <><dt>Sent with</dt><dd>{sentWith(m)}</dd><dt>Sent to</dt><dd>{m.to.join(", ")}</dd></> : null}
        <dt>Messages</dt><dd>{o.sent + " sent, " + o.waiting + " waiting, " + o.failed + " gave up"}</dd>
        {o.last_error ? <><dt>Last problem</dt><dd>{o.last_error}</dd></> : null}
        {!smtp && !s.graph.configured ? <><dt>Microsoft Graph</dt><dd><span className="dot warn">Not set yet: set the connection in{" "}
          <a href="#/settings/microsoft">Settings, Microsoft 365</a> first</span></dd></> : null}
      </dl>
      {m.on && m.method === "smtp" && /office365\.com$/i.test(m.smtp_host || "") && m.smtp_username ? (
        <div className="note warn">{"These emails use smtp.office365.com with a password. Microsoft turns that sign-in off by default " +
          "at the end of December 2026 (an admin can still turn it back on for a while). To keep email alerts working, choose " +
          "Microsoft 365 (Microsoft Graph) below and follow its steps."}</div>) : null}
      <SaveForm run={() => api("POST", "/api/admin/settings/mail", body(true)).then(() => {
        toast(m.on ? "Email alerts saved" : "Email alerts are on. Send a test email to check them."); reload();
      })}>{(saving) => <>
        <div className="field" role="radiogroup" aria-label="How the emails are sent">
          <span className="lbl">Send with</span>
          <div className="btnrow">
            <label className="check"><input type="radio" name="mailmethod" value="smtp" checked={smtp} onChange={() => set({ method: "smtp" })} />
              {" An SMTP server (your mail server or relay)"}</label>
            <label className="check"><input type="radio" name="mailmethod" value="graph" checked={!smtp} onChange={() => set({ method: "graph" })} />
              {" Microsoft 365 (Microsoft Graph)"}</label>
          </div>
        </div>
        {smtp ? <>
          <div className="formgrid three">
            <Field label="SMTP server" hint="For example smtp.office365.com, or the name of your mail relay">
              <Txt value={v.host} onChange={(x) => set({ host: x })} maxLength={253} placeholder="smtp.office365.com" /></Field>
            <Field label="Port" hint="587 for STARTTLS, 465 for SSL/TLS, 25 for a relay">
              <input className="in" type="number" min="1" max="65535" value={v.port} onChange={(e) => set({ port: (e.currentTarget as HTMLInputElement).value })} /></Field>
            <Field label="Encryption"><Select options={SECURITY_OPTIONS} value={v.security} onChange={(x) => {
              const usual = Object.values(SECURITY_PORT).indexOf(v.port.trim()) >= 0 || !v.port.trim();
              set(usual ? { security: x, port: SECURITY_PORT[x] } : { security: x });
            }} /></Field>
          </div>
          <div className="formgrid two">
            <Field label="Username (optional)" hint="Usually the full email address of the account that sends. Leave it empty for a relay that takes email without signing in.">
              <Txt value={v.username} onChange={(x) => set({ username: x })} maxLength={254} placeholder="it-alerts@infoorigin.com" /></Field>
            <Field label="Password" hint={m.password_set && m.smtp_username ? "Saved, and never shown again. Type a new one only to change it."
              : "Kept with the server's other secrets, never shown again."}>
              <Pwd value={v.password} onChange={(x) => set({ password: x })} disabled={!v.username.trim()}
                placeholder={m.password_set && m.smtp_username ? "Saved" : ""} /></Field>
          </div>
          <div className="formgrid two">
            <Field label="From address" hint="The address the emails come from; usually the username's own address.">
              <Txt type="email" value={v.sender} onChange={(x) => set({ sender: x })} maxLength={254} placeholder="it-alerts@infoorigin.com" /></Field>
            <Field label="From name (optional)" hint="Shown as the sender. Standard: IO Store">
              <Txt value={v.fromName} onChange={(x) => set({ fromName: x })} maxLength={80} placeholder="IO Store" /></Field>
          </div>
        </> : (
          <div className="formgrid two">
            <Field label="Send from (a mailbox of your organization)" hint="A shared mailbox is best, for example it-alerts@infoorigin.com. It needs no licence.">
              <Txt type="email" value={v.sender} onChange={(x) => set({ sender: x })} maxLength={254} placeholder="it-alerts@infoorigin.com" /></Field>
          </div>
        )}
        <Field label="Send to (one address per line)" hint={"Up to " + m.max_to + " addresses. The address of a group reaches everyone in it."}>
          <Area rows={3} maxLength={6000} spellCheck="false" value={v.to} onChange={(x) => set({ to: x })}
            placeholder={"it.team@infoorigin.com\nomkar@infoorigin.com"} style={{ height: "auto", minHeight: "84px", resize: "vertical" }} /></Field>
        <div className="field" role="group" aria-label="What is sent by email"><span className="lbl">What is sent by email</span>
          <label className="check"><Tick on={v.alerts} onChange={(x) => set({ alerts: x })} />{" Red alerts (the same ones Teams gets)"}</label>
          <label className="check"><Tick on={v.requests} onChange={(x) => set({ requests: x })} />
            {" When someone asks IT (admin time, apps that need approval, uninstalls)"}</label>
          <label className="check"><Tick on={v.summary} onChange={(x) => set({ summary: x })} />
            {" A weekly summary (every Monday from 09:00 India time)"}</label>
        </div>
        <Buttons>
          <button type="submit" className="btn primary" disabled={saving}>{m.on ? "Save changes" : "Turn on email alerts"}</button>
          <ActButton className="btn" label="Send a test email" disabled={!m.on} title={m.on ? "Sends one email now, with the saved settings" : "Turn on email alerts first"}
            run={() => api<{ message: string }>("POST", "/api/admin/settings/mail/test").then((d) => toast(d.message))} />
          <ActButton className="btn" label="Send the summary now" disabled={!m.on}
            title={m.on ? "Sends the weekly summary now, to the addresses above" : "Turn on email alerts first"}
            run={() => api<{ message: string }>("POST", "/api/admin/settings/summary/send").then((d) => toast(d.message))} />
          <ActButton className="btn danger" label="Turn off" disabled={!m.on}
            confirm="Turn off email alerts? Red alerts are then only in Teams (when its link is set) and in the panel."
            run={() => api("POST", "/api/admin/settings/mail", body(false)).then(() => { toast("Email alerts turned off"); reload(); })} />
        </Buttons>
      </>}</SaveForm>
      {smtp ? (
        <details className="how"><summary>Settings for common mail servers</summary>
          <ul className="plain">
            <li>{"Microsoft 365 with one mailbox and its password: server smtp.office365.com, port 587, STARTTLS, the mailbox's " +
              "address as username and From address. Authenticated SMTP must be on for that mailbox (Microsoft 365 admin center, " +
              "Users, Active users, the mailbox, Mail, Manage email apps). Microsoft is ending this password sign-in (off by default " +
              "for existing organizations from the end of December 2026; an admin can still turn it on for now), so for the long " +
              "term choose Microsoft 365 (Microsoft Graph) above, or a mail relay."}</li>
            <li>{"A mail relay in your network (your own mail server, or a relay that sends on to Microsoft 365): its name, port 25 " +
              "(or 587 with STARTTLS), no username. It must accept email from this server's address."}</li>
            <li>Another mail provider: the SMTP settings it gives (server, port, encryption, username and password).</li>
            <li>After saving, Send a test email: if it does not arrive, the reason is shown here and in the Last problem line.</li>
          </ul>
        </details>
      ) : (
        <details className="how"><summary>How to set up Microsoft 365 (once, with Microsoft&apos;s free tools)</summary>
          <ol>
            <li>{"Exchange admin center (admin.exchange.microsoft.com) \u2192 Recipients \u2192 Mailboxes \u2192 Add a shared mailbox, " +
              "for example IT alerts, " + box + ". A shared mailbox needs no licence."}</li>
            <li>{"Do not add Mail.Send to the app registration's API permissions in Entra ID: there it would let the app send as " +
              "anyone. If it is there, remove it and its admin consent. The steps below allow this one mailbox only."}</li>
            <li>{"entra.microsoft.com \u2192 Enterprise applications \u2192 IO Store Admin Access: copy its Application ID and Object ID " +
              "(not the ones on the App registrations page)."}</li>
            <li>{"On an IT PC, in PowerShell: Install-Module ExchangeOnlineManagement (once), then Connect-ExchangeOnline with an " +
              "Exchange administrator account. Then run these four lines, with your IDs:"}
              <span className="mono small" style={{ display: "block", marginTop: "6px", userSelect: "all", whiteSpace: "pre-wrap" }}>
                {"New-ServicePrincipal -AppId <Application ID> -ObjectId <Object ID> -DisplayName \"IO Store Admin Access\"\n" +
                  "New-ManagementScope -Name \"IO Store alerts mailbox\" -RecipientRestrictionFilter \"PrimarySmtpAddress -eq '" + box + "'\"\n" +
                  "New-ManagementRoleAssignment -App <Application ID> -Role \"Application Mail.Send\" -CustomResourceScope \"IO Store alerts mailbox\"\n" +
                  "Test-ServicePrincipalAuthorization -Identity <Application ID> -Resource " + box}</span></li>
            <li>The last line must show InScope True. Exchange can take up to 2 hours to use a new permission.</li>
            <li>Type the mailbox and the addresses above, click Turn on email alerts, then Send a test email.</li>
          </ol>
        </details>
      )}
    </Card>
  );
}

// ---------------- Backups
function Backups({ s, reload }: { s: Settings; reload(): void }) {
  const bk = s.backup;
  const [v, set] = useFields({ time: bk.time, keep: String(bk.keep) });
  const sep = s.server.data_dir.indexOf("\\") >= 0 ? "\\" : "/";
  return <>
    <Card title="Backups" intro="A checked copy of the database is made every night on this server. The encrypted copy below takes it off the VM.">
      <dl className="kv"><dt>Last backup</dt><dd>{bk.last_date || "Not yet"}</dd><dt>Folder</dt><dd className="mono">{s.server.data_dir + sep + "backups"}</dd></dl>
      <SaveForm run={() => api("POST", "/api/admin/settings/backup", { time: v.time, keep: +v.keep }).then(() => {
        toast("Backup schedule saved"); reload();
      })}>{(saving) => <>
        <div className="formgrid three">
          <Field label="Every day at (server time)"><input className="in" type="time" required value={v.time}
            onChange={(e) => set({ time: (e.currentTarget as HTMLInputElement).value })} /></Field>
          <Field label="Keep the last" hint="Older backups are deleted"><input className="in" type="number" min="3" max="365" required value={v.keep}
            onChange={(e) => set({ keep: (e.currentTarget as HTMLInputElement).value })} /></Field>
        </div>
        <Buttons>
          <button type="submit" className="btn primary" disabled={saving}>Save</button>
          <ActButton className="btn" label="Back up now" run={() => api<{ message: string; file: string }>("POST", "/api/admin/backup").then((d) => {
            toast(d.message + " " + d.file); reload();
          })} />
        </Buttons>
      </>}</SaveForm>
    </Card>
    <OffsiteCopy s={s} reload={reload} />
    <KeepLog s={s} reload={reload} />
    <Card title="Latest backups">{!bk.recent.length ? <div className="muted">No backups yet</div> : (
      <div className="tablebox flat"><table className="t">
        <thead><tr><th scope="col">File</th><th scope="col">Made</th><th scope="col" className="num">Size</th></tr></thead>
        <tbody>{bk.recent.map((f) => (
          <tr key={f.name}><th scope="row" className="mono">{f.name}</th><td>{f.time_local}</td><td className="num">{(f.size / 1048576).toFixed(1) + " MB"}</td></tr>
        ))}</tbody>
      </table></div>
    )}</Card>
  </>;
}

// ---------------- Backups: the encrypted copy off the VM, and how long the activity log is kept
function keyFile(key: string, fp: string): string {
  return "IO Store + Admin Access - recovery key\r\n\r\nKey " + fp + ", made " + new Date().toISOString().slice(0, 10) + ".\r\n" +
    "Keep this file in IT's password safe, not on the VM. It opens the encrypted copies of the IO Store server on SharePoint.\r\n" +
    "Without it the copies cannot be opened. Anyone who has it and a copy can read the copy.\r\n\r\n" + key + "\r\n";
}

function OffsiteCopy({ s, reload }: { s: Settings; reload(): void }) {
  const o = s.offsite || { on: false, site_url: "", folder: "IO Store backups", keep: 14, keep_max: 90, key_set: false, key_fingerprint: "",
    key_made_utc: "", sealed: false, sealed_utc: "", last_ok_utc: "", last_file: "", last_size: 0, last_error: "", last_try_utc: "", installers: 0 };
  const [v, set] = useFields({ site: o.site_url, folder: o.folder, keep: String(o.keep) });
  const [made, setMade] = useState<{ key: string; fp: string } | null>(null);
  const [saved, setSaved] = useState(false);
  const download = () => {
    if (!made) return;
    const url = URL.createObjectURL(new Blob([keyFile(made.key, made.fp)], { type: "text/plain" }));
    const a = document.createElement("a");
    a.href = url; a.download = "IO Store recovery key " + made.fp.replace(/ /g, "") + ".txt";
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  };
  const body = (on: boolean) => ({ on, site_url: v.site.trim(), folder: v.folder.trim(), keep: +v.keep });
  return (
    <Card title="Copy off the VM" intro={"Every night, after the backup, an encrypted copy (the database, the server's secrets and " +
      "its certificate) goes to a SharePoint site of Info Origin. Only the recovery key opens it, and the VM keeps only the half " +
      "of the key that locks."}>
      <dl className="kv">
        <dt>Copy</dt><dd>{o.on ? <span className="dot">{"On, to " + o.site_url + " (" + o.folder + ")"}</span> : <span className="dot off">Off</span>}</dd>
        <dt>Recovery key</dt><dd>{o.key_set ? "Key " + o.key_fingerprint + (o.key_made_utc ? ", made " + when(o.key_made_utc) : "")
          : <span className="dot warn">Not made yet</span>}</dd>
        <dt>Certificate</dt><dd>{o.sealed ? "Included (sealed " + when(o.sealed_utc) + ")"
          : <span className="dot warn">Not included yet: on the VM run sudo iostore seal-keys (once, after the key is made)</span>}</dd>
        <dt>Last copy</dt><dd>{o.last_ok_utc ? o.last_file + ", " + when(o.last_ok_utc) + " (" + (o.last_size / 1048576).toFixed(1) + " MB)" : "Not yet"}</dd>
        {o.last_error ? <><dt>Last problem</dt><dd>{o.last_error}</dd></> : null}
        {o.installers ? <><dt>Installer files</dt><dd>{plural(o.installers, "file") + " in the folder installers"}</dd></> : null}
      </dl>
      {made && !saved ? (
        <div className="note warn" style={{ display: "grid", gap: "10px" }}>
          <div>{"This is the recovery key " + made.fp + ". It is shown only now. Download it or copy it into IT's password safe. " +
            "Without it the copies cannot be opened."}</div>
          <code className="code" style={{ userSelect: "all", fontSize: "13px", wordBreak: "break-all" }}>{made.key}</code>
          <div className="btnrow"><CopyButton value={made.key} />
            <button type="button" className="btn" onClick={download}>Download the key file</button>
            <button type="button" className="btn primary" onClick={() => { setSaved(true); setMade(null); reload(); }}>I have kept it safe</button></div>
        </div>) : null}
      <SaveForm run={() => api("POST", "/api/admin/settings/offsite", body(true)).then(() => {
        toast("The copy off the VM is on. Make the recovery key, then Send a copy now."); reload();
      })}>{(saving) => <>
        <div className="formgrid three">
          <Field label="SharePoint site" hint="Open the site in the browser and copy its address, for example https://infoorigin.sharepoint.com/sites/IT">
            <Txt value={v.site} onChange={(x) => set({ site: x })} maxLength={300} placeholder="https://infoorigin.sharepoint.com/sites/IT" /></Field>
          <Field label="Folder" hint="Made by IO Store in the site's Documents"><Txt value={v.folder} onChange={(x) => set({ folder: x })} maxLength={80} /></Field>
          <Field label="Keep the last" hint="Older copies are deleted from SharePoint"><input className="in" type="number" min="3" max={String(o.keep_max)}
            value={v.keep} onChange={(e) => set({ keep: (e.currentTarget as HTMLInputElement).value })} /></Field>
        </div>
        <Buttons>
          <button type="submit" className="btn primary" disabled={saving}>{o.on ? "Save" : "Turn the copy on"}</button>
          <ActButton className="btn" label={o.key_set ? "Make a new recovery key" : "Make the recovery key"}
            confirm={o.key_set ? "Make a new recovery key? Copies made from now on need the new key. Keep the old key for the older copies." : undefined}
            run={() => api<{ key: string; fingerprint: string }>("POST", "/api/admin/settings/offsite/key", { replace: o.key_set }).then((d) => {
              setSaved(false); setMade({ key: d.key, fp: d.fingerprint });
            })} />
          <ActButton className="btn" label="Send a copy now" disabled={!o.on || !o.key_set}
            title={o.on && o.key_set ? "Makes the encrypted copy and sends it now" : "Turn the copy on and make the recovery key first"}
            run={() => api<{ message: string }>("POST", "/api/admin/settings/offsite/copy").then((d) => { toast(d.message); reload(); })} />
          <ActButton className="btn danger" label="Turn off" disabled={!o.on} confirm="Turn off the copy off the VM? The backups then stay only on the VM."
            run={() => api("POST", "/api/admin/settings/offsite", body(false)).then(() => { toast("The copy off the VM is off"); reload(); })} />
        </Buttons>
      </>}</SaveForm>
      <details className="how"><summary>How to let IO Store write to one SharePoint site (once)</summary>
        <ol>
          <li>{"Make a SharePoint site for IT (or use one), for example IT. Only IT should be members."}</li>
          <li>{"entra.microsoft.com \u2192 App registrations \u2192 IO Store Admin Access \u2192 API permissions \u2192 Add a permission \u2192 " +
            "Microsoft Graph \u2192 Application permissions \u2192 Sites.Selected \u2192 Add, then Grant admin consent. Sites.Selected " +
            "alone reaches no site."}</li>
          <li>{"Give the app write access to that one site: open Graph Explorer (aka.ms/ge) and sign in as a SharePoint or global " +
            "administrator (it asks to consent to Sites.FullControl.All for Graph Explorer). First GET this address to find the site's id:"}
            <span className="mono small" style={{ display: "block", marginTop: "6px", userSelect: "all", whiteSpace: "pre-wrap" }}>
              {"https://graph.microsoft.com/v1.0/sites/" + ((v.site.match(/^https:\/\/([^/]+)(\/.+)$/) || [])[1] || "infoorigin.sharepoint.com") + ":" +
                ((v.site.match(/^https:\/\/([^/]+)(\/[^?#]+)/) || [])[2] || "/sites/IT").replace(/\/$/, "") + "?$select=id"}</span></li>
          <li>{"Then POST to https://graph.microsoft.com/v1.0/sites/<the id>/permissions this body, with the app's Application (client) ID:"}
            <span className="mono small" style={{ display: "block", marginTop: "6px", userSelect: "all", whiteSpace: "pre-wrap" }}>
              {'{"roles": ["write"], "grantedToIdentities": [{"application": {"id": "' + (s.graph.client_id || "<Application (client) ID>") +
                '", "displayName": "IO Store Admin Access"}}]}'}</span></li>
          <li>{"Type the site above, click Turn the copy on, Make the recovery key (keep it safe), then Send a copy now. On the VM run " +
            "sudo iostore seal-keys once, so the certificate is in the copies too."}</li>
        </ol>
      </details>
    </Card>
  );
}

function KeepLog({ s, reload }: { s: Settings; reload(): void }) {
  const r = s.retention || { months: 24, min: 12, max: 120, anchor: {} };
  const [v, set] = useFields({ months: String(r.months) });
  return (
    <Card title="Keep the activity log" intro={"Rows older than this are written to an archive file in the data folder (checked, " +
      "with their chain), then removed from the database. Tell staff how long it is kept (the IO Store app shows it)."}>
      <dl className="kv"><dt>Kept for</dt><dd>{r.months + " months"}</dd>
        {r.anchor && r.anchor.first_seq ? <><dt>Archived</dt><dd>{"Rows before " + r.anchor.first_seq + " (" + (r.anchor.file || "") + ", " +
          when(r.anchor.archived_utc || "") + ")"}</dd></> : null}</dl>
      <SaveForm run={() => api("POST", "/api/admin/settings/retention", { months: +v.months }).then(() => { toast("Saved"); reload(); })}>{(saving) => <>
        <div className="formgrid three">
          <Field label="Keep for (months)" hint={"From " + r.min + " to " + r.max}><input className="in" type="number" min={String(r.min)} max={String(r.max)}
            value={v.months} onChange={(e) => set({ months: (e.currentTarget as HTMLInputElement).value })} /></Field>
        </div>
        <Buttons><button type="submit" className="btn primary" disabled={saving}>Save</button></Buttons>
      </>}</SaveForm>
    </Card>
  );
}

// ---------------- Security
interface GoLiveItem { key: string; title: string; state: "done" | "todo" | "check"; text: string; where: string; manual: boolean;
  by?: string; utc?: string; note?: string }
interface GoLive { items: GoLiveItem[]; done: number; total: number }

function GoLiveChecks({ owner }: { owner: boolean }) {
  const alive = useAlive();
  const [g, setG] = useState<GoLive | null>(null);
  const [notes, setNotes] = useState<Record<string, string>>({});
  useEffect(() => {
    api<GoLive>("GET", "/api/admin/golive").then((x) => { if (alive.current) setG(x); }).catch(failed);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  const tick = (key: string, done: boolean) => api<GoLive>("POST", "/api/admin/golive/" + key, { done, note: notes[key] || "" })
    .then((x) => { if (alive.current) { setG(x); setNotes({ ...notes, [key]: "" }); } toast(done ? "Confirmed" : "Taken back"); });
  const dot = (st: string) => st === "done" ? <span className="dot">Done</span> : st === "check" ? <span className="dot warn">Check</span>
    : <span className="dot off">To do</span>;
  return (
    <Card title="Go-live checks" intro={"What must be in place before the IO Store goes to every laptop. Most are read from the server " +
      "itself; the last ones are confirmed by an IT owner, with a note (kept in the activity log)."}>
      {!g ? <div className="muted">Loading...</div> : <>
        <dl className="kv"><dt>Done</dt><dd>{g.done + " of " + g.total}</dd></dl>
        <div className="tablebox flat"><table className="t">
          <thead><tr><th scope="col">Check</th><th scope="col">State</th><th scope="col">Details</th></tr></thead>
          <tbody>{g.items.map((i) => (
            <tr key={i.key}>
              <th scope="row">{i.title}</th>
              <td style={{ whiteSpace: "nowrap" }}>{dot(i.state)}</td>
              <td>
                <div>{i.text}{i.where ? <>{" "}<a href={"#/settings/" + i.where}>Open</a></> : null}</div>
                {i.manual && i.state === "done" ? <div className="muted small">{"Confirmed by " + i.by + ", " + when(i.utc || "") + ": " + i.note}</div> : null}
                {i.manual && owner ? (i.state === "done"
                  ? <Buttons><ActButton className="btn" label="Take back" run={() => tick(i.key, false)} /></Buttons>
                  : <div className="btnrow" style={{ marginTop: "8px" }}>
                    <Txt value={notes[i.key] || ""} onChange={(x) => setNotes({ ...notes, [i.key]: x })} maxLength={300}
                      placeholder="How you checked it" aria-label={"How you checked: " + i.title} style={{ minWidth: "260px", flex: "1" }} />
                    <ActButton className="btn" label="Confirm" disabled={(notes[i.key] || "").trim().length < 3} run={() => tick(i.key, true)} />
                  </div>) : null}
              </td>
            </tr>
          ))}</tbody>
        </table></div>
      </>}
    </Card>
  );
}

function PasswordAlert({ s }: { s: Settings }) {
  const [on, setOn] = useState(!!(s.security && s.security.password_alert));
  return (
    <Card title="Password sign-ins" intro={"With Microsoft sign-in, IT signs in with Entra ID and its MFA. Keep one IT owner account " +
      "with a password for emergencies (when Microsoft sign-in does not work), and be told whenever it is used."}>
      <dl className="kv"><dt>Red alert</dt><dd>{on ? <span className="dot">Every password sign-in is a red alert (Teams and email)</span>
        : <span className="dot off">Off</span>}</dd></dl>
      <Buttons>
        <ActButton className={on ? "btn" : "btn primary"} label={on ? "Turn the alert off" : "Turn the alert on"}
          run={() => api<{ rules: { password_alert: boolean } }>("POST", "/api/admin/settings/security", { password_alert: !on }).then((d) => {
            setOn(d.rules.password_alert); toast(d.rules.password_alert ? "Password sign-ins are now red alerts" : "Password sign-in alert turned off");
          })} />
      </Buttons>
    </Card>
  );
}

function KnownAccounts({ s }: { s: Settings }) {
  const ka = s.known_accounts || { names: [], max: 10 };
  const [names, setNames] = useState<string[]>(ka.names);
  const [text, setText] = useState(ka.names.join("\n"));
  return (
    <Card title="Known IT accounts on the laptops" intro={"Local accounts that IT itself manages on the laptops, such as Admin " +
      "(Intune's local administrator, its password kept by LAPS). When Intune creates one of these or adds it to Administrators, it is " +
      "kept in the activity log as information, not as a red alert. During someone's admin time it is still a red alert, and so is any " +
      "other name."}>
      <dl className="kv"><dt>Known now</dt><dd>{names.length ? names.join(", ") : <span className="muted">None</span>}
        {ka.standard && names.join(",") === ka.names.join(",") ? <span className="muted">{" (the standard: Admin, Intune's local administrator)"}</span> : null}</dd></dl>
      <SaveForm run={() => api<{ names: string[]; resolved: number }>("POST", "/api/admin/settings/known-accounts",
        { names: text }).then((d) => {
        setNames(d.names); setText(d.names.join("\n"));
        toast(d.resolved ? "Saved. " + d.resolved + " open alert(s) about these accounts resolved" : "Saved");
      })}>{(saving) => <>
        <Field label="Account names" hint={"One per line, only the name (Admin, not IOTPL429PC429\\Admin). At most " + ka.max + "."}>
          <Area rows={3} maxLength={300} spellCheck="false" value={text} onChange={setText} />
        </Field>
        <Buttons><button type="submit" className="btn primary" disabled={saving}>Save</button></Buttons>
      </>}</SaveForm>
    </Card>
  );
}

// rc.47: the panel's gate. Laptops' own part of the server is never gated (they prove themselves with their key).
function PanelGate({ s }: { s: Settings }) {
  const [pn, setPn] = useState<PanelNetworks | undefined>(s.panel_networks);
  const [text, setText] = useState(pn && !pn.standard ? pn.networks.join("\n") : "");
  if (!pn) return null;
  return (
    <Card title="Who can open the admin panel" intro={"The panel opens only from these networks: the office network and VPN, never the " +
      "internet. Laptops always reach their own part of the server, whatever is listed here. You can't save a list that leaves out " +
      "your own address. If a list ever shuts IT out, run sudo iostore panel-networks --standard on the VM."}>
      <dl className="kv">
        <dt>Opens from</dt><dd>{pn.networks.join(", ")}{pn.standard ? <span className="muted">{" (the standard: the private networks)"}</span> : null}</dd>
        <dt>Your address</dt><dd className="mono">{pn.your_address}{pn.your_address_allowed ? "" : <span className="bad">{" (not in the list)"}</span>}</dd>
      </dl>
      <SaveForm run={() => api<PanelNetworks>("POST", "/api/admin/settings/panel-networks", { networks: text }).then((d) => {
        setPn(d); setText(d.standard ? "" : d.networks.join("\n"));
        toast(d.standard ? "Saved: the standard networks" : "Saved");
      })}>{(saving) => <>
        <Field label="Networks" hint={"One per line, for example 10.49.18.0/24 or 172.30.30.1. Empty: the standard (" +
          pn.standard_networks.join(", ") + "). At most " + pn.max + "."}>
          <Area rows={4} maxLength={1200} spellCheck="false" value={text} onChange={setText} placeholder={pn.standard_networks.join("\n")} />
        </Field>
        <Buttons><button type="submit" className="btn primary" disabled={saving}>Save</button></Buttons>
      </>}</SaveForm>
    </Card>
  );
}

interface Seal { seq: number; hash: string; text: string; ts_utc: string }
function Security({ s, owner }: { s: Settings | null; owner: boolean }) {
  const [out, setOut] = useState<{ text: string; ok: boolean } | null>(null);
  const [seal, setSeal] = useState<Seal | null>(null);
  const [sealText, setSealText] = useState("");
  const [sealOut, setSealOut] = useState<{ text: string; ok: boolean } | null>(null);
  return <>
    <GoLiveChecks owner={owner} />
    {owner && s ? <PasswordAlert s={s} /> : null}
    {owner && s ? <KnownAccounts s={s} /> : null}
    {owner && s ? <PanelGate s={s} /> : null}
    <Card title="Activity log check" intro={"Checks that no row of the activity log was changed or deleted. Each row is " +
      "chained to the one before it, so any change breaks the chain."}>
      <Buttons><ActButton className="btn" label="Check the activity log" run={() => api<{ ok: boolean; checked: number; problem?: string; seal?: Seal | null }>("GET", "/api/admin/events/verify").then((r) => {
        setOut({ ok: r.ok, text: r.ok ? "All " + r.checked + " rows checked. Nothing was changed or deleted." : "Problem found: " + r.problem + " A red alert was recorded." });
        if (r.seal) setSeal(r.seal);
      })} /></Buttons>
      <div className={out ? "msg show " + (out.ok ? "ok" : "bad") : "msg"}>{out ? out.text : null}</div>
      {seal ? <dl className="kv"><dt>Seal now</dt><dd><span className="mono">{seal.text}</span>
        <span className="muted">{" (" + when(seal.ts_utc) + ")"}</span> <CopyButton value={seal.text} /></dd></dl> : null}
      <p className="small muted">{"A seal is the newest row's number and the start of its hash. It leaves this server in the weekly summary " +
        "email and in the encrypted copy on SharePoint. Paste a seal from there to prove no row up to it was rewritten, even by someone " +
        "in full control of the server."}</p>
      <SaveForm run={() => api<{ ok: boolean | null; problem?: string; seq?: number; checked?: number }>("POST", "/api/admin/events/check-seal", { seal: sealText }).then((r) => {
        setSealOut({ ok: r.ok === true, text: r.ok ? "Row " + r.seq + " matches its seal and the chain is whole (" + r.checked + " rows)." :
          (r.problem || "Not checked.") + (r.ok === false && r.seq != null ? " A red alert was recorded." : "") });
      })}>{(saving) => <>
        <Field label="Check a seal" hint="For example: row 12345 4f3a9b21c0d7e8f6">
          <Txt value={sealText} onChange={setSealText} maxLength={200} placeholder="row 12345 4f3a9b21c0d7e8f6" /></Field>
        <Buttons><button type="submit" className="btn" disabled={saving || !sealText.trim()}>Check the seal</button></Buttons>
      </>}</SaveForm>
      <div className={sealOut ? "msg show " + (sealOut.ok ? "ok" : "bad") : "msg"}>{sealOut ? sealOut.text : null}</div>
    </Card>
    <Card title="Sign-in rules" intro="How the panel protects IT accounts.">
      <dl className="kv">
        <dt>Idle sign-out</dt><dd>{"after " + (s ? s.server.session_idle_minutes : 30) + " minutes without activity"}</dd>
        <dt>Longest sign-in</dt><dd>12 hours, then sign in again</dd>
        <dt>Wrong passwords</dt><dd>5 in a row lock the account for 15 minutes; 20 from one address block that address</dd>
        <dt>Refused sign-ins</dt><dd>one message for every reason (no such account, wrong password, locked), so nobody learns which usernames exist; the activity log keeps the real reason</dd>
        <dt>Passwords</dt><dd>at least 12 characters, stored only as a slow one-way hash (scrypt)</dd>
        <dt>Microsoft sign-in</dt><dd>multi-factor and Conditional Access come from Entra ID</dd>
      </dl>
    </Card>
  </>;
}

// ---------------- About
function About({ s }: { s: Settings }) {
  const v = s.server;
  const mb = v.db_bytes >= 1048576 ? (v.db_bytes / 1048576).toFixed(1) + " MB" : Math.max(1, Math.round(v.db_bytes / 1024)) + " KB";
  return <>
    <div className="setgrid">
      <section className="card box"><h2>Server</h2>
        <dl className="kv"><dt>Version</dt><dd className="mono">{v.version}</dd><dt>Address</dt><dd className="mono">{v.base_url}</dd>
          <dt>Running since</dt><dd>{when(v.started_utc)}</dd><dt>System</dt><dd>{v.system + ", Python " + v.python}</dd></dl></section>
      <section className="card box"><h2>Database</h2>
        <dl className="kv"><dt>Database version</dt><dd className="mono">{String(v.schema)}</dd><dt>Size</dt><dd>{mb}</dd>
          <dt>Activity log</dt><dd>{plural(v.events, "event")}</dd><dt>Data folder</dt><dd className="mono">{v.data_dir}</dd></dl></section>
    </div>
    <Card title="When something is wrong" intro="Where to look first, before changing anything on the server.">
      <ul className="plain">
        <li>{"The server log: "}<span className="mono">{v.data_dir + (v.data_dir.indexOf("\\") >= 0 ? "\\" : "/") + "logs"}</span></li>
        <li>Activity: every change in this panel, with who made it and when</li>
        <li>Security, Activity log check: shows if any row of the log was changed</li>
        <li>Backups: a checked copy of the database from every night</li>
      </ul>
    </Card>
  </>;
}

export function SettingsPage({ section }: { section: string }) {
  useNav("settings");
  const { me, rerender } = usePanel();
  const alive = useAlive();
  const owner = me.role === "owner";
  const allowed = SETTINGS_SECTIONS.filter((x) => !x.owner && !x.approver || owner || (x.approver && me.role === "approver"));
  const cur = allowed.filter((x) => x.key === section)[0] || allowed[0];
  const needsSettings = ["organization", "microsoft", "teams", "admintime", "requests", "otherapps", "updates", "accounts", "backups", "about"]
    .indexOf(cur.key) >= 0 || (cur.key === "security" && owner);
  const [s, setS] = useState<Settings | null>(null);
  useEffect(() => {
    if (section !== cur.key) history.replaceState(null, "", "#/settings/" + cur.key);
    if (needsSettings) api<Settings>("GET", "/api/admin/settings").then((x) => { if (alive.current) setS(x); }).catch(failed);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  const reload = () => { if (alive.current) rerender(); };

  let content: ReactNode;
  if (needsSettings && !s) content = <div className="empty">Loading...</div>;
  else if (cur.key === "account") content = <MyAccount />;
  else if (cur.key === "security") content = <Security s={s} owner={owner} />;
  else if (cur.key === "selfupdate") content = <SelfUpdateSection />;
  else if (s) {
    if (cur.key === "organization") content = <Organization s={s} reload={reload} />;
    else if (cur.key === "microsoft") content = <Microsoft s={s} reload={reload} />;
    else if (cur.key === "teams") content = <Teams s={s} reload={reload} />;
    else if (cur.key === "admintime") content = <AdminTime s={s} reload={reload} />;
    else if (cur.key === "requests") content = <RequestRules s={s} reload={reload} />;
    else if (cur.key === "otherapps") content = <OtherApps s={s} reload={reload} />;
    else if (cur.key === "updates") content = <AppUpdates s={s} reload={reload} />;
    else if (cur.key === "accounts") content = <Accounts s={s} />;
    else if (cur.key === "backups") content = <Backups s={s} reload={reload} />;
    else content = <About s={s} />;
  }
  return (
    <div className="sect" style={{ gap: "24px" }}>
      <PageHead title="Settings" sub={owner ? "For the whole organization. Changes are recorded in the activity log." : "Your own account"} />
      <div className="settings">
        <nav className="subnav" aria-label="Settings sections">{allowed.map((x) => (
          <a key={x.key} href={"#/settings/" + x.key} className={x.key === cur.key ? "on" : undefined} aria-current={x.key === cur.key ? "page" : undefined}>{x.label}</a>
        ))}</nav>
        <div className="sect" style={{ gap: "20px", minWidth: "0" }}>{content}</div>
      </div>
    </div>
  );
}

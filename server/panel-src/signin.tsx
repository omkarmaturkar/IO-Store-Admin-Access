// IO Store + Admin Access - sign-in page (React). signin.html has <div class="io" id="root">.
import { useEffect, useRef, useState } from "react";
import { createRoot } from "react-dom/client";

// messages after a Microsoft sign-in that did not work (fixed texts; nothing from the address is shown)
const ERRORS: Record<string, string> = {
  ms_off: "Microsoft sign-in is not turned on. Sign in with your IT username and password.",
  ms_state: "The Microsoft sign-in took too long or started in another browser. Try again.",
  ms_refused: "The Microsoft sign-in was cancelled or refused by Microsoft.",
  ms_tenant: "That Microsoft account belongs to another organization. Use your Info Origin work account.",
  ms_no_access: "Your Microsoft account is not in the group that may use this panel. Ask an IT owner to add you.",
  ms_no_account: "Your Microsoft account is not linked to an IT account. Ask an IT owner.",
  ms_mismatch: "This Microsoft account is not the one linked to the IT account. Ask an IT owner.",
  ms_turned_off: "Your IT account is turned off. Ask an IT owner.",
  ms_failed: "The Microsoft sign-in did not work. Try again, or ask an IT owner to look at the activity log.",
  ms_busy: "Too many sign-ins at the same moment. Try again in a minute.",
  rate_limited: "Too many failed sign-ins from this computer. Wait 10 minutes.",
};

function SignIn() {
  const code = (window.location.search.match(/[?&]error=([a-z_]{1,30})/) || [])[1];
  const [msg, setMsg] = useState(code && ERRORS[code] ? ERRORS[code] : "");
  const [microsoft, setMicrosoft] = useState(false);
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const pwBox = useRef<HTMLInputElement>(null);
  const userBox = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (userBox.current) userBox.current.focus();
    fetch("/api/auth/options", { credentials: "same-origin" }).then((r) => r.json()).then((o: { microsoft?: boolean }) => {
      if (o && o.microsoft) setMicrosoft(true);
    }).catch(() => undefined);      // password sign-in still works
  }, []);

  return (
    <>
      <div className="backdrop" aria-hidden="true"><i /><i /><i /><i /><i /><i /><i /><i /></div>
      <main className="signin">
        <div className="signin-wrap">
          <div className="intro">
            <img className="night-only" src="/assets/logo-white.png" alt="Info Origin" /><img className="day-only" src="/assets/logo-navy.png" alt="Info Origin" />
            <h1>IO Store + Admin Access</h1>
            <p className="sub" style={{ margin: "0", maxWidth: "440px" }}>The IT admin panel. Approve apps and admin time, see every laptop, its apps and what changed.</p>
          </div>
          <form className="card signform" id="form" autoComplete="on" noValidate onSubmit={(e) => {
            e.preventDefault();
            const user = username.trim();
            if (!user || !password) { setMsg("Type your IT username and password."); return; }
            setMsg("");
            setBusy(true);
            fetch("/api/auth/login", {
              method: "POST", headers: { "Content-Type": "application/json" }, credentials: "same-origin",
              body: JSON.stringify({ username: user, password }),
            }).then((r) => r.json().catch(() => ({})).then((data: { error?: string }) => ({ ok: r.ok, data }))).then((res) => {
              if (res.ok) { window.location.replace("/"); return; }
              let text = res.data.error || "Sign-in did not work. Try again.";
              if (/[\s@]/.test(user)) text += " Use your IT username (for example it.admin), not your full name or email.";
              setMsg(text);
              setPassword("");
              if (pwBox.current) pwBox.current.focus();
            }).catch(() => {
              setMsg("The server did not answer. Check that it is running.");
            }).then(() => setBusy(false));
          }}>
            <h2>Sign in</h2>
            <div className={"msg bad" + (msg ? " show" : "")} id="msg" role="alert">{msg}</div>
            <div id="msBox" className="msbox" hidden={!microsoft}>
              <a className="btn primary" id="ms" href="/auth/microsoft/start" style={{ height: "42px" }}>Sign in with Microsoft</a>
              <div className="or small"><span>or with an IT username and password</span></div>
            </div>
            <div className="field">
              <label htmlFor="username">IT username</label>
              <input ref={userBox} className="in" id="username" name="username" autoComplete="username" maxLength={64} required
                aria-describedby="userHint" spellCheck="false" autoCapitalize="none" value={username}
                onChange={(e) => setUsername((e.currentTarget as HTMLInputElement).value)} />
              <span className="small" id="userHint">The short name of your IT account, for example it.admin. Not your full name or email.</span>
            </div>
            <div className="field">
              <label htmlFor="password">Password</label>
              <input ref={pwBox} className="in" id="password" name="password" type="password" autoComplete="current-password" maxLength={256} required
                value={password} onChange={(e) => setPassword((e.currentTarget as HTMLInputElement).value)} />
            </div>
            <button className="btn primary" id="go" type="submit" style={{ height: "42px" }} disabled={busy}>{busy ? "Signing in..." : "Sign in"}</button>
            <div className="small" id="ver">You are signed out after 30 minutes without activity.</div>
          </form>
        </div>
      </main>
    </>
  );
}

const root = document.getElementById("root");
if (root) {
  // the colours chosen in the panel (light or dark) are used here too
  try { if (localStorage.getItem("io-theme") === "light") root.classList.add("day"); } catch { /* not kept */ }
  createRoot(root).render(<SignIn />);
}

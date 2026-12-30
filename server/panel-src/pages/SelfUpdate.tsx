// Settings, IO Store updates (rc.51): IO Store updates itself from this server, signed by the build PC.
import { useEffect, useRef, useState } from "react";
import { api, csrfToken, failed, toast } from "../lib/api";
import { plural, when } from "../lib/format";
import { useAlive } from "../lib/panel";
import { ActButton, Fact, Field } from "../lib/ui";
import { Card } from "./settingsKit";

interface SelfUpdateView {
  release: { version: string; sha256: string; size: number; ring: string; utc: string; by: string; file_name: string; key: string } | null;
  trusted_key: string;
  max_at_once: number;
  max_tries: number;
  counts?: { done: number; waiting: number; busy: number; failed: number; too_old: number };
  failed?: { id: number; name: string; message?: string | null; tries?: number; utc?: string }[];
}

const RING_TEXT: Record<string, string> = {
  off: "Paused: no laptop gets it now",
  testers: "Test laptops only (Devices, a laptop's page, IO Store apps, Test laptop)",
  everyone: "Every laptop",
};

export function SelfUpdateSection() {
  const alive = useAlive();
  const [v, setV] = useState<SelfUpdateView | null>(null);
  const [progress, setProgress] = useState<number | null>(null);
  const [uploaded, setUploaded] = useState<{ sha256: string; file_name: string; size: number } | null>(null);
  const [sig, setSig] = useState("");
  const [sigName, setSigName] = useState("");
  const zipRef = useRef<HTMLInputElement>(null);
  const sigRef = useRef<HTMLInputElement>(null);

  const load = () => api<SelfUpdateView>("GET", "/api/admin/self-update").then((x) => { if (alive.current) setV(x); });
  useEffect(() => { load().catch(failed); /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, []);

  function upload(): void {
    const f = zipRef.current && zipRef.current.files ? zipRef.current.files[0] : null;
    if (!f) return;
    const xhr = new XMLHttpRequest();
    setProgress(0);
    setUploaded(null);
    xhr.open("POST", "/api/admin/self-update/upload");
    xhr.setRequestHeader("Content-Type", "application/octet-stream");
    xhr.setRequestHeader("X-File-Name", encodeURIComponent(f.name));
    xhr.setRequestHeader("X-CSRF-Token", csrfToken());
    xhr.upload.onprogress = (e) => { if (e.lengthComputable && alive.current) setProgress(Math.round(100 * e.loaded / e.total)); };
    xhr.onload = () => {
      if (!alive.current) return;
      setProgress(null);
      let res: { ok?: boolean; sha256?: string; file_name?: string; size?: number; error?: string } = {};
      try { res = JSON.parse(xhr.responseText); } catch { res = {}; }
      if (xhr.status === 200 && res.ok && res.sha256 && res.file_name) {
        setUploaded({ sha256: res.sha256, file_name: res.file_name, size: res.size || 0 });
      } else {
        toast(res.error || "The upload did not work (" + xhr.status + ")", true);
      }
    };
    xhr.onerror = () => { if (alive.current) { setProgress(null); toast("The upload did not work", true); } };
    xhr.send(f);
  }

  function readSig(): void {
    const f = sigRef.current && sigRef.current.files ? sigRef.current.files[0] : null;
    if (!f) return;
    if (f.size > 4096) { toast("This is not the .sig file (it is too large)", true); return; }
    f.text().then((t) => { if (alive.current) { setSig(t); setSigName(f.name); } }).catch(failed);
  }

  const rel = v ? v.release : null;
  const c = v && v.counts ? v.counts : null;
  return <>
    <Card title="IO Store updates itself" intro={"Laptops with IO Store 5.0.0-rc.51 or newer take a newer IO Store from this server, like the " +
      "Microsoft Store updates itself: Intune installs IO Store only the first time. Each update is signed by the build PC; " +
      "a laptop installs it only when the signature matches the update key of the IO Store already on it, and never an older version. " +
      "At most " + (v ? v.max_at_once : 25) + " laptops update at the same time, never during admin time or on a metered connection."}>
      {!v ? <div className="empty">Loading...</div> : rel ? (
        <div className="facts">
          <Fact k="Update"><b style={{ fontWeight: 600 }}>{"IO Store " + rel.version}</b>
            <span className="small" style={{ display: "block" }}>{"Released " + when(rel.utc) + " by " + rel.by}</span></Fact>
          <Fact k="Given to">{RING_TEXT[rel.ring] || rel.ring}</Fact>
          <Fact k="Update key"><span className="mono">{rel.key}</span></Fact>
          {c ? <Fact k="Laptops">
            {plural(c.done, "laptop") + " on it, " + c.busy + " updating now, " + c.waiting + " waiting, " + c.failed + " failed"}
            {c.too_old ? <span className="small" style={{ display: "block" }}>{plural(c.too_old, "laptop") +
              " older than rc.51: only Intune can update those (once; then they update themselves)"}</span> : null}</Fact> : null}
        </div>
      ) : <p className="small muted">No update released yet.</p>}
      {rel ? (
        <div className="btnrow" style={{ marginTop: "12px" }}>
          {rel.ring !== "testers" ? <ActButton className="btn" label="Test laptops only"
            run={() => api<SelfUpdateView>("POST", "/api/admin/self-update/ring", { ring: "testers" }).then((x) => { setV(x); toast("Only the test laptops get it now"); })} /> : null}
          {rel.ring !== "everyone" ? <ActButton className="btn primary" label="Give it to every laptop"
            confirm={"Give IO Store " + rel.version + " to every laptop? They update within the next hours, " + (v ? v.max_at_once : 25) + " at a time."}
            run={() => api<SelfUpdateView>("POST", "/api/admin/self-update/ring", { ring: "everyone" }).then((x) => { setV(x); toast("Every laptop gets it now"); })} /> : null}
          {rel.ring !== "off" ? <ActButton className="btn" label="Pause"
            run={() => api<SelfUpdateView>("POST", "/api/admin/self-update/ring", { ring: "off" }).then((x) => { setV(x); toast("Paused: no laptop gets it now"); })} /> : null}
        </div>
      ) : null}
    </Card>

    {v && v.failed && v.failed.length ? (
      <Card title="Laptops whose update failed" intro={"Each laptop tries " + v.max_tries + " times, 6 hours apart; after the last try it waits for you."}>
        <table className="t"><thead><tr><th scope="col">Laptop</th><th scope="col">Why</th><th scope="col">Tries</th><th scope="col"><span className="sr">Action</span></th></tr></thead>
          <tbody>{v.failed.map((f) => (
            <tr key={f.id}><th scope="row"><a href={"#/device/" + f.id}>{f.name}</a></th><td>{f.message || "-"}
              {f.utc ? <span className="small" style={{ display: "block" }}>{when(f.utc)}</span> : null}</td>
              <td>{String(f.tries || 0)}</td>
              <td className="acts"><ActButton label="Try again" run={() => api("POST", "/api/admin/self-update/retry/" + f.id)
                .then(() => { toast(f.name + " tries again at its next report"); return load(); })} /></td></tr>
          ))}</tbody></table>
      </Card>
    ) : null}

    <Card title="Release a new IO Store" intro={"The runner on the build PC makes two files next to the laptop package in C:\\IOStore\\build-vm: " +
      "IOStore-<version>-update.zip and IOStore-<version>-update.sig. Upload the .zip, choose the .sig, then release it: test laptops get it first."}>
      <div className="formgrid two">
        <Field label="1. The update file (.zip)" hint={progress !== null ? "Uploading... " + progress + "%" : uploaded
            ? "Uploaded: " + uploaded.file_name + " (" + Math.round(uploaded.size / 1048576) + " MB)" : "IOStore-<version>-update.zip"}>
          <input ref={zipRef} type="file" accept=".zip" onChange={upload} /></Field>
        <Field label="2. Its signature (.sig)" hint={sigName ? "Chosen: " + sigName : "IOStore-<version>-update.sig"}>
          <input ref={sigRef} type="file" accept=".sig" onChange={readSig} /></Field>
      </div>
      <div className="btnrow" style={{ marginTop: "12px" }}>
        <ActButton className="btn primary" label="Release to the test laptops" disabled={!uploaded || !sig}
          run={() => api<SelfUpdateView>("POST", "/api/admin/self-update/release", { sha256: uploaded ? uploaded.sha256 : "", sig })
            .then((x) => { setV(x); setUploaded(null); setSig(""); setSigName(""); toast("Released to the test laptops"); })} />
      </div>
    </Card>
  </>;
}

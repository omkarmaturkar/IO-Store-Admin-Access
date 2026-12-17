// App pictures and app texts (IO Store page, laptop pages, Approvals, the search box).
import { useRef, useState } from "react";
import { api, csrfToken, toast } from "./api";
import { usePanel } from "./panel";

const TILE_COLORS = ["var(--tile)"];   // app.css: one blue for every letter tile, like the IO Store app

/** an app name with its whole old version in it: "OpenSSL Light 4.1.0 (64-bit)" shows as "OpenSSL Light 4.1 (64-bit)"
 *  (the versions are in their own column; the major one stays, so Python 3.14 and Python 3.15 stay two apps),
 *  "...Redistributable (x64) - 14.51.36231" without it */
export function plainName(name: string | null | undefined, versions?: (string | null | undefined)[]): string {
  const n = String(name || "");
  const vs = (versions || []).map((v) => String(v || "")).filter(Boolean);
  if (!vs.length) return n;
  const out = n.replace(/(\s+[-\u2013]\s+|\s+)(v?)(\d+(?:\.\d+)+)(?=$|[\s)\]])/g, (all: string, sep: string, pre: string, num: string) => {
    if (!vs.some((v) => v === num || v.indexOf(num + ".") === 0)) return all;
    const parts = num.split(".");
    return /[-\u2013]/.test(sep) || parts.length < 3 ? "" : sep + pre + parts[0] + "." + parts[1];
  }).replace(/\s{2,}/g, " ").replace(/\s+[-\u2013]\s*$/, "").trim();
  return out.length >= 2 ? out : n;
}

export function AppIcon({ a, size = 32 }: { a: { name?: string | null; icon_sha256?: string | null }; size?: number }) {
  const px = size + "px";
  if (a.icon_sha256) {
    return <img className="appicon" src={"/store-icons/" + a.icon_sha256} alt="" width={size} height={size}
      style={{ width: px, height: px }} />;
  }
  const name = (a.name || "?").trim();
  let n = 0;
  for (let i = 0; i < name.length; i++) n = (n * 31 + name.charCodeAt(i)) % 9973;
  return (
    <span className="apptile" aria-hidden="true" style={{ width: px, height: px, background: TILE_COLORS[n % TILE_COLORS.length],
      fontSize: Math.round(size * 0.45) + "px" }}>{name.charAt(0).toUpperCase()}</span>
  );
}

/** an app that is not in the IO Store and has no picture shows its first letter. For IT (owner) the letter is a
 *  button: choose a picture, and the panel and the laptops' IO Store apps show it for every app of that name
 *  (iconbank.py). after(): shows the list again. */
export function AppIconOrSet({ name, sha, size, after }: {
  name: string | null | undefined; sha?: string | null; size?: number; after?: () => void;
}) {
  const { me } = usePanel();
  const input = useRef<HTMLInputElement>(null);
  const [isBusy, setBusy] = useState(false);
  const tile = <AppIcon a={{ name, icon_sha256: sha }} size={size} />;
  if (sha || !name || me.role !== "owner") return tile;
  const label = "Set a picture for " + name;
  return (
    <span className="tilewrap">
      <button type="button" className="tileset" title={label} aria-label={label} disabled={isBusy}
        onClick={() => input.current?.click()}>{tile}</button>
      <input ref={input} type="file" accept=".png,.jpg,.jpeg,.webp,.gif,.bmp,.ico,.svg,image/*" className="sr" tabIndex={-1}
        aria-hidden="true" onChange={() => {
          const el = input.current;
          const f = el && el.files ? el.files[0] : null;
          if (!el || !f) return;
          if (f.size > 20 * 1048576) { toast("The picture is larger than 20 MB", true); el.value = ""; return; }
          setBusy(true);
          uploadIcon(f)
            .then((sha256) => api("POST", "/api/admin/app-pictures", { name, sha256 }))
            .then(() => {
              toast("Picture set for " + name + ". The laptops show it within a few hours.");
              if (after) after();
            })
            .catch((e: unknown) => toast(e instanceof Error && e.message ? e.message : "The picture was not set", true))
            .then(() => { el.value = ""; setBusy(false); });
        }} />
    </span>
  );
}

/** a picture made into the 256 x 256 icon and sent to the server; answers its fingerprint */
export async function uploadIcon(file: Blob, notTaken = "The picture was not taken"): Promise<string> {
  const blob = await makeIcon(file);
  const r = await fetch("/api/admin/store/icons", {
    method: "POST", credentials: "same-origin", body: blob,
    headers: { "Content-Type": "application/octet-stream", "X-CSRF-Token": csrfToken() },
  });
  const d = await r.json().catch(() => ({})) as { error?: string; sha256?: string };
  if (!r.ok || !d.sha256) throw new Error(d.error || notTaken);
  return d.sha256;
}

// ---- winget's words for the IO Store form (Check fills it in)
/** a text cut to at most max characters at the end of a sentence (else of a word), never in the middle of one */
export function cutText(raw: string | null | undefined, max: number): string {
  const t = String(raw || "").replace(/\r\n?/g, "\n").replace(/[ \t]+\n/g, "\n").replace(/\n{3,}/g, "\n\n").trim();
  if (t.length <= max) return t;
  const part = t.slice(0, max);
  const end = Math.max(part.lastIndexOf(". "), part.lastIndexOf(".\n"), part.lastIndexOf("\n"));
  if (end > max * 0.5) return part.slice(0, end + 1).trim();
  const sp = part.lastIndexOf(" ");
  return (sp > max * 0.5 ? part.slice(0, sp) : part.slice(0, max - 1)).trim() + "\u2026";
}

/** release notes as people read them on the Updates page: plain lines (no Markdown marks or links), at most 12
 *  lines and 2000 characters */
export function notesText(raw: string | null | undefined): string {
  const lines = String(raw || "").replace(/\r\n?/g, "\n").split("\n").map((x) =>
    x.replace(/!\[[^\]]*\]\([^)]*\)/g, "").replace(/\[([^\]]+)\]\([^)]*\)/g, "$1").replace(/<[^>]+>/g, "")
      .replace(/^#{1,6}\s*/, "").replace(/\*\*|__|`/g, "").replace(/^\s*[*+]\s+/, "- ").replace(/\s+/g, " ").trim()
  ).filter((x, i, all) => x || (i > 0 && all[i - 1]));
  const out: string[] = [];
  let n = 0;
  for (let i = 0; i < lines.length && out.length < 12; i++) {
    if (n + lines[i].length + 1 > 2000) break;
    out.push(lines[i]);
    n += lines[i].length + 1;
  }
  return out.join("\n").trim();
}

/** the IO Store category that fits winget's tags, name and description best ("" when none fits) */
const CATEGORY_WORDS: Record<string, string[]> = {
  "Browsers": ["browser", "web-browser", "chromium", "firefox", "internet"],
  "Communication": ["chat", "messaging", "messenger", "video-conferencing", "conferencing", "meeting", "meetings", "communication",
    "email", "e-mail", "mail", "voip", "collaboration", "call", "calls", "webinar"],
  "Developer tools": ["developer", "development", "developer-tools", "git", "ide", "programming", "sdk", "compiler", "terminal",
    "cli", "database", "sql", "api", "docker", "container", "containers", "devops", "python", "java", "nodejs", "node", "vcs",
    "version-control", "code", "debugger", "kubernetes", "editor", "json", "rest", "http", "testing", "dotnet", "runtime"],
  "Design": ["design", "graphics", "image", "images", "photo", "photos", "drawing", "3d", "cad", "illustration", "ui", "ux",
    "prototyping", "vector", "video-editing", "animation", "painting", "diagram", "diagrams"],
  "Office and documents": ["office", "pdf", "document", "documents", "spreadsheet", "word-processor", "notes", "note-taking",
    "productivity", "presentation", "reader", "markdown", "writing", "ebook", "calendar"],
  "Security": ["security", "vpn", "antivirus", "password", "password-manager", "encryption", "firewall", "2fa", "authenticator",
    "privacy", "malware"],
  "Utilities": ["utility", "utilities", "zip", "archive", "archiver", "compression", "file-manager", "backup", "screenshot",
    "clipboard", "system", "monitoring", "remote-desktop", "remote", "tool", "tools", "uninstaller", "cleaner", "disk", "sync"],
};
export function guessCategory(dt: { tags?: string[] | null; name?: string | null; description?: string | null }): string {
  const tags = (dt.tags || []).map((t) => String(t).toLowerCase());
  const words = String((dt.name || "") + " " + (dt.description || "").slice(0, 400)).toLowerCase().split(/[^a-z0-9+#.-]+/);
  let best = "", score = 0;
  Object.keys(CATEGORY_WORDS).forEach((c) => {
    const list = CATEGORY_WORDS[c];
    let n = 0;
    tags.forEach((t) => { if (list.indexOf(t) >= 0) n += 2; });
    words.forEach((w) => { if (list.indexOf(w) >= 0) n += 1; });
    if (n > score) { score = n; best = c; }
  });
  return score >= 2 ? best : "";
}

/** Any picture becomes a square 256 x 256 PNG icon, here in the browser: the empty border around the logo
 *  is cut away, the logo is centred with a little space, and the space gets the picture's own background
 *  colour (or stays see-through). So IT can use whatever logo it finds, in any size or shape. */
const ICON_SIZE = 256;
export function makeIcon(file: Blob): Promise<Blob> {
  return new Promise((resolve, reject) => {
    const url = URL.createObjectURL(file);
    const img = new Image();
    const done = (err: Error | null, blob?: Blob) => {
      URL.revokeObjectURL(url);
      if (err || !blob) reject(err || new Error("The picture could not be made into an icon. Try a PNG or JPG."));
      else resolve(blob);
    };
    img.onload = () => {
      try {
        const w = img.naturalWidth || 512, ht = img.naturalHeight || 512;
        const scale = Math.min(1, 1024 / Math.max(w, ht));
        const cw = Math.max(1, Math.round(w * scale)), ch = Math.max(1, Math.round(ht * scale));
        const c = document.createElement("canvas");
        c.width = cw; c.height = ch;
        const x = c.getContext("2d", { willReadFrequently: true }) as CanvasRenderingContext2D;
        x.drawImage(img, 0, 0, cw, ch);
        const d = x.getImageData(0, 0, cw, ch).data;
        const px = (i: number, j: number): number[] => { const k = (j * cw + i) * 4; return [d[k], d[k + 1], d[k + 2], d[k + 3]]; };
        const near = (a: number[], b: number[]) =>
          Math.abs(a[0] - b[0]) + Math.abs(a[1] - b[1]) + Math.abs(a[2] - b[2]) <= 40 && Math.abs(a[3] - b[3]) <= 30;
        const corners = [px(0, 0), px(cw - 1, 0), px(0, ch - 1), px(cw - 1, ch - 1)];
        const bg = corners.every((q) => near(q, corners[0])) ? corners[0] : null;
        const clearBg = !bg || bg[3] < 16;
        let minX = cw, minY = ch, maxX = -1, maxY = -1;
        for (let j = 0; j < ch; j++) {
          for (let i = 0; i < cw; i++) {
            const k = (j * cw + i) * 4;
            const empty = d[k + 3] < 16 || (bg && !clearBg && near([d[k], d[k + 1], d[k + 2], d[k + 3]], bg));
            if (!empty) {
              if (i < minX) minX = i;
              if (i > maxX) maxX = i;
              if (j < minY) minY = j;
              if (j > maxY) maxY = j;
            }
          }
        }
        if (maxX < 0) { minX = 0; minY = 0; maxX = cw - 1; maxY = ch - 1; }
        const bw = maxX - minX + 1, bh = maxY - minY + 1;
        const pad = Math.round(ICON_SIZE * 0.08), room = ICON_SIZE - 2 * pad;
        const f = Math.min(room / bw, room / bh);
        const dw = Math.max(1, Math.round(bw * f)), dh = Math.max(1, Math.round(bh * f));
        const out = document.createElement("canvas");
        out.width = ICON_SIZE; out.height = ICON_SIZE;
        const o = out.getContext("2d") as CanvasRenderingContext2D;
        if (bg && !clearBg) {
          o.fillStyle = "rgba(" + bg[0] + "," + bg[1] + "," + bg[2] + "," + (bg[3] / 255).toFixed(3) + ")";
          o.fillRect(0, 0, ICON_SIZE, ICON_SIZE);
        }
        o.imageSmoothingEnabled = true;
        o.imageSmoothingQuality = "high";
        o.drawImage(c, minX, minY, bw, bh, Math.round((ICON_SIZE - dw) / 2), Math.round((ICON_SIZE - dh) / 2), dw, dh);
        out.toBlob((blob) => {
          if (blob) done(null, blob);
          else done(new Error("The picture could not be made into an icon. Try a PNG or JPG."));
        }, "image/png");
      } catch {
        done(new Error("This picture cannot be used as an icon. Try a PNG or JPG."));
      }
    };
    img.onerror = () => done(new Error("This file is not a picture the browser can open. Use PNG, JPG, WEBP, GIF, SVG or ICO."));
    img.src = url;
  });
}

export function commandText(source: string, wingetId: string, fileName: string, args: string, scope: string): string {
  const extra = (args || "").trim();
  if (source === "winget") {
    return "winget install --id " + (wingetId || "<ID>") + " --exact --scope " + (scope === "user" ? "user" : "machine") +
      " --silent" + (extra ? " " + extra : "") + (scope === "user" ? "\n(by the IO Store app of the person who asks, as them: no admin rights)" : "");
  }
  if (/\.msi$/i.test(fileName || "")) return "msiexec /i \"" + fileName + "\" /qn /norestart" + (extra ? " " + extra : "");
  return "\"" + (fileName || "<installer>") + "\"" + (extra ? " " + extra : "");
}

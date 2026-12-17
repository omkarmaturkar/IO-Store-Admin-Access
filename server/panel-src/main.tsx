// The admin panel (React). panel.html has <div class="io" id="root">; the panel is drawn inside it.
import { createRoot } from "react-dom/client";
import { App } from "./shell/App";

const root = document.getElementById("root");
if (root) {
  // the colours chosen last time (light or dark), before the first paint, so the page does not flash
  try { if (localStorage.getItem("io-theme") === "light") root.classList.add("day"); } catch { /* not kept */ }
  createRoot(root).render(<App />);
}

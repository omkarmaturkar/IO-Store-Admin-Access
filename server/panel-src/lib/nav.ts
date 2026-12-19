// Where the panel has been in this tab, so Back returns to the page you came from (a list, a laptop, an alert),
// and never out of the panel: opened directly (a link, a new tab), Back goes to the page above it instead.
const stack: string[] = [];

function here(): string { return window.location.hash || "#/overview"; }

function track(): void {
  const h = here();
  if (stack.length >= 2 && stack[stack.length - 2] === h) stack.pop();    // went back one page
  else if (stack[stack.length - 1] !== h) stack.push(h);
  if (stack.length > 50) stack.splice(0, stack.length - 50);
}

track();
window.addEventListener("hashchange", track);

/** back to the page before (inside the panel), or to fallback when this page was opened directly */
export function goBack(fallback: string): void {
  if (stack.length >= 2) window.history.back();
  else window.location.hash = fallback;
}

// Pieces the Settings sections share: a card, a form's fields as one state, a form with a Save button.
import { useState } from "react";
import type { ReactNode } from "react";
import { failed } from "../lib/api";

export function Card({ title, intro, children }: { title: ReactNode; intro?: ReactNode; children?: ReactNode }) {
  return <section className="card box"><h2>{title}</h2>{intro ? <p className="sub">{intro}</p> : null}{children}</section>;
}

/** a form's fields as one state; set({ key: value }) changes some of them */
export function useFields<T extends object>(init: T): [T, (patch: Partial<T>) => void] {
  const [v, setV] = useState(init);
  return [v, (patch) => setV((old) => ({ ...old, ...patch }))];
}

/** a form that sends itself with its Save button (disabled while it works) */
export function SaveForm({ gap, run, children }: { gap?: string; run(): Promise<unknown> | undefined; children: (saving: boolean) => ReactNode }) {
  const [saving, setSaving] = useState(false);
  return (
    <form className="sect" style={{ gap: gap || "16px" }} onSubmit={(e) => {
      e.preventDefault();
      const p = run();
      if (!p) return;
      setSaving(true);
      p.catch(failed).then(() => setSaving(false));
    }}>{children(saving)}</form>
  );
}

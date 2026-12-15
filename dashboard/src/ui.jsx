import { useEffect, useState } from "react";
import { DECISION, STATUS, severity } from "./lib.js";

const TONE = {
  red: "bg-red-50 text-red-700 ring-red-600/20",
  orange: "bg-orange-50 text-orange-700 ring-orange-600/20",
  amber: "bg-amber-50 text-amber-800 ring-amber-600/20",
  green: "bg-emerald-50 text-emerald-700 ring-emerald-600/20",
  blue: "bg-indigo-50 text-indigo-700 ring-indigo-600/20",
  gray: "bg-slate-100 text-slate-600 ring-slate-500/20",
};

const DOT = { red: "bg-red-500", orange: "bg-orange-500", amber: "bg-amber-500", green: "bg-emerald-500", blue: "bg-indigo-500", gray: "bg-slate-400" };

export function Pill({ tone = "gray", children, title, dot = true }) {
  return (
    <span title={title} className={`inline-flex items-center gap-1.5 whitespace-nowrap rounded-full px-2 py-0.5 text-xs font-medium ring-1 ring-inset ${TONE[tone]}`}>
      {dot && <span className={`h-1.5 w-1.5 rounded-full ${DOT[tone]}`} />}
      {children}
    </span>
  );
}

export const DecisionPill = ({ d }) => (d ? <Pill tone={DECISION[d]?.tone} title={DECISION[d]?.help}>{DECISION[d]?.label || d}</Pill> : <Pill>—</Pill>);
export const StatusPill = ({ s }) => <Pill tone={STATUS[s]?.tone || "gray"} title={STATUS[s]?.help}>{STATUS[s]?.label || s}</Pill>;

export function RiskBadge({ risk }) {
  const sv = severity(risk);
  return (
    <span className="inline-flex items-center gap-2" title={`Risk score ${risk ?? "—"} of 100`}>
      <span className="w-7 text-right font-semibold tabular-nums text-slate-900">{risk ?? "—"}</span>
      <Pill tone={sv.tone} dot={false}>{sv.label}</Pill>
    </span>
  );
}

const PATHS = {
  overview: "M3 13h8V3H3zm0 8h8v-6H3zm10 0h8V11h-8zm0-18v6h8V3z",
  pr: "M6 3a3 3 0 1 0 0 6 3 3 0 0 0 0-6zm0 12a3 3 0 1 0 0 6 3 3 0 0 0 0-6zm12 0a3 3 0 1 0 0 6 3 3 0 0 0 0-6zM6 9v6m12-6v6M9 6h5a4 4 0 0 1 4 4",
  bug: "M8 2l1.5 2.5M16 2l-1.5 2.5M9 5h6a3 3 0 0 1 3 3v8a6 6 0 0 1-12 0V8a3 3 0 0 1 3-3zM3 13h3m12 0h3M4 7l2 2m14-2l-2 2M4 19l2-2m14 2l-2-2",
  shield: "M12 2l8 3v6c0 5-3.5 9.5-8 11-4.5-1.5-8-6-8-11V5z",
  doc: "M7 3h7l5 5v13H7zM14 3v5h5M9 13h8M9 17h8",
  help: "M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20zm-2.5-13a2.5 2.5 0 1 1 3.5 2.3c-.6.3-1 .9-1 1.6V14m0 3h.01",
  gear: "M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6zm7.4-3a7.4 7.4 0 0 0-.1-1.3l2-1.6-2-3.4-2.4 1a7.5 7.5 0 0 0-2.2-1.3L14.4 3h-4l-.4 2.4a7.5 7.5 0 0 0-2.2 1.3l-2.4-1-2 3.4 2 1.6a7.4 7.4 0 0 0 0 2.6l-2 1.6 2 3.4 2.4-1a7.5 7.5 0 0 0 2.2 1.3l.4 2.4h4l.4-2.4a7.5 7.5 0 0 0 2.2-1.3l2.4 1 2-3.4-2-1.6c.1-.4.1-.9.1-1.3z",
  check: "M5 12l5 5L20 7",
  x: "M6 6l12 12M18 6L6 18",
  lock: "M6 11h12v10H6zM8 11V7a4 4 0 1 1 8 0v4",
  copy: "M9 9h11v11H9zM5 15H4V4h11v1",
  chevron: "M9 6l6 6-6 6",
  refresh: "M20 12a8 8 0 1 1-2.3-5.7M20 4v5h-5",
  search: "M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16zm10 2l-5-5",
  info: "M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20zm0-11v6m0-9h.01",
  warn: "M12 3l10 18H2zM12 10v4m0 3h.01",
};

export function Icon({ name, className = "h-4 w-4" }) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" className={className} aria-hidden="true">
      <path d={PATHS[name]} />
    </svg>
  );
}

export function Card({ title, subtitle, action, children, className = "", pad = true }) {
  return (
    <section className={`rounded-xl border border-slate-200 bg-white shadow-sm ${className}`}>
      {(title || action) && (
        <header className="flex items-start justify-between gap-4 border-b border-slate-100 px-5 py-3.5">
          <div>
            <h3 className="text-sm font-semibold text-slate-900">{title}</h3>
            {subtitle && <p className="mt-0.5 text-xs text-slate-500">{subtitle}</p>}
          </div>
          {action}
        </header>
      )}
      <div className={pad ? "p-5" : ""}>{children}</div>
    </section>
  );
}

export function PageHeader({ crumbs = [], title, description, actions }) {
  return (
    <div className="mb-6">
      {crumbs.length > 0 && (
        <nav className="mb-2 flex items-center gap-1 text-xs text-slate-500">
          {crumbs.map((c, i) => (
            <span key={i} className="flex items-center gap-1">
              {i > 0 && <Icon name="chevron" className="h-3 w-3" />}
              {c.href ? <a href={c.href} className="hover:text-indigo-600">{c.label}</a> : <span className="text-slate-700">{c.label}</span>}
            </span>
          ))}
        </nav>
      )}
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-slate-900">{title}</h1>
          {description && <p className="mt-1 max-w-3xl text-sm text-slate-600">{description}</p>}
        </div>
        {actions && <div className="flex gap-2">{actions}</div>}
      </div>
    </div>
  );
}

export function Button({ children, onClick, variant = "secondary", icon, disabled, title }) {
  const styles = {
    primary: "bg-indigo-600 text-white hover:bg-indigo-500 shadow-sm",
    secondary: "bg-white text-slate-700 ring-1 ring-inset ring-slate-300 hover:bg-slate-50",
    ghost: "text-slate-600 hover:bg-slate-100",
  };
  return (
    <button title={title} disabled={disabled} onClick={onClick}
      className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-sm font-medium transition disabled:opacity-50 ${styles[variant]}`}>
      {icon && <Icon name={icon} className="h-4 w-4" />}
      {children}
    </button>
  );
}

export function Stat({ label, value, sub, tone, help }) {
  const color = { red: "text-red-600", green: "text-emerald-600", amber: "text-amber-600" }[tone] || "text-slate-900";
  return (
    <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm" title={help}>
      <div className="flex items-center gap-1 text-xs font-medium uppercase tracking-wide text-slate-500">
        {label}
        {help && <Icon name="info" className="h-3.5 w-3.5 text-slate-400" />}
      </div>
      <div className={`mt-2 text-2xl font-semibold tabular-nums ${color}`}>{value}</div>
      {sub && <div className="mt-1 text-xs text-slate-500">{sub}</div>}
    </div>
  );
}

export function Empty({ title, children }) {
  return (
    <div className="rounded-xl border border-dashed border-slate-300 bg-white px-6 py-12 text-center">
      <Icon name="shield" className="mx-auto h-8 w-8 text-slate-400" />
      <h3 className="mt-3 text-sm font-semibold text-slate-900">{title}</h3>
      <div className="mx-auto mt-1 max-w-md text-sm text-slate-500">{children}</div>
    </div>
  );
}

export function ErrorBox({ error }) {
  if (!error) return null;
  return (
    <div className="mb-4 flex items-start gap-2 rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800">
      <Icon name="warn" className="mt-0.5 h-4 w-4 flex-none" />
      {error}
    </div>
  );
}

export function Diff({ text }) {
  if (!text) return <p className="text-sm text-slate-500">No code change for this item.</p>;
  return (
    <pre className="max-h-[28rem] overflow-auto rounded-lg border border-slate-800 bg-slate-950 py-3 text-[12px] leading-5">
      {text.split("\n").map((l, i) => {
        const add = l.startsWith("+") && !l.startsWith("+++");
        const del = l.startsWith("-") && !l.startsWith("---");
        const hunk = l.startsWith("@@");
        return (
          <div key={i} className={`px-4 ${add ? "bg-emerald-500/10 text-emerald-300" : del ? "bg-red-500/10 text-red-300" : hunk ? "text-sky-300" : "text-slate-300"}`}>
            {l || " "}
          </div>
        );
      })}
    </pre>
  );
}

export function Tabs({ tabs, value, onChange }) {
  return (
    <div className="mb-4 flex gap-1 border-b border-slate-200">
      {tabs.map((t) => (
        <button key={t.key} onClick={() => onChange(t.key)}
          className={`-mb-px border-b-2 px-3 py-2 text-sm font-medium ${value === t.key ? "border-indigo-600 text-indigo-700" : "border-transparent text-slate-500 hover:text-slate-800"}`}>
          {t.label}
          {t.count != null && <span className="ml-1.5 rounded-full bg-slate-100 px-1.5 py-0.5 text-xs text-slate-600">{t.count}</span>}
        </button>
      ))}
    </div>
  );
}

export function Copy({ text }) {
  const [done, setDone] = useState(false);
  return (
    <button onClick={() => { navigator.clipboard?.writeText(text); setDone(true); setTimeout(() => setDone(false), 1200); }}
      className="inline-flex items-center gap-1 text-xs text-slate-500 hover:text-indigo-600" title="Copy">
      <Icon name={done ? "check" : "copy"} className="h-3.5 w-3.5" /> {done ? "Copied" : "Copy"}
    </button>
  );
}

export function Drawer({ open, onClose, title, subtitle, children }) {
  useEffect(() => {
    const k = (e) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, [onClose]);
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-40 flex justify-end">
      <div className="absolute inset-0 bg-slate-900/30" onClick={onClose} />
      <aside className="relative flex h-full w-full max-w-3xl flex-col bg-white shadow-2xl">
        <header className="flex items-start justify-between gap-4 border-b border-slate-200 px-6 py-4">
          <div>{title}{subtitle && <div className="mt-1 text-xs text-slate-500">{subtitle}</div>}</div>
          <button onClick={onClose} className="rounded p-1 text-slate-500 hover:bg-slate-100" title="Close (Esc)"><Icon name="x" className="h-5 w-5" /></button>
        </header>
        <div className="flex-1 overflow-y-auto px-6 py-5">{children}</div>
      </aside>
    </div>
  );
}

export function Table({ columns, rows, onRow, empty }) {
  if (!rows.length) return <div className="px-5 py-10 text-center text-sm text-slate-500">{empty || "Nothing to show."}</div>;
  return (
    <div className="overflow-x-auto">
      <table className="min-w-full text-sm">
        <thead>
          <tr className="border-b border-slate-200 bg-slate-50/60 text-left text-xs font-medium uppercase tracking-wide text-slate-500">
            {columns.map((c) => <th key={c.key} className={`px-5 py-2.5 ${c.className || ""}`}>{c.label}</th>)}
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-100">
          {rows.map((r, i) => (
            <tr key={r.id || i} onClick={onRow ? () => onRow(r) : undefined} className={onRow ? "cursor-pointer hover:bg-indigo-50/40" : ""}>
              {columns.map((c) => <td key={c.key} className={`px-5 py-3 align-middle ${c.className || ""}`}>{c.render ? c.render(r) : r[c.key]}</td>)}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

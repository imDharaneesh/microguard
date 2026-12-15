import { useCallback, useEffect, useState } from "react";
import { api } from "./lib.js";
import { Audit, Findings, Help, Overview, Policy, ScanDetail, Scans, Settings } from "./pages.jsx";
import { ErrorBox, Icon } from "./ui.jsx";

const NAV = [
  { href: "#/", key: "overview", label: "Overview", icon: "overview" },
  { href: "#/scans", key: "scans", label: "Pull requests", icon: "pr" },
  { href: "#/findings", key: "findings", label: "Issues", icon: "bug" },
  { href: "#/audit", key: "audit", label: "Audit log", icon: "lock" },
  { href: "#/policy", key: "policy", label: "Merge policy", icon: "doc" },
];
const NAV_BOTTOM = [
  { href: "#/help", key: "help", label: "How it works", icon: "help" },
  { href: "#/settings", key: "settings", label: "Settings", icon: "gear" },
];

function useRoute() {
  const parse = () => {
    const [path, query] = (location.hash.replace(/^#/, "") || "/").split("?");
    return { parts: path.split("/").filter(Boolean), params: new URLSearchParams(query || "") };
  };
  const [r, setR] = useState(parse);
  useEffect(() => {
    const f = () => { setR(parse()); window.scrollTo(0, 0); };
    window.addEventListener("hashchange", f);
    return () => window.removeEventListener("hashchange", f);
  }, []);
  return r;
}

function useData() {
  const [state, setState] = useState({ scans: [], details: {}, chain: null, health: null, loading: true, error: "" });
  const load = useCallback(async () => {
    setState((s) => ({ ...s, loading: true, error: "" }));
    try {
      const [health, scans] = await Promise.all([api("/health"), api("/v1/scans?limit=100")]);
      const chain = await api("/v1/receipts/verify-chain").catch(() => null);
      const pairs = await Promise.all(scans.map((s) => api(`/v1/scans/${s.id}`).then((d) => [s.id, d.context]).catch(() => null)));
      setState({ scans, details: Object.fromEntries(pairs.filter(Boolean)), chain, health, loading: false, error: "" });
    } catch (e) {
      setState((s) => ({ ...s, loading: false, error: e.message }));
    }
  }, []);
  useEffect(() => { load(); }, [load]);
  return [state, load];
}

export default function App() {
  const { parts, params } = useRoute();
  const [data, reload] = useData();
  const section = parts[0] || "overview";
  const h = data.health;

  let page;
  if (section === "scans" && parts[1]) page = <ScanDetail key={parts[1] + (params.get("finding") || "")} id={parts[1]} findingId={params.get("finding")} data={data} />;
  else if (section === "scans") page = <Scans data={data} />;
  else if (section === "findings") page = <Findings data={data} />;
  else if (section === "audit") page = <Audit data={data} reload={reload} />;
  else if (section === "policy") page = <Policy />;
  else if (section === "help") page = <Help />;
  else if (section === "settings") page = <Settings health={h} reload={reload} />;
  else page = <Overview data={data} />;

  const link = (n) => {
    const active = section === n.key || (n.key === "overview" && !parts[0]);
    return (
      <a key={n.key} href={n.href}
        className={`flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition ${active ? "bg-white/10 text-white" : "text-slate-400 hover:bg-white/5 hover:text-white"}`}>
        <Icon name={n.icon} className="h-[18px] w-[18px]" />
        {n.label}
      </a>
    );
  };

  return (
    <div className="flex min-h-screen bg-slate-50 font-sans text-slate-900">
      <aside className="fixed inset-y-0 left-0 hidden w-60 flex-col bg-slate-900 px-3 py-5 lg:flex">
        <a href="#/" className="mb-8 flex items-center gap-2.5 px-3">
          <span className="flex h-8 w-8 items-center justify-center rounded-lg bg-indigo-500"><Icon name="shield" className="h-5 w-5 text-white" /></span>
          <span><span className="block text-sm font-semibold text-white">MicroGuard</span><span className="block text-[11px] text-slate-400">Proof-based merge gate</span></span>
        </a>
        <nav className="flex flex-1 flex-col gap-1">{NAV.map(link)}</nav>
        <nav className="flex flex-col gap-1 border-t border-white/10 pt-3">{NAV_BOTTOM.map(link)}</nav>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col lg:pl-60">
        <header className="sticky top-0 z-30 flex h-14 items-center gap-4 border-b border-slate-200 bg-white/90 px-6 backdrop-blur">
          <nav className="flex gap-1 overflow-x-auto lg:hidden">{[...NAV, ...NAV_BOTTOM].map((n) => <a key={n.key} href={n.href} className="whitespace-nowrap rounded px-2 py-1 text-xs text-slate-600 hover:bg-slate-100">{n.label}</a>)}</nav>
          <div className="ml-auto flex items-center gap-3 text-xs">
            {h && (
              <span className="hidden items-center gap-1.5 text-slate-500 md:flex" title="Server status">
                <span className="h-2 w-2 rounded-full bg-emerald-500" /> Server online · v{h.version}
              </span>
            )}
            {data.chain && (
              <a href="#/audit" className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 font-medium ring-1 ring-inset ${data.chain.valid ? "bg-emerald-50 text-emerald-700 ring-emerald-600/20" : "bg-red-50 text-red-700 ring-red-600/20"}`}>
                <Icon name="lock" className="h-3.5 w-3.5" /> Audit log {data.chain.valid ? "intact" : "broken"}
              </a>
            )}
            <button onClick={reload} title="Refresh data" className="inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 font-medium text-slate-600 ring-1 ring-inset ring-slate-300 hover:bg-slate-50">
              <Icon name="refresh" className={`h-3.5 w-3.5 ${data.loading ? "animate-spin" : ""}`} /> Refresh
            </button>
          </div>
        </header>
        <main className="mx-auto w-full max-w-7xl flex-1 px-6 py-8">
          <ErrorBox error={data.error} />
          {page}
        </main>
      </div>
    </div>
  );
}

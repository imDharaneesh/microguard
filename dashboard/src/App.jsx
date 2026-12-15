import { useEffect, useState } from "react";

const DECISION_STYLE = {
  BLOCK: "bg-red-600 text-white",
  REVIEW: "bg-amber-400 text-slate-900",
  ALLOW: "bg-emerald-600 text-white",
};

const STATUS_STYLE = {
  verified: "bg-emerald-100 text-emerald-800",
  confirmed: "bg-red-100 text-red-800",
  fixed: "bg-sky-100 text-sky-800",
  unconfirmed: "bg-amber-100 text-amber-800",
  suspected: "bg-amber-100 text-amber-800",
  dismissed: "bg-slate-100 text-slate-600",
  candidate: "bg-slate-100 text-slate-600",
};

function useApiKey() {
  const [key, setKey] = useState(() => {
    try {
      return localStorage.getItem("mg_api_key") || "";
    } catch {
      return "";
    }
  });
  const save = (k) => {
    setKey(k);
    try {
      localStorage.setItem("mg_api_key", k);
    } catch {
      /* storage unavailable */
    }
  };
  return [key, save];
}

async function api(path, key, opts = {}) {
  const res = await fetch(path, { ...opts, headers: { ...(key ? { "X-API-Key": key } : {}), ...(opts.headers || {}) } });
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
  return res.json();
}

function Badge({ children, className }) {
  return <span className={`inline-block rounded px-2 py-0.5 text-xs font-semibold ${className}`}>{children}</span>;
}

function Diff({ text }) {
  if (!text) return <p className="text-sm text-slate-500">No patch.</p>;
  return (
    <pre className="max-h-96 overflow-auto rounded bg-slate-900 p-3 text-xs leading-5">
      {text.split("\n").map((l, i) => (
        <div
          key={i}
          className={
            l.startsWith("+") && !l.startsWith("+++")
              ? "text-emerald-300"
              : l.startsWith("-") && !l.startsWith("---")
              ? "text-red-300"
              : l.startsWith("@@")
              ? "text-sky-300"
              : "text-slate-300"
          }
        >
          {l || " "}
        </div>
      ))}
    </pre>
  );
}

function Finding({ f }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="rounded-lg border border-slate-200 bg-white">
      <button className="flex w-full items-center gap-3 px-4 py-3 text-left" onClick={() => setOpen(!open)}>
        <span className="w-10 text-right font-mono text-lg font-bold text-slate-800">{f.risk ?? "–"}</span>
        <div className="flex-1">
          <div className="font-medium text-slate-900">{f.title}</div>
          <div className="text-xs text-slate-500">
            {f.vuln_class} · {f.cwe} · {f.file}:{f.line} {f.route ? `· ${f.route}` : ""}
          </div>
        </div>
        <Badge className={STATUS_STYLE[f.status] || STATUS_STYLE.candidate}>{f.status}</Badge>
        {f.decision && <Badge className={DECISION_STYLE[f.decision]}>{f.decision}</Badge>}
        <span className="text-slate-400">{open ? "▾" : "▸"}</span>
      </button>
      {open && (
        <div className="space-y-4 border-t border-slate-100 px-4 py-4 text-sm">
          <p className="text-slate-700">{f.reason}</p>
          {f.proof && (
            <section>
              <h4 className="mb-1 font-semibold text-slate-800">Proof ({f.proof.kind})</h4>
              <div className="grid gap-2 md:grid-cols-2">
                <div className="rounded border border-red-200 bg-red-50 p-2">
                  <div className="text-xs font-semibold text-red-700">Before fix</div>
                  <div className="text-red-900">{f.proof.before || f.proof.detail || "–"}</div>
                </div>
                <div className="rounded border border-emerald-200 bg-emerald-50 p-2">
                  <div className="text-xs font-semibold text-emerald-700">After fix</div>
                  <div className="text-emerald-900">{f.proof.after || "–"}</div>
                </div>
              </div>
              {f.proof.test_code && (
                <details className="mt-2">
                  <summary className="cursor-pointer text-xs text-slate-600">Exploit test ({f.proof.test_file})</summary>
                  <pre className="mt-1 max-h-72 overflow-auto rounded bg-slate-100 p-2 text-xs">{f.proof.test_code}</pre>
                </details>
              )}
            </section>
          )}
          {f.risk_factors && (
            <section>
              <h4 className="mb-1 font-semibold text-slate-800">Risk factors</h4>
              <div className="flex flex-wrap gap-2 text-xs">
                {Object.entries(f.risk_factors).map(([k, v]) => (
                  <span key={k} className="rounded bg-slate-100 px-2 py-0.5">
                    {k}: <b>{typeof v === "number" ? +v.toFixed(2) : String(v)}</b>
                  </span>
                ))}
              </div>
            </section>
          )}
          {f.controls?.length > 0 && (
            <section>
              <h4 className="mb-1 font-semibold text-slate-800">Compliance controls</h4>
              <ul className="space-y-1">
                {f.controls.map((c) => (
                  <li key={c.id} className="text-slate-700">
                    <span className="font-medium">{c.framework}</span> — {c.ref}
                  </li>
                ))}
              </ul>
            </section>
          )}
          <section>
            <h4 className="mb-1 font-semibold text-slate-800">
              Fix {f.fix_template ? `(${f.fix_template}, ${f.fix_attempts} attempt${f.fix_attempts === 1 ? "" : "s"})` : ""}
            </h4>
            <Diff text={f.fix_patch} />
          </section>
        </div>
      )}
    </div>
  );
}

function ReceiptPanel({ id, apiKey }) {
  const [receipt, setReceipt] = useState(null);
  const [check, setCheck] = useState(null);
  const [err, setErr] = useState("");
  useEffect(() => {
    setReceipt(null);
    setCheck(null);
    if (id) api(`/v1/receipts/${id}`, apiKey).then(setReceipt).catch((e) => setErr(e.message));
  }, [id, apiKey]);
  if (!id) return null;
  const verify = () => api(`/v1/receipts/${id}/verify`, apiKey).then(setCheck).catch((e) => setErr(e.message));
  return (
    <div className="rounded-lg border border-slate-200 bg-white p-4">
      <div className="flex items-center justify-between">
        <h3 className="font-semibold text-slate-900">Signed receipt {id}</h3>
        <button onClick={verify} className="rounded bg-slate-900 px-3 py-1.5 text-sm font-medium text-white hover:bg-slate-700">
          Verify signature
        </button>
      </div>
      {check && (
        <p className={`mt-2 text-sm font-medium ${check.valid ? "text-emerald-700" : "text-red-700"}`}>
          {check.valid ? "✓ Valid" : "✗ Invalid"} — {check.signature}; hash {check.hash}
        </p>
      )}
      {err && <p className="mt-2 text-sm text-red-700">{err}</p>}
      {receipt && (
        <details className="mt-2">
          <summary className="cursor-pointer text-xs text-slate-600">in-toto statement (sha256 {receipt.sha256?.slice(0, 16)}…)</summary>
          <pre className="mt-1 max-h-80 overflow-auto rounded bg-slate-100 p-2 text-xs">{JSON.stringify(receipt.statement, null, 2)}</pre>
        </details>
      )}
    </div>
  );
}

export default function App() {
  const [apiKey, setApiKey] = useApiKey();
  const [scans, setScans] = useState([]);
  const [selected, setSelected] = useState(null);
  const [scan, setScan] = useState(null);
  const [chain, setChain] = useState(null);
  const [error, setError] = useState("");

  const load = () => {
    setError("");
    api("/v1/scans", apiKey)
      .then((s) => {
        setScans(s);
        if (!selected && s.length) setSelected(s[0].id);
      })
      .catch((e) => setError(e.message));
    api("/v1/receipts/verify-chain", apiKey).then(setChain).catch(() => {});
  };

  useEffect(load, [apiKey]);
  useEffect(() => {
    if (selected) api(`/v1/scans/${selected}`, apiKey).then(setScan).catch((e) => setError(e.message));
  }, [selected, apiKey]);

  const ctx = scan?.context;
  return (
    <div className="mx-auto max-w-7xl p-6">
      <header className="mb-6 flex flex-wrap items-center gap-4">
        <div className="flex-1">
          <h1 className="text-2xl font-bold text-slate-900">MicroGuard</h1>
          <p className="text-sm text-slate-600">Detect → Prove → Prioritise → Fix + Verify → Decide → Record</p>
        </div>
        {chain && (
          <Badge className={chain.valid ? "bg-emerald-100 text-emerald-800" : "bg-red-100 text-red-800"}>
            Receipt chain {chain.valid ? "intact" : "BROKEN"} · {chain.receipts} receipts
          </Badge>
        )}
        <input
          type="password"
          placeholder="API key (if set)"
          value={apiKey}
          onChange={(e) => setApiKey(e.target.value)}
          className="rounded border border-slate-300 px-2 py-1 text-sm"
        />
        <button onClick={load} className="rounded border border-slate-300 bg-white px-3 py-1 text-sm hover:bg-slate-100">
          Refresh
        </button>
      </header>
      {error && <p className="mb-4 rounded bg-red-50 p-3 text-sm text-red-700">Could not load: {error}</p>}
      <div className="grid gap-6 lg:grid-cols-[300px_1fr]">
        <aside className="space-y-2">
          <h2 className="text-xs font-semibold uppercase tracking-wide text-slate-500">Scans</h2>
          {scans.length === 0 && <p className="text-sm text-slate-500">No scans yet. Run `microguard scan demo-app`.</p>}
          {scans.map((s) => (
            <button
              key={s.id}
              onClick={() => setSelected(s.id)}
              className={`w-full rounded-lg border p-3 text-left ${
                selected === s.id ? "border-slate-900 bg-white shadow" : "border-slate-200 bg-white hover:border-slate-400"
              }`}
            >
              <div className="flex items-center justify-between">
                <span className="truncate text-sm font-medium text-slate-900">{s.repo}</span>
                <Badge className={DECISION_STYLE[s.decision] || "bg-slate-200"}>{s.decision}</Badge>
              </div>
              <div className="mt-1 text-xs text-slate-500">
                {s.pr ? `PR #${s.pr} · ` : ""}
                {new Date(s.created_at + (s.created_at?.endsWith("Z") || s.created_at?.includes("+") ? "" : "Z")).toLocaleString()}
              </div>
            </button>
          ))}
        </aside>
        <main className="space-y-4">
          {ctx && (
            <>
              <div className="flex flex-wrap items-center gap-3 rounded-lg border border-slate-200 bg-white p-4">
                <Badge className={`${DECISION_STYLE[ctx.decision]} px-3 py-1 text-base`}>{ctx.decision}</Badge>
                <div className="flex-1 text-sm text-slate-700">
                  {ctx.findings.length} findings · combined fix {ctx.combined_verified ? "verified" : "not verified"} ·{" "}
                  {Object.keys(ctx.regression_tests || {}).length} regression tests added
                </div>
                <div className="text-xs text-slate-500">
                  {Object.entries(ctx.timings || {})
                    .map(([k, v]) => `${k} ${v}s`)
                    .join(" · ")}
                </div>
              </div>
              <div className="space-y-2">
                {[...ctx.findings]
                  .sort((a, b) => (b.risk ?? 0) - (a.risk ?? 0))
                  .map((f) => (
                    <Finding key={f.id} f={f} />
                  ))}
              </div>
              {ctx.combined_patch && (
                <div className="rounded-lg border border-slate-200 bg-white p-4">
                  <h3 className="mb-2 font-semibold text-slate-900">Combined fix (all findings)</h3>
                  <Diff text={ctx.combined_patch} />
                </div>
              )}
              <ReceiptPanel id={ctx.receipt_id} apiKey={apiKey} />
              <details className="rounded-lg border border-slate-200 bg-white p-4">
                <summary className="cursor-pointer font-semibold text-slate-900">Pipeline log</summary>
                <ol className="mt-2 space-y-1 text-xs">
                  {ctx.stage_log.map((l, i) => (
                    <li key={i}>
                      <span className="font-mono text-slate-500">{l.stage}</span> {l.message}
                    </li>
                  ))}
                </ol>
              </details>
            </>
          )}
        </main>
      </div>
    </div>
  );
}

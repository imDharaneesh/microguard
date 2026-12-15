import { useEffect, useState } from "react";
import { CLASS_HELP, CLASS_LABEL, DECISION, STAGES, STATUS, api, getKey, secs, setKey, severity, when } from "./lib.js";
import { Button, Card, Copy, DecisionPill, Diff, Drawer, Empty, Icon, PageHeader, Pill, RiskBadge, Stat, StatusPill, Table, Tabs } from "./ui.jsx";

const PROVEN = ["verified", "confirmed", "fixed"];
const prLabel = (s) => (s.pr ? `#${s.pr}` : "Manual scan");
const shortSha = (sha) => (sha ? sha.slice(0, 7) : "");

/* ---------- Overview ---------- */

export function Overview({ data }) {
  const { scans, details, chain } = data;
  const all = Object.values(details).flatMap((d) => d.findings.map((f) => ({ ...f, scan: d })));
  const proven = all.filter((f) => PROVEN.includes(f.status));
  const verified = all.filter((f) => f.status === "verified");
  const count = (d) => scans.filter((s) => s.decision === d).length;
  const byClass = Object.entries(all.reduce((m, f) => ({ ...m, [f.vuln_class]: (m[f.vuln_class] || 0) + 1 }), {})).sort((a, b) => b[1] - a[1]);
  const maxClass = Math.max(1, ...byClass.map(([, n]) => n));
  const stageAvg = STAGES.map((st) => {
    const xs = Object.values(details).map((d) => d.timings?.[st.key]).filter((x) => x != null);
    return { ...st, avg: xs.length ? xs.reduce((a, b) => a + b, 0) / xs.length : null };
  });
  const maxStage = Math.max(0.001, ...stageAvg.map((s) => s.avg || 0));

  if (!scans.length)
    return (
      <>
        <PageHeader title="Security overview" description="MicroGuard checks every pull request, proves which security issues are real, fixes them and records a signed decision." />
        <Empty title="No pull requests scanned yet">Install the GitHub App on a repository and open a pull request, or run <code className="rounded bg-slate-100 px-1">microguard scan &lt;folder&gt;</code>.</Empty>
      </>
    );

  return (
    <>
      <PageHeader title="Security overview" description="Every pull request is scanned, suspected issues are proven by running an attack test, fixes are verified, and each decision is signed into an audit log." />
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <Stat label="Pull requests checked" value={scans.length} sub={`${count("BLOCK")} blocked · ${count("REVIEW")} need review · ${count("ALLOW")} allowed`} />
        <Stat label="Issues proven" value={proven.length} tone={proven.length ? "red" : "green"} sub={`of ${all.length} detected`} help="Proven = an attack test succeeded against the code, or a real secret pattern was found." />
        <Stat label="Fixes verified" value={proven.length ? `${Math.round((100 * verified.length) / proven.length)}%` : "—"} tone="green" sub={`${verified.length} of ${proven.length} proven issues`} help="A fix counts only if the attack is blocked and every test that passed before still passes." />
        <Stat label="Audit log" value={chain ? (chain.valid ? "Intact" : "Tampered") : "—"} tone={chain?.valid ? "green" : "red"} sub={chain ? `${chain.receipts} signed receipts` : ""} help="Every decision is signed and hash-chained. Editing any record breaks the chain." />
      </div>

      <div className="mt-6 grid gap-6 xl:grid-cols-3">
        <Card title="Recent pull requests" subtitle="Click a row to see the findings, proof and fix." className="xl:col-span-2" pad={false}
          action={<a href="#/scans" className="text-sm font-medium text-indigo-600 hover:text-indigo-500">View all</a>}>
          <Table rows={scans.slice(0, 6)} onRow={(s) => (location.hash = `#/scans/${s.id}`)} columns={[
            { key: "repo", label: "Repository", render: (s) => <div><div className="font-medium text-slate-900">{s.repo}</div><div className="text-xs text-slate-500">{prLabel(s)}{s.head_sha ? ` · ${shortSha(s.head_sha)}` : ""}</div></div> },
            { key: "decision", label: "Decision", render: (s) => <DecisionPill d={s.decision} /> },
            { key: "counts", label: "Issues", render: (s) => <span className="tabular-nums">{details[s.id]?.findings.length ?? "…"}</span> },
            { key: "created_at", label: "Checked", render: (s) => <span className="text-slate-500">{when(s.created_at)}</span> },
          ]} />
        </Card>
        <Card title="Issues by type" subtitle="Across all scanned pull requests">
          {byClass.length === 0 ? <p className="text-sm text-slate-500">No issues found.</p> : (
            <ul className="space-y-3">
              {byClass.map(([c, n]) => (
                <li key={c} title={CLASS_HELP[c]}>
                  <div className="flex justify-between text-sm"><span className="text-slate-700">{CLASS_LABEL[c] || c}</span><span className="tabular-nums text-slate-500">{n}</span></div>
                  <div className="mt-1 h-2 rounded-full bg-slate-100"><div className="h-2 rounded-full bg-indigo-500" style={{ width: `${(100 * n) / maxClass}%` }} /></div>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>

      <div className="mt-6 grid gap-6 xl:grid-cols-3">
        <Card title="Highest-risk open issues" subtitle="Sorted by risk score (0–100)" className="xl:col-span-2" pad={false}>
          <Table rows={[...all].sort((a, b) => (b.risk ?? 0) - (a.risk ?? 0)).slice(0, 5)} onRow={(f) => (location.hash = `#/scans/${f.scan.scan_id}?finding=${f.id}`)} columns={[
            { key: "risk", label: "Risk", render: (f) => <RiskBadge risk={f.risk} /> },
            { key: "title", label: "Issue", render: (f) => <div><div className="font-medium text-slate-900">{CLASS_LABEL[f.vuln_class] || f.title}</div><div className="text-xs text-slate-500">{f.scan.repo} · {f.file}:{f.line}</div></div> },
            { key: "status", label: "Status", render: (f) => <StatusPill s={f.status} /> },
          ]} />
        </Card>
        <Card title="Average time per stage" subtitle="How long each step of the pipeline takes">
          <ul className="space-y-3">
            {stageAvg.map((s) => (
              <li key={s.key} title={s.help}>
                <div className="flex justify-between text-sm"><span className="text-slate-700">{s.label}</span><span className="tabular-nums text-slate-500">{secs(s.avg)}</span></div>
                <div className="mt-1 h-2 rounded-full bg-slate-100"><div className="h-2 rounded-full bg-slate-400" style={{ width: `${(100 * (s.avg || 0)) / maxStage}%` }} /></div>
              </li>
            ))}
          </ul>
        </Card>
      </div>
    </>
  );
}

/* ---------- Pull requests list ---------- */

export function Scans({ data }) {
  const [q, setQ] = useState("");
  const [d, setD] = useState("");
  const rows = data.scans.filter((s) => (!d || s.decision === d) && (!q || `${s.repo} ${s.pr ?? ""} ${s.head_sha ?? ""}`.toLowerCase().includes(q.toLowerCase())));
  return (
    <>
      <PageHeader title="Pull requests" description="Every pull request MicroGuard has checked, newest first. Open one to see what was found, the proof, and the suggested fix." />
      <Card pad={false}>
        <div className="flex flex-wrap items-center gap-3 border-b border-slate-100 px-5 py-3">
          <SearchBox value={q} onChange={setQ} placeholder="Search repository, PR number or commit" />
          <Segment value={d} onChange={setD} options={[["", "All"], ["BLOCK", "Blocked"], ["REVIEW", "Needs review"], ["ALLOW", "Allowed"]]} />
          <span className="ml-auto text-xs text-slate-500">{rows.length} of {data.scans.length}</span>
        </div>
        <Table rows={rows} onRow={(s) => (location.hash = `#/scans/${s.id}`)} empty="No pull requests match these filters." columns={[
          { key: "repo", label: "Repository", render: (s) => <span className="font-medium text-slate-900">{s.repo}</span> },
          { key: "pr", label: "Pull request", render: (s) => <span className="text-slate-700">{prLabel(s)}</span> },
          { key: "sha", label: "Commit", render: (s) => <code className="text-xs text-slate-600">{shortSha(s.head_sha) || "—"}</code> },
          { key: "decision", label: "Decision", render: (s) => <DecisionPill d={s.decision} /> },
          { key: "issues", label: "Issues", render: (s) => <IssueCounts f={data.details[s.id]?.findings} /> },
          { key: "receipt", label: "Receipt", render: (s) => <code className="text-xs text-slate-500">{s.receipt_id || "—"}</code> },
          { key: "created_at", label: "Checked", render: (s) => <span className="whitespace-nowrap text-slate-500">{when(s.created_at)}</span> },
          { key: "go", label: "", className: "w-8", render: () => <Icon name="chevron" className="h-4 w-4 text-slate-400" /> },
        ]} />
      </Card>
    </>
  );
}

function IssueCounts({ f }) {
  if (!f) return <span className="text-slate-400">…</span>;
  if (!f.length) return <span className="text-slate-500">None</span>;
  const crit = f.filter((x) => (x.risk ?? 0) >= 70).length;
  return <span className="tabular-nums text-slate-700">{f.length}{crit > 0 && <span className="ml-1 text-xs text-red-600">({crit} high+)</span>}</span>;
}

function SearchBox({ value, onChange, placeholder }) {
  return (
    <label className="relative flex min-w-[16rem] flex-1 items-center">
      <Icon name="search" className="pointer-events-none absolute left-2.5 h-4 w-4 text-slate-400" />
      <input value={value} onChange={(e) => onChange(e.target.value)} placeholder={placeholder}
        className="w-full rounded-lg border border-slate-300 py-1.5 pl-8 pr-3 text-sm placeholder:text-slate-400 focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500" />
    </label>
  );
}

function Segment({ value, onChange, options }) {
  return (
    <div className="inline-flex rounded-lg bg-slate-100 p-0.5">
      {options.map(([v, l]) => (
        <button key={v} onClick={() => onChange(v)} className={`rounded-md px-2.5 py-1 text-xs font-medium ${value === v ? "bg-white text-slate-900 shadow-sm" : "text-slate-600 hover:text-slate-900"}`}>{l}</button>
      ))}
    </div>
  );
}

/* ---------- Pull request detail ---------- */

function explain(ctx) {
  const f = ctx.findings;
  const proven = f.filter((x) => PROVEN.includes(x.status));
  const blocking = f.filter((x) => x.decision === "BLOCK");
  if (ctx.decision === "BLOCK")
    return `${blocking.length} issue${blocking.length === 1 ? " was" : "s were"} proven exploitable with high risk, so the merge is blocked. ${ctx.combined_verified ? "A combined fix for all issues passed every test and is ready to apply." : "Review the suggested fixes below."}`;
  if (ctx.decision === "REVIEW")
    return `${f.length - proven.length} issue${f.length - proven.length === 1 ? "" : "s"} could not be proven automatically, or the risk is medium. A person should review before merging.`;
  return f.length ? "Issues were found but none is proven and high risk. Safe to merge." : "No security issues found in the changed code. Safe to merge.";
}

export function ScanDetail({ id, findingId, data }) {
  const ctx = data.details[id];
  const scan = data.scans.find((s) => s.id === id);
  const [tab, setTab] = useState("findings");
  const [open, setOpen] = useState(findingId || null);
  if (!ctx) return <Empty title="Loading pull request…">If this does not load, the scan may have been removed.</Empty>;
  const findings = [...ctx.findings].sort((a, b) => (b.risk ?? 0) - (a.risk ?? 0));
  const selected = findings.find((f) => f.id === open);
  const tone = DECISION[ctx.decision]?.tone;
  const banner = { red: "border-red-200 bg-red-50", amber: "border-amber-200 bg-amber-50", green: "border-emerald-200 bg-emerald-50" }[tone] || "border-slate-200 bg-white";
  const totalTime = Object.values(ctx.timings || {}).reduce((a, b) => a + b, 0);

  return (
    <>
      <PageHeader crumbs={[{ label: "Pull requests", href: "#/scans" }, { label: `${ctx.repo} ${prLabel(scan || ctx)}` }]}
        title={`${ctx.repo} · ${prLabel(scan || ctx)}`}
        description={`${ctx.head_sha ? `Commit ${shortSha(ctx.head_sha)} · ` : ""}Checked ${when(ctx.created_at)} · ${ctx.changed_files?.length ? `${ctx.changed_files.length} changed file(s)` : "whole repository"} · ${secs(totalTime)} total`} />

      <div className={`mb-6 flex items-start gap-4 rounded-xl border p-5 ${banner}`}>
        <div className={`flex h-10 w-10 flex-none items-center justify-center rounded-full ${tone === "red" ? "bg-red-600" : tone === "amber" ? "bg-amber-500" : "bg-emerald-600"} text-white`}>
          <Icon name={tone === "green" ? "check" : tone === "red" ? "x" : "warn"} className="h-5 w-5" />
        </div>
        <div className="flex-1">
          <div className="flex items-center gap-2"><h2 className="text-base font-semibold text-slate-900">{DECISION[ctx.decision]?.label}</h2><span className="text-xs text-slate-500">Decided by policy {ctx.stage_log.find((l) => l.stage === "decide")?.message.match(/policy ([^\s,)]+)/)?.[1] || ""}</span></div>
          <p className="mt-1 text-sm text-slate-700">{explain(ctx)}</p>
        </div>
      </div>

      <Card title="How this decision was made" subtitle="Each pull request goes through the same six steps" className="mb-6">
        <ol className="grid gap-3 md:grid-cols-6">
          {STAGES.map((st, i) => {
            const ran = ctx.timings?.[st.key] != null;
            const msg = ctx.stage_log.filter((l) => l.stage === st.key).map((l) => l.message);
            return (
              <li key={st.key} className="relative rounded-lg border border-slate-200 p-3" title={st.help}>
                <div className="flex items-center gap-2">
                  <span className={`flex h-6 w-6 items-center justify-center rounded-full text-xs font-semibold ${ran ? "bg-indigo-600 text-white" : "bg-slate-200 text-slate-500"}`}>{ran ? <Icon name="check" className="h-3.5 w-3.5" /> : i + 1}</span>
                  <span className="text-sm font-medium text-slate-900">{st.label}</span>
                </div>
                <div className="mt-2 text-xs text-slate-500">{secs(ctx.timings?.[st.key])}</div>
                <div className="mt-1 line-clamp-2 text-xs text-slate-600">{msg[msg.length - 1] || st.help}</div>
              </li>
            );
          })}
        </ol>
      </Card>

      <Tabs value={tab} onChange={setTab} tabs={[
        { key: "findings", label: "Issues", count: findings.length },
        { key: "fix", label: "Suggested fix" },
        { key: "receipt", label: "Signed receipt" },
        { key: "log", label: "Activity log", count: ctx.stage_log.length },
      ]} />

      {tab === "findings" && (
        <Card pad={false}>
          <Table rows={findings} onRow={(f) => setOpen(f.id)} empty="No security issues in this pull request." columns={[
            { key: "risk", label: "Risk", render: (f) => <RiskBadge risk={f.risk} /> },
            { key: "title", label: "Issue", render: (f) => <div><div className="font-medium text-slate-900">{CLASS_LABEL[f.vuln_class] || f.title}</div><div className="text-xs text-slate-500">{f.cwe} · {f.reason}</div></div> },
            { key: "where", label: "Location", render: (f) => <div className="text-xs"><code className="text-slate-700">{f.file}:{f.line}</code>{f.route && <div className="text-slate-500">{f.route}</div>}</div> },
            { key: "status", label: "Status", render: (f) => <StatusPill s={f.status} /> },
            { key: "decision", label: "Effect", render: (f) => <DecisionPill d={f.decision} /> },
            { key: "go", label: "", className: "w-8", render: () => <Icon name="chevron" className="h-4 w-4 text-slate-400" /> },
          ]} />
        </Card>
      )}

      {tab === "fix" && (
        <Card title="Combined fix for every issue" subtitle={ctx.combined_verified ? "Verified: every attack test is now blocked and all existing tests still pass." : "Not verified: apply with care and review each change."}
          action={ctx.combined_verified ? <Pill tone="green">Verified</Pill> : <Pill tone="amber">Not verified</Pill>}>
          <Diff text={ctx.combined_patch} />
          {Object.keys(ctx.regression_tests || {}).length > 0 && (
            <p className="mt-3 text-xs text-slate-500">Also adds {Object.keys(ctx.regression_tests).length} regression test(s) so these bugs cannot come back: {Object.keys(ctx.regression_tests).join(", ")}</p>
          )}
        </Card>
      )}

      {tab === "receipt" && <ReceiptCard id={ctx.receipt_id} />}

      {tab === "log" && (
        <Card pad={false}>
          <ol className="divide-y divide-slate-100">
            {ctx.stage_log.map((l, i) => (
              <li key={i} className="flex gap-4 px-5 py-2.5 text-sm">
                <span className="w-24 flex-none text-xs font-medium uppercase tracking-wide text-indigo-600">{l.stage}</span>
                <span className="flex-1 text-slate-700">{l.message}</span>
                <span className="text-xs text-slate-400">{l.at ? new Date(l.at).toLocaleTimeString() : ""}</span>
              </li>
            ))}
          </ol>
        </Card>
      )}

      <FindingDrawer f={selected} onClose={() => setOpen(null)} />
    </>
  );
}

function FindingDrawer({ f, onClose }) {
  const [tab, setTab] = useState("summary");
  if (!f) return null;
  const sv = severity(f.risk);
  return (
    <Drawer open onClose={onClose}
      title={<div className="flex items-center gap-3"><h2 className="text-lg font-semibold text-slate-900">{CLASS_LABEL[f.vuln_class] || f.title}</h2><Pill tone={sv.tone} dot={false}>{sv.label} · {f.risk}</Pill></div>}
      subtitle={`${f.id} · ${f.cwe} · ${f.file}:${f.line}${f.route ? ` · ${f.route}` : ""}`}>
      <Tabs value={tab} onChange={setTab} tabs={[
        { key: "summary", label: "Summary" },
        { key: "proof", label: "Proof" },
        { key: "fix", label: "Fix" },
        { key: "compliance", label: "Compliance", count: f.controls?.length || 0 },
      ]} />
      {tab === "summary" && (
        <div className="space-y-5 text-sm">
          <div>
            <h4 className="font-semibold text-slate-900">What is this?</h4>
            <p className="mt-1 text-slate-600">{CLASS_HELP[f.vuln_class]}</p>
          </div>
          <div>
            <h4 className="font-semibold text-slate-900">What we found here</h4>
            <p className="mt-1 text-slate-600">{f.reason}</p>
            <p className="mt-1 text-xs text-slate-500">Detected by: {f.sources.join(", ")}</p>
          </div>
          <div className="flex flex-wrap gap-6">
            <div><div className="text-xs text-slate-500">Status</div><div className="mt-1"><StatusPill s={f.status} /></div><p className="mt-1 max-w-xs text-xs text-slate-500">{STATUS[f.status]?.help}</p></div>
            <div><div className="text-xs text-slate-500">Effect on merge</div><div className="mt-1"><DecisionPill d={f.decision} /></div></div>
          </div>
          {f.risk_factors && (
            <div>
              <h4 className="font-semibold text-slate-900">Why risk is {f.risk}</h4>
              <p className="mt-1 text-xs text-slate-500">Risk = severity × proof × exposure × data value × 10, capped at 100.</p>
              <dl className="mt-3 grid grid-cols-2 gap-3 md:grid-cols-4">
                {Object.entries(f.risk_factors).map(([k, v]) => (
                  <div key={k} className="rounded-lg border border-slate-200 p-3">
                    <dt className="text-xs capitalize text-slate-500">{k.replace("_", " ")}</dt>
                    <dd className="mt-1 text-lg font-semibold tabular-nums text-slate-900">{typeof v === "number" ? +v.toFixed(2) : String(v)}</dd>
                  </div>
                ))}
              </dl>
            </div>
          )}
        </div>
      )}
      {tab === "proof" && (
        <div className="space-y-4 text-sm">
          {!f.proof ? <p className="text-slate-500">This issue was not proven, so it was sent for human review instead of blocking.</p> : (
            <>
              <p className="text-slate-600">{f.proof.kind === "exploit_test" ? "MicroGuard wrote an attack test and ran it in an isolated sandbox, first against the original code and then against the fixed code." : `Proven by ${f.proof.kind}: ${f.proof.detail || ""}`}</p>
              <div className="grid gap-3 md:grid-cols-2">
                <div className="rounded-lg border border-red-200 bg-red-50 p-4">
                  <div className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wide text-red-700"><Icon name="x" className="h-3.5 w-3.5" />Original code</div>
                  <p className="mt-2 text-red-900">{f.proof.before || f.proof.detail || "Issue confirmed."}</p>
                </div>
                <div className="rounded-lg border border-emerald-200 bg-emerald-50 p-4">
                  <div className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wide text-emerald-700"><Icon name="check" className="h-3.5 w-3.5" />After the fix</div>
                  <p className="mt-2 text-emerald-900">{f.proof.after || "No verified fix yet."}</p>
                </div>
              </div>
              {f.proof.test_code && (
                <div>
                  <div className="mb-2 flex items-center justify-between"><h4 className="font-semibold text-slate-900">Attack test <code className="ml-1 text-xs font-normal text-slate-500">{f.proof.test_file}</code></h4><Copy text={f.proof.test_code} /></div>
                  <pre className="max-h-80 overflow-auto rounded-lg bg-slate-950 p-4 text-[12px] leading-5 text-slate-200">{f.proof.test_code}</pre>
                  <p className="mt-2 text-xs text-slate-500">This test is added to the repository as a regression test, so the bug cannot quietly come back.</p>
                </div>
              )}
            </>
          )}
        </div>
      )}
      {tab === "fix" && (
        <div className="space-y-3 text-sm">
          <p className="text-slate-600">{f.fix_template ? <>Fix pattern <b>{f.fix_template}</b>, found after {f.fix_attempts} attempt{f.fix_attempts === 1 ? "" : "s"}. {f.status === "verified" ? "It blocks the attack and keeps every existing test passing." : ""}</> : "No automatic fix applied to this issue."}</p>
          <Diff text={f.fix_patch} />
        </div>
      )}
      {tab === "compliance" && (
        <div className="space-y-2 text-sm">
          <p className="text-slate-600">Security standards this issue relates to, useful for audits.</p>
          {(f.controls || []).map((c) => (
            <div key={c.id} className="flex items-center justify-between rounded-lg border border-slate-200 px-4 py-3">
              <div><div className="font-medium text-slate-900">{c.ref}</div><div className="text-xs text-slate-500">{c.framework}</div></div>
              <code className="text-xs text-slate-400">{c.id}</code>
            </div>
          ))}
          {!f.controls?.length && <p className="text-slate-500">No mapped controls.</p>}
        </div>
      )}
    </Drawer>
  );
}

function ReceiptCard({ id }) {
  const [r, setR] = useState(null);
  const [v, setV] = useState(null);
  const [err, setErr] = useState("");
  const [show, setShow] = useState(false);
  useEffect(() => { if (id) api(`/v1/receipts/${id}`).then(setR).catch((e) => setErr(e.message)); }, [id]);
  if (!id) return <Empty title="No receipt">This scan did not finish recording.</Empty>;
  const verify = () => api(`/v1/receipts/${id}/verify`).then(setV).catch((e) => setErr(e.message));
  return (
    <Card title={`Receipt ${id}`} subtitle="A signed, tamper-evident record of this decision (in-toto attestation, Ed25519 signature, hash-chained)"
      action={<Button variant="primary" icon="lock" onClick={verify}>Verify signature</Button>}>
      {err && <p className="mb-3 text-sm text-red-700">{err}</p>}
      {v && (
        <div className={`mb-4 flex items-center gap-2 rounded-lg border px-4 py-3 text-sm ${v.valid ? "border-emerald-200 bg-emerald-50 text-emerald-800" : "border-red-200 bg-red-50 text-red-800"}`}>
          <Icon name={v.valid ? "check" : "x"} className="h-4 w-4" /> {v.valid ? "Valid." : "Invalid."} {v.signature}; {v.hash}.
        </div>
      )}
      {r && (
        <dl className="grid gap-4 text-sm md:grid-cols-3">
          <div><dt className="text-xs text-slate-500">SHA-256</dt><dd className="mt-1 break-all font-mono text-xs text-slate-700">{r.sha256}</dd></div>
          <div><dt className="text-xs text-slate-500">Previous receipt hash</dt><dd className="mt-1 break-all font-mono text-xs text-slate-700">{r.prev_sha256 || "— (first in chain)"}</dd></div>
          <div><dt className="text-xs text-slate-500">Recorded</dt><dd className="mt-1 text-slate-700">{when(r.created_at)}</dd></div>
        </dl>
      )}
      {r && (
        <div className="mt-4">
          <button onClick={() => setShow(!show)} className="text-sm font-medium text-indigo-600 hover:text-indigo-500">{show ? "Hide" : "Show"} signed statement</button>
          {show && <pre className="mt-2 max-h-96 overflow-auto rounded-lg bg-slate-50 p-4 text-xs text-slate-700">{JSON.stringify(r.statement, null, 2)}</pre>}
        </div>
      )}
    </Card>
  );
}

/* ---------- All findings ---------- */

export function Findings({ data }) {
  const [q, setQ] = useState("");
  const [cls, setCls] = useState("");
  const [st, setSt] = useState("");
  const all = Object.values(data.details).flatMap((d) => d.findings.map((f) => ({ ...f, scan: d })));
  const rows = all
    .filter((f) => (!cls || f.vuln_class === cls) && (!st || (st === "proven" ? PROVEN.includes(f.status) : !PROVEN.includes(f.status))))
    .filter((f) => !q || `${f.title} ${f.file} ${f.route ?? ""} ${f.scan.repo} ${f.cwe}`.toLowerCase().includes(q.toLowerCase()))
    .sort((a, b) => (b.risk ?? 0) - (a.risk ?? 0));
  const classes = [...new Set(all.map((f) => f.vuln_class))];
  return (
    <>
      <PageHeader title="Issues" description="Every security issue across all pull requests, highest risk first. Proven issues were confirmed by an attack test; unproven ones go to human review." />
      <Card pad={false}>
        <div className="flex flex-wrap items-center gap-3 border-b border-slate-100 px-5 py-3">
          <SearchBox value={q} onChange={setQ} placeholder="Search issue, file, route, repository or CWE" />
          <select value={cls} onChange={(e) => setCls(e.target.value)} className="rounded-lg border border-slate-300 py-1.5 pl-2 pr-8 text-sm">
            <option value="">All types</option>
            {classes.map((c) => <option key={c} value={c}>{CLASS_LABEL[c] || c}</option>)}
          </select>
          <Segment value={st} onChange={setSt} options={[["", "All"], ["proven", "Proven"], ["unproven", "Not proven"]]} />
          <span className="ml-auto text-xs text-slate-500">{rows.length} of {all.length}</span>
        </div>
        <Table rows={rows} onRow={(f) => (location.hash = `#/scans/${f.scan.scan_id}?finding=${f.id}`)} empty="No issues match these filters." columns={[
          { key: "risk", label: "Risk", render: (f) => <RiskBadge risk={f.risk} /> },
          { key: "title", label: "Issue", render: (f) => <div><div className="font-medium text-slate-900">{CLASS_LABEL[f.vuln_class] || f.title}</div><div className="text-xs text-slate-500">{f.cwe}</div></div> },
          { key: "repo", label: "Repository", render: (f) => <div className="text-xs"><div className="text-slate-700">{f.scan.repo}</div><div className="text-slate-500">{prLabel(f.scan)}</div></div> },
          { key: "where", label: "Location", render: (f) => <code className="text-xs text-slate-600">{f.file}:{f.line}</code> },
          { key: "status", label: "Status", render: (f) => <StatusPill s={f.status} /> },
          { key: "found", label: "Found", render: (f) => <span className="whitespace-nowrap text-xs text-slate-500">{when(f.scan.created_at)}</span> },
        ]} />
      </Card>
    </>
  );
}

/* ---------- Audit log ---------- */

export function Audit({ data, reload }) {
  const [results, setResults] = useState({});
  const [pk, setPk] = useState(null);
  const verifyOne = (id) => api(`/v1/receipts/${id}/verify`).then((r) => setResults((m) => ({ ...m, [id]: r }))).catch((e) => setResults((m) => ({ ...m, [id]: { valid: false, signature: e.message } })));
  const verifyAll = () => data.scans.filter((s) => s.receipt_id).forEach((s) => verifyOne(s.receipt_id));
  const loadKey = () => api("/v1/public-key").then(setPk);
  const c = data.chain;
  return (
    <>
      <PageHeader title="Audit log" description="Every merge decision is signed and linked to the previous one. Anyone with the public key can check that no record was changed or removed."
        actions={<><Button icon="refresh" onClick={reload}>Re-check chain</Button><Button variant="primary" icon="lock" onClick={verifyAll}>Verify all signatures</Button></>} />
      <div className={`mb-6 flex items-center gap-4 rounded-xl border p-5 ${c?.valid ? "border-emerald-200 bg-emerald-50" : "border-red-200 bg-red-50"}`}>
        <Icon name={c?.valid ? "shield" : "warn"} className={`h-8 w-8 ${c?.valid ? "text-emerald-600" : "text-red-600"}`} />
        <div>
          <div className="font-semibold text-slate-900">{c ? (c.valid ? "Audit chain intact" : "Audit chain broken") : "Checking…"}</div>
          <div className="text-sm text-slate-600">{c?.message} · {c?.receipts ?? 0} receipts</div>
        </div>
      </div>
      <Card pad={false} title="Receipts" subtitle="One per pull request decision">
        <Table rows={data.scans.filter((s) => s.receipt_id)} columns={[
          { key: "receipt_id", label: "Receipt", render: (s) => <code className="text-xs text-slate-800">{s.receipt_id}</code> },
          { key: "repo", label: "Pull request", render: (s) => <a href={`#/scans/${s.id}`} className="text-indigo-600 hover:text-indigo-500">{s.repo} {prLabel(s)}</a> },
          { key: "decision", label: "Decision", render: (s) => <DecisionPill d={s.decision} /> },
          { key: "created_at", label: "Signed", render: (s) => <span className="text-slate-500">{when(s.created_at)}</span> },
          { key: "v", label: "Signature", render: (s) => {
            const r = results[s.receipt_id];
            return r ? <Pill tone={r.valid ? "green" : "red"}>{r.valid ? "Valid" : "Invalid"}</Pill> : <button onClick={() => verifyOne(s.receipt_id)} className="text-sm font-medium text-indigo-600 hover:text-indigo-500">Verify</button>;
          } },
        ]} />
      </Card>
      <Card className="mt-6" title="Public verification key" subtitle="Share this so auditors can verify receipts independently (Ed25519)"
        action={!pk && <Button onClick={loadKey}>Show key</Button>}>
        {pk ? <div><div className="mb-2 flex justify-end"><Copy text={pk.pem} /></div><pre className="overflow-auto rounded-lg bg-slate-50 p-4 text-xs text-slate-700">{pk.pem}</pre></div>
          : <p className="text-sm text-slate-500">Hidden until requested.</p>}
      </Card>
    </>
  );
}

/* ---------- Policy ---------- */

export function Policy() {
  const rules = [
    { d: "BLOCK", when: "The issue is proven (an attack test succeeded or a real secret was found) and its risk is 70 or higher." },
    { d: "REVIEW", when: "The issue could not be proven automatically, whatever its risk." },
    { d: "REVIEW", when: "The issue is proven but its risk is between 40 and 69." },
    { d: "ALLOW", when: "Anything else: low risk, or no issues at all." },
  ];
  const sev = [["SQL injection", "CWE-89", 9.8], ["Missing authentication", "CWE-862", 9.1], ["Server-side request forgery", "CWE-918", 8.6], ["Broken object access (IDOR)", "CWE-639", 8.1], ["Hard-coded secret", "CWE-798", 7.5], ["Vulnerable dependency", "CWE-1395", "CVSS / EPSS"]];
  return (
    <>
      <PageHeader title="Merge policy" description="The rules MicroGuard uses to decide. They run in Open Policy Agent (Rego) and are the same for every pull request. Policy version 2026-12-v1." />
      <div className="grid gap-6 xl:grid-cols-2">
        <Card title="Decision rules" subtitle="Checked top to bottom; a pull request gets the strictest result of any of its issues" pad={false}>
          <ol className="divide-y divide-slate-100">
            {rules.map((r, i) => (
              <li key={i} className="flex items-start gap-4 px-5 py-4">
                <span className="mt-0.5 w-5 text-sm font-semibold text-slate-400">{i + 1}</span>
                <div className="w-28 flex-none"><DecisionPill d={r.d} /></div>
                <p className="text-sm text-slate-700">{r.when}</p>
              </li>
            ))}
          </ol>
          <div className="border-t border-slate-100 bg-slate-50 px-5 py-3 text-xs text-slate-600">Fail-safe: if any step errors, the result is <b>Needs review</b>, never Allowed.</div>
        </Card>
        <Card title="How risk is scored" subtitle="0–100, higher is worse">
          <div className="rounded-lg bg-slate-50 px-4 py-3 font-mono text-sm text-slate-800">risk = severity × proof × exposure × data value × 10</div>
          <ul className="mt-4 space-y-2 text-sm text-slate-700">
            <li><b>Severity</b>: how bad this kind of bug is (table below), 0–10.</li>
            <li><b>Proof</b>: 1.0 if proven by an attack test, 0.3 if only suspected.</li>
            <li><b>Exposure</b>: higher for internet-facing services.</li>
            <li><b>Data value</b>: higher when the code touches sensitive tables.</li>
          </ul>
          <table className="mt-4 w-full text-sm">
            <thead><tr className="border-b border-slate-200 text-left text-xs uppercase tracking-wide text-slate-500"><th className="py-2">Issue type</th><th>CWE</th><th className="text-right">Severity</th></tr></thead>
            <tbody className="divide-y divide-slate-100">{sev.map(([n, c, s]) => <tr key={c}><td className="py-2 text-slate-800">{n}</td><td className="text-slate-500">{c}</td><td className="text-right tabular-nums text-slate-800">{s}</td></tr>)}</tbody>
          </table>
        </Card>
      </div>
    </>
  );
}

/* ---------- Help ---------- */

export function Help() {
  return (
    <>
      <PageHeader title="How MicroGuard works" description="A security check for pull requests that only blocks a merge when it has proof, and always brings a tested fix." />
      <Card title="The six steps" className="mb-6" pad={false}>
        <ol className="divide-y divide-slate-100">
          {STAGES.map((s, i) => (
            <li key={s.key} className="flex gap-4 px-5 py-4">
              <span className="flex h-7 w-7 flex-none items-center justify-center rounded-full bg-indigo-600 text-sm font-semibold text-white">{i + 1}</span>
              <div><div className="font-medium text-slate-900">{s.label}</div><p className="text-sm text-slate-600">{s.help}</p></div>
            </li>
          ))}
        </ol>
      </Card>
      <div className="grid gap-6 xl:grid-cols-2">
        <Card title="Decisions" pad={false}>
          <ul className="divide-y divide-slate-100">{Object.entries(DECISION).map(([k, v]) => <li key={k} className="flex items-start gap-4 px-5 py-3"><div className="w-28 flex-none"><DecisionPill d={k} /></div><p className="text-sm text-slate-600">{v.help}</p></li>)}</ul>
        </Card>
        <Card title="Issue statuses" pad={false}>
          <ul className="divide-y divide-slate-100">{["verified", "confirmed", "fixed", "unconfirmed"].map((k) => <li key={k} className="flex items-start gap-4 px-5 py-3"><div className="w-44 flex-none"><StatusPill s={k} /></div><p className="text-sm text-slate-600">{STATUS[k].help}</p></li>)}</ul>
        </Card>
        <Card title="Issue types" pad={false} className="xl:col-span-2">
          <ul className="grid divide-y divide-slate-100 md:grid-cols-2 md:divide-y-0">{Object.entries(CLASS_LABEL).map(([k, v]) => <li key={k} className="px-5 py-3"><div className="text-sm font-medium text-slate-900">{v}</div><p className="text-sm text-slate-600">{CLASS_HELP[k]}</p></li>)}</ul>
        </Card>
      </div>
    </>
  );
}

/* ---------- Settings ---------- */

export function Settings({ health, reload }) {
  const [k, setK] = useState(getKey());
  const [saved, setSaved] = useState(false);
  const rows = health ? [
    ["Version", health.version],
    ["AI model", health.llm_mode === "offline" ? "Off (deterministic analysis only)" : `On, via ${health.llm_mode}`],
    ["Attack-test sandbox", health.sandbox === "docker" ? "Docker (isolated, no network)" : "Local process"],
    ["Policy engine", health.policy === "opa" ? "Open Policy Agent" : "Built-in (same rules as OPA)"],
    ["Job queue", health.queue],
  ] : [];
  return (
    <>
      <PageHeader title="Settings" description="Connection and environment for this MicroGuard server." />
      <div className="grid gap-6 xl:grid-cols-2">
        <Card title="API key" subtitle="Needed only if this server was started with MG_API_KEYS. Stored in this browser only.">
          <div className="flex gap-2">
            <input type="password" value={k} onChange={(e) => { setK(e.target.value); setSaved(false); }} placeholder="Paste API key"
              className="flex-1 rounded-lg border border-slate-300 px-3 py-1.5 text-sm focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500" />
            <Button variant="primary" onClick={() => { setKey(k); setSaved(true); reload(); }}>Save</Button>
          </div>
          {saved && <p className="mt-2 text-xs text-emerald-700">Saved. Data reloaded.</p>}
        </Card>
        <Card title="Environment" pad={false}>
          <dl className="divide-y divide-slate-100">{rows.map(([a, b]) => <div key={a} className="flex justify-between px-5 py-2.5 text-sm"><dt className="text-slate-500">{a}</dt><dd className="text-slate-900">{b}</dd></div>)}</dl>
        </Card>
      </div>
    </>
  );
}

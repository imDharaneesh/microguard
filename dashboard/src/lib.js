export const CLASS_LABEL = {
  sqli: "SQL injection",
  idor: "Broken object access (IDOR)",
  missing_auth: "Missing authentication",
  secret: "Hard-coded secret",
  ssrf: "Server-side request forgery",
  dependency: "Vulnerable dependency",
};

export const CLASS_HELP = {
  sqli: "User input is pasted into a database query, so an attacker can change what the query does.",
  idor: "A logged-in user can read or change another user's records just by changing an ID in the URL.",
  missing_auth: "An endpoint that changes or exposes data can be called without logging in.",
  secret: "A password, token or API key is written directly in the source code.",
  ssrf: "The server fetches a URL supplied by the user, which can reach internal systems.",
  dependency: "A library with a known, published vulnerability is in use.",
};

export const DECISION = {
  BLOCK: { label: "Blocked", tone: "red", help: "Merge stopped: at least one issue was proven exploitable and is high risk." },
  REVIEW: { label: "Needs review", tone: "amber", help: "A person should look: an issue could not be proven, or its risk is medium." },
  ALLOW: { label: "Allowed", tone: "green", help: "Safe to merge: no proven or medium-risk issues." },
};

export const STATUS = {
  verified: { label: "Proven · fix verified", tone: "green", help: "The attack worked on the original code, and the suggested fix stops it without breaking any test." },
  confirmed: { label: "Proven", tone: "red", help: "An attack test succeeded against this code. No verified fix yet." },
  fixed: { label: "Proven · fix not verified", tone: "amber", help: "A fix was written but did not pass every check." },
  unconfirmed: { label: "Not proven", tone: "amber", help: "Detected but could not be proven automatically. Sent to human review." },
  suspected: { label: "Suspected", tone: "amber", help: "Detected; proof pending." },
  dismissed: { label: "Dismissed", tone: "gray", help: "Ruled out." },
  candidate: { label: "Candidate", tone: "gray", help: "Detected; not yet analysed." },
};

export const STAGES = [
  { key: "detect", label: "Detect", help: "Scanners and code analysis look for suspicious code." },
  { key: "prove", label: "Prove", help: "An attack test is run in a sandbox to confirm the issue is real." },
  { key: "prioritise", label: "Prioritise", help: "Each issue gets a 0–100 risk score." },
  { key: "fix+verify", label: "Fix & verify", help: "A fix is generated, then re-tested: attack blocked, no tests broken." },
  { key: "decide", label: "Decide", help: "The merge policy decides: block, review or allow." },
  { key: "record", label: "Record", help: "The decision is signed and added to a tamper-proof audit log." },
];

export function severity(risk) {
  if (risk == null) return { label: "—", tone: "gray" };
  if (risk >= 90) return { label: "Critical", tone: "red" };
  if (risk >= 70) return { label: "High", tone: "orange" };
  if (risk >= 40) return { label: "Medium", tone: "amber" };
  return { label: "Low", tone: "gray" };
}

export function when(iso) {
  if (!iso) return "—";
  const d = new Date(/[zZ]|[+-]\d\d:\d\d$/.test(iso) ? iso : iso + "Z");
  return d.toLocaleString(undefined, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
}

export function secs(n) {
  if (n == null) return "—";
  return n < 1 ? `${Math.round(n * 1000)} ms` : n < 60 ? `${n.toFixed(1)} s` : `${Math.floor(n / 60)} min ${Math.round(n % 60)} s`;
}

export function getKey() {
  try {
    return localStorage.getItem("mg_api_key") || "";
  } catch {
    return "";
  }
}

export function setKey(k) {
  try {
    localStorage.setItem("mg_api_key", k);
  } catch {
    /* storage unavailable */
  }
}

export async function api(path, opts = {}) {
  const key = getKey();
  const res = await fetch(path, { ...opts, headers: { ...(key ? { "X-API-Key": key } : {}), ...(opts.headers || {}) } });
  if (res.status === 401) throw new Error("This server needs an API key. Add it under Settings.");
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
  return res.json();
}

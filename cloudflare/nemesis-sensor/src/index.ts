/**
 * NEMESIS Sensor — DEV ONLY
 * ==========================
 *
 * Edge detection brain for ARES/NEMESIS. One Durable Object instance
 * per source IP, keyed on the `CF-Connecting-IP` header (falls back
 * to remote address / explicit ?ip= in dev). The DO holds the same
 * escalation ledger the self-hosted NEMESIS uses, but at the edge:
 *
 *   NONE (0.0)   — never matched
 *   WATCH (0.3)  — at least one low-weight hit
 *   SUSPECT (0.6)— multiple hits or one strong hit
 *   HOSTILE (0.8)— high confidence, tarpit / 403
 *   LOCKOUT (0.95)— trigger origin NEMESIS counter-strike over tunnel
 *
 * Endpoints (Worker → DO):
 *   POST /ingest        — body: { ip?, path, body? }
 *                         Scores the request, updates state, returns
 *                         { ip, score, tier, action, rules, ledger }
 *   GET  /status/:ip    — current ledger for one IP
 *   GET  /stats         — global counts by tier (keys iterate all DOs — dev convenience)
 *   POST /reset/:ip     — clear a single IP's ledger (dev)
 *   GET  /              — HTML status page
 *   GET  /rules         — dump the rule table the sensor scores with
 *
 * Origin enforcement hook is stubbed at this stage — on LOCKOUT the
 * sensor POSTs {ip, score, rules} to {NEMESIS_ORIGIN}/api/sensor-lockout
 * and logs the result. In real deploy this edge → origin leg is a
 * Cloudflare Tunnel, not a public URL.
 */

export interface Env {
  IP_LEDGER: DurableObjectNamespace;
  NEMESIS_ORIGIN: string;
  NEMESIS_SENSOR_TOKEN: string;
}

// ────────────────────────────────────────────────────────────────────
// Detection rules — ported subset of engine/signature_families.py.
// Same rule IDs, same weights, same 0.45 threshold.
// ────────────────────────────────────────────────────────────────────

type Rule = { id: string; family: string; pattern: RegExp; weight: number };

const RULES: Rule[] = [
  // glob family
  { id: "GLOB-BIN-PATH",  family: "glob", pattern: /\/u\?\?\/b\?n\//i,         weight: 0.55 },
  { id: "GLOB-BIN-SHORT", family: "glob", pattern: /\/b\?n\//i,                weight: 0.45 },
  { id: "GLOB-ETC",       family: "glob", pattern: /\/e\?c\//i,                weight: 0.40 },
  { id: "GLOB-BRACKET",   family: "glob", pattern: /\[[a-z]\]/i,               weight: 0.30 },
  { id: "GLOB-QMARK",     family: "glob", pattern: /\?\?/,                     weight: 0.15 },

  // lfi family
  { id: "LFI-DOTDOT",     family: "lfi",  pattern: /(\.\.\/|\.\.\\)/,          weight: 0.50 },
  { id: "LFI-ENC-DOTDOT", family: "lfi",  pattern: /(\.\.%2f|\.\.%5c|\.\.%252f)/i, weight: 0.50 },
  { id: "LFI-ETC-FILE",   family: "lfi",  pattern: /[\\/]etc[\\/](passwd|shadow|hosts|group)/i, weight: 0.60 },
  { id: "LFI-PROC",       family: "lfi",  pattern: /\/proc\/self\/(environ|cmdline|status)/i, weight: 0.55 },
  { id: "LFI-PHP-WRAP",   family: "lfi",  pattern: /php:\/\/(filter|input|wrapper|expect)/i, weight: 0.55 },
  { id: "LFI-EXPECT",     family: "lfi",  pattern: /expect:\/\//i,             weight: 0.55 },
  { id: "LFI-FILE-URL",   family: "lfi",  pattern: /file:\/\//i,               weight: 0.50 },
  { id: "LFI-NULLBYTE",   family: "lfi",  pattern: /%00/,                      weight: 0.30 },
  { id: "LFI-WIN-DRIVE",  family: "lfi",  pattern: /[a-z]:[\\/]?windows/i,     weight: 0.55 },
  { id: "LFI-WIN-PATH",   family: "lfi",  pattern: /\\windows\\system32/i,     weight: 0.55 },

  // ssti family
  { id: "SSTI-JINJA",     family: "ssti", pattern: /\{\{[^}]{1,200}\}\}/,      weight: 0.50 },
  { id: "SSTI-EL",        family: "ssti", pattern: /\$\{[^}]{1,200}\}/,        weight: 0.50 },
  { id: "SSTI-ERB",       family: "ssti", pattern: /<%=?[\s\S]{1,200}%>/,      weight: 0.50 },
  { id: "SSTI-PYSANDBOX", family: "ssti", pattern: /__(class|globals|subclasses|mro|init|base|builtins|import)__/, weight: 0.55 },
  { id: "SSTI-RUNTIME",   family: "ssti", pattern: /java\.lang\.Runtime/i,     weight: 0.55 },
  { id: "SSTI-SYSTEM",    family: "ssti", pattern: /system\s*\(/i,             weight: 0.40 },
  { id: "SSTI-POPEN",     family: "ssti", pattern: /popen\s*\(|popen\.read/i,  weight: 0.45 },
  { id: "SSTI-JNDI",      family: "ssti", pattern: /\$\{jndi:/i,               weight: 0.60 },

  // deser family
  { id: "DESER-PHP-OBJ",  family: "deser", pattern: /O:\d+:"[^"]+":\d+:\{/,    weight: 0.55 },
  { id: "DESER-PHP-ARR",  family: "deser", pattern: /a:\d+:\{i:\d+;/,          weight: 0.50 },
  { id: "DESER-JAVA-B64", family: "deser", pattern: /rO0AB/,                   weight: 0.55 },
  { id: "DESER-PY-YAML",  family: "deser", pattern: /!!python\/object\/(apply|new):/, weight: 0.60 },
  { id: "DESER-NODE-RCE", family: "deser", pattern: /_\$\$ND_FUNC\$\$_/,       weight: 0.55 },
  { id: "DESER-FASTJSON", family: "deser", pattern: /"@type"\s*:\s*"java\./,   weight: 0.55 },
];

const THRESHOLD = 0.45;

export function scoreRequest(line: string): {
  score: number;
  matched: { id: string; family: string }[];
} {
  // Match on both raw and URL-decoded forms so percent-encoded
  // payloads don't slip the literal regex.
  let decoded = line;
  try { decoded = decodeURIComponent(line); } catch { /* noop */ }
  const combined = `${line} ${decoded}`;
  let total = 0;
  const matched: { id: string; family: string }[] = [];
  for (const r of RULES) {
    if (r.pattern.test(combined)) {
      total += r.weight;
      matched.push({ id: r.id, family: r.family });
    }
  }
  return { score: Math.min(1.0, total), matched };
}

// ────────────────────────────────────────────────────────────────────
// Tier escalation
// ────────────────────────────────────────────────────────────────────

type Tier = "NONE" | "WATCH" | "SUSPECT" | "HOSTILE" | "LOCKOUT";

function tierFor(score: number): Tier {
  if (score >= 0.95) return "LOCKOUT";
  if (score >= 0.80) return "HOSTILE";
  if (score >= 0.60) return "SUSPECT";
  if (score >= 0.30) return "WATCH";
  return "NONE";
}

function actionFor(tier: Tier): "PASS" | "ALERT" | "BLOCK" | "TARPIT" | "LOCKOUT" {
  switch (tier) {
    case "NONE":    return "PASS";
    case "WATCH":   return "ALERT";
    case "SUSPECT": return "BLOCK";
    case "HOSTILE": return "TARPIT";
    case "LOCKOUT": return "LOCKOUT";
  }
}

// ────────────────────────────────────────────────────────────────────
// Durable Object: one instance per source IP
// ────────────────────────────────────────────────────────────────────

type Ledger = {
  ip: string;
  first_seen: number;
  last_seen: number;
  total_requests: number;
  matched_requests: number;
  cumulative_score: number;   // running avg numerator
  peak_score: number;
  tier: Tier;
  rule_hits: Record<string, number>;
  lockout_sent: boolean;
};

export class IpLedger implements DurableObject {
  private state: DurableObjectState;
  private env: Env;
  private ledger: Ledger | null = null;

  constructor(state: DurableObjectState, env: Env) {
    this.state = state;
    this.env = env;
  }

  private async load(ip: string): Promise<Ledger> {
    if (this.ledger) return this.ledger;
    const stored = await this.state.storage.get<Ledger>("ledger");
    if (stored) {
      this.ledger = stored;
      return stored;
    }
    const fresh: Ledger = {
      ip,
      first_seen: Date.now(),
      last_seen: Date.now(),
      total_requests: 0,
      matched_requests: 0,
      cumulative_score: 0,
      peak_score: 0,
      tier: "NONE",
      rule_hits: {},
      lockout_sent: false,
    };
    this.ledger = fresh;
    return fresh;
  }

  private async save(l: Ledger): Promise<void> {
    this.ledger = l;
    await this.state.storage.put("ledger", l);
  }

  async fetch(req: Request): Promise<Response> {
    const url = new URL(req.url);

    if (req.method === "POST" && url.pathname === "/ingest") {
      const body = (await req.json()) as { ip: string; line: string };
      const l = await this.load(body.ip);

      const { score, matched } = scoreRequest(body.line);

      l.total_requests += 1;
      l.last_seen = Date.now();
      if (score > 0) {
        l.matched_requests += 1;
        l.cumulative_score += score;
      }
      if (score > l.peak_score) l.peak_score = score;
      for (const m of matched) {
        l.rule_hits[m.id] = (l.rule_hits[m.id] ?? 0) + 1;
      }

      // Tier is the max of "peak single hit" and "steady-state suspicion"
      // so a single strong match jumps the tier immediately but a flood
      // of weak hits still escalates over time.
      const avgMatched = l.matched_requests > 0 ? l.cumulative_score / l.matched_requests : 0;
      const aggregate = Math.max(l.peak_score, Math.min(1.0, avgMatched + l.matched_requests * 0.05));
      l.tier = tierFor(aggregate);

      // LOCKOUT: fire origin enforcement hook once per IP per DO lifetime.
      let lockout_dispatch: { attempted: boolean; ok?: boolean; note?: string } | null = null;
      if (l.tier === "LOCKOUT" && !l.lockout_sent) {
        l.lockout_sent = true;
        lockout_dispatch = await this.dispatchLockout(l, matched);
      }

      await this.save(l);

      return new Response(
        JSON.stringify({
          ip: l.ip,
          score,
          aggregate,
          tier: l.tier,
          action: actionFor(l.tier),
          rules: matched,
          ledger: {
            total_requests: l.total_requests,
            matched_requests: l.matched_requests,
            peak_score: l.peak_score,
          },
          lockout_dispatch,
        }),
        { headers: { "Content-Type": "application/json" } },
      );
    }

    if (req.method === "GET" && url.pathname === "/status") {
      const ip = url.searchParams.get("ip") ?? "unknown";
      const l = await this.load(ip);
      return new Response(JSON.stringify(l), {
        headers: { "Content-Type": "application/json" },
      });
    }

    if (req.method === "POST" && url.pathname === "/reset") {
      await this.state.storage.deleteAll();
      this.ledger = null;
      return new Response(JSON.stringify({ reset: true }), {
        headers: { "Content-Type": "application/json" },
      });
    }

    return new Response("DO: not found", { status: 404 });
  }

  // Edge → origin enforcement hook. In real deploy this is Cloudflare
  // Tunnel to the self-hosted NEMESIS container. In dev we POST to the
  // host loopback. Failure here is logged but does NOT undo the edge
  // tier — the sensor blocks locally regardless.
  private async dispatchLockout(
    l: Ledger,
    matched: { id: string; family: string }[],
  ): Promise<{ attempted: boolean; ok?: boolean; note?: string }> {
    const origin = this.env.NEMESIS_ORIGIN;
    if (!origin) return { attempted: false, note: "NEMESIS_ORIGIN unset" };

    const target = `${origin.replace(/\/+$/, "")}/api/sensor-lockout`;
    const token = this.env.NEMESIS_SENSOR_TOKEN;
    try {
      const resp = await fetch(target, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
        body: JSON.stringify({
          ip: l.ip,
          peak_score: l.peak_score,
          matched_rules: matched,
          first_seen: l.first_seen,
          last_seen: l.last_seen,
          source: "nemesis-sensor-edge",
        }),
        signal: AbortSignal.timeout(3000),
      });
      let originBody = "";
      try { originBody = await resp.text(); } catch { /* noop */ }
      return {
        attempted: true,
        ok: resp.ok,
        note: `origin http=${resp.status} ${originBody.slice(0, 200)}`,
      };
    } catch (err) {
      return { attempted: true, ok: false, note: `origin unreachable: ${(err as Error).message}` };
    }
  }
}

// ────────────────────────────────────────────────────────────────────
// Worker — routes requests to the right DO instance
// ────────────────────────────────────────────────────────────────────

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
    },
  });
}

function statusPage(): Response {
  return new Response(
    `<!doctype html><html><head><meta charset="utf-8">
<title>NEMESIS Sensor (dev)</title>
<style>
body{font-family:ui-monospace,Menlo,monospace;background:#050810;color:#c8d6e5;padding:32px;max-width:760px;margin:0 auto}
h1{color:#00f0ff;letter-spacing:4px;font-weight:900}
h2{color:#8b5cf6;font-size:13px;letter-spacing:3px;margin-top:28px}
code{background:#0a0f1e;padding:2px 6px;border-radius:3px;color:#00f0ff}
.dev{display:inline-block;padding:4px 10px;border:1px solid #ffaa00;color:#ffaa00;font-size:11px;letter-spacing:2px;border-radius:3px}
pre{background:#0a0f1e;padding:14px;border-radius:4px;overflow:auto;font-size:12px;line-height:1.5}
ul{list-style:none;padding:0}
li{padding:4px 0;border-bottom:1px solid #1a2744}
.tier{padding:2px 8px;border-radius:2px;font-size:10px;letter-spacing:2px;border:1px solid}
.NONE{color:#3d4f6a;border-color:#1a2744}
.WATCH{color:#00f0ff;border-color:#00f0ff}
.SUSPECT{color:#ffaa00;border-color:#ffaa00}
.HOSTILE{color:#ff6b6b;border-color:#ff6b6b}
.LOCKOUT{color:#fff;background:#ff0044;border-color:#ff0044}
</style></head><body>
<h1>NEMESIS SENSOR</h1>
<span class="dev">DEV ONLY — NOT FOR DEPLOY</span>

<h2>WHAT</h2>
<p>Edge detection brain. One Durable Object per source IP holds the
escalation ledger; the Worker in front routes requests to the right DO
and returns the scored tier decision.</p>

<h2>TIERS</h2>
<ul>
<li><span class="tier NONE">NONE</span>&nbsp; score &lt; 0.3, request passes</li>
<li><span class="tier WATCH">WATCH</span>&nbsp; 0.3 ≤ score &lt; 0.6, request passes with alert header</li>
<li><span class="tier SUSPECT">SUSPECT</span>&nbsp; 0.6 ≤ score &lt; 0.8, 403 immediate</li>
<li><span class="tier HOSTILE">HOSTILE</span>&nbsp; 0.8 ≤ score &lt; 0.95, 403 + tarpit</li>
<li><span class="tier LOCKOUT">LOCKOUT</span>&nbsp; score ≥ 0.95, origin NEMESIS counter-strike dispatch</li>
</ul>

<h2>ENDPOINTS</h2>
<pre>POST /ingest          { ip, path, body? }
GET  /status/:ip      current ledger for one IP
POST /reset/:ip       clear one IP's ledger (dev)
GET  /rules           dump the rule table
GET  /                this page</pre>

<h2>STATUS</h2>
<p>Pure dev scaffold. <code>workers_dev = false</code>, no routes,
no account_id committed. Origin enforcement hook calls
<code>NEMESIS_ORIGIN/api/sensor-lockout</code> — stubbed today, will
ride Cloudflare Tunnel in real deploy.</p>
</body></html>`,
    { headers: { "Content-Type": "text/html; charset=utf-8" } },
  );
}

function getCallerIp(req: Request, url: URL): string {
  return (
    req.headers.get("CF-Connecting-IP") ??
    req.headers.get("X-Forwarded-For")?.split(",")[0].trim() ??
    url.searchParams.get("ip") ??
    "0.0.0.0"
  );
}

async function callDO(env: Env, ip: string, init: RequestInit, subpath: string): Promise<Response> {
  const id = env.IP_LEDGER.idFromName(ip);
  const stub = env.IP_LEDGER.get(id);
  return stub.fetch(`https://do/${subpath}`, init);
}

export default {
  async fetch(req: Request, env: Env, _ctx: ExecutionContext): Promise<Response> {
    const url = new URL(req.url);

    if (req.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          "Access-Control-Allow-Origin": "*",
          "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
          "Access-Control-Allow-Headers": "Content-Type",
        },
      });
    }

    if (req.method === "GET" && url.pathname === "/") return statusPage();

    if (req.method === "GET" && url.pathname === "/rules") {
      return json({
        threshold: THRESHOLD,
        rules: RULES.map((r) => ({
          id: r.id,
          family: r.family,
          pattern: r.pattern.source,
          weight: r.weight,
        })),
      });
    }

    if (req.method === "POST" && url.pathname === "/ingest") {
      const body = (await req.json().catch(() => null)) as
        | { ip?: string; path?: string; body?: string; line?: string }
        | null;
      if (!body) return json({ error: "invalid JSON" }, 400);
      const ip = body.ip ?? getCallerIp(req, url);
      const line = body.line ?? `${body.path ?? ""} ${body.body ?? ""}`.trim();
      if (!line) return json({ error: "missing path/body/line" }, 400);

      const doResp = await callDO(env, ip, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ip, line }),
      }, "ingest");

      // Read the DO body exactly once — the Response stream isn't
      // reusable, so we buffer into a string and parse/forward from that.
      const bodyText = await doResp.text();
      const parsed = JSON.parse(bodyText) as {
        tier: Tier;
        action: string;
        score: number;
        rules: { id: string; family: string }[];
      };

      // Translate the ledger decision into an HTTP response the caller
      // can act on (the "edge WAF" side of things).
      const code = {
        PASS: 200,
        ALERT: 200,
        BLOCK: 403,
        TARPIT: 403,
        LOCKOUT: 403,
      }[parsed.action as "PASS" | "ALERT" | "BLOCK" | "TARPIT" | "LOCKOUT"];

      return new Response(bodyText, {
        status: code ?? 200,
        headers: {
          "Content-Type": "application/json",
          "X-NEMESIS-Tier": parsed.tier,
          "X-NEMESIS-Action": parsed.action,
          "X-NEMESIS-Score": parsed.score.toFixed(3),
        },
      });
    }

    if (req.method === "GET" && url.pathname.startsWith("/status/")) {
      const ip = decodeURIComponent(url.pathname.slice("/status/".length));
      const doResp = await callDO(env, ip, { method: "GET" }, `status?ip=${encodeURIComponent(ip)}`);
      return new Response(await doResp.text(), {
        headers: { "Content-Type": "application/json" },
      });
    }

    if (req.method === "POST" && url.pathname.startsWith("/reset/")) {
      const ip = decodeURIComponent(url.pathname.slice("/reset/".length));
      const doResp = await callDO(env, ip, { method: "POST" }, "reset");
      return new Response(await doResp.text(), {
        headers: { "Content-Type": "application/json" },
      });
    }

    return json({ error: "not found", path: url.pathname }, 404);
  },
};

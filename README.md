# ShadowTrace — AI Endpoint Exposure Monitor

Finds, scores and helps reduce the security risk created by AI tools running on employee endpoints: unsanctioned AI apps, secrets pasted into prompts, exposed local model servers, over-privileged MCP servers, and AI coding agents touching credentials.

**Live demo:** `https://<your-username>.github.io/shadowtrace/`

## What is real and what is simulated

| Part | Status |
|---|---|
| Detection engine (9 rules, de-duplication, risk scoring) | Real code, runs in the browser |
| Prompt DLP scanner (regex + Luhn + entropy, redaction) | Real code, runs in the browser |
| Endpoint agent (`agent/shadowtrace_agent.py`) | Real: scans the machine it runs on |
| 36-endpoint fleet and 14 days of telemetry | **Synthetic**, generated from a fixed seed |
| Control effectiveness percentages in the what-if panel | **Assumptions**, not measurements |

## Components

1. **Endpoint agent** (Python, standard library only, read-only). Inventories running AI apps, local model servers and whether they are reachable beyond loopback, MCP server configs (shell/broad-filesystem capability, unpinned packages), plaintext AI API keys in shell profiles, and large model files. Records the *location and kind* of a secret, never its value.
2. **Detection engine**. Rules are data plus a predicate over one normalised event schema, so the same rules run on synthetic telemetry and on a real agent scan. Each rule maps to MITRE ATT&CK and the OWASP Top 10 for LLM Applications (2025) where a mapping honestly exists.
3. **Risk model**. Per endpoint: `100·(1−e^(−Σ/60))`, where Σ sums severity weight × recency decay (7-day half-life). Saturating, explainable, and cheap to recompute.
4. **Prompt DLP scanner**. Classifies text as ALLOW / REDACT / BLOCK / REVIEW and produces a redacted copy. Also flags prompt-injection phrasing and invisible characters in content an agent is about to read.
5. **What-if panel**. Toggle a control (web gateway block, inline DLP, EDR app control, etc.) and see projected fleet-risk reduction, to prioritise which control to ship first.

## Run it

```bash
# dashboard: just open the file, there is no build step and no dependency
open index.html

# scan your own machine, then click "Import agent scan" in the dashboard
python3 agent/shadowtrace_agent.py
```

## Host it free (GitHub Pages, about 2 minutes)

1. Create a public repo named `shadowtrace` on GitHub.
2. Upload `index.html`, `README.md` and the `agent/` folder (drag and drop on the repo page works, or `git push`).
3. Repo **Settings → Pages → Source: Deploy from a branch → main / (root) → Save**.
4. After about a minute the site is live at `https://<your-username>.github.io/shadowtrace/`.

Do **not** commit your own `shadowtrace_scan.json`; it describes your machine. Netlify Drop or Cloudflare Pages work the same way if you prefer.

## Security of the tool itself

- CSP `default-src 'none'`: the page cannot make any network request, so pasted prompts and imported scans cannot leave the tab.
- Imported scans are treated as untrusted: schema check, type allowlist, length caps, and every value is HTML-escaped before rendering.
- The agent is read-only, uses no third-party packages, and only connects to the machine's own addresses.

## Known limitations

- Regex DLP has false positives/negatives; production DLP adds exact-data matching and ML classifiers.
- Process-name matching is trivially evaded by renaming a binary; a real EDR would use signer/hash and behaviour.
- The agent sees a point-in-time snapshot, not a stream; it cannot see parent/child process chains (rule ST-007 only fires on the synthetic data).
- 5 of 10 OWASP LLM categories have no endpoint-side rule; the dashboard shows these as gaps on purpose.

## Next steps

- Emit agent findings as CrowdStrike Falcon custom IOAs / Zscaler URL categories instead of a JSON file.
- Calibrate control effectiveness from before/after detection counts.
- Add a browser-extension inventory (AI extensions with page-read permission).

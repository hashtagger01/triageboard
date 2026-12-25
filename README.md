# TriageBoard

**Live Demo:** [triageboard-alpha.vercel.app](https://triageboard-alpha.vercel.app/)

Full-stack Next.js and TypeScript workspace for triaging SOC alerts, AppSec findings, and vulnerability remediation workflows. Integrates directly with structured JSON reports exported by [soc-log-analyzer](https://github.com/hashtagger01/soc-log-analyzer).

## Architecture

```mermaid
flowchart LR
    CLI["soc-log-analyzer JSON / Manual Finding"] --> API["App Router API<br/>(/api/import · /api/incidents)"]
    API --> Val["Typed Schema & MITRE<br/>Technique Validation"]
    Val --> Store["Incident Store + Audit Trail<br/>(data/incidents.json · /tmp fallback)"]
    Store --> UI["Responsive Triage Table &<br/>Native &lt;dialog&gt; Workflow"]
    UI --> CSV["CSV Export<br/>(escapeCsvFormula Protected)"]
```

## Application Security & Design Controls

- **HTTP Hardening (`next.config.ts`):** Enforces `Content-Security-Policy` (`frame-ancestors 'none'`, `object-src 'none'`, `base-uri 'self'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, and `Permissions-Policy`.
- **Spreadsheet Formula-Injection Mitigation:** `escapeCsvFormula` neutralizes leading `=`, `+`, `-`, `@`, tab, and carriage-return characters prior to CSV download so exported log strings cannot execute formulas in Excel or Google Sheets.
- **Typed State Transitions & Audit Log:** Validates MITRE ATT&CK format (`T\d{4}`), CVSS bounds (`0.0–10.0`), and status workflows (`OPEN -> IN_REVIEW -> PATCHED -> VERIFIED`), appending timestamped actor entries per mutation.
- **Serverless-Safe Storage Fallback (`src/lib/store.ts`):** Uses writable local `data/incidents.json` for local/container runs and automatically switches to `os.tmpdir()` when running under read-only serverless environments.

## Local Development & Verification

```bash
npm install
npm test
npm run lint
npm run typecheck
npm run build
npm start
```

- Verified `4/4` unit tests (`node --test`), zero ESLint errors, zero TypeScript errors, and clean Next.js production build across `/`, `/api/health`, `/api/import`, `/api/incidents`, and `/api/incidents/[id]`.

## Author

Abhinav Kumar — B.Tech CSE (Cybersecurity), Quantum University  
[GitHub](https://github.com/hashtagger01) · [Portfolio](https://abhinav-cyber-portfolio.vercel.app/)

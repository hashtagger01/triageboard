# TriageBoard

Full-stack Next.js and TypeScript workspace for triaging SOC alerts, AppSec findings, and vulnerability remediation workflows. Integrates directly with JSON reports exported by [soc-log-analyzer](https://github.com/hashtagger01/soc-log-analyzer).

## Features

- **Full-Stack REST API (`/api/incidents`, `/api/import`, `/api/health`):** Typed request validation, workflow state tracking (`OPEN -> IN_REVIEW -> PATCHED -> VERIFIED`), and immutable per-incident audit logs.
- **Direct `soc-log-analyzer` Ingestion:** Paste JSON output from `soc-log-analyzer analyze --format json` to create tracked remediation items with MITRE ATT&CK technique mapping.
- **Application Security Hardening:**
  - Strict HTTP security headers (`Content-Security-Policy` with `frame-ancestors 'none'` and `object-src 'none'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Permissions-Policy`).
  - Spreadsheet formula-injection neutralization (`escapeCsvFormula`) on CSV exports (`=`, `+`, `-`, `@` prefix escaping).
  - Accessible native `<dialog>` workflows and container-responsive triage table.

## Local Development & Verification

```bash
npm install
npm test
npm run lint
npm run typecheck
npm run build
npm start
```

Open `http://localhost:3000`.

## Author

Abhinav Kumar — B.Tech CSE (Cybersecurity), Quantum University  
[GitHub](https://github.com/hashtagger01) · [Portfolio](https://abhinav-cyber-portfolio.vercel.app/)

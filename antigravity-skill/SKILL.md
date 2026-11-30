---
name: repo-auditor
description: >-
  Use this skill whenever the user asks to audit, review, inspect, or score a local repository
  or GitHub repository URL ("audit repo ini", "audit https://github.com/...", "cek celah keamanan
  & kualitas kode repo", "pakai repo-auditor"). Combines the deterministic Python scanner with
  parallel domain specialist subagents and generates a standalone Indonesian educational HTML report
  (with Audit Limitations & Manual QA Checklist) saved directly to the local Workspace Dashboard.
---

# Repo Auditor — Multi-Agent Hybrid Audit Workflow

This skill runs a 3-stage, zero-hallucination repository audit using the local tool at:
`C:\Users\Lenovo\.gemini\antigravity\scratch\repo-auditor`

## Step-by-Step Procedure

### Step 1 — Run Deterministic Scanner (Stage 1)
Identify the target (a local directory path OR a GitHub repository URL).
Run the deterministic scanner to generate a temporary `audit_facts.json` (store temporary files in `<Artifact Directory>/scratch/` or OS temp dir — never pollute the target repo):

```powershell
python "C:\Users\Lenovo\.gemini\antigravity\scratch\repo-auditor\audit.py" scan `
  --target "<TARGET_PATH_OR_GITHUB_URL>" `
  --out "<TEMP_DIR>\audit_facts.json"
```

*(Add `--run-tests` only if the user explicitly asks to execute the test suite.)*

Read `<TEMP_DIR>\audit_facts.json` to inspect:
- `stack` (frameworks, languages, `key_files`)
- `deterministic_findings` (exact file, line, rule_id, snippet)
- `structure` (`large_assets`, `env_status`)
- `dependencies` (CVE vulnerabilities)
- `manual_qa` (`detected_features` and auto-generated checklist)

### Step 2 — Parallel Multi-Agent Deep Analysis (Stage 2)
Read [rubric.md](./references/rubric.md) and [findings_schema.json](./references/findings_schema.json).

If the target is a local path (or if you temporarily inspect key files), launch up to **4 parallel `research` subagents** tailored to the detected stack:
1. **Security & Auth Auditor**: Verify deterministic security findings (list false positive IDs in `dismissed_deterministic_ids`), inspect auth/authorization (IDOR, missing middleware, privilege escalation), validation, CSRF, and secret handling.
2. **Business Logic & Code Quality Auditor**: Inspect core controllers/services/models for calculation/math errors, race conditions, error handling gaps, and maintainability issues.
3. **Database & Performance Auditor**: Inspect migrations/schemas, N+1 queries, missing indexes, unbounded queries, and asset bottlenecks.
4. **Frontend, UX & Manual QA Specialist**: Inspect views/components, SEO/a11y/responsive pitfalls, deployment readiness, and craft **repo-specific `extra_manual_checks`** telling the owner exactly what bugs static analysis cannot catch and what flows they must test manually.

*(Note: If the target was a remote GitHub URL that was auto-cleaned after Step 1 and you need to inspect source code deeply beyond `audit_facts.json`, shallow-clone it temporarily into `<TEMP_DIR>\inspect_repo`, run the subagents against it, and **always delete `<TEMP_DIR>\inspect_repo` before finishing** so 0 bytes remain on disk.)*

### Step 3 — Assemble Verified `ai_findings.json`
Synthesize all subagent outputs into `<TEMP_DIR>\ai_findings.json` strictly matching [findings_schema.json](./references/findings_schema.json):
- Set `"audit_mode": "antigravity"`.
- Write all explanations (`executive_summary`, `why_it_matters`, `fix_recommendation`, `extra_manual_checks`) in **friendly, educational Bahasa Indonesia** (explain *why* a bug is dangerous in plain language + real-world impact + concrete copy-paste fix).
- Deduplicate overlapping findings and put confirmed false positives from Stage 1 into `dismissed_deterministic_ids`.

### Step 4 — Render Standalone HTML & Save to Local Workspace Dashboard (Stage 3)
Run the renderer with `--save-workspace` so the report automatically appears as a folder in the user's Master Admin Dashboard (`http://127.0.0.1:8765`):

```powershell
python "C:\Users\Lenovo\.gemini\antigravity\scratch\repo-auditor\audit.py" render `
  --facts "<TEMP_DIR>\audit_facts.json" `
  --findings "<TEMP_DIR>\ai_findings.json" `
  --out "<OUTPUT_DIR>\laporan_audit_<SLUG>.html" `
  --save-workspace
```

### Step 5 — Report Summary to User
Present a concise summary:
- Overall Score `/100`, Grade (`A`–`F`), and count of `P0` / `P1` / `P2` / `P3` findings.
- Top 3 most urgent fixes.
- Highlight key items from **Checklist Tes Mandiri** that the repo owner should test manually.
- Provide clickable link to the generated HTML report and remind them it is already saved in their local Master Admin Dashboard (`python audit.py serve`).

---
name: repo-auditor
description: >-
  Use this skill whenever the user asks to audit, review, inspect, or score a local repository
  or GitHub repository URL ("audit repo ini", "audit https://github.com/...", "cek celah keamanan
  & kualitas kode repo", "pakai repo-auditor", "pakai repo doctor"). Runs the Repo Doctor v2
  Zero-Waste Stack Profiler + Strict Stack-Gated Deterministic Scanner + Checklist-Driven Multi-Agent
  Deep Analysis + Zero-Hallucination Evidence Verifier, producing a Domain-Grouped Retro Arcade/Clean/Dark
  HTML report with 20 Launch Security Checks Scorecard, Audit Diff, and AI_REMEDIATION_PACK.md.
---

# Repo Doctor v4.1 — Zero-Waste Holistic & Resilience Audit Workflow

This skill runs a 4-stage, zero-hallucination, token-efficient repository audit using the local tool at:
`C:\Users\Lenovo\.gemini\antigravity\scratch\repo-auditor`

## Step-by-Step Procedure

### Step 1 — Zero-Token Deterministic Profiling & Scan (Stage 1)
Run the deterministic scanner to generate a temporary `audit_facts.json` (store temp files in `<Artifact Directory>/scratch/` — never pollute the target repo):

```powershell
python "C:\Users\Lenovo\.gemini\antigravity\scratch\repo-auditor\audit.py" scan `
  --target "<TARGET_PATH_OR_GITHUB_URL>" `
  --out "<TEMP_DIR>\audit_facts.json"
```

Read `<TEMP_DIR>\audit_facts.json` and inspect:
- `stack.active_stacks` & `stack.excluded_stacks` (**NEVER** waste time checking excluded stacks!)
- `stack.recommended_subagents` (spawn **ONLY** the needed subagents — e.g. 2 for Python CLI, 3–4 for fullstack/mobile apps!)
- `stack.dossier.by_domain` & `stack.dossier.top_risk_files` (pre-ranked priority entry points so subagents do NOT meander!)
- `deterministic_findings` (exact file, line, rule_id, confidence, check_no, snippet)
- `architecture`, `inventory` (routes + DB tables), and `resilience` (offline/CDN, timeout, concurrency, rate-limit signals)
- `scan_signals` (Git history scan, upload hardening level)

### Step 2 — Token-Efficient, Checklist-Driven Parallel Subagents (Stage 2)
Read [rubric.md](./references/rubric.md) and [findings_schema.json](./references/findings_schema.json).

If the target was a remote GitHub URL (auto-cleaned after Step 1) and deep code reading is needed, clone temporarily into `<TEMP_DIR>\inspect_repo` (`--depth 1`), run the subagents against it, and **ALWAYS delete `<TEMP_DIR>\inspect_repo` immediately after Stage 3 verification** so 0 bytes remain on disk!

Launch **ONLY the subagents listed in `stack.recommended_subagents`** in parallel:
1. **Security & 20-Check Auditor (`security_auth_20check`)**:
   - Assigned Checks: **#1–#20** (especially semantic checks #7 validasi, #8 sanitasi, #11 server-side auth, #12 IDOR, #13 role admin, #16–#18 password/session/reset, #19–#20 upload).
   - Start from `stack.dossier.by_domain.security` + verify/dismiss deterministic security candidates. You MAY read full files & trace cross-file (Controller → Policy → Model) whenever needed to avoid context blindness!
   - **MUST return `check_results`** (`check_no`, `status`: `PASS|FAIL|PARTIAL|N/A`, `evidence`: `[{file, line, note}]`).
2. **Business Logic, Architecture & Product Gap Auditor (`logic_vibecode`)**:
   - Start from `stack.dossier.by_domain.logic` + `ops`. Check money math, negative values, race conditions (`lockForUpdate`/transactions), idempotency, state machines, God files/duplication, Potemkin UI/dead wiring, mock data in prod, silent catches, and **missing essential user/product features (`product_gaps`)**.
3. **Database & Performance Auditor (`database_performance`)** *(only if `database` in `active_domains`)*:
   - Start from `stack.dossier.by_domain.database`. Check N+1 queries, missing indexes, cross-file `SoftDeletes + UNIQUE` conflicts, migration `down()` completeness, unbounded `::all()`, and caching invalidation.
4. **Frontend / Mobile UX, Resilience & QA Specialist (`frontend_ux_qa` or `mobile_ux_qa`)** *(only if `frontend` in `active_domains`)*:
   - Start from `stack.dossier.by_domain.frontend`. Check WCAG a11y, SEO, Core Web Vitals, offline/CDN-down resilience, low-end 320px/3G readiness, `wire:poll` without `.visible`, mobile secure storage (Flutter/RN), and produce **repo-specific `extra_manual_checks`**. Set `"browser_tested": true` ONLY if a real browser was actually opened.

### Step 3 — Assemble `ai_findings.json` with Zero-Hallucination Precision
Synthesize subagent outputs into `<TEMP_DIR>\ai_findings.json` matching [findings_schema.json](./references/findings_schema.json):
- Set `"audit_mode": "antigravity"` and `"browser_tested": true|false` honestly.
- Include `"check_results"` covering the 20 Launch Security Checks verified by AI.
- Include `product_gaps` (`essential` & `recommended`), `executive_qa`, and enrich `critical_questions` (offline/internet-mati/CDN-down, third-party API timeout, concurrency/double-click, low-end mobile/3G, 10x–100x scale, disaster recovery/rollback, and `.env` privacy — NEVER ask users to commit private `.env` files!).
- Include `domain` (`security|logic|database|frontend|ops`), `confidence` (`High|Medium|Low`), `check_no`, `owasp`, `cwe`, `why_it_matters` (friendly Bahasa Indonesia), `why_technical` (Senior Dev mode), `fix_recommendation`, `fix_code`, `anti_regression`, and `verify_cmd`.
- Put confirmed false positive IDs from Stage 1 into `dismissed_deterministic_ids`.

### Step 4 — Verify Against Disk, Render HTML v2 + Remediation Pack, Save to Workspace (Stage 3)
Pass `--repo-root` (while local path or temp clone still exists!) so **Zero-Hallucination Evidence Verifier** checks every AI file/line/snippet on disk before scoring:

```powershell
python "C:\Users\Lenovo\.gemini\antigravity\scratch\repo-auditor\audit.py" render `
  --facts "<TEMP_DIR>\audit_facts.json" `
  --findings "<TEMP_DIR>\ai_findings.json" `
  --repo-root "<LOCAL_OR_TEMP_REPO_PATH>" `
  --out "<OUTPUT_DIR>\laporan_audit_<SLUG>.html" `
  --emit-remediation "<OUTPUT_DIR>\AI_REMEDIATION_PACK_<SLUG>.md" `
  --save-workspace
```

Then immediately delete any temporary `<TEMP_DIR>\inspect_repo` clone!

### Step 5 — Concise Summary to User
Report:
- Overall Score `/100`, Grade (`A`–`F`), Launch Gate (`READY` / `WARN` / `BLOCKED`), 20-Check Scorecard pass rate, and P0–P3 counts.
- Top 3 urgent fixes + reminder that every card in the HTML report has a **1-click `🤖 Salin Prompt untuk AI`** button and downloadable **`AI_REMEDIATION_PACK.md`**.
- Clickable links to the HTML report and Remediation Pack.

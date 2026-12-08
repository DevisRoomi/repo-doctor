"""Objective 5-Domain Confidence-Weighted Scoring Engine v2, Launch Gate, Vibe-Code Health Meter, and AI+Det Merger."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .config import (
    CONFIDENCE_MULTIPLIERS,
    CONFIDENCE_ORDER,
    DOMAIN_ICONS,
    DOMAIN_LABELS,
    DOMAIN_ORDER,
    DOMAIN_SHORT_LABELS,
    DOMAIN_WEIGHTS,
    MAX_PENALTY_HITS_PER_RULE,
    PRIORITY_ORDER,
    RULESET_VERSION,
    SEVERITY_ORDER,
    SEVERITY_PENALTIES,
    grade_from_score,
)
from .diff_engine import compute_audit_diff
from .rules.registry import get_rule
from .scorecard import build_scorecard
from .verifier import verify_ai_payload


def _normalize_domain(raw: str) -> str:
    val = (raw or "").strip().lower()
    if val in DOMAIN_WEIGHTS:
        return val
    if "sec" in val or "auth" in val:
        return "security"
    if "db" in val or "data" in val or "perf" in val:
        return "database"
    if "ops" in val or "prod" in val or "devops" in val or "supply" in val or "ci" in val or "docker" in val:
        return "ops"
    if "front" in val or "ui" in val or "ux" in val or "a11y" in val or "seo" in val or "mobile" in val:
        return "frontend"
    return "logic"


def _normalize_severity(raw: str) -> str:
    mapping = {
        "critical": "Critical",
        "high": "High",
        "medium": "Medium",
        "moderate": "Medium",
        "low": "Low",
        "info": "Info",
    }
    return mapping.get((raw or "").strip().lower(), "Medium")


def _normalize_priority(raw: str, severity: str) -> str:
    val = (raw or "").strip().upper()
    if val in PRIORITY_ORDER:
        return val
    fallback = {"Critical": "P0", "High": "P1", "Medium": "P2", "Low": "P3", "Info": "P3"}
    return fallback.get(severity, "P2")


def _normalize_confidence(raw: str) -> str:
    val = (raw or "").strip().capitalize()
    return val if val in CONFIDENCE_MULTIPLIERS else "High"


def _estimate_total_effort(findings: list[dict[str, Any]]) -> str:
    mins = 0
    for f in findings:
        p = f.get("priority", "P2")
        mins += 25 if p == "P0" else (15 if p == "P1" else (10 if p == "P2" else 5))
    if mins == 0:
        return "0 menit (siap jalan)"
    if mins < 60:
        return f"~{mins} menit"
    hours = round(mins / 60, 1)
    if hours <= 8:
        return f"~{hours} jam"
    days = round(hours / 6, 1)
    return f"~{days} hari kerja"


def _build_coverage_info(facts: dict[str, Any], ai: dict[str, Any]) -> dict[str, Any]:
    tests_info = facts.get("tests") or {}
    live_meta = ((facts.get("scan_signals") or {}).get("live_probe") or {})
    tests_ran = bool(tests_info.get("ran"))
    browser_tested = bool(live_meta.get("ran") or ai.get("browser_tested"))
    pct = 75 + (15 if tests_ran else 0) + (10 if browser_tested else 0)
    if tests_ran and browser_tested:
        label = "100% Terverifikasi (Static + Test + Runtime)"
    elif tests_ran:
        label = f"{pct}% Terverifikasi (Static + Test · Browser Belum Diuji)"
    elif browser_tested:
        label = f"{pct}% Terverifikasi (Static + Live/Browser · Test Suite Belum Diuji)"
    else:
        label = "75% Terverifikasi (Static Only · Test & Browser Belum Diuji)"
    return {
        "coverage_pct": pct,
        "static_verified": True,
        "tests_executed": tests_ran,
        "tests_passed": tests_info.get("passed"),
        "browser_runtime_tested": browser_tested,
        "label": label,
    }


def _build_executive_qa(
    facts: dict[str, Any],
    overall_score: int,
    overall_grade: str,
    launch_gate: dict[str, Any],
    findings: list[dict[str, Any]],
    scorecard: dict[str, Any],
    coverage: dict[str, Any],
    arch_meta: dict[str, Any],
    ai: dict[str, Any],
) -> list[dict[str, str]]:
    ai_qa = ai.get("executive_qa")
    if isinstance(ai_qa, list) and ai_qa:
        cleaned = []
        for item in ai_qa[:25]:
            if isinstance(item, dict) and item.get("q") and item.get("a"):
                cleaned.append({"q": str(item["q"]).strip(), "a": str(item["a"]).strip()})
        if cleaned:
            return cleaned

    inv = facts.get("inventory") or {}
    stack = facts.get("stack") or {}
    tests_info = facts.get("tests") or {}
    p0_list = [f for f in findings if f["priority"] == "P0"]
    top_p0 = p0_list[0]["title"] if p0_list else "Tidak ada temuan darurat P0."
    god_cnt = int(arch_meta.get("god_files_count") or 0)
    dup_cnt = int(arch_meta.get("duplication_count") or 0)

    return [
        {
            "q": "Apakah repositori ini sudah layak dirilis ke production?",
            "a": f"Status Launch Gate: {launch_gate['status']} ({launch_gate['badge']}). Skor {overall_score}/100 (Grade {overall_grade}) dengan cakupan verifikasi {coverage['coverage_pct']}%.",
        },
        {
            "q": "Apa masalah paling berbahaya / mendesak (P0) yang ditemukan?",
            "a": top_p0 if not p0_list else f"Terdapat {len(p0_list)} temuan P0. Prioritas #1: {top_p0} ({p0_list[0]['file']}:{p0_list[0]['line']}).",
        },
        {
            "q": "Bagaimana hasil 20 Launch Security Checks?",
            "a": f"{scorecard['counts']['PASS']}/{scorecard['applicable_count']} cek berstatus PASS, {scorecard['counts']['FAIL']} FAIL, dan {scorecard['counts']['PARTIAL']} PARTIAL.",
        },
        {
            "q": "Seberapa rapi struktur & maintainability kode (God File / Duplikasi)?",
            "a": f"Skor Maintainability: {arch_meta.get('score', 100)}/100 (Grade {arch_meta.get('grade', 'A')}). Terdeteksi {god_cnt} God File dan {dup_cnt} pola duplikasi lintas file.",
        },
        {
            "q": "Berapa route dan tabel database yang terdeteksi otomatis?",
            "a": f"Terinventaris {inv.get('routes_count', 0)} route dan {inv.get('db_tables_count', 0)} tabel skema database pada stack {', '.join(stack.get('frameworks') or ['-'])}.",
        },
        {
            "q": "Apakah test suite dan browser UI sudah dijalankan pada audit ini?",
            "a": (
                f"Test suite: {'Sudah jalan' if tests_info.get('ran') else 'Belum dijalankan (--run-tests)'}. "
                f"Browser/Runtime UI: {'Sudah diuji' if coverage['browser_runtime_tested'] else 'Belum diuji (domain Frontend berstatus Static Only)'}."
            ),
        },
    ]


def _build_critical_questions(
    facts: dict[str, Any],
    findings: list[dict[str, Any]],
    ai: dict[str, Any],
) -> list[dict[str, str]]:
    """Builds evidence-backed Critical Real-World Stress-Test Questions (offline, CDN down, concurrency, scale, DR, etc.)."""
    res = facts.get("resilience") or {}
    inv = facts.get("inventory") or {}
    env_st = (facts.get("structure") or {}).get("env_status") or {}
    rule_ids = {f.get("rule_id", "") for f in findings}
    questions: list[dict[str, str]] = []

    # 1. Offline / Internet Mati & CDN Down
    cdn_cnt = int(res.get("external_cdn_count") or 0)
    has_sw = bool(res.get("has_service_worker"))
    cdn_files = res.get("cdn_files") or []
    if has_sw and cdn_cnt == 0:
        off_status = "READY"
        off_ans = "Sudah ada Service Worker/offline handler dan tidak bergantung pada CDN eksternal — aset inti tetap bisa dimuat saat internet putus."
        off_rec = "Pastikan strategi cache Service Worker memperbarui aset terbaru (stale-while-revalidate) dan uji mode Offline di DevTools."
    elif cdn_cnt > 0:
        off_status = "RISKY"
        sample_f = f" (contoh: {', '.join(cdn_files[:2])})" if cdn_files else ""
        off_ans = (
            f"TIDAK bisa jalan penuh saat internet mati/CDN down: terdeteksi {cdn_cnt} dependensi CDN eksternal{sample_f} "
            f"dan {'belum ada' if not has_sw else 'memerlukan internet untuk CDN meski ada'} Service Worker/PWA."
        )
        off_rec = "Self-host aset kritis (CSS/JS/font lokal via Vite/public) dan tambahkan fallback offline atau Service Worker jika aplikasi butuh jalan di jaringan tidak stabil."
    else:
        off_status = "PARTIAL"
        off_ans = "Tidak terdeteksi CDN eksternal (aman jika CDN publik down / berjalan di LAN lokal), tetapi belum ada Service Worker/PWA untuk mode benar-benar offline di browser."
        off_rec = "Tambahkan halaman fallback offline sederhana atau Service Worker jika pengguna sering membuka aplikasi di sinyal putus-nyambung."
    questions.append(
        {
            "id": "CRIT-OFFLINE",
            "category": "Offline & CDN Down",
            "status": off_status,
            "question": "Apakah web/aplikasi ini bisa tetap jalan atau tampil rapi saat internet mati atau CDN eksternal down?",
            "answer": off_ans,
            "recommendation": off_rec,
        }
    )

    # 2. Third-Party API Failure / Timeout
    out_cnt = int(res.get("outbound_http_count") or 0)
    out_timeout = bool(res.get("outbound_with_timeout"))
    if out_cnt == 0:
        tp_status = "N/A"
        tp_ans = "Tidak terdeteksi panggilan HTTP ke API pihak ketiga secara langsung di kode utama."
        tp_rec = "Jika nanti menambah integrasi API (Payment/WA/AI), wajib pasang timeout eksplisit dan try/catch fallback."
    elif out_timeout:
        tp_status = "PARTIAL"
        tp_ans = f"Terdeteksi panggilan HTTP eksternal di {out_cnt} file dan sudah ada sinyal timeout/retry di kode. Tetap pastikan UI menampilkan pesan ramah saat API down."
        tp_rec = "Simulasikan API timeout/503 untuk memastikan halaman tidak ikut crash HTTP 500."
    else:
        tp_status = "RISKY"
        tp_files = ", ".join((res.get("outbound_http_files") or [])[:3])
        tp_ans = f"Terdeteksi panggilan HTTP eksternal di {out_cnt} file ({tp_files}) TANPA pola timeout/AbortController/retry yang jelas — jika layanan pihak ketiga hang, request server/UI bisa ikut macet."
        tp_rec = "Pasang batas waktu tegas (misal Http::timeout(8) atau AbortController 8 detik) + fallback graceful jika API eksternal gagal."
    questions.append(
        {
            "id": "CRIT-THIRD-PARTY",
            "category": "API Pihak Ketiga Down",
            "status": tp_status,
            "question": "Jika API pihak ketiga (AI / Payment / Email / WA) timeout atau limit habis, apakah aplikasi crash 500 atau tetap aman?",
            "answer": tp_ans,
            "recommendation": tp_rec,
        }
    )

    # 3. Concurrency / Race Condition
    tx_cnt = int(res.get("transactional_files_count") or 0)
    has_conc = bool(res.get("has_concurrency_guard"))
    if tx_cnt == 0:
        cc_status = "N/A"
        cc_ans = "Tidak terdeteksi alur transaksi kritis (checkout/pembayaran/saldo/stok) di kode."
        cc_rec = "Jika menambah fitur transaksi atau kuota terbatas, bungkus operasi mutasi dengan DB transaction."
    elif has_conc:
        cc_status = "READY"
        cc_ans = f"Terdeteksi {tx_cnt} file terkait transaksi dan kode sudah menggunakan guard transaksi/locking (DB::transaction / lockForUpdate)."
        cc_rec = "Pastikan webhook pembayaran atau tombol submit juga idempotent (mencegah double-submit saat klik 2x)."
    else:
        cc_status = "RISKY"
        cc_ans = f"Terdeteksi {tx_cnt} file terkait order/pembayaran/stok/saldo TANPA pola DB::transaction atau lockForUpdate — rawan double-order / saldo minus jika 2 user klik bersamaan."
        cc_rec = "Bungkus operasi baca-lalu-ubah dengan DB::transaction() + lockForUpdate() serta disable tombol submit saat sedang memproses."
    questions.append(
        {
            "id": "CRIT-CONCURRENCY",
            "category": "Concurrency & Race Condition",
            "status": cc_status,
            "question": "Apa yang terjadi jika 2 user menekan checkout, klaim, atau edit data yang sama di detik yang sama?",
            "answer": cc_ans,
            "recommendation": cc_rec,
        }
    )

    # 4. Low-End Mobile & Slow Network (3G / 320px)
    large_assets = [f for f in findings if f.get("rule_id") == "ASSET-LARGE-FILE"]
    slow_flags = [r for r in ("PERF-VIDEO-AUTOPLAY-MOBILE", "PERF-WIRE-POLL-NO-VISIBLE") if r in rule_ids]
    has_lazy = bool(res.get("has_lazy_loading"))
    if large_assets or slow_flags:
        mob_status = "RISKY"
        mob_ans = (
            f"Rawan berat di HP low-end / jaringan 3G: ditemukan {len(large_assets)} aset media besar "
            f"{'dan sinyal beban background/autoplay (' + ', '.join(slow_flags) + ')' if slow_flags else ''}."
        )
        mob_rec = "Kompres gambar ke WebP (<200 KB), tambahkan loading=\"lazy\", tunda video autoplay di mobile, dan pakai .visible pada wire:poll."
    elif has_lazy:
        mob_status = "READY"
        mob_ans = "Tidak ada aset media raksasa atau polling boros yang terdeteksi, serta sudah menerapkan lazy-loading/code-splitting."
        mob_rec = "Tetap uji tampilan di lebar layar 320px–375px pada browser nyata (Chrome DevTools Throttle Slow 3G)."
    else:
        mob_status = "PARTIAL"
        mob_ans = "Ukuran aset terpantau aman, namun belum terdeteksi pola lazy-loading gambar/komponen secara eksplisit."
        mob_rec = "Tambahkan loading=\"lazy\" pada gambar di bawah lipatan (below-the-fold) dan cek responsivitas 320px."
    questions.append(
        {
            "id": "CRIT-LOW-END-3G",
            "category": "HP Low-End & Sinyal Lemot",
            "status": mob_status,
            "question": "Apakah aplikasi tetap cepat dan tidak berantakan di HP murah (layar 320px) dengan sinyal 3G lemot?",
            "answer": mob_ans,
            "recommendation": mob_rec,
        }
    )

    # 5. Scale 10x-100x Data
    scale_issues = [f for f in findings if f.get("rule_id") in {"LARAVEL-UNBOUNDED-ALL", "LARAVEL-BLADE-QUERY", "DB-FK-NO-INDEX"}]
    has_pag = bool(res.get("has_pagination"))
    if scale_issues:
        sc_status = "RISKY"
        sc_ans = f"Berisiko melambat saat data menembus ribuan baris: terdeteksi {len(scale_issues)} pola query berat (::all() tanpa pagination / query di loop / FK tanpa index)."
        sc_rec = "Ganti ::all() dengan paginate(15), gunakan Eager Loading with([...]), dan tambahkan index pada kolom relasi/filter."
    elif inv.get("db_tables_count", 0) == 0:
        sc_status = "N/A"
        sc_ans = "Proyek tidak memiliki skema database relasional yang besar (static/frontend app)."
        sc_rec = "Jaga ukuran bundle JavaScript dan optimasi aset statis."
    elif has_pag:
        sc_status = "READY"
        sc_ans = "Sudah menggunakan pagination/limit dan tidak ditemukan pola ::all() atau N+1 deterministik."
        sc_rec = "Tambahkan composite index untuk kolom yang sering di-filter (misal status + created_at) saat data tumbuh."
    else:
        sc_status = "PARTIAL"
        sc_ans = f"Terdapat {inv.get('db_tables_count', 0)} tabel DB namun belum terlihat pemakaian pagination eksplisit pada daftar data."
        sc_rec = "Terapkan paginate() pada seluruh halaman daftar/admin agar tidak memuat semua baris sekaligus."
    questions.append(
        {
            "id": "CRIT-SCALE-10K",
            "category": "Skala 10x–100x Data",
            "status": sc_status,
            "question": "Jika jumlah data tumbuh menjadi 10.000+ baris, apakah aplikasi tetap cepat atau berisiko lemot / Out-Of-Memory?",
            "answer": sc_ans,
            "recommendation": sc_rec,
        }
    )

    # 6. Disaster Recovery & Rollback
    dr_issues = [r for r in ("DB-SOFTDELETE-UNIQUE-CONFLICT", "DB-MIGRATION-DOWN-INCOMPLETE", "DB-TX-NO-SOFTDELETE") if r in rule_ids]
    if inv.get("db_tables_count", 0) == 0:
        dr_status = "N/A"
        dr_ans = "Tidak menggunakan tabel database migrasi lokal sehingga risiko rollback skema DB minimal."
        dr_rec = "Pastikan repo memakai Git tag/release agar rollback deployment frontend bisa 1 klik."
    elif dr_issues:
        dr_status = "RISKY"
        dr_ans = f"Ada celah pemulihan data/rollback: terdeteksi {', '.join(dr_issues)}."
        dr_rec = "Berikan SoftDeletes pada tabel transaksi, selesaikan konflik UNIQUE+SoftDeletes, lengkapi down() migration, dan jadwalkan backup DB harian."
    else:
        dr_status = "PARTIAL"
        dr_ans = "Skema migrasi tidak menunjukkan blocker rollback deterministik, tetapi strategi backup otomatis & restore test tetap wajib disiapkan di server."
        dr_rec = "Uji restore backup database minimal 1x sebelum launch agar yakin backup benar-benar bisa dipakai."
    questions.append(
        {
            "id": "CRIT-DISASTER-RECOVERY",
            "category": "Backup & Rollback",
            "status": dr_status,
            "question": "Jika data terhapus tidak sengaja atau deploy terbaru bermasalah, apakah bisa di-restore dan rollback dengan aman?",
            "answer": dr_ans,
            "recommendation": dr_rec,
        }
    )

    # 7. Privasi .env & Kebocoran Rahasia
    if env_st.get("env_tracked_in_git") or "GIT-ENV-TRACKED" in rule_ids:
        pr_status = "RISKY"
        pr_ans = "BAHAYA: File .env asli ikut ter-track di Git! Repo Doctor TIDAK mewajibkan upload .env asli — justru melarangnya keras."
        pr_rec = "Hapus .env dari Git (git rm --cached .env), rotasi semua password/API key, dan simpan hanya template kosong di .env.example."
    elif "DOC-ENV-PROD-TRAP" in rule_ids:
        pr_status = "PARTIAL"
        pr_ans = "File .env asli aman (tidak masuk Git). Hanya ada catatan default development di template .env.example yang perlu diperhatikan saat deploy production."
        pr_rec = "Pastikan di server production APP_DEBUG=false, SESSION_SECURE_COOKIE=true, dan MAIL_MAILER memakai SMTP sungguhan."
    else:
        pr_status = "READY"
        pr_ans = "Aman — file .env asli tidak ter-commit ke Git dan tidak ada kebocoran rahasia yang wajib diunggah."
        pr_rec = "Tetap jaga .env di .gitignore dan simpan secret production hanya di dashboard hosting / secret manager."
    questions.append(
        {
            "id": "CRIT-ENV-PRIVACY",
            "category": "Privasi & .env",
            "status": pr_status,
            "question": "Apakah rahasia (.env, password, API key) aman dan tidak terpaksa ikut ter-upload ke repository?",
            "answer": pr_ans,
            "recommendation": pr_rec,
        }
    )

    # Merge any AI-supplied critical_questions (override by id or append new ones)
    ai_crit = ai.get("critical_questions")
    if isinstance(ai_crit, list) and ai_crit:
        by_id = {q["id"]: i for i, q in enumerate(questions)}
        for idx, item in enumerate(ai_crit[:10]):
            if not isinstance(item, dict) or not item.get("question") or not item.get("answer"):
                continue
            cid = str(item.get("id") or f"CRIT-AI-{idx + 1:02d}")
            entry = {
                "id": cid,
                "category": str(item.get("category") or "Analisis Kritis AI"),
                "status": str(item.get("status") or "PARTIAL").upper(),
                "question": str(item["question"]).strip(),
                "answer": str(item["answer"]).strip(),
                "recommendation": str(item.get("recommendation") or "").strip(),
            }
            if cid in by_id:
                questions[by_id[cid]] = entry
            else:
                questions.append(entry)

    return questions


def merge_and_score(
    facts: dict[str, Any],
    ai_payload: dict[str, Any] | None = None,
    *,
    repo_root: Path | None = None,
    previous_snapshot: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Merges deterministic + verified AI findings, separates Low-confidence candidates,
    calculates 5-domain confidence-weighted scores (with smart N/A redistribution),
    builds the 20-Check Scorecard, Launch Readiness Gate, Vibe-Code Health Meter, and Audit Diff.
    """
    det_list = facts.get("deterministic_findings") or []
    valid_det_ids = {str(d.get("id")) for d in det_list if d.get("id")}
    ai, verification_report = verify_ai_payload(
        ai_payload,
        repo_root=repo_root,
        valid_deterministic_ids=valid_det_ids,
    )
    dismissed = set(ai.get("dismissed_deterministic_ids") or [])

    all_merged: list[dict[str, Any]] = []
    seen_loc_keys: set[tuple[str, int, str]] = set()

    # 1. Include AI findings first (higher semantic fidelity & richer educational prose)
    for idx, item in enumerate(ai.get("findings") or []):
        sev = _normalize_severity(item.get("severity", "Medium"))
        dom = _normalize_domain(item.get("domain", "logic"))
        prio = _normalize_priority(item.get("priority", ""), sev)
        conf = _normalize_confidence(item.get("confidence", "High"))
        fpath = str(item.get("file", "")).strip() or "(umum)"
        line_no = max(1, int(item.get("line") or 1))
        rule_id = str(item.get("rule_id") or f"AI-{idx + 1:03d}")
        fid = str(item.get("id") or f"AI-{idx + 1:03d}")
        reg = get_rule(rule_id)
        loc_key = (fpath.lower(), line_no, dom)
        seen_loc_keys.add(loc_key)
        all_merged.append(
            {
                "id": fid,
                "rule_id": rule_id,
                "domain": dom,
                "severity": sev,
                "priority": prio,
                "confidence": conf,
                "check_no": item.get("check_no") if item.get("check_no") is not None else (reg.check_no if reg else None),
                "owasp": str(item.get("owasp") or (reg.owasp_2025 if reg else "")),
                "cwe": str(item.get("cwe") or (reg.cwe if reg else "")),
                "pillar": str(item.get("pillar") or (reg.pillar if reg else dom)),
                "title": str(item.get("title", "Temuan Audit")),
                "file": fpath,
                "line": line_no,
                "snippet": str(item.get("snippet") or item.get("evidence_snippet") or ""),
                "why_it_matters": str(item.get("why_it_matters", "")),
                "why_technical": str(item.get("why_technical") or ""),
                "fix_recommendation": str(item.get("fix_recommendation", "")),
                "fix_code": str(item.get("fix_code", "")),
                "effort": str(item.get("effort") or ""),
                "anti_regression": str(item.get("anti_regression") or ""),
                "verify_cmd": str(item.get("verify_cmd") or ""),
                "verification_status": str(item.get("verification_status") or "NOT_DISK_CHECKED"),
                "verification_note": str(item.get("verification_note") or ""),
                "source": "ai",
            }
        )

    # 2. Append deterministic findings unless dismissed or duplicated at same file:line:domain
    for det in det_list:
        if det.get("id") in dismissed:
            continue
        dom = _normalize_domain(det.get("domain", "logic"))
        loc_key = (str(det.get("file", "")).lower(), int(det.get("line") or 1), dom)
        if loc_key in seen_loc_keys:
            continue
        seen_loc_keys.add(loc_key)
        sev = _normalize_severity(det.get("severity", "Medium"))
        conf = _normalize_confidence(det.get("confidence", "High"))
        reg = get_rule(str(det.get("rule_id") or ""))
        all_merged.append(
            {
                **det,
                "domain": dom,
                "severity": sev,
                "priority": _normalize_priority(det.get("priority", ""), sev),
                "confidence": conf,
                "check_no": det.get("check_no") if det.get("check_no") is not None else (reg.check_no if reg else None),
                "owasp": str(det.get("owasp") or (reg.owasp_2025 if reg else "")),
                "cwe": str(det.get("cwe") or (reg.cwe if reg else "")),
                "pillar": str(det.get("pillar") or (reg.pillar if reg else dom)),
                "verification_status": "DETERMINISTIC",
                "verification_note": "",
                "source": det.get("source", "deterministic"),
            }
        )

    # Sort consistently: Priority (P0->P3), Severity (Critical->Info), Confidence (High->Low), File
    sort_key = lambda x: (
        PRIORITY_ORDER.get(x["priority"], 9),
        SEVERITY_ORDER.get(x["severity"], 9),
        CONFIDENCE_ORDER.get(x["confidence"], 9),
        x["file"],
        x["line"],
    )
    all_merged.sort(key=sort_key)

    # Separate active scored findings (High + Medium) vs Low-confidence candidates ("Perlu Dicek")
    findings = [f for f in all_merged if f["confidence"] != "Low"]
    candidates = [f for f in all_merged if f["confidence"] == "Low"]

    # Smart Active Domains & N/A Weight Redistribution
    stack_active_domains = set((facts.get("stack") or {}).get("active_domains") or DOMAIN_ORDER)
    effective_active: dict[str, bool] = {}
    for dom in DOMAIN_ORDER:
        dom_has_hits = any(f["domain"] == dom for f in findings)
        effective_active[dom] = (dom in stack_active_domains) or dom_has_hits

    active_weight_sum = sum(DOMAIN_WEIGHTS[d] for d in DOMAIN_ORDER if effective_active[d]) or 1.0

    # Domain scoring with Confidence Weighting + Cap per rule_id (max 3 hits per rule)
    domain_scores: dict[str, dict[str, Any]] = {}
    for dom in DOMAIN_ORDER:
        dom_findings = [f for f in findings if f["domain"] == dom]
        rule_hit_counter: dict[str, int] = {}
        penalty = 0.0
        for f in dom_findings:
            rid = f["rule_id"]
            cnt = rule_hit_counter.get(rid, 0)
            if cnt >= MAX_PENALTY_HITS_PER_RULE:
                continue
            rule_hit_counter[rid] = cnt + 1
            base_pen = SEVERITY_PENALTIES.get(f["severity"], 0)
            mult = CONFIDENCE_MULTIPLIERS.get(f["confidence"], 1.0)
            penalty += base_pen * mult

        is_na = not effective_active[dom]
        eff_weight = 0.0 if is_na else (DOMAIN_WEIGHTS[dom] / active_weight_sum)
        score = 100 if is_na else max(0, round(100 - penalty))
        dom_prio = {k: 0 for k in ("P0", "P1", "P2", "P3")}
        for f in dom_findings:
            dom_prio[f["priority"]] = dom_prio.get(f["priority"], 0) + 1

        domain_scores[dom] = {
            "key": dom,
            "label": DOMAIN_LABELS[dom],
            "short_label": DOMAIN_SHORT_LABELS[dom],
            "icon": DOMAIN_ICONS[dom],
            "weight_pct": round(eff_weight * 100),
            "score": score,
            "grade": "N/A" if is_na else grade_from_score(score),
            "is_na": is_na,
            "runtime_untested": False,
            "count": len(dom_findings),
            "priority_counts": dom_prio,
        }

    coverage = _build_coverage_info(facts, ai)
    if not domain_scores["frontend"]["is_na"] and not coverage["browser_runtime_tested"]:
        domain_scores["frontend"]["runtime_untested"] = True

    overall_score = round(
        sum(
            domain_scores[d]["score"] * (0.0 if domain_scores[d]["is_na"] else (DOMAIN_WEIGHTS[d] / active_weight_sum))
            for d in DOMAIN_ORDER
        )
    )
    overall_grade = grade_from_score(overall_score)

    severity_counts = {k: 0 for k in ("Critical", "High", "Medium", "Low", "Info")}
    priority_counts = {k: 0 for k in ("P0", "P1", "P2", "P3")}
    for f in findings:
        severity_counts[f["severity"]] = severity_counts.get(f["severity"], 0) + 1
        priority_counts[f["priority"]] = priority_counts.get(f["priority"], 0) + 1

    # Launch Readiness Gate + Arcade Health Hearts (1..3)
    high_conf_p0 = sum(1 for f in findings if f["priority"] == "P0" and f["confidence"] == "High")
    if high_conf_p0 > 0 or severity_counts["Critical"] > 0 or overall_score < 55:
        launch_gate = {
            "status": "BLOCKED",
            "level": "bad",
            "hearts": 1,
            "badge": "JANGAN DEPLOY DULU — BLOCKER KRITIS AKTIF",
            "detail": f"Ada {priority_counts['P0']} temuan darurat (P0) / {severity_counts['Critical']} Critical yang wajib dibereskan sebelum aplikasi dibuka ke publik.",
        }
    elif priority_counts["P0"] > 0 or priority_counts["P1"] > 0 or overall_score < 80:
        launch_gate = {
            "status": "WARN",
            "level": "warn",
            "hearts": 2,
            "badge": "PERBAIKI BLOCKER SEBELUM RILIS PUBLIK",
            "detail": f"Tidak ada kebocoran Critical aktif, namun masih ada {priority_counts['P1']} temuan P1 penting yang sebaiknya dirapikan dulu.",
        }
    else:
        launch_gate = {
            "status": "READY",
            "level": "good",
            "hearts": 3,
            "badge": "SIAP LAUNCH — LANJUTKAN TES MANDIRI",
            "detail": "Tidak ada blocker P0/P1. Selesaikan checklist tes mandiri di bawah sebelum merilis ke pengguna nyata.",
        }

    # Vibe-Code Health Meter (0..100)
    vibe_hits = [f for f in findings if f.get("pillar") == "vibe_code" or str(f.get("rule_id", "")).startswith("VIBE-")]
    vibe_pen = sum(SEVERITY_PENALTIES.get(f["severity"], 4) * CONFIDENCE_MULTIPLIERS.get(f["confidence"], 1.0) for f in vibe_hits)
    vibe_score = max(0, round(100 - vibe_pen - (priority_counts["P0"] * 6)))
    vibe_label = "Sangat Rapi & Matang" if vibe_score >= 85 else ("Cukup Rapi — Butuh Polishing" if vibe_score >= 65 else "Rawan Vibe-Code Slop — Wajib Rapikan")

    # 20-Check Scorecard + OWASP 2025 Matrix
    scorecard = build_scorecard(facts, findings, candidates, ai)

    # Audit Diff against previous report (if any)
    audit_diff = compute_audit_diff(findings, overall_score, overall_grade, previous_snapshot)

    # Merge Manual QA checklist (auto + AI-enriched extra checks)
    manual_qa = dict(facts.get("manual_qa") or {})
    base_checklist = list(manual_qa.get("checklist") or [])
    extra_checks = ai.get("extra_manual_checks") or []
    for idx, chk in enumerate(extra_checks):
        base_checklist.append(
            {
                "id": str(chk.get("id") or f"QA-AI-{idx + 1:02d}"),
                "category": str(chk.get("category", "Skenario Khusus Repo (AI)")),
                "title": str(chk.get("title", "Uji manual skenario khusus")),
                "steps": str(chk.get("steps", "")),
                "expected": str(chk.get("expected", "")),
                "triggered_by": chk.get("triggered_by") or ["Analisis mendalam AI"],
                "source": "ai",
            }
        )
    manual_qa["checklist"] = base_checklist

    # Executive Summary
    exec_summary = str(ai.get("executive_summary") or "").strip()
    if not exec_summary:
        p0 = priority_counts["P0"]
        p1 = priority_counts["P1"]
        if overall_score >= 90 and p0 == 0:
            exec_summary = (
                f"Kondisi kode sangat sehat (Skor {overall_score}/100, Grade {overall_grade}). "
                f"Scorecard Launch Security: {scorecard['counts']['PASS']}/{scorecard['applicable_count']} PASS. "
                "Tetap selesaikan checklist tes mandiri di bagian bawah sebelum rilis produksi."
            )
        elif p0 > 0:
            exec_summary = (
                f"Skor kesehatan repo saat ini {overall_score}/100 (Grade {overall_grade}). "
                f"Ada {p0} temuan darurat (P0) dan {p1} temuan penting (P1) yang wajib dibereskan sebelum dipakai pengguna nyata. "
                "Kamu bisa langsung klik 'Salin Prompt untuk AI' atau unduh AI_REMEDIATION_PACK.md untuk memperbaikinya cepat."
            )
        else:
            exec_summary = (
                f"Skor kesehatan repo saat ini {overall_score}/100 (Grade {overall_grade}) dengan {len(findings)} catatan perbaikan. "
                "Tidak ada isu darurat P0, namun merapikan temuan P1–P2 akan membuat aplikasi jauh lebih aman dan stabil."
            )

    strengths = list(ai.get("strengths") or [])
    if not strengths:
        env_st = (facts.get("structure") or {}).get("env_status") or {}
        if env_st.get("has_gitignore"):
            strengths.append("Sudah memiliki file .gitignore untuk melindungi file lokal & sensitif.")
        if env_st.get("has_env_example"):
            strengths.append("Tersedia .env.example yang memudahkan setup di komputer lain.")
        if not env_st.get("env_tracked_in_git"):
            strengths.append("File .env rahasia tidak ikut ter-track di Git.")
        if severity_counts["Critical"] == 0:
            strengths.append("Tidak terdeteksi celah Critical dari pemindaian deterministik.")

    arch_meta = dict(facts.get("architecture") or {"score": 100, "grade": "A", "god_files_count": 0, "duplication_count": 0, "largest_files": []})
    raw_gaps = ai.get("product_gaps") if isinstance(ai.get("product_gaps"), dict) else {}
    product_gaps = {
        "essential": list(raw_gaps.get("essential") or []),
        "recommended": list(raw_gaps.get("recommended") or []),
    }
    executive_qa = _build_executive_qa(
        facts, overall_score, overall_grade, launch_gate, findings, scorecard, coverage, arch_meta, ai
    )
    critical_questions = _build_critical_questions(facts, findings, ai)

    return {
        "ruleset_version": str((facts.get("meta") or {}).get("ruleset_version") or RULESET_VERSION),
        "overall_score": overall_score,
        "overall_grade": overall_grade,
        "domain_scores": domain_scores,
        "severity_counts": severity_counts,
        "priority_counts": priority_counts,
        "launch_gate": launch_gate,
        "vibe_health": {"score": vibe_score, "label": vibe_label, "hits": len(vibe_hits)},
        "maintainability": arch_meta,
        "coverage": coverage,
        "inventory": dict(facts.get("inventory") or {}),
        "product_gaps": product_gaps,
        "executive_qa": executive_qa,
        "critical_questions": critical_questions,
        "estimated_effort": _estimate_total_effort(findings),
        "scorecard": scorecard,
        "audit_diff": audit_diff,
        "verification": verification_report,
        "executive_summary": exec_summary,
        "strengths": strengths,
        "findings": findings,
        "candidates": candidates,
        "dismissed_count": len(dismissed),
        "manual_qa": manual_qa,
        "audit_mode": str(ai.get("audit_mode") or ("ai" if ai_payload else "quick")),
    }

#!/usr/bin/env python3
"""Repo Auditor Studio — Unified CLI Entrypoint.

Commands:
  serve    Start Master Admin local web dashboard (0% idle RAM when closed)
  scan     Run Stage 1 deterministic scanner -> audit_facts.json
  render   Run Stage 3 scoring + standalone HTML renderer (+ optional save to Workspace DB)
  run      Run full pipeline (scan -> optional BYOK AI -> render -> save to Workspace DB)
  publish  Build deploy-ready static Workspace portal (AES-256-GCM for locked folders)
  sync     Optional Supabase Cloud DB sync (push / pull)
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

from auditor.ai_client import run_byok_analysis
from auditor.cloud_sync import SupabaseSync
from auditor.config import DEFAULT_ASSET_HIGH_KB, DEFAULT_ASSET_WARN_KB, DEFAULT_PORTAL_DIR
from auditor.deployer import deploy_portal
from auditor.detector import infer_project_name
from auditor.publisher import publish_static_portal
from auditor.renderer import render_report_html
from auditor.scanner_runner import run_deterministic_scan
from auditor.storage import WorkspaceStorage, generate_password
from server import run_server


def cmd_serve(args: argparse.Namespace) -> int:
    run_server(port=args.port, portal_dir=Path(args.portal_dir))
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    facts = run_deterministic_scan(
        args.target,
        run_tests=args.run_tests,
        warn_asset_kb=args.max_asset_kb,
        high_asset_kb=max(args.max_asset_kb * 4, DEFAULT_ASSET_HIGH_KB),
        project_name=args.project,
    )
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(facts, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"[OK] Fakta audit deterministik tersimpan di: {out_path}")
    print(
        f"     Stack: {', '.join(facts['stack']['frameworks'])} | "
        f"Temuan statis: {len(facts['deterministic_findings'])} | "
        f"Checklist Tes Mandiri: {len(facts['manual_qa']['checklist'])}"
    )
    if facts["meta"]["was_temp_cloned_and_cleaned"]:
        print("     Folder clone GitHub sementara sudah otomatis dihapus (0 byte tersisa).")
    return 0


def cmd_render(args: argparse.Namespace) -> int:
    facts = json.loads(Path(args.facts).read_text(encoding="utf-8"))
    ai_payload = None
    if args.findings:
        ai_payload = json.loads(Path(args.findings).read_text(encoding="utf-8"))

    html_doc, summary = render_report_html(facts, ai_payload)
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(html_doc, encoding="utf-8")
    print(
        f"[OK] Laporan HTML tersimpan di: {out_path} "
        f"(Skor {summary['overall_score']}/100, Grade {summary['overall_grade']}, {summary['total_findings']} temuan)"
    )

    if args.save_workspace:
        storage = WorkspaceStorage()
        proj_name = args.project or facts["meta"].get("project_name") or "Repository"
        proj = storage.upsert_project(
            name=proj_name,
            repo_url=facts["meta"].get("repo_url") or facts["meta"].get("target_input") or "",
            color=args.color,
            is_locked=True if args.lock else None,
            password=(args.password or generate_password(10)) if args.lock else None,
        )
        title = args.title or f"Audit {proj_name} ({datetime.now().strftime('%d %b %Y %H:%M')})"
        rid = storage.save_report(
            project_id=proj["id"],
            title=title,
            mode=summary["audit_mode"],
            score=summary["overall_score"],
            grade=summary["overall_grade"],
            summary=summary,
            html_content=html_doc,
        )
        print(f"[OK] Tersimpan ke Workspace lokal (Folder: '{proj['name']}', Report ID: {rid}).")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    proj_name = args.project or infer_project_name(args.target)
    facts = run_deterministic_scan(
        args.target,
        run_tests=args.run_tests,
        warn_asset_kb=args.max_asset_kb,
        project_name=proj_name,
    )
    ai_payload = None
    if args.ai_provider:
        ai_payload = run_byok_analysis(facts, provider=args.ai_provider, model=args.ai_model or "")

    html_doc, summary = render_report_html(facts, ai_payload)

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(html_doc, encoding="utf-8")
        print(f"[OK] Laporan HTML ditulis ke: {out_path}")

    if not args.no_save:
        storage = WorkspaceStorage()
        pw = args.password or (generate_password(10) if args.lock else None)
        proj = storage.upsert_project(
            name=proj_name,
            repo_url=facts["meta"].get("repo_url") or args.target,
            color=args.color,
            is_locked=True if args.lock else None,
            password=pw if args.lock else None,
        )
        title = f"Audit {proj_name} ({datetime.now().strftime('%d %b %Y %H:%M')})"
        storage.save_report(
            project_id=proj["id"],
            title=title,
            mode=summary["audit_mode"],
            score=summary["overall_score"],
            grade=summary["overall_grade"],
            summary=summary,
            html_content=html_doc,
        )
        print(f"[OK] Tersimpan di Workspace DB -> Folder '{proj['name']}' (Skor {summary['overall_score']}/100, Grade {summary['overall_grade']}).")
        if args.lock and pw:
            print(f"     Folder dikunci dengan password: {pw}")
    return 0


def cmd_publish(args: argparse.Namespace) -> int:
    storage = WorkspaceStorage()
    settings = storage.get_settings()
    ws_title = args.title or settings.get("workspace_title", "Workspace")
    res = publish_static_portal(storage, out_dir=args.out, workspace_title=ws_title)
    print(f"[OK] Static Workspace Portal siap deploy di: {res['out_dir']}")
    print(
        f"     Total folder: {res['total_folders']} "
        f"(Terkunci AES-256-GCM: {res['locked_folders']} | Terbuka: {res['open_folders']})"
    )
    if args.deploy:
        dep = deploy_portal(Path(args.out), settings)
        if dep.get("url") and str(dep["url"]).startswith("http"):
            storage.set_settings({"live_portal_url": str(dep["url"])})
        print(f"[OK] Auto-Deploy sukses ({dep['provider']}) -> {dep.get('url', '(cek dashboard hosting)')}")
    return 0


def cmd_sync(args: argparse.Namespace) -> int:
    storage = WorkspaceStorage()
    settings = storage.get_settings()
    url = args.url or settings.get("supabase_url", "")
    key = args.key or settings.get("supabase_key", "")
    syncer = SupabaseSync(url, key)
    if args.direction == "push":
        res = syncer.push(storage)
        print(f"[OK] Push selesai: {res['pushed_projects']} proyek, {res['pushed_reports']} laporan ke Supabase.")
    else:
        res = syncer.pull(storage)
        print(f"[OK] Pull selesai: {res['pulled_projects']} proyek, {res['pulled_reports']} laporan dari Supabase.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="audit.py", description="Repo Auditor Studio CLI")
    sub = p.add_subparsers(dest="command", required=True)

    sp_serve = sub.add_parser("serve", help="Jalankan Master Admin Local Dashboard di browser")
    sp_serve.add_argument("--port", type=int, default=8765)
    sp_serve.add_argument("--portal-dir", default=str(DEFAULT_PORTAL_DIR))
    sp_serve.set_defaults(func=cmd_serve)

    sp_scan = sub.add_parser("scan", help="Tahap 1: Scanner deterministik -> JSON fakta")
    sp_scan.add_argument("--target", required=True, help="URL GitHub atau path folder lokal")
    sp_scan.add_argument("--out", required=True, help="Path file JSON output")
    sp_scan.add_argument("--project", default=None, help="Nama proyek kustom")
    sp_scan.add_argument("--run-tests", action="store_true", help="Jalankan test suite repo (opsional)")
    sp_scan.add_argument("--max-asset-kb", type=int, default=DEFAULT_ASSET_WARN_KB)
    sp_scan.set_defaults(func=cmd_scan)

    sp_render = sub.add_parser("render", help="Tahap 3: Gabung fakta + temuan AI -> Laporan HTML")
    sp_render.add_argument("--facts", required=True, help="Path audit_facts.json")
    sp_render.add_argument("--findings", default=None, help="Path ai_findings.json (opsional)")
    sp_render.add_argument("--out", required=True, help="Path file HTML output")
    sp_render.add_argument("--save-workspace", action="store_true", help="Simpan juga ke Workspace DB lokal")
    sp_render.add_argument("--project", default=None)
    sp_render.add_argument("--title", default=None)
    sp_render.add_argument("--color", default=None)
    sp_render.add_argument("--lock", action="store_true")
    sp_render.add_argument("--password", default=None)
    sp_render.set_defaults(func=cmd_render)

    sp_run = sub.add_parser("run", help="Jalankan audit penuh dalam satu perintah")
    sp_run.add_argument("--target", required=True, help="URL GitHub atau path folder lokal")
    sp_run.add_argument("--out", default=None, help="Simpan juga file HTML mandiri ke path ini")
    sp_run.add_argument("--project", default=None)
    sp_run.add_argument("--color", default=None)
    sp_run.add_argument("--ai-provider", choices=["gemini", "openai"], default=None)
    sp_run.add_argument("--ai-model", default=None)
    sp_run.add_argument("--run-tests", action="store_true")
    sp_run.add_argument("--max-asset-kb", type=int, default=DEFAULT_ASSET_WARN_KB)
    sp_run.add_argument("--lock", action="store_true")
    sp_run.add_argument("--password", default=None)
    sp_run.add_argument("--no-save", action="store_true", help="Jangan simpan ke Workspace DB lokal")
    sp_run.set_defaults(func=cmd_run)

    sp_pub = sub.add_parser("publish", help="Bangun Static Workspace Portal (+ opsional --deploy live)")
    sp_pub.add_argument("--out", default=str(DEFAULT_PORTAL_DIR))
    sp_pub.add_argument("--title", default=None)
    sp_pub.add_argument("--deploy", action="store_true", help="Langsung deploy ke Netlify/Vercel/Git sesuai Settings")
    sp_pub.set_defaults(func=cmd_publish)

    sp_sync = sub.add_parser("sync", help="Sinkronisasi opsional dengan Supabase Cloud DB")
    sp_sync.add_argument("--direction", choices=["push", "pull"], required=True)
    sp_sync.add_argument("--url", default=None)
    sp_sync.add_argument("--key", default=None)
    sp_sync.set_defaults(func=cmd_sync)

    return p


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())

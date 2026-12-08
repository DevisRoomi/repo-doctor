"""Deep pack for Dart & Flutter mobile/multiplatform apps (strictly gated to dart/flutter stacks)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from ..common import (
    extract_snippet,
    is_generated_file,
    is_test_or_docs_path,
    iter_repo_files,
    make_finding,
    read_text_safe,
)

DART_CONTROLLER_RE = re.compile(r"\b(?:TextEditingController|AnimationController|ScrollController|TabController|PageController|StreamController)\s*\(")
DART_PRINT_RE = re.compile(r"(?<!debug)\bprint\s*\(")
DART_BAD_CERT_RE = re.compile(r"badCertificateCallback\s*=\s*[^;]*=>\s*true")
ANDROID_CLEARTEXT_RE = re.compile(r'android:usesCleartextTraffic\s*=\s*"true"', re.IGNORECASE)
ANDROID_DEBUGGABLE_RE = re.compile(r'android:debuggable\s*=\s*"true"', re.IGNORECASE)
ANDROID_ALLOW_BACKUP_RE = re.compile(r'android:allowBackup\s*=\s*"true"', re.IGNORECASE)


def scan_dart_flutter(repo_root: Path, active_stacks: set[str]) -> list[dict[str, Any]]:
    """Deep Dart/Flutter scanner: Controller dispose leaks, SSL bypass, AndroidManifest hardening, prod print() flood."""
    if not (active_stacks & {"dart", "flutter"}):
        return []

    findings: list[dict[str, Any]] = []
    seen_rules: dict[str, int] = {}

    def _cap(rule_id: str, limit: int = 3) -> bool:
        cnt = seen_rules.get(rule_id, 0)
        if cnt >= limit:
            return True
        seen_rules[rule_id] = cnt + 1
        return False

    print_total = 0
    print_sample: tuple[str, int, str] | None = None

    for fpath, rel in iter_repo_files(repo_root, include_assets=False):
        lower = rel.lower()
        name = fpath.name.lower()
        ext = fpath.suffix.lower()
        if is_generated_file(rel) or is_test_or_docs_path(rel):
            continue

        # 1. AndroidManifest.xml hardening checks (Flutter Android)
        if name == "androidmanifest.xml" and "debug/" not in lower and "profile/" not in lower:
            txt = read_text_safe(fpath) or ""
            lines = txt.splitlines()
            m_ct = ANDROID_CLEARTEXT_RE.search(txt)
            if m_ct and not _cap("FLUTTER-ANDROID-CLEARTEXT", 1):
                ln = txt.count("\n", 0, m_ct.start()) + 1
                findings.append(
                    make_finding(
                        rule_id="FLUTTER-ANDROID-CLEARTEXT",
                        domain="security",
                        severity="High",
                        priority="P1",
                        confidence="High",
                        check_no=17,
                        owasp="A04:2025 Cryptographic Failures",
                        cwe="CWE-319",
                        title="AndroidManifest mengizinkan usesCleartextTraffic=\"true\" (HTTP tanpa enkripsi)",
                        file=rel,
                        line=ln,
                        snippet=extract_snippet(lines, ln),
                        why_it_matters="Mengaktifkan `usesCleartextTraffic=\"true\"` di manifest utama membuka celah penyadapan MITM di Wi-Fi publik dan berisiko peringatan keamanan Play Store.",
                        fix_recommendation="Hapus `android:usesCleartextTraffic=\"true\"` dari manifest rilis dan pastikan seluruh endpoint memakai HTTPS.",
                    )
                )
            m_dbg = ANDROID_DEBUGGABLE_RE.search(txt)
            if m_dbg and not _cap("FLUTTER-ANDROID-DEBUGGABLE", 1):
                ln = txt.count("\n", 0, m_dbg.start()) + 1
                findings.append(
                    make_finding(
                        rule_id="FLUTTER-ANDROID-DEBUGGABLE",
                        domain="security",
                        severity="Critical",
                        priority="P0",
                        confidence="High",
                        check_no=5,
                        owasp="A02:2025 Security Misconfiguration",
                        cwe="CWE-489",
                        title="AndroidManifest menyetel android:debuggable=\"true\" di manifest utama!",
                        file=rel,
                        line=ln,
                        snippet=extract_snippet(lines, ln),
                        why_it_matters="Aplikasi Android dengan `debuggable=true` mudah di-attach debugger untuk mencuri memori, token, dan database lokal — dan langsung ditolak Google Play Store.",
                        fix_recommendation="Hapus atribut `android:debuggable=\"true\"` agar Gradle mengaturnya otomatis per build mode.",
                    )
                )
            m_bkp = ANDROID_ALLOW_BACKUP_RE.search(txt)
            if m_bkp and not _cap("FLUTTER-ANDROID-ALLOW-BACKUP", 1):
                ln = txt.count("\n", 0, m_bkp.start()) + 1
                findings.append(
                    make_finding(
                        rule_id="FLUTTER-ANDROID-ALLOW-BACKUP",
                        domain="security",
                        severity="Medium",
                        priority="P2",
                        confidence="Medium",
                        check_no=14,
                        owasp="A02:2025 Security Misconfiguration",
                        cwe="CWE-530",
                        title="AndroidManifest mengizinkan android:allowBackup=\"true\" (data lokal bisa diekstrak ADB)",
                        file=rel,
                        line=ln,
                        snippet=extract_snippet(lines, ln),
                        why_it_matters="Jika menyimpan sesi atau data sensitif, `allowBackup=\"true\"` memungkinkan ekstraksi data aplikasi lewat `adb backup`.",
                        fix_recommendation="Set `android:allowBackup=\"false\"` (atau gunakan aturan `fullBackupContent` yang mengecualikan file sensitif).",
                    )
                )
            continue

        if ext != ".dart":
            continue
        txt = read_text_safe(fpath)
        if not txt:
            continue
        lines = txt.splitlines()

        # 2. Flutter SSL pinning / certificate validation bypass (`badCertificateCallback = (...) => true`)
        m_ssl = DART_BAD_CERT_RE.search(txt)
        if m_ssl and not _cap("DART-SSL-BYPASS", 2):
            ln = txt.count("\n", 0, m_ssl.start()) + 1
            findings.append(
                make_finding(
                    rule_id="DART-SSL-BYPASS",
                    domain="security",
                    severity="Critical",
                    priority="P0",
                    confidence="High",
                    owasp="A04:2025 Cryptographic Failures",
                    cwe="CWE-295",
                    title="badCertificateCallback mengembalikan true (semua sertifikat SSL palsu diterima!)",
                    file=rel,
                    line=ln,
                    snippet=extract_snippet(lines, ln),
                    why_it_matters=(
                        "Menerima semua sertifikat TLS tanpa validasi membuat komunikasi aplikasi Flutter sangat mudah "
                        "disadap (MITM) dan ditolak review keamanan Play Store / App Store."
                    ),
                    fix_recommendation="Hapus override `badCertificateCallback => true` di build rilis (batasi hanya di `kDebugMode` jika perlu untuk dev lokal).",
                )
            )

        # 3. Flutter Controller memory leak: TextEditingController / AnimationController created in State without dispose()
        if "extends State<" in txt and DART_CONTROLLER_RE.search(txt) and "void dispose()" not in txt:
            m_ctrl = DART_CONTROLLER_RE.search(txt)
            ln = txt.count("\n", 0, m_ctrl.start()) + 1 if m_ctrl else 1
            if not _cap("FLUTTER-CONTROLLER-NO-DISPOSE", 3):
                findings.append(
                    make_finding(
                        rule_id="FLUTTER-CONTROLLER-NO-DISPOSE",
                        domain="frontend",
                        severity="Medium",
                        priority="P2",
                        confidence="High",
                        title="Controller Flutter dibuat di State tanpa method dispose() (Memory Leak!)",
                        file=rel,
                        line=ln,
                        snippet=extract_snippet(lines, ln),
                        why_it_matters=(
                            "Controller seperti `TextEditingController`, `AnimationController`, atau `ScrollController` "
                            "yang tidak di-`dispose()` akan menumpuk di RAM setiap kali user pindah halaman dan bikin HP lambat/crash."
                        ),
                        fix_recommendation="Override `void dispose()` dan panggil `.dispose()` pada setiap controller sebelum `super.dispose()`.",
                        fix_code="@override\nvoid dispose() {\n  _controller.dispose();\n  super.dispose();\n}",
                    )
                )

        # 4. Excessive print() in Flutter production code
        prints = list(DART_PRINT_RE.finditer(txt))
        if prints:
            print_total += len(prints)
            if print_sample is None:
                ln = txt.count("\n", 0, prints[0].start()) + 1
                print_sample = (rel, ln, extract_snippet(lines, ln))

    if print_total >= 12 and print_sample:
        rel, ln, snip = print_sample
        findings.append(
            make_finding(
                rule_id="DART-PRINT-FLOOD",
                domain="logic",
                severity="Low",
                priority="P3",
                confidence="High",
                title=f"Terdapat {print_total} pemanggilan print() tertinggal di kode Dart/Flutter",
                file=rel,
                line=ln,
                snippet=snip,
                why_it_matters="`print()` tetap aktif di build release Android/iOS (terlihat di logcat) dan kadang membocorkan token/payload API.",
                fix_recommendation="Ganti `print()` dengan `debugPrint()` atau bungkus dengan `if (kDebugMode)`.",
            )
        )

    return findings

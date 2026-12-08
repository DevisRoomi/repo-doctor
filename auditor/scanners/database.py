"""Read-only database migration & schema analyzer v2 (Laravel migrations, Prisma, SQL)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .common import extract_snippet, iter_repo_files, make_finding, read_text_safe

MONEY_FLOAT_PHP_RE = re.compile(
    r"\$table->(?:float|double)\s*\(\s*['\"]([^'\"]*(?:price|harga|total|amount|saldo|balance|fee|tax|biaya|subtotal|ongkir)[^'\"]*)['\"]",
    re.IGNORECASE,
)
MONEY_FLOAT_PRISMA_RE = re.compile(
    r"\b([a-zA-Z0-9_]*(?:price|harga|total|amount|saldo|balance|fee|tax|subtotal)[a-zA-Z0-9_]*)\s+Float\b",
    re.IGNORECASE,
)
FK_COL_NO_CONSTRAINT_RE = re.compile(
    r"\$table->(?:unsignedBigInteger|bigInteger|integer|unsignedInteger)\s*\(\s*['\"]([a-z0-9_]+_id)['\"]\s*\)\s*;",
    re.IGNORECASE,
)
TRANSACTIONAL_TABLE_RE = re.compile(
    r"Schema::create\s*\(\s*['\"]([^'\"]*(?:order|payment|transaction|invoice|transaksi|pembayaran|pesanan)[^'\"]*)['\"]",
    re.IGNORECASE,
)


def scan_database(repo_root: Path) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    # Collect all PHP migration texts to see if a later migration added softDeletes/indexes
    all_migrations_text = ""
    mig_files: list[tuple[Path, str, str]] = []

    for fpath, rel in iter_repo_files(repo_root, include_assets=False):
        lower = rel.lower()
        is_migration = "migrations/" in lower and lower.endswith(".php")
        is_prisma = lower.endswith(".prisma")
        if not (is_migration or is_prisma):
            continue
        text = read_text_safe(fpath)
        if not text:
            continue
        if is_migration:
            all_migrations_text += "\n" + text
            mig_files.append((fpath, rel, text))
        elif is_prisma:
            lines = text.splitlines()
            for m in MONEY_FLOAT_PRISMA_RE.finditer(text):
                line_no = text.count("\n", 0, m.start()) + 1
                col = m.group(1)
                findings.append(
                    make_finding(
                        rule_id="DB-PRISMA-FLOAT-MONEY",
                        domain="database",
                        severity="High",
                        priority="P1",
                        confidence="High",
                        owasp="A06:2025 Insecure Design",
                        cwe="CWE-682",
                        title=f"Field uang Prisma '{col}' bertipe Float (rawan error pembulatan)",
                        file=rel,
                        line=line_no,
                        snippet=extract_snippet(lines, line_no),
                        why_it_matters="Tipe Float tidak presisi untuk nominal uang dan bisa menimbulkan selisih hitung.",
                        fix_recommendation="Ubah tipe field menjadi Decimal atau Int (Rupiah bulat / sen).",
                        fix_code=f"{col} Decimal @db.Decimal(14, 2)",
                    )
                )

    for _fpath, rel, text in mig_files:
        lines = text.splitlines()

        # 1. Float/Double for money columns
        for m in MONEY_FLOAT_PHP_RE.finditer(text):
            line_no = text.count("\n", 0, m.start()) + 1
            col = m.group(1)
            findings.append(
                make_finding(
                    rule_id="DB-FLOAT-MONEY",
                    domain="database",
                    severity="High",
                    priority="P1",
                    confidence="High",
                    owasp="A06:2025 Insecure Design",
                    cwe="CWE-682",
                    title=f"Kolom uang '{col}' memakai tipe float/double (rawan selisih pembulatan)",
                    file=rel,
                    line=line_no,
                    snippet=extract_snippet(lines, line_no),
                    why_it_matters=(
                        "Tipe data float/double menyimpan angka dalam biner perkiraan (contoh klasik: 0.1 + 0.2 = 0.30000000000000004). "
                        "Untuk harga, saldo, atau total pembayaran, ini bisa menyebabkan selisih nominal di laporan keuangan."
                    ),
                    fix_recommendation="Gunakan tipe decimal(12, 2) atau unsignedBigInteger (simpan dalam satuan Rupiah bulat/sen).",
                    fix_code=f"$table->decimal('{col}', 14, 2)->default(0);",
                )
            )

        # 2. *_id column without foreign/index in this or later migrations
        for m in FK_COL_NO_CONSTRAINT_RE.finditer(text):
            col = m.group(1)
            has_fk_or_idx = bool(
                re.search(rf"(?:foreign|index|unique)\s*\(\s*['\"]{re.escape(col)}['\"]", text)
            )
            if not has_fk_or_idx:
                line_no = text.count("\n", 0, m.start()) + 1
                findings.append(
                    make_finding(
                        rule_id="DB-FK-NO-INDEX",
                        domain="database",
                        severity="Medium",
                        priority="P2",
                        confidence="High",
                        title=f"Kolom relasi '{col}' belum diberi foreign key / index",
                        file=rel,
                        line=line_no,
                        snippet=extract_snippet(lines, line_no),
                        why_it_matters=(
                            "Tanpa index, database harus memindai seluruh tabel (Full Table Scan) setiap kali melakukan "
                            "JOIN atau WHERE pada kolom ini. Juga rawan data yatim (orphan record) jika induknya dihapus."
                        ),
                        fix_recommendation="Gunakan $table->foreignId(...)->constrained() atau tambahkan ->index().",
                        fix_code=f"$table->foreignId('{col}')->constrained()->cascadeOnDelete();",
                    )
                )
                break

        # 3. Transactional table without softDeletes (FP guard: check if a later migration added softDeletes for that table!)
        m_tx = TRANSACTIONAL_TABLE_RE.search(text)
        if m_tx and "softDeletes" not in text:
            tbl = m_tx.group(1)
            added_later = bool(
                re.search(
                    rf"Schema::table\s*\(\s*['\"]{re.escape(tbl)}['\"][\s\S]{{0,500}}softDeletes",
                    all_migrations_text,
                    re.IGNORECASE,
                )
            )
            if not added_later:
                line_no = text.count("\n", 0, m_tx.start()) + 1
                findings.append(
                    make_finding(
                        rule_id="DB-TX-NO-SOFTDELETE",
                        domain="logic",
                        severity="Low",
                        priority="P2",
                        confidence="Medium",
                        title=f"Tabel transaksi '{tbl}' belum menggunakan softDeletes()",
                        file=rel,
                        line=line_no,
                        snippet=extract_snippet(lines, line_no),
                        why_it_matters=(
                            "Data pesanan, pembayaran, atau invoice sebaiknya tidak langsung terhapus permanen dari database "
                            "agar tetap ada jejak audit keuangan bila terjadi komplain pelanggan."
                        ),
                        fix_recommendation="Tambahkan $table->softDeletes(); pada migrasi dan trait SoftDeletes di Model-nya.",
                        fix_code="$table->softDeletes();",
                    )
                )

        # 4. Cross-file: full UNIQUE constraint on table that uses SoftDeletes -> SQLSTATE[23000] 500 bug!
        tbl_m = re.search(r"Schema::(?:create|table)\s*\(\s*['\"]([a-zA-Z0-9_]+)['\"]", text)
        if tbl_m:
            tbl = tbl_m.group(1)
            uniq_col_m = re.search(
                r"\$table->[a-zA-Z]+\(\s*['\"]([a-zA-Z0-9_]+)['\"][^;]*->unique\s*\(|"
                r"\$table->unique\s*\(\s*['\"]([a-zA-Z0-9_]+)['\"]",
                text,
            )
            if uniq_col_m and "whereNull('deleted_at')" not in text and "deleted_at" not in uniq_col_m.group(0):
                col = uniq_col_m.group(1) or uniq_col_m.group(2)
                table_has_softdeletes = "softDeletes" in text or bool(
                    re.search(
                        rf"Schema::(?:create|table)\s*\(\s*['\"]{re.escape(tbl)}['\"][\s\S]{{0,1200}}softDeletes",
                        all_migrations_text,
                        re.IGNORECASE,
                    )
                )
                if table_has_softdeletes:
                    line_no = text.count("\n", 0, uniq_col_m.start()) + 1
                    findings.append(
                        make_finding(
                            rule_id="DB-SOFTDELETE-UNIQUE-CONFLICT",
                            domain="database",
                            severity="High",
                            priority="P1",
                            confidence="High",
                            owasp="A06:2025 Insecure Design",
                            cwe="CWE-362",
                            title=f"Konflik UNIQUE '{tbl}.{col}' dengan SoftDeletes (rawan HTTP 500 SQLSTATE[23000])",
                            file=rel,
                            line=line_no,
                            snippet=extract_snippet(lines, line_no),
                            why_it_matters=(
                                f"Tabel '{tbl}' memakai SoftDeletes, tetapi kolom '{col}' masih memakai UNIQUE index penuh di SQL. "
                                "Saat user mengedit atau membuat data baru dengan nilai yang sama seperti baris yang sudah di-soft-delete, "
                                "validasi Laravel lolos namun database melempar error fatal HTTP 500 (SQLSTATE[23000] Integrity constraint violation)."
                            ),
                            why_technical=(
                                f"Full SQL UNIQUE index on '{tbl}.{col}' conflicts with SoftDeletes logical deletion; "
                                "requires composite/partial unique index or dropping SQL unique in favor of deleted_at-aware uniqueness."
                            ),
                            fix_recommendation=(
                                "Gunakan partial unique index (PostgreSQL/MySQL 8+ generated column) dengan deleted_at, "
                                "atau hapus constraint unique penuh dan tangani keunikan aktif + restore soft-deleted record di service."
                            ),
                            fix_code=f"// Contoh di migrasi baru:\n$table->dropUnique(['{col}']);\n$table->unique(['{col}', 'deleted_at']);",
                        )
                    )

        # 5. Migration down() empty while up() creates table
        if "Schema::create" in text:
            down_m = re.search(r"public\s+function\s+down\s*\([^)]*\)\s*(?::\s*void)?\s*\{([\s\S]*?)\}", text)
            if down_m:
                down_body = re.sub(r"//[^\n]*|/\*[\s\S]*?\*/|\s+", "", down_m.group(1))
                if not down_body:
                    line_no = text.count("\n", 0, down_m.start()) + 1
                    findings.append(
                        make_finding(
                            rule_id="DB-MIGRATION-DOWN-INCOMPLETE",
                            domain="database",
                            severity="Low",
                            priority="P3",
                            confidence="High",
                            title="Method down() pada migration kosong (rollback tidak akan membersihkan tabel)",
                            file=rel,
                            line=line_no,
                            snippet=extract_snippet(lines, line_no),
                            why_it_matters="Jika deploy bermasalah dan perlu php artisan migrate:rollback, tabel tidak terhapus otomatis.",
                            fix_recommendation="Isi method down() dengan Schema::dropIfExists(...).",
                            fix_code="public function down(): void\n{\n    Schema::dropIfExists('nama_tabel');\n}",
                        )
                    )

    return findings

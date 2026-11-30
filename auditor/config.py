"""Default configuration, ignore lists, folder colors, and scoring rubric."""

from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
TEMPLATES_DIR = BASE_DIR / "templates"
WORKSPACE_DIR = BASE_DIR / "workspace_data"
DB_PATH = WORKSPACE_DIR / "workspace.db"
DEFAULT_PORTAL_DIR = BASE_DIR / "dist_portal"

IGNORE_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "vendor",
    ".next",
    ".nuxt",
    ".output",
    "dist",
    "build",
    "out",
    "coverage",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".venv",
    "venv",
    "env",
    ".idea",
    ".vscode",
    "storage/framework",
    "bootstrap/cache",
    "public/build",
    "public/hot",
    ".turbo",
    ".vercel",
}

IGNORE_EXTENSIONS = {
    ".lock",
    ".min.js",
    ".min.css",
    ".map",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".ico",
    ".pyc",
    ".pyo",
    ".class",
    ".jar",
    ".exe",
    ".dll",
    ".so",
    ".dylib",
    ".zip",
    ".tar",
    ".gz",
    ".7z",
    ".rar",
    ".pdf",
    ".sqlite",
    ".db",
}

ASSET_EXTENSIONS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".svg",
    ".bmp",
    ".tiff",
    ".mp4",
    ".webm",
    ".mov",
    ".avi",
    ".mkv",
    ".mp3",
    ".wav",
    ".ogg",
    ".flac",
    ".psd",
    ".ai",
}

CODE_EXTENSIONS = {
    ".php",
    ".blade.php",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".mjs",
    ".cjs",
    ".vue",
    ".svelte",
    ".py",
    ".sql",
    ".prisma",
    ".html",
    ".css",
    ".scss",
    ".json",
    ".yaml",
    ".yml",
    ".env",
    ".example",
    ".xml",
    ".sh",
}

DEFAULT_ASSET_WARN_KB = 500
DEFAULT_ASSET_HIGH_KB = 2048
MAX_SCAN_FILE_BYTES = 1_500_000  # 1.5 MB text file scan limit

DOMAIN_WEIGHTS = {
    "security": 0.35,
    "logic": 0.25,
    "database": 0.20,
    "frontend": 0.20,
}

DOMAIN_LABELS = {
    "security": "Keamanan & Autentikasi",
    "logic": "Logika Bisnis & Kualitas Kode",
    "database": "Database & Performa",
    "frontend": "Frontend, UX & Kesiapan Produksi",
}

SEVERITY_PENALTIES = {
    "Critical": 18,
    "High": 10,
    "Medium": 4,
    "Low": 1,
    "Info": 0,
}

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
PRIORITY_ORDER = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}

FOLDER_COLORS = {
    "blue": {"label": "Biru", "hex": "#1A6DF5", "dark": "#1557C0"},
    "emerald": {"label": "Hijau", "hex": "#0E9F6E", "dark": "#057A55"},
    "orange": {"label": "Oranye", "hex": "#F59E0B", "dark": "#D97706"},
    "slate": {"label": "Abu-abu", "hex": "#71717A", "dark": "#52525B"},
    "violet": {"label": "Ungu", "hex": "#7C3AED", "dark": "#6D28D9"},
    "rose": {"label": "Merah Muda", "hex": "#E11D48", "dark": "#BE123C"},
}


def grade_from_score(score: float) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 55:
        return "D"
    return "F"

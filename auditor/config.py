"""Default configuration, ignore lists, folder colors, and Repo Doctor v2 scoring rubric."""

from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
TEMPLATES_DIR = BASE_DIR / "templates"
WORKSPACE_DIR = BASE_DIR / "workspace_data"
DB_PATH = WORKSPACE_DIR / "workspace.db"
DEFAULT_PORTAL_DIR = BASE_DIR / "dist_portal"

RULESET_VERSION = "4.2.0"
DEFAULT_REPORT_THEME = "retro"  # "retro" | "clean" | "dark"
DEFAULT_HISTORY_DEPTH = 200
DEFAULT_MAX_REPORTS_PER_PROJECT = 15  # 0 = unlimited; prevents unbounded SQLite growth
DEFAULT_SCAN_CACHE_MAX_BYTES = 64 * 1024 * 1024  # 64 MB cap for single-pass text cache

IGNORE_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "vendor",
    ".next",
    ".nuxt",
    ".output",
    ".svelte-kit",
    ".astro",
    "dist",
    "build",
    "out",
    "coverage",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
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
    ".dart_tool",
    ".flutter-plugins",
    ".gradle",
    "Pods",
    "ios/Pods",
    "macos/Pods",
    "target",
    "bin/Debug",
    "bin/Release",
    "obj",
}

# Note: .sqlite, .sqlite3, .db are intentionally NOT ignored here so committed DB files can be detected!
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
}

COMMITTED_DB_EXTENSIONS = {
    ".sqlite",
    ".sqlite3",
    ".db",
    ".sql",
    ".dump",
    ".bak",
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
    ".astro",
    ".py",
    ".dart",
    ".go",
    ".rs",
    ".java",
    ".kt",
    ".kts",
    ".cs",
    ".rb",
    ".swift",
    ".sol",
    ".sql",
    ".prisma",
    ".html",
    ".htm",
    ".css",
    ".scss",
    ".json",
    ".yaml",
    ".yml",
    ".toml",
    ".ini",
    ".conf",
    ".env",
    ".example",
    ".xml",
    ".sh",
    ".bash",
    ".rules",
    ".tf",
    ".hcl",
}

DEFAULT_ASSET_WARN_KB = 500
DEFAULT_ASSET_HIGH_KB = 2048
MAX_SCAN_FILE_BYTES = 1_500_000  # 1.5 MB text file scan limit

# 5-Domain Weighted Scoring Model (v2.0+)
DOMAIN_ORDER = ("security", "logic", "database", "frontend", "ops")

DOMAIN_WEIGHTS = {
    "security": 0.30,
    "logic": 0.20,
    "database": 0.20,
    "frontend": 0.15,
    "ops": 0.15,
}

DOMAIN_LABELS = {
    "security": "Keamanan & Akses",
    "logic": "Logika Bisnis & Vibe-Code",
    "database": "Database & Performa",
    "frontend": "Frontend, UI/UX & Mobile",
    "ops": "Produksi, Supply Chain & Ops",
}

DOMAIN_SHORT_LABELS = {
    "security": "KEAMANAN",
    "logic": "LOGIKA & VIBE",
    "database": "DATABASE",
    "frontend": "UI/UX & MOBILE",
    "ops": "OPS & PROD",
}

DOMAIN_ICONS = {
    "security": "🛡️",
    "logic": "🧠",
    "database": "🗄️",
    "frontend": "🎨",
    "ops": "🚀",
}

SEVERITY_PENALTIES = {
    "Critical": 18,
    "High": 10,
    "Medium": 4,
    "Low": 1,
    "Info": 0,
}

CONFIDENCE_MULTIPLIERS = {
    "High": 1.0,
    "Medium": 0.5,
    "Low": 0.0,
}

MAX_PENALTY_HITS_PER_RULE = 3

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
PRIORITY_ORDER = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
CONFIDENCE_ORDER = {"High": 0, "Medium": 1, "Low": 2}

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

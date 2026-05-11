"""
App Dependency Monitor
======================
Monitors all apps on a server, tracks which database tables each app uses,
and identifies dependent apps when a change is needed.

Usage:
    python app_dependency_monitor.py --scan          # Scan all apps and build registry
    python app_dependency_monitor.py --watch         # Continuously monitor for changes
    python app_dependency_monitor.py --impact APP    # Show impact analysis for an app
    python app_dependency_monitor.py --table TABLE   # Show all apps using a table
    python app_dependency_monitor.py --report        # Print full dependency report
"""

import os
import sys
import json
import time
import argparse
import hashlib
import sqlite3
import subprocess
import importlib.util
from pathlib import Path
from datetime import datetime
from collections import defaultdict
from typing import Optional


# ─────────────────────────────────────────────
# Configuration
# ─────────────────────────────────────────────

CONFIG = {
    # Directories to scan for apps (add your own paths)
    "app_dirs": [
        "/opt/apps",
        "/var/www",
        "/srv",
        "/home",
        "/usr/local/apps",
    ],
    # File extensions to inspect for DB table references
    "source_extensions": [".py", ".js", ".ts", ".rb", ".php", ".go", ".java", ".env", ".cfg", ".ini", ".yaml", ".yml", ".toml"],
    # Registry DB path (stores scan results)
    "registry_db": "/tmp/app_dependency_registry.db",
    # Watch interval in seconds
    "watch_interval": 30,
    # Patterns that indicate a table name reference in source code
    "table_patterns": [
        r'FROM\s+["\'`]?(\w+)["\'`]?',
        r'JOIN\s+["\'`]?(\w+)["\'`]?',
        r'INTO\s+["\'`]?(\w+)["\'`]?',
        r'UPDATE\s+["\'`]?(\w+)["\'`]?',
        r'TABLE\s+["\'`]?(\w+)["\'`]?',
        r'__tablename__\s*=\s*["\'](\w+)["\']',          # SQLAlchemy
        r'db_table\s*=\s*["\'](\w+)["\']',               # Django Meta
        r'collection\s*=\s*["\'](\w+)["\']',             # MongoDB
        r'\.collection\(["\'](\w+)["\']\)',               # Mongoose
        r'table\(["\'](\w+)["\']\)',                      # Knex / query builders
        r'from\(["\'](\w+)["\']\)',                       # Supabase / postgrest style
        r'model\(["\'](\w+)["\']\)',                      # generic ORM
    ],
    # Skip these table names (too generic / false positives)
    "ignore_tables": {
        "null", "true", "false", "select", "where", "set",
        "if", "else", "end", "begin", "do", "use", "as",
        "on", "by", "in", "and", "or", "not", "is",
    },
    # Minimum table name length to record
    "min_table_name_len": 3,
}


# ─────────────────────────────────────────────
# Registry (SQLite-backed)
# ─────────────────────────────────────────────

class DependencyRegistry:
    def __init__(self, db_path: str):
        self.db_path = db_path
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self._init_schema()

    def _init_schema(self):
        self.conn.executescript("""
            CREATE TABLE IF NOT EXISTS apps (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                name        TEXT NOT NULL UNIQUE,
                path        TEXT NOT NULL,
                language    TEXT,
                pid         INTEGER,
                status      TEXT DEFAULT 'unknown',
                last_seen   TEXT,
                checksum    TEXT
            );

            CREATE TABLE IF NOT EXISTS tables (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                table_name  TEXT NOT NULL UNIQUE
            );

            CREATE TABLE IF NOT EXISTS app_table_usage (
                app_id      INTEGER REFERENCES apps(id) ON DELETE CASCADE,
                table_id    INTEGER REFERENCES tables(id) ON DELETE CASCADE,
                source_file TEXT,
                PRIMARY KEY (app_id, table_id, source_file)
            );

            CREATE TABLE IF NOT EXISTS app_dependencies (
                app_id      INTEGER REFERENCES apps(id) ON DELETE CASCADE,
                depends_on  INTEGER REFERENCES apps(id) ON DELETE CASCADE,
                dep_type    TEXT DEFAULT 'shared_table',
                shared_tables TEXT,
                PRIMARY KEY (app_id, depends_on)
            );

            CREATE TABLE IF NOT EXISTS change_log (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                ts          TEXT NOT NULL,
                app_name    TEXT,
                event_type  TEXT,
                detail      TEXT
            );
        """)
        self.conn.commit()

    # ── Apps ──────────────────────────────────

    def upsert_app(self, name: str, path: str, language: str = None,
                   pid: int = None, status: str = "running", checksum: str = None):
        now = datetime.now().isoformat(timespec="seconds")
        self.conn.execute("""
            INSERT INTO apps (name, path, language, pid, status, last_seen, checksum)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(name) DO UPDATE SET
                path=excluded.path, language=excluded.language,
                pid=excluded.pid,   status=excluded.status,
                last_seen=excluded.last_seen, checksum=excluded.checksum
        """, (name, path, language, pid, status, now, checksum))
        self.conn.commit()

    def get_all_apps(self):
        cur = self.conn.execute("SELECT * FROM apps ORDER BY name")
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]

    def get_app(self, name: str):
        cur = self.conn.execute("SELECT * FROM apps WHERE name=?", (name,))
        cols = [d[0] for d in cur.description]
        row = cur.fetchone()
        return dict(zip(cols, row)) if row else None

    # ── Tables ────────────────────────────────

    def record_table_usage(self, app_name: str, table_names: list[str], source_file: str = ""):
        app = self.get_app(app_name)
        if not app:
            return
        for tbl in table_names:
            self.conn.execute(
                "INSERT OR IGNORE INTO tables (table_name) VALUES (?)", (tbl,))
            row = self.conn.execute(
                "SELECT id FROM tables WHERE table_name=?", (tbl,)).fetchone()
            table_id = row[0]
            self.conn.execute("""
                INSERT OR IGNORE INTO app_table_usage (app_id, table_id, source_file)
                VALUES (?, ?, ?)
            """, (app["id"], table_id, source_file))
        self.conn.commit()

    def get_tables_for_app(self, app_name: str) -> list[str]:
        cur = self.conn.execute("""
            SELECT DISTINCT t.table_name FROM tables t
            JOIN app_table_usage atu ON atu.table_id = t.id
            JOIN apps a ON a.id = atu.app_id
            WHERE a.name = ?
            ORDER BY t.table_name
        """, (app_name,))
        return [row[0] for row in cur.fetchall()]

    def get_apps_for_table(self, table_name: str) -> list[str]:
        cur = self.conn.execute("""
            SELECT DISTINCT a.name FROM apps a
            JOIN app_table_usage atu ON atu.app_id = a.id
            JOIN tables t ON t.id = atu.table_id
            WHERE t.table_name = ?
            ORDER BY a.name
        """, (table_name,))
        return [row[0] for row in cur.fetchall()]

    # ── Dependencies ──────────────────────────

    def rebuild_dependencies(self):
        """Recalculate app-to-app dependencies based on shared table usage."""
        self.conn.execute("DELETE FROM app_dependencies")
        apps = self.get_all_apps()
        for app in apps:
            my_tables = set(self.get_tables_for_app(app["name"]))
            for other in apps:
                if other["id"] == app["id"]:
                    continue
                other_tables = set(self.get_tables_for_app(other["name"]))
                shared = my_tables & other_tables
                if shared:
                    self.conn.execute("""
                        INSERT OR REPLACE INTO app_dependencies
                            (app_id, depends_on, dep_type, shared_tables)
                        VALUES (?, ?, 'shared_table', ?)
                    """, (app["id"], other["id"], ",".join(sorted(shared))))
        self.conn.commit()

    def get_dependent_apps(self, app_name: str) -> list[dict]:
        """Apps that share at least one table with app_name."""
        cur = self.conn.execute("""
            SELECT a2.name, ad.shared_tables FROM app_dependencies ad
            JOIN apps a1 ON a1.id = ad.app_id
            JOIN apps a2 ON a2.id = ad.depends_on
            WHERE a1.name = ?
            ORDER BY a2.name
        """, (app_name,))
        return [{"app": row[0], "shared_tables": row[1].split(",")} for row in cur.fetchall()]

    # ── Change log ────────────────────────────

    def log_event(self, app_name: str, event_type: str, detail: str = ""):
        self.conn.execute(
            "INSERT INTO change_log (ts, app_name, event_type, detail) VALUES (?,?,?,?)",
            (datetime.now().isoformat(timespec="seconds"), app_name, event_type, detail))
        self.conn.commit()

    def get_recent_events(self, limit: int = 20) -> list[dict]:
        cur = self.conn.execute(
            "SELECT ts, app_name, event_type, detail FROM change_log ORDER BY id DESC LIMIT ?",
            (limit,))
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]

    def close(self):
        self.conn.close()


# ─────────────────────────────────────────────
# App Scanner
# ─────────────────────────────────────────────

import re

class AppScanner:
    def __init__(self, registry: DependencyRegistry):
        self.registry = registry
        self._compiled = [re.compile(p, re.IGNORECASE) for p in CONFIG["table_patterns"]]

    # ── Detect running processes ──────────────

    def scan_running_processes(self) -> list[dict]:
        """Use ps to find running app processes."""
        apps = []
        try:
            result = subprocess.run(
                ["ps", "aux", "--no-header"],
                capture_output=True, text=True, timeout=10
            )
            for line in result.stdout.splitlines():
                parts = line.split(None, 10)
                if len(parts) < 11:
                    continue
                pid = parts[1]
                cmd = parts[10]
                app = self._classify_process(pid, cmd)
                if app:
                    apps.append(app)
        except Exception as e:
            print(f"  [warn] ps scan failed: {e}")
        return apps

    def _classify_process(self, pid: str, cmd: str) -> Optional[dict]:
        """Classify a process as a known app type."""
        cmd_lower = cmd.lower()
        skip = ["grep", "ps ", "bash", "sh ", "ssh", "sudo", "cron", "systemd", "kernel"]
        if any(s in cmd_lower for s in skip):
            return None

        lang, name = None, None

        if "python" in cmd_lower or "uvicorn" in cmd_lower or "gunicorn" in cmd_lower or "celery" in cmd_lower:
            lang = "python"
        elif "node" in cmd_lower or "npm" in cmd_lower or "yarn" in cmd_lower or "tsx" in cmd_lower:
            lang = "node"
        elif "ruby" in cmd_lower or "rails" in cmd_lower or "puma" in cmd_lower:
            lang = "ruby"
        elif "php" in cmd_lower or "php-fpm" in cmd_lower:
            lang = "php"
        elif "java" in cmd_lower or "mvn" in cmd_lower or "gradle" in cmd_lower:
            lang = "java"
        elif "go" in cmd_lower:
            lang = "go"
        else:
            return None  # not a recognisable app

        # Derive a human-readable name from the command
        parts = cmd.split()
        for p in reversed(parts):
            p = p.strip("/").replace(".py", "").replace(".js", "").replace(".rb", "")
            if p and not p.startswith("-") and len(p) > 2:
                name = os.path.basename(p)
                break
        if not name:
            name = f"proc_{pid}"

        # Try to find the working directory from /proc
        cwd = self._get_cwd(pid)
        return {"name": name, "pid": int(pid), "language": lang, "path": cwd or cmd}

    def _get_cwd(self, pid: str) -> Optional[str]:
        try:
            return os.readlink(f"/proc/{pid}/cwd")
        except Exception:
            return None

    # ── Scan app directory for source files ───

    def scan_app_dir(self, app_name: str, app_path: str):
        """Walk a directory and extract table names from source files."""
        root = Path(app_path)
        if not root.exists():
            return

        found_tables = defaultdict(set)   # table -> set of source files

        for ext in CONFIG["source_extensions"]:
            for fpath in root.rglob(f"*{ext}"):
                # Skip hidden dirs, venvs, node_modules, etc.
                parts = fpath.parts
                if any(p.startswith(".") or p in {"node_modules", "venv", ".venv", "__pycache__", "dist", "build"} for p in parts):
                    continue
                try:
                    text = fpath.read_text(errors="ignore")
                    tables = self._extract_tables(text)
                    for t in tables:
                        found_tables[t].add(str(fpath))
                except Exception:
                    continue

        for table, files in found_tables.items():
            self.registry.record_table_usage(app_name, [table], ";".join(list(files)[:3]))

        return found_tables

    def _extract_tables(self, source: str) -> set[str]:
        tables = set()
        for pattern in self._compiled:
            for match in pattern.finditer(source):
                name = match.group(1).strip().lower()
                if (
                    len(name) >= CONFIG["min_table_name_len"]
                    and name not in CONFIG["ignore_tables"]
                    and not name.isdigit()
                    and re.match(r'^[a-z_][a-z0-9_]*$', name)
                ):
                    tables.add(name)
        return tables

    # ── Checksum for change detection ─────────

    def checksum_app(self, path: str) -> str:
        h = hashlib.md5()
        root = Path(path)
        if not root.is_dir():
            return ""
        for fpath in sorted(root.rglob("*")):
            if fpath.is_file():
                try:
                    h.update(fpath.read_bytes())
                except Exception:
                    pass
        return h.hexdigest()

    # ── Full scan ─────────────────────────────

    def full_scan(self):
        print(f"\n{'─'*60}")
        print(f"  Full scan started — {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"{'─'*60}")

        # 1. Running processes
        procs = self.scan_running_processes()
        print(f"\n  Detected {len(procs)} running app processes")
        for p in procs:
            prev = self.registry.get_app(p["name"])
            self.registry.upsert_app(
                name=p["name"], path=p["path"], language=p["language"],
                pid=p["pid"], status="running"
            )
            if not prev:
                self.registry.log_event(p["name"], "new_app", f"pid={p['pid']} lang={p['language']}")
                print(f"    ✦ New: {p['name']} ({p['language']}) pid={p['pid']}")
            else:
                print(f"    ✓ {p['name']} ({p['language']}) pid={p['pid']}")

        # 2. Scan configured app directories
        for base in CONFIG["app_dirs"]:
            base_path = Path(base)
            if not base_path.exists():
                continue
            for subdir in base_path.iterdir():
                if not subdir.is_dir():
                    continue
                app_name = subdir.name
                if app_name.startswith("."):
                    continue
                checksum = self.checksum_app(str(subdir))
                prev = self.registry.get_app(app_name)
                lang = self._detect_language(subdir)

                if prev and prev.get("checksum") == checksum:
                    print(f"    ~ {app_name}: no changes")
                    continue

                self.registry.upsert_app(
                    name=app_name, path=str(subdir),
                    language=lang, status="on_disk", checksum=checksum
                )
                tables = self.scan_app_dir(app_name, str(subdir))
                event = "new_app" if not prev else "changed"
                self.registry.log_event(app_name, event, f"{len(tables)} tables found")
                print(f"    {'✦' if not prev else '↺'} {app_name} ({lang}): {len(tables)} tables")

        # 3. Rebuild dependency graph
        self.registry.rebuild_dependencies()
        print(f"\n  Dependency graph rebuilt.")

    def _detect_language(self, path: Path) -> str:
        markers = {
            "python": ["requirements.txt", "setup.py", "pyproject.toml", "Pipfile"],
            "node":   ["package.json"],
            "ruby":   ["Gemfile"],
            "php":    ["composer.json"],
            "java":   ["pom.xml", "build.gradle"],
            "go":     ["go.mod"],
        }
        for lang, files in markers.items():
            if any((path / f).exists() for f in files):
                return lang
        return "unknown"


# ─────────────────────────────────────────────
# Reporting
# ─────────────────────────────────────────────

BOLD  = "\033[1m"
CYAN  = "\033[36m"
GREEN = "\033[32m"
AMBER = "\033[33m"
RED   = "\033[31m"
DIM   = "\033[2m"
RESET = "\033[0m"

def print_full_report(registry: DependencyRegistry):
    apps = registry.get_all_apps()
    print(f"\n{BOLD}{'─'*64}{RESET}")
    print(f"{BOLD}  App Dependency Report — {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}{RESET}")
    print(f"{BOLD}{'─'*64}{RESET}\n")
    print(f"  {BOLD}{len(apps)} apps registered{RESET}\n")

    for app in apps:
        tables = registry.get_tables_for_app(app["name"])
        deps   = registry.get_dependent_apps(app["name"])
        status_color = GREEN if app["status"] == "running" else DIM
        print(f"  {BOLD}{CYAN}{app['name']}{RESET}")
        print(f"    Path      : {DIM}{app['path']}{RESET}")
        print(f"    Language  : {app['language'] or 'unknown'}")
        print(f"    Status    : {status_color}{app['status']}{RESET}")
        print(f"    Last seen : {app['last_seen'] or '—'}")

        if tables:
            print(f"    {BOLD}Tables ({len(tables)}){RESET} : {', '.join(tables)}")
        else:
            print(f"    Tables    : {DIM}none detected{RESET}")

        if deps:
            print(f"    {BOLD}{AMBER}Dependent apps ({len(deps)}){RESET}:")
            for d in deps:
                shared = ", ".join(d["shared_tables"])
                print(f"      → {d['app']}  {DIM}[shared: {shared}]{RESET}")
        else:
            print(f"    Dependents: {DIM}none{RESET}")
        print()

def print_impact_analysis(registry: DependencyRegistry, app_name: str):
    app = registry.get_app(app_name)
    if not app:
        print(f"\n  {RED}App '{app_name}' not found in registry.{RESET}")
        return

    tables = registry.get_tables_for_app(app_name)
    deps   = registry.get_dependent_apps(app_name)

    print(f"\n{BOLD}{'─'*64}{RESET}")
    print(f"{BOLD}  Impact analysis: {CYAN}{app_name}{RESET}")
    print(f"{BOLD}{'─'*64}{RESET}\n")
    print(f"  If {BOLD}{app_name}{RESET} changes, the following are affected:\n")

    if not deps:
        print(f"  {GREEN}✓ No other apps share tables with this app.{RESET}\n")
    else:
        print(f"  {AMBER}{BOLD}⚠  {len(deps)} dependent app(s) detected:{RESET}\n")
        for d in deps:
            shared = ", ".join(d["shared_tables"])
            print(f"    {RED}●{RESET} {BOLD}{d['app']}{RESET}")
            print(f"        Shared tables: {AMBER}{shared}{RESET}\n")

    print(f"  Tables owned/used by {BOLD}{app_name}{RESET}:")
    for t in tables:
        consumers = registry.get_apps_for_table(t)
        consumers = [c for c in consumers if c != app_name]
        flag = f"  {AMBER}← also used by: {', '.join(consumers)}{RESET}" if consumers else ""
        print(f"    {DIM}·{RESET} {t}{flag}")
    print()

def print_table_report(registry: DependencyRegistry, table_name: str):
    apps = registry.get_apps_for_table(table_name)
    print(f"\n{BOLD}{'─'*64}{RESET}")
    print(f"{BOLD}  Table: {CYAN}{table_name}{RESET}")
    print(f"{BOLD}{'─'*64}{RESET}\n")
    if not apps:
        print(f"  {DIM}No apps reference this table.{RESET}\n")
    else:
        print(f"  {BOLD}{len(apps)} app(s) use this table:{RESET}\n")
        for a in apps:
            print(f"    {RED}●{RESET} {a}")
    print()


# ─────────────────────────────────────────────
# Watch mode
# ─────────────────────────────────────────────

def watch_mode(scanner: AppScanner):
    print(f"\n  {BOLD}Watch mode — scanning every {CONFIG['watch_interval']}s (Ctrl+C to stop){RESET}")
    prev_checksums = {}

    while True:
        try:
            apps = scanner.registry.get_all_apps()
            for app in apps:
                if not app["path"] or not os.path.isdir(app["path"]):
                    continue
                cs = scanner.checksum_app(app["path"])
                prev = prev_checksums.get(app["name"])
                if prev and prev != cs:
                    print(f"\n  {AMBER}[{datetime.now().strftime('%H:%M:%S')}] Change detected: {app['name']}{RESET}")
                    scanner.registry.log_event(app["name"], "file_changed", f"checksum {prev[:8]}→{cs[:8]}")
                    scanner.scan_app_dir(app["name"], app["path"])
                    scanner.registry.rebuild_dependencies()
                    print_impact_analysis(scanner.registry, app["name"])
                prev_checksums[app["name"]] = cs

            time.sleep(CONFIG["watch_interval"])
        except KeyboardInterrupt:
            print(f"\n\n  {DIM}Watch mode stopped.{RESET}\n")
            break


# ─────────────────────────────────────────────
# CLI Entry Point
# ─────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="App Dependency Monitor — track tables and app interdependencies on a server.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__
    )
    parser.add_argument("--scan",   action="store_true", help="Scan server apps and rebuild registry")
    parser.add_argument("--watch",  action="store_true", help="Watch for file changes and alert on impact")
    parser.add_argument("--impact", metavar="APP",        help="Show impact analysis for a given app")
    parser.add_argument("--table",  metavar="TABLE",      help="Show all apps that use a given table")
    parser.add_argument("--report", action="store_true",  help="Print full dependency report")
    parser.add_argument("--db",     default=CONFIG["registry_db"], help="Path to registry SQLite DB")
    parser.add_argument("--app-dirs", nargs="+",          help="Override app directories to scan")
    args = parser.parse_args()

    if args.app_dirs:
        CONFIG["app_dirs"] = args.app_dirs

    registry = DependencyRegistry(args.db)
    scanner  = AppScanner(registry)

    if args.scan:
        scanner.full_scan()
        print_full_report(registry)

    elif args.watch:
        scanner.full_scan()
        watch_mode(scanner)

    elif args.impact:
        print_impact_analysis(registry, args.impact)

    elif args.table:
        print_table_report(registry, args.table)

    elif args.report:
        print_full_report(registry)

    else:
        parser.print_help()

    registry.close()


if __name__ == "__main__":
    main()
# App Dependency Monitor

Scans a server for running apps, tracks which database tables each app uses, and identifies which apps are affected when a change is made.

## How it works

1. Discovers running processes (Python, Node, Ruby, PHP, Go, Java)
2. Walks configured app directories and extracts table references from source files using regex patterns (SQL keywords, ORM decorators, query builders)
3. Stores everything in a local SQLite registry
4. Rebuilds an app-to-app dependency graph based on shared table usage

## Installation

No external dependencies — uses only the Python standard library.

```bash
git clone https://github.com/hanscuraromtech/appDependencyMonitor.git
cd appDependencyMonitor
python appDependencyMonitor.py --help
```

## Usage

```bash
# Scan all apps and build the registry
python appDependencyMonitor.py --scan

# Continuously monitor for file changes (re-scans every 30s)
python appDependencyMonitor.py --watch

# Show which apps would be impacted if APP changes
python appDependencyMonitor.py --impact APP

# Show all apps that reference a specific table
python appDependencyMonitor.py --table TABLE

# Print the full dependency report
python appDependencyMonitor.py --report
```

## Configuration

Edit the `CONFIG` dict at the top of `appDependencyMonitor.py`:

| Key | Default | Description |
|---|---|---|
| `app_dirs` | `/opt/apps`, `/var/www`, `/srv`, ... | Directories scanned for apps |
| `source_extensions` | `.py`, `.js`, `.ts`, `.rb`, ... | File types inspected for table references |
| `registry_db` | `/tmp/app_dependency_registry.db` | SQLite database path |
| `watch_interval` | `30` | Seconds between scans in watch mode |
| `ignore_tables` | common SQL keywords | Table names to exclude as false positives |
| `min_table_name_len` | `3` | Minimum length for a detected table name |

Override app directories at runtime:

```bash
python appDependencyMonitor.py --scan --app-dirs /my/apps /another/path
```

## Supported table detection patterns

- SQL keywords: `FROM`, `JOIN`, `INTO`, `UPDATE`, `TABLE`
- SQLAlchemy: `__tablename__ = "..."`
- Django: `db_table = "..."`
- MongoDB/Mongoose: `collection("...")`, `.collection("...")`
- Knex / query builders: `table("...")`, `from("...")`
- Generic ORMs: `model("...")`

## Example output

```
────────────────────────────────────────────────────────────────
  App Dependency Report — 2026-05-11 10:00:00
────────────────────────────────────────────────────────────────

  2 apps registered

  billing-service
    Path      : /opt/apps/billing-service
    Language  : python
    Status    : running
    Tables (3): invoices, payments, users
    Dependent apps (1):
      → auth-service  [shared: users]

  auth-service
    Path      : /opt/apps/auth-service
    Language  : node
    Status    : running
    Tables (2): users, sessions
    Dependents: none
```

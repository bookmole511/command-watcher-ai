"""Explicit local-operator provisioning, never exposed as an HTTP endpoint."""
from __future__ import annotations

import argparse
from getpass import getpass
import sys

from sqlalchemy import select

from src.access.db import configured_engine
from src.access.migrations import apply_migrations, current_version, latest_version
from src.access.schema import grants
from src.api.access import AccessStore, ROLES


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("init", help="Apply watcher schema migrations in WATCHER_AUTH_DB")
    sub.add_parser("migrate", help="Apply pending watcher schema migrations (same as init)")
    sub.add_parser("schema-version", help="Print current/latest watcher schema version")
    create = sub.add_parser("create-user")
    create.add_argument("username")
    grant = sub.add_parser("grant")
    grant.add_argument("username")
    grant.add_argument("--scope", required=True)
    grant.add_argument("--role", choices=sorted(ROLES), required=True)
    host = grant.add_mutually_exclusive_group(required=True)
    host.add_argument("--host")
    host.add_argument("--all-hosts", action="store_true")
    actor = grant.add_mutually_exclusive_group(required=True)
    actor.add_argument("--actor")
    actor.add_argument("--all-actors", action="store_true")
    revoke = sub.add_parser("revoke")
    revoke.add_argument("grant_id")
    for action in ("disable-user", "enable-user", "list-grants"):
        sub.add_parser(action).add_argument("username")
    args = parser.parse_args(argv)
    engine = None
    try:
        engine = configured_engine()
        if args.action in ("init", "migrate"):
            applied = apply_migrations(engine)
            print(f"Watcher schema at version {current_version(engine)}"
                  f" (applied: {list(applied) or 'none'},"
                  f" repaired: {list(applied.repaired) or 'none'}).")
            return 0
        if args.action == "schema-version":
            print(f"current={current_version(engine)} latest={latest_version()}")
            return 0
        store = AccessStore(engine)
        if args.action == "create-user":
            if not sys.stdin.isatty():
                raise ValueError("Use an interactive terminal for password entry")
            password = getpass("Password (15+ characters): ")
            if password != getpass("Confirm: "):
                raise ValueError("Password confirmation mismatch")
            print(store.create_user(args.username, password))
        elif args.action == "revoke":
            if not store.revoke_grant(args.grant_id):
                raise ValueError("Grant not found or already revoked")
            print("Grant revoked.")
        else:
            uid = store.user_id(args.username)
            if uid is None:
                raise ValueError("Unknown user")
            if args.action == "grant":
                print(store.grant(uid, scope_id=args.scope, role=args.role,
                                  host_id=args.host, actor_id=args.actor))
            elif args.action == "list-grants":
                with engine.connect() as conn:
                    for row in conn.execute(select(grants).where(grants.c.user_id == uid)).mappings():
                        print(row["grant_id"], row["scope_id"], row["host_id"] or "<all hosts>",
                              row["actor_id"] or "<all actors>", row["role"], row["enabled"])
            else:
                if not store.set_enabled(uid, args.action == "enable-user"):
                    raise ValueError("Unknown user")
                print("Account updated.")
        return 0
    except Exception:
        # Never print a raw DB exception containing a DSN or parameters.
        print("Operation failed. Check local DB configuration, arguments, and provisioning permissions.",
              file=sys.stderr)
        return 1
    finally:
        if engine is not None:
            engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())

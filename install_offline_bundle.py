"""Air-gapped side: verify and install an F01 offline release bundle.

No network is used: verification is local hashing, and pip runs with
``--no-index --find-links`` into the project-local ``.venv`` only. On a new
PC without a venv, the installer creates ``.venv`` with the Python that
runs this script, then installs from the bundle wheels only.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from src.ops.offline_bundle import BundleError, install_bundle, verify_bundle


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle")
    parser.add_argument("--project", default=".")
    parser.add_argument("--requirements", default="requirements-d01.txt")
    parser.add_argument("--verify-only", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.verify_only:
            manifest = verify_bundle(Path(args.bundle))
            print(json.dumps({"verified": True,
                              "release_version": manifest["release_version"],
                              "commit": manifest["commit"],
                              "files": len(manifest["files"])}))
            return 0
        report = install_bundle(Path(args.bundle), Path(args.project),
                                requirements=args.requirements)
    except BundleError as exc:
        print(f"offline install failed: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({"release_version": report.release_version,
                      "commit": report.commit,
                      "installed_packages": report.installed_packages,
                      "copied": list(report.copied),
                      "preserved_existing": list(report.preserved_existing),
                      "external_connections": report.external_connections}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""External-network side: build an F01 offline release bundle.

Example:
  .venv/bin/python build_offline_bundle.py \
    --output ./bundle --release-version 2026.12.26 --commit <sha> \
    --download-wheels --embedding-model-dir ./models/embedding \
    --gguf-model ./models/approved.gguf --static-dir ./static

Wheel building is the only network step and happens only here, never in
``install_offline_bundle.py``. The GGUF file is recorded for the single
shared llama-server; this repository does not load it.
"""
from __future__ import annotations

import argparse
from importlib import metadata
import json
import re
import subprocess
import sys
from pathlib import Path

from src.ops.offline_bundle import BundleError, build_bundle


# Actual SPDX license expressions for the pinned D01 dependencies,
# verified against the installed package metadata. Used when the build
# environment has not installed a pinned package yet.
KNOWN_LICENSES = {
    "fastapi": "MIT",
    "uvicorn": "BSD-3-Clause",
    "sqlalchemy": "MIT",
    "pymysql": "MIT",
    "argon2-cffi": "MIT",
    "httpx": "BSD-3-Clause",
    "prometheus-client": "Apache-2.0 AND BSD-2-Clause",
    "prometheus_client": "Apache-2.0 AND BSD-2-Clause",
    "chromadb": "Apache-2.0",
    "pydantic": "MIT",
}


def _pinned_licenses(requirements: str, overrides: list[str]):
    """Actual per-package license notices for the pinned requirements."""
    entries = []
    for line in Path(requirements).read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        match = re.match(r"([A-Za-z0-9_.-]+)\s*==\s*([^;\s]+)", line)
        if not match:
            continue
        name, version = match.groups()
        expression = None
        try:
            expression = metadata.metadata(name).get("License-Expression")
        except metadata.PackageNotFoundError:
            expression = None
        expression = expression or KNOWN_LICENSES.get(name.lower())
        if not expression:
            raise BundleError(f"license_unknown:{name}")
        entries.append({"name": name, "version": version,
                        "license": expression})
    for override in overrides:
        name, sep, expression = override.partition("=")
        if not sep or not name.strip() or not expression.strip():
            raise BundleError("license_override_invalid")
        entries.append({"name": name.strip(), "license": expression.strip()})
    return entries


def _model_terms(values: list[str]):
    """Parse repeatable --model-term NAME|LICENSE|TERMS entries."""
    entries = []
    for value in values:
        parts = [part.strip() for part in value.split("|", 2)]
        if len(parts) != 3 or not all(parts):
            raise BundleError("model_term_invalid")
        entries.append({"name": parts[0], "license": parts[1],
                        "terms": parts[2]})
    return entries


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True)
    parser.add_argument("--release-version", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--wheel-dir")
    parser.add_argument("--download-wheels", action="store_true",
                        help="build pinned requirement wheels into the bundle (network)")
    parser.add_argument("--requirements", default="requirements-d01.txt")
    parser.add_argument("--embedding-model-dir")
    parser.add_argument("--gguf-model")
    parser.add_argument("--static-dir")
    parser.add_argument("--license-file", action="append", default=[])
    parser.add_argument("--license", action="append", default=[],
                        help="extra NAME=SPDX-EXPRESSION license notice")
    parser.add_argument("--model-term", action="append", default=[],
                        help="NAME|LICENSE|TERMS for each bundled model; "
                             "required with --gguf-model/--embedding-model-dir")
    args = parser.parse_args(argv)

    output = Path(args.output)
    wheel_dir = Path(args.wheel_dir) if args.wheel_dir else output.parent / f"{output.name}-wheels-download"
    try:
        if args.download_wheels:
            wheel_dir.mkdir(parents=True, exist_ok=True)
            # pip wheel (not download) so sdist-only packages become wheels
            # here; the air-gapped install needs no build backend index.
            subprocess.run(
                [sys.executable, "-m", "pip", "wheel", "-r", args.requirements,
                 "-w", str(wheel_dir)], check=True)
        manifest = build_bundle(
            output, release_version=args.release_version, commit=args.commit,
            wheel_dir=wheel_dir, embedding_model_dir=args.embedding_model_dir,
            gguf_model=args.gguf_model, static_dir=args.static_dir,
            license_files=args.license_file,
            licenses=_pinned_licenses(args.requirements, args.license),
            model_terms=_model_terms(args.model_term),
        )
    except (BundleError, subprocess.CalledProcessError) as exc:
        print(f"bundle build failed: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({"release_version": manifest["release_version"],
                      "commit": manifest["commit"],
                      "files": len(manifest["files"]),
                      "target": manifest["target"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

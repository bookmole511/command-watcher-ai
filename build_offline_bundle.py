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
import json
import subprocess
import sys
from pathlib import Path

from src.ops.offline_bundle import BundleError, build_bundle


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
            licenses=[{"name": "python-dependencies",
                       "license": "see bundled license notices"}],
            model_terms=[{"name": "approved-gguf",
                          "terms": "see model terms in bundle"}],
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

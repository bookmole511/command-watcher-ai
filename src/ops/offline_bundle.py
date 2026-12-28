"""F01: offline release bundle manifest, verification, and local install.

Two sides, deliberately separate commands:

* ``build_offline_bundle.py`` runs on a connected machine.  It assembles
  pinned wheels, an optional embedding model, an optional approved GGUF
  model for the single shared llama-server, static assets, and license
  notices into a bundle directory plus a JSON
  manifest (the 반입 대장) recording release, commit, target
  OS/architecture/Python, and every file's relative path, size, SHA-256,
  license notice, and model terms.
* ``install_offline_bundle.py`` runs in the air-gapped network.  It verifies
  the manifest *before* installing, refuses missing files, hash mismatches,
  and any path escape (``..``, absolute paths, symlinks pointing outside the
  bundle), then installs only into the project-local ``.venv`` with
  ``pip --no-index --find-links``.  A failure never falls back to an online
  install, and reinstalling never deletes or overwrites an existing
  ``.env``, database, vector data, or baseline data.

The manifest format (schema_version 1) is shared with the Detector F01
bundle; Watcher adds the ``gguf_model`` file kind under ``models/gguf/``.
Real wheels/models are bundle contents, never git contents.  The GGUF file
is recorded for the one shared llama-server; this repository never starts a
second inference server or loads the model itself.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Mapping, Sequence

MANIFEST_NAME = "manifest.json"
MANIFEST_SCHEMA_VERSION = 1

# Bundle-relative category prefixes and where they land in the project.
_CATEGORY_DESTINATIONS = {
    "wheels": None,  # consumed by pip --find-links, not copied
    "models/embedding": "models/embedding",
    "models/gguf": "models/gguf",
    "static": "static",
    "licenses": "licenses",
}

_FORBIDDEN_BUNDLE_NAMES = frozenset({".env"})
# W25: generic placeholder wording is not a license notice or model terms.
_GENERIC_TERMS = frozenset({
    "see bundled license notices", "see model terms in bundle",
    "see license", "see terms", "tbd", "unknown", "n/a", "none",
})


def _validate_terms(entries, *, kind, required):
    """Each entry needs a real name and non-generic license/terms text."""
    if required and not entries:
        raise BundleError(f"bundle_{kind}_missing")
    for entry in entries or ():
        if not isinstance(entry, Mapping):
            raise BundleError(f"bundle_{kind}_invalid")
        name = str(entry.get("name", "")).strip()
        text = str(entry.get("license") or entry.get("terms") or "").strip()
        if not name or not text or text.lower() in _GENERIC_TERMS:
            raise BundleError(f"bundle_{kind}_generic_or_missing:{name or '?'}")
_FORBIDDEN_SUFFIXES = (".db", ".sqlite", ".sqlite3")


class BundleError(RuntimeError):
    """Bundle build/verify/install failure with a sanitized reason code."""


@dataclass(frozen=True)
class BundleFile:
    path: str
    size: int
    sha256: str
    kind: str


@dataclass(frozen=True)
class InstallReport:
    release_version: str
    commit: str
    installed_packages: bool
    copied: tuple[str, ...]
    preserved_existing: tuple[str, ...]
    external_connections: int = 0


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def current_target() -> dict[str, str]:
    return {
        "os": platform.system().lower(),
        "arch": platform.machine().lower(),
        "python": f"{sys.version_info.major}.{sys.version_info.minor}",
    }


def _check_relative_path(raw: str) -> PurePosixPath:
    if not raw or "\\" in raw:
        raise BundleError(f"invalid_bundle_path:{raw}")
    path = PurePosixPath(raw)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
        raise BundleError(f"path_escape:{raw}")
    if path.name in _FORBIDDEN_BUNDLE_NAMES or path.name.endswith(_FORBIDDEN_SUFFIXES):
        raise BundleError(f"forbidden_bundle_file:{raw}")
    return path


def _iter_source_files(source: Path) -> list[Path]:
    """Files under ``source``; symlinks escaping the source are refused."""
    if source.is_symlink():
        raise BundleError("symlink_source_not_allowed")
    if source.is_file():
        return [source]
    if not source.is_dir():
        raise BundleError("bundle_source_missing")
    root = source.resolve()
    files: list[Path] = []
    for path in sorted(source.rglob("*")):
        if path.is_symlink():
            target = path.resolve()
            if root not in target.parents and target != root:
                raise BundleError("symlink_escape")
            if target.is_dir():
                raise BundleError("symlink_directory_not_allowed")
            files.append(path)
        elif path.is_file():
            files.append(path)
    return files


def build_bundle(
    output_dir: str | Path,
    *,
    release_version: str,
    commit: str,
    wheel_dir: str | Path | None = None,
    embedding_model_dir: str | Path | None = None,
    gguf_model: str | Path | None = None,
    static_dir: str | Path | None = None,
    license_files: Sequence[str | Path] = (),
    licenses: Sequence[Mapping[str, str]] = (),
    model_terms: Sequence[Mapping[str, str]] = (),
    target: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Assemble a bundle directory and return its manifest dict."""
    if not re.fullmatch(r"[0-9a-f]{7,64}", commit or ""):
        raise BundleError("invalid_commit")
    output = Path(output_dir)
    if output.exists() and any(output.iterdir()):
        raise BundleError("bundle_output_not_empty")
    output.mkdir(parents=True, exist_ok=True)

    plan: list[tuple[Path, str, str]] = []  # source, bundle-relative path, kind

    def add_tree(source: str | Path | None, prefix: str, kind: str) -> None:
        if source is None:
            return
        source_path = Path(source)
        for file_path in _iter_source_files(source_path):
            relative = (
                file_path.name
                if source_path.is_file()
                else file_path.relative_to(source_path).as_posix()
            )
            plan.append((file_path, f"{prefix}/{relative}", kind))

    add_tree(wheel_dir, "wheels", "wheel")
    add_tree(embedding_model_dir, "models/embedding", "embedding_model")
    if gguf_model is not None:
        if not str(gguf_model).lower().endswith(".gguf"):
            raise BundleError("gguf_model_must_be_gguf_file")
        plan.append(
            (Path(gguf_model), f"models/gguf/{Path(gguf_model).name}", "gguf_model")
        )
    add_tree(static_dir, "static", "static_asset")
    for license_file in license_files:
        plan.append((Path(license_file), f"licenses/{Path(license_file).name}", "license"))

    if not any(kind == "wheel" for _src, _rel, kind in plan):
        raise BundleError("bundle_has_no_wheels")
    # W25: record actual license notices and model terms, never generic
    # placeholder text. Model terms are required whenever a model ships.
    _validate_terms(licenses, kind="licenses", required=True)
    _validate_terms(model_terms, kind="model_terms",
                    required=gguf_model is not None
                    or embedding_model_dir is not None)

    files: list[BundleFile] = []
    seen: set[str] = set()
    for source_path, relative, kind in plan:
        _check_relative_path(relative)
        if relative in seen:
            raise BundleError(f"duplicate_bundle_path:{relative}")
        seen.add(relative)
        if not source_path.is_file():
            raise BundleError("bundle_source_missing")
        destination = output / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source_path, destination)
        files.append(
            BundleFile(
                path=relative,
                size=destination.stat().st_size,
                sha256=_sha256(destination),
                kind=kind,
            )
        )

    manifest: dict[str, Any] = {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "release_version": release_version,
        "commit": commit,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "target": dict(target or current_target()),
        "optional_components": {
            "shared_llama_server": {"single_server": True,
                                    "gguf_recorded": gguf_model is not None}
        },
        "licenses": [dict(item) for item in licenses],
        "model_terms": [dict(item) for item in model_terms],
        "files": [
            {"path": item.path, "size": item.size, "sha256": item.sha256, "kind": item.kind}
            for item in sorted(files, key=lambda entry: entry.path)
        ],
    }
    (output / MANIFEST_NAME).write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return manifest


def load_manifest(bundle_dir: str | Path) -> dict[str, Any]:
    manifest_path = Path(bundle_dir) / MANIFEST_NAME
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise BundleError("manifest_unreadable") from None
    if not isinstance(manifest, dict):
        raise BundleError("manifest_invalid")
    return manifest


def verify_bundle(
    bundle_dir: str | Path,
    *,
    target: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Verify manifest, target, and every file.  Raises BundleError."""
    bundle = Path(bundle_dir)
    if bundle.is_symlink() or not bundle.is_dir():
        raise BundleError("bundle_missing")
    root = bundle.resolve()
    manifest = load_manifest(bundle)
    if manifest.get("schema_version") != MANIFEST_SCHEMA_VERSION:
        raise BundleError("manifest_schema_unsupported")
    for key in ("release_version", "commit", "target", "files"):
        if key not in manifest:
            raise BundleError(f"manifest_missing:{key}")
    expected_target = dict(target or current_target())
    recorded = manifest.get("target") or {}
    for key in ("os", "arch", "python"):
        if str(recorded.get(key, "")).lower() != str(expected_target.get(key, "")).lower():
            raise BundleError(f"target_mismatch:{key}")

    kinds = {str(entry.get("kind", "")) for entry in manifest["files"]
             if isinstance(entry, dict)}
    _validate_terms(manifest.get("licenses"), kind="licenses",
                    required="wheel" in kinds)
    _validate_terms(manifest.get("model_terms"), kind="model_terms",
                    required=bool(kinds & {"gguf_model", "embedding_model"}))

    listed: set[str] = set()
    for entry in manifest["files"]:
        if not isinstance(entry, dict):
            raise BundleError("manifest_file_entry_invalid")
        relative = _check_relative_path(str(entry.get("path", "")))
        relative_text = relative.as_posix()
        if relative_text in listed:
            raise BundleError(f"duplicate_bundle_path:{relative_text}")
        listed.add(relative_text)
        candidate = bundle / relative_text
        # A symlink anywhere on the path must stay inside the bundle.
        resolved = candidate.resolve()
        if root not in resolved.parents:
            raise BundleError(f"symlink_escape:{relative_text}")
        if not candidate.is_file():
            raise BundleError(f"bundle_file_missing:{relative_text}")
        if candidate.stat().st_size != entry.get("size"):
            raise BundleError(f"bundle_size_mismatch:{relative_text}")
        if _sha256(candidate) != entry.get("sha256"):
            raise BundleError(f"bundle_hash_mismatch:{relative_text}")

    for path in sorted(bundle.rglob("*")):
        if path.is_file() or path.is_symlink():
            relative_text = path.relative_to(bundle).as_posix()
            if relative_text != MANIFEST_NAME and relative_text not in listed:
                raise BundleError(f"unlisted_bundle_file:{relative_text}")
    return manifest


def _offline_env(base: Mapping[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ if base is None else base)
    env.update(
        {
            "HF_HUB_OFFLINE": "1",
            "TRANSFORMERS_OFFLINE": "1",
            "HF_HUB_DISABLE_TELEMETRY": "1",
            "ANONYMIZED_TELEMETRY": "False",
            "PIP_NO_INDEX": "1",
            "PIP_DISABLE_PIP_VERSION_CHECK": "1",
        }
    )
    return env


def install_bundle(
    bundle_dir: str | Path,
    project_dir: str | Path,
    *,
    requirements: str = "requirements-d01.txt",
    python_executable: str | None = None,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
    target: Mapping[str, str] | None = None,
) -> InstallReport:
    """Verify, then install into the project-local .venv, offline only.

    Existing ``.env``, databases, vector data, and analysis/vector data and model files are
    never deleted or overwritten: a differing existing destination file is
    preserved and reported, not replaced.
    """
    bundle = Path(bundle_dir)
    project = Path(project_dir)
    manifest = verify_bundle(bundle, target=target)

    requirements_path = project / requirements
    if not requirements_path.is_file():
        raise BundleError("requirements_missing")
    wheels_dir = bundle / "wheels"
    if not wheels_dir.is_dir() or not any(wheels_dir.glob("*.whl")):
        raise BundleError("bundle_has_no_wheels")

    venv = project / ".venv"
    venv_python = venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    env = _offline_env()
    if not venv_python.is_file():
        creator = python_executable or sys.executable
        result = runner(
            [creator, "-m", "venv", str(venv)],
            check=False, capture_output=True, text=True, env=env,
        )
        if result.returncode != 0 or not venv_python.is_file():
            raise BundleError("venv_create_failed")

    result = runner(
        [
            str(venv_python), "-m", "pip", "install",
            "--no-index", "--find-links", str(wheels_dir),
            "-r", str(requirements_path),
        ],
        check=False, capture_output=True, text=True, env=env,
    )
    if result.returncode != 0:
        # Never fall back to an online install.
        raise BundleError("offline_pip_install_failed")

    copied: list[str] = []
    preserved: list[str] = []
    for entry in manifest["files"]:
        relative = str(entry["path"])
        kind = str(entry.get("kind", ""))
        destination_root = None
        for prefix, destination in _CATEGORY_DESTINATIONS.items():
            if relative.startswith(prefix + "/"):
                if destination is None:
                    destination_root = None
                else:
                    destination_root = project / destination / relative[len(prefix) + 1:]
                break
        if destination_root is None:
            continue
        if destination_root.is_symlink():
            raise BundleError("destination_symlink_not_allowed")
        if destination_root.exists():
            if destination_root.is_file() and _sha256(destination_root) == entry["sha256"]:
                continue
            # Reinstall preserves existing data/models; report, do not replace.
            preserved.append(relative)
            continue
        destination_root.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(bundle / relative, destination_root)
        copied.append(relative)

    return InstallReport(
        release_version=str(manifest["release_version"]),
        commit=str(manifest["commit"]),
        installed_packages=True,
        copied=tuple(copied),
        preserved_existing=tuple(preserved),
        external_connections=0,
    )

"""The Genesis Mesh contract bundle tool (standard library only).

A contract bundle is the set of core files every SDK and the gateway are
tested against: the conformance vectors, the frozen audit pack, the public
surface, the record-kind table and this tool. ``contract/bundle.json`` says
which files belong to it and which suites and kinds each tier of consumer must
run. ``contract/MANIFEST.json`` is generated from it and committed: every
file with its hash, every suite with its kinds and the expanded requirements,
and a ``contract_digest`` that names the contract itself, so two releases
with the same contract are visibly the same.

Core commands (they refuse to run outside a core checkout):

    python scripts/gm_contract.py manifest            # write contract/MANIFEST.json (and the package's digest)
    python scripts/gm_contract.py manifest --check    # fail when it is stale or the spec is wrong
    python scripts/gm_contract.py archive --out DIR   # reproducible release archive + SHA256SUMS-contract

Consumer commands (an SDK or the gateway, with ``contract-bundle/consumer.json``):

    python scripts/gm_contract.py sync --version X.Y.Z       # pin the bundle of core release vX.Y.Z
    python scripts/gm_contract.py sync --latest              # pin the newest released bundle
    python scripts/gm_contract.py sync --core-ref <40-hex>   # copy the bundle at a core commit on main, pin it
    python scripts/gm_contract.py sync --core-path ../genesismesh  # local development; never passes verify
    python scripts/gm_contract.py sync --core-ref <sha> --no-lock  # canaries: copies only, lock untouched
    python scripts/gm_contract.py verify [--online]          # copies, tool and manifest copy match the lock
    python scripts/gm_contract.py conformance [--json-out F] # verify --online, the tests with receipts, receipt-check
    python scripts/gm_contract.py conformance --offline      # the same with an offline pin check (local runs)
    python scripts/gm_contract.py receipt-check --receipts DIR
    python scripts/gm_contract.py core-ref                   # the pinned core commit, for workflows
    python scripts/gm_contract.py release-check --stream default --version X.Y.Z [--release] [--tag vX.Y.Z]
    python scripts/gm_contract.py latest [--json] [--if-newer]  # the newest released bundle
    python scripts/gm_contract.py fragment [--version X.Y.Z] [--write]  # the changelog fragment for a new pin
    python scripts/gm_contract.py status [--json]            # the pin and the newest released bundle

A release pin reads only the core release's assets, which never change:
``genesis-mesh-contract-X.Y.Z.tar`` checked against ``SHA256SUMS-contract``
(and, with ``--verify-signature``, both against their ``.sigstore.json``
bundles with ``cosign``), and the commit of the tag. Consumers vendor this
file byte for byte, so it must stay importable on Python 3.11 with the
standard library alone; ``manifest --check`` enforces that.

Exit codes: 0 ok, 1 check failed, 2 usage error.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import io
import json
import os
import re
import stat
import subprocess
import sys
import tarfile
from pathlib import Path
from typing import Any

SPEC_PATH = "contract/bundle.json"
MANIFEST_PATH = "contract/MANIFEST.json"
#: The bundle version and contract digest the core package carries, so a running Network Authority
#: can name the bundle it was built with (``/health`` ``contract_bundle``). Written
#: with the manifest; not part of the bundle.
DIGEST_MODULE_PATH = "genesis_mesh/contract_bundle.py"
TOOL_PATH = "scripts/gm_contract.py"
VECTORS_DIR = "conformance/vectors"
FIXTURES_DIR = "conformance/fixtures"
SPEC_SCHEMA = "gm.contract.spec/1"
MANIFEST_SCHEMA = "gm.contract.manifest/1"
#: The key a vector without a ``kind`` is counted under.
NO_KIND = "*"
#: Manifest keys left out of ``contract_digest``: the version labels, the digest itself and the
#: tool, so a release that changes only the tool or the version keeps its contract digest. Tiers
#: enter it by name only: rewording a tier's description does not change the contract.
UNDIGESTED = ("bundle_version", "core_version", "contract_digest", "tool")
SPEC_KEYS = frozenset({"schema", "include", "tiers", "components", "suites"})
SUITE_KEYS = frozenset({"required", "na_only_kinds"})


class ContractError(Exception):
    """A spec, manifest or archive problem; the message is for the person running the tool."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical(data: Any) -> bytes:
    """The canonical JSON the contract digest is taken over."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def render(data: Any) -> bytes:
    """The committed form of a generated JSON file: sorted keys, two-space indent, LF, final newline."""
    return (json.dumps(data, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode("ascii")


def core_root(repo: Path) -> Path:
    """``repo`` when it is a core checkout; the core-only commands refuse anything else."""
    if not (repo / SPEC_PATH).is_file() or not (repo / "genesis_mesh").is_dir() or not (repo / "VERSION").is_file():
        raise ContractError(f"{repo} is not a Genesis Mesh core checkout (no {SPEC_PATH}, genesis_mesh/ or VERSION)")
    return repo


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate key {key!r}")
        out[key] = value
    return out


def read_json(path: Path) -> Any:
    """Strict JSON: UTF-8, and a repeated key is an error, never "the last one wins"."""
    try:
        return json.loads(path.read_bytes().decode("utf-8"), object_pairs_hook=_no_duplicates)
    except (OSError, UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ContractError(f"{path}: cannot read JSON ({exc.__class__.__name__}: {exc})") from exc


def core_version(root: Path) -> str:
    version = (root / "VERSION").read_text(encoding="utf-8").strip()
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise ContractError(f"VERSION is not a release version: {version!r}")
    return version


def candidate_files(root: Path) -> list[str] | None:
    """Files git tracks or would track (untracked, not ignored); None outside a git checkout.

    An ignored file (``__pycache__``, an editor backup) never enters the bundle, so a manifest
    written on a developer's machine equals the one a clean CI checkout computes.
    """
    try:
        listed = subprocess.run(["git", "-C", str(root), "ls-files", "-z", "--cached", "--others",
                                 "--exclude-standard"], check=True, capture_output=True).stdout
    except (OSError, subprocess.CalledProcessError):
        return None
    return [name for name in listed.decode("utf-8").split("\0") if name and (root / name).is_file()]


def _check_pattern(pattern: Any) -> str:
    """A relative POSIX pattern: ``*`` within one segment, or a trailing ``/**``; nothing else."""
    body = pattern.removesuffix("/**") if isinstance(pattern, str) else ""
    if (not body or "**" in body or "\\" in body or pattern.startswith("/")
            or any(part in ("", ".", "..") for part in body.split("/"))):
        raise ContractError(f"{SPEC_PATH}: include pattern {pattern!r} is not a relative path pattern")
    return pattern


def _pattern_regex(pattern: str) -> re.Pattern[str]:
    if pattern.endswith("/**"):
        return re.compile(re.escape(pattern[:-3]) + "/.+")
    return re.compile("[^/]*".join(re.escape(part) for part in pattern.split("*")))


def expand(root: Path, patterns: list[Any]) -> list[str]:
    """The files the ``include`` patterns name, as sorted POSIX paths relative to ``root``.

    A pattern ending in ``/**`` names every file under that directory; otherwise ``*`` matches
    within one path segment. A pattern that matches nothing is an error, so a renamed file cannot
    drop out of the bundle unnoticed.
    """
    checked = [_check_pattern(p) for p in patterns]
    candidates = candidate_files(root)
    if candidates is None:
        candidates = [p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()]
    found: set[str] = set()
    for pattern in checked:
        regex = _pattern_regex(pattern)
        matches = [name for name in candidates if regex.fullmatch(name)]
        if not matches:
            raise ContractError(f"{SPEC_PATH}: include pattern {pattern!r} matches no file")
        found.update(matches)
    found.discard(MANIFEST_PATH)
    return sorted(found)


def suite_kinds(path: Path) -> tuple[dict[str, Any], dict[str, int]]:
    """(the suite file, vectors per kind). A vector without ``kind`` counts under ``*``."""
    data = read_json(path)
    if not isinstance(data, dict) or not isinstance(data.get("vectors"), list):
        raise ContractError(f"{path}: not a vector suite (an object with a 'vectors' list)")
    counts: dict[str, int] = {}
    for vector in data["vectors"]:
        kind = vector.get("kind", NO_KIND) if isinstance(vector, dict) else None
        if not isinstance(kind, str):
            raise ContractError(f"{path}: a vector has no object form or a non-string kind")
        counts[kind] = counts.get(kind, 0) + 1
    return data, counts


def required_kinds(suite: str, entry: dict[str, Any], kinds: dict[str, int],
                   na_only: list[str], tiers: dict[str, Any]) -> dict[str, list[str]]:
    """The kinds each tier must run: ``"all"`` is every kind but the NA-only ones."""
    required = entry.get("required")
    if not isinstance(required, dict):
        raise ContractError(f"{SPEC_PATH}: suite {suite!r} has no 'required' object")
    out: dict[str, list[str]] = {}
    for tier, value in required.items():
        if tier not in tiers:
            raise ContractError(f"{SPEC_PATH}: suite {suite!r} names unknown tier {tier!r}")
        if value == "all":
            listed = [k for k in kinds if k not in na_only]
        elif isinstance(value, list) and value and all(isinstance(k, str) for k in value):
            listed = list(value)
            unknown = sorted(set(listed) - set(kinds))
            if unknown:
                raise ContractError(f"{SPEC_PATH}: suite {suite!r} tier {tier!r} requires kinds "
                                    f"the suite does not have: {unknown}")
            if set(listed) & set(na_only):
                raise ContractError(f"{SPEC_PATH}: suite {suite!r} tier {tier!r} requires an NA-only kind")
            if len(set(listed)) != len(listed):
                raise ContractError(f"{SPEC_PATH}: suite {suite!r} tier {tier!r} lists a kind twice")
        else:
            raise ContractError(f"{SPEC_PATH}: suite {suite!r} tier {tier!r}: 'all' or a list of kinds")
        out[tier] = sorted(listed)
    return out


def build_manifest(root: Path) -> dict[str, Any]:
    """The manifest for the core checkout at ``root``, checking the spec on the way."""
    spec = read_json(root / SPEC_PATH)
    if not isinstance(spec, dict) or spec.get("schema") != SPEC_SCHEMA:
        raise ContractError(f"{SPEC_PATH}: schema must be {SPEC_SCHEMA!r}")
    tiers = spec.get("tiers")
    suites_spec = spec.get("suites")
    includes = spec.get("include")
    if not isinstance(tiers, dict) or not tiers or not isinstance(suites_spec, dict) or not isinstance(includes, list):
        raise ContractError(f"{SPEC_PATH}: needs 'include' (list), 'tiers' and 'suites' (objects)")
    if set(spec) - SPEC_KEYS:
        raise ContractError(f"{SPEC_PATH}: unknown keys {sorted(set(spec) - SPEC_KEYS)}")
    components = spec.get("components")
    if not isinstance(components, dict) or not components:
        raise ContractError(f"{SPEC_PATH}: needs 'components', the tiers each consumer must declare")
    for name, listed in components.items():
        if (not isinstance(listed, list) or not listed or not all(isinstance(t, str) for t in listed)
                or len(set(listed)) != len(listed)):
            raise ContractError(f"{SPEC_PATH}: component {name!r} needs a list of tiers without repeats")
        if set(listed) - set(tiers):
            raise ContractError(f"{SPEC_PATH}: component {name!r} names unknown tiers {sorted(set(listed) - set(tiers))}")

    paths = expand(root, includes)
    for needed in (TOOL_PATH, "contract/kinds.json", "contract/public-surface.json"):
        if needed not in paths:
            raise ContractError(f"{SPEC_PATH}: the bundle must include {needed}")
    files = {}
    for rel in paths:
        data = (root / rel).read_bytes()
        files[rel] = {"bytes": len(data), "sha256": sha256_bytes(data)}

    suite_files = sorted(p for p in paths if p.startswith(VECTORS_DIR + "/") and p.endswith(".json"))
    on_disk = {Path(p).stem: p for p in suite_files}
    missing_entry = sorted(set(on_disk) - set(suites_spec))
    if missing_entry:
        raise ContractError(f"{SPEC_PATH}: suites without a tier entry: {missing_entry} "
                            "(every new suite needs a decision on which tiers must run it)")
    missing_file = sorted(set(suites_spec) - set(on_disk))
    if missing_file:
        raise ContractError(f"{SPEC_PATH}: entries for suites that are not in the bundle: {missing_file}")

    suites: dict[str, Any] = {}
    for name in sorted(on_disk):
        entry = suites_spec[name]
        if not isinstance(entry, dict):
            raise ContractError(f"{SPEC_PATH}: suite {name!r} entry is not an object")
        if set(entry) - SUITE_KEYS:
            raise ContractError(f"{SPEC_PATH}: suite {name!r} has unknown keys {sorted(set(entry) - SUITE_KEYS)}")
        data, kinds = suite_kinds(root / on_disk[name])
        if data.get("suite") != name:
            raise ContractError(f"{on_disk[name]}: names suite {data.get('suite')!r}, not {name!r}")
        na_only = entry.get("na_only_kinds", [])
        if (not isinstance(na_only, list) or not all(isinstance(k, str) for k in na_only)
                or len(set(na_only)) != len(na_only)):
            raise ContractError(f"{SPEC_PATH}: suite {name!r} na_only_kinds must be a list without repeats")
        if set(na_only) - set(kinds):
            raise ContractError(f"{SPEC_PATH}: suite {name!r} na_only_kinds not in the suite: "
                                f"{sorted(set(na_only) - set(kinds))}")
        if "na_only_kinds" in data and sorted(data["na_only_kinds"]) != sorted(na_only):
            raise ContractError(f"{on_disk[name]}: its na_only_kinds {data.get('na_only_kinds', [])} differ "
                                f"from {SPEC_PATH} {na_only}")
        suites[name] = {
            "file": on_disk[name],
            "kinds": dict(sorted(kinds.items())),
            "na_only_kinds": sorted(na_only),
            "required": required_kinds(name, entry, kinds, na_only, tiers),
            "suite_version": data.get("version"),
            "vectors": len(data["vectors"]),
        }

    fixtures = sorted({p.split("/")[2] for p in paths if p.startswith(FIXTURES_DIR + "/") and p.count("/") >= 3})
    version = core_version(root)
    manifest: dict[str, Any] = {
        "schema": MANIFEST_SCHEMA,
        "bundle_version": version,
        "core_version": version,
        "components": {name: sorted(listed) for name, listed in sorted(components.items())},
        "contract": {
            "error_codes": "/error_codes",
            "kinds": "contract/kinds.json",
            "public_surface": "contract/public-surface.json",
            "routes": None,
        },
        "files": files,
        "fixtures": {name: {"dir": f"{FIXTURES_DIR}/{name}/"} for name in fixtures},
        "format_level": None,
        "suites": suites,
        "tiers": dict(sorted(tiers.items())),
        "tool": {"path": TOOL_PATH, "sha256": files[TOOL_PATH]["sha256"]},
    }
    manifest["contract_digest"] = "sha256:" + contract_digest(manifest)
    return manifest


def contract_digest(manifest: dict[str, Any]) -> str:
    """sha256 of the canonical manifest without the version labels, the digest, the tool and the tool's file."""
    body = {k: v for k, v in manifest.items() if k not in UNDIGESTED}
    body["tiers"] = sorted(manifest["tiers"])
    body["files"] = {k: v for k, v in manifest["files"].items() if k != manifest["tool"]["path"]}
    return sha256_bytes(canonical(body))


def check_stdlib_only(source: str) -> list[str]:
    """Imports in the tool that are not in the standard library (it is vendored into every consumer)."""
    stdlib = set(sys.stdlib_module_names) | {"__future__"}
    bad = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            names = [node.module or ""] if node.level == 0 else ["<relative import>"]
        else:
            continue
        bad += [n for n in names if n.split(".")[0] not in stdlib]
    return sorted(set(bad))


def digest_module(version: str, digest: str) -> bytes:
    """The committed form of ``genesis_mesh/contract_bundle.py`` for a manifest's
    ``bundle_version`` and ``contract_digest``."""
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ContractError(f"not a bundle version: {version!r}")
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise ContractError(f"not a contract digest: {digest!r}")
    return (
        '"""The contract bundle this core was built with (1.11.0).\n'
        "\n"
        "Generated by ``python scripts/gm_contract.py manifest`` from\n"
        "``contract/MANIFEST.json``, and checked by ``manifest --check``: do not edit.\n"
        "The Network Authority reports it in ``/health`` as ``contract_bundle``.\n"
        "``scripts/check_version.py --set`` bumps the version with the manifest's.\n"
        '"""\n'
        "\n"
        f'BUNDLE_VERSION = "{version}"\n'
        f'CONTRACT_DIGEST = "{digest}"\n'
    ).encode("ascii")


def cmd_manifest(root: Path, check: bool) -> int:
    bad = check_stdlib_only((root / TOOL_PATH).read_text(encoding="utf-8"))
    if bad:
        raise ContractError(f"{TOOL_PATH} imports outside the standard library: {bad}")
    manifest = build_manifest(root)
    outputs = {MANIFEST_PATH: render(manifest), DIGEST_MODULE_PATH: digest_module(manifest["bundle_version"], manifest["contract_digest"])}
    if check:
        stale = [rel for rel, data in outputs.items()
                 if not (root / rel).is_file() or (root / rel).read_bytes() != data]
        for rel in stale:
            print(f"{rel} is stale: run `python {TOOL_PATH} manifest` and commit it", file=sys.stderr)
        if stale:
            return 1
        print(f"{MANIFEST_PATH} and {DIGEST_MODULE_PATH} are current")
        return 0
    for rel, data in outputs.items():
        (root / rel).write_bytes(data)
        print(f"wrote {rel}")
    return 0


def source_date_epoch(root: Path) -> int:
    """``SOURCE_DATE_EPOCH``, else the commit time of HEAD: the archive's timestamps."""
    value = os.environ.get("SOURCE_DATE_EPOCH")
    if value is None:
        try:
            value = subprocess.run(["git", "-C", str(root), "log", "-1", "--format=%ct"], check=True,
                                   capture_output=True, text=True).stdout.strip()
        except (OSError, subprocess.CalledProcessError) as exc:
            raise ContractError("set SOURCE_DATE_EPOCH (no git commit to take the time from)") from exc
    if not value.isdigit():
        raise ContractError(f"SOURCE_DATE_EPOCH is not a whole number of seconds: {value!r}")
    return int(value)


def archive_bytes(root: Path, epoch: int) -> tuple[str, bytes]:
    """(file name, tar) of the committed bundle: the same bytes for the same tree and epoch.

    Uncompressed on purpose: deflate output differs between builds (CPython on Windows ships
    zlib-ng), and the published checksum must not depend on the machine that built it.
    """
    manifest_bytes = (root / MANIFEST_PATH).read_bytes()
    if manifest_bytes != render(build_manifest(root)):
        raise ContractError(f"{MANIFEST_PATH} is stale: run `python {TOOL_PATH} manifest` first")
    manifest = json.loads(manifest_bytes)
    version = manifest["bundle_version"]
    top = f"genesis-mesh-contract-{version}"
    members = sorted([*manifest["files"], MANIFEST_PATH])
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for rel in members:
            data = manifest_bytes if rel == MANIFEST_PATH else (root / rel).read_bytes()
            if rel != MANIFEST_PATH and sha256_bytes(data) != manifest["files"][rel]["sha256"]:
                raise ContractError(f"{rel} changed while the archive was built")
            info = tarfile.TarInfo(f"{top}/{rel}")
            info.size = len(data)
            info.mtime = epoch
            info.mode = 0o644
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            tar.addfile(info, io.BytesIO(data))
    return f"{top}.tar", raw.getvalue()


def cmd_archive(root: Path, out: Path) -> int:
    name, data = archive_bytes(root, source_date_epoch(root))
    out.mkdir(parents=True, exist_ok=True)
    (out / name).write_bytes(data)
    (out / "SHA256SUMS-contract").write_bytes(f"{sha256_bytes(data)}  {name}\n".encode("ascii"))
    print(f"wrote {out / name} and {out / 'SHA256SUMS-contract'}")
    return 0


# --- Consumer side ------------------------------------------------------------------------------
#
# A consumer (an SDK or the gateway) declares in contract-bundle/consumer.json which bundle files
# it copies where, which tiers it implements and how it runs its conformance tests. `sync` copies
# a bundle in and pins it in contract-bundle/bundle.lock; `verify` checks the copies against the
# pin; `conformance` runs the tests with receipts and `receipt-check` compares the receipts with
# the pinned manifest. `release-check` holds a component's version and release to its pin.

CONSUMER_DIR = "contract-bundle"
CONSUMER_PATH = f"{CONSUMER_DIR}/consumer.json"
LOCK_PATH = f"{CONSUMER_DIR}/bundle.lock"
MANIFEST_COPY_PATH = f"{CONSUMER_DIR}/MANIFEST.json"
CONSUMER_SCHEMA = "gm.contract.consumer/1"
LOCK_SCHEMA = "gm.contract.lock/1"
RECEIPT_SCHEMA = "gm.contract.receipt/1"
CONSUMER_KEYS = frozenset({"schema", "component", "tiers", "tool_path", "files", "regenerate",
                           "conformance", "streams", "version_policy"})
LOCK_KEYS = frozenset({"schema", "source", "bundle_version", "core_tag", "core_commit", "archive",
                       "manifest_sha256", "contract_digest", "files", "tool_sha256"})
RECEIPT_KEYS = frozenset({"schema", "suite", "file", "runner", "run", "not_run"})
CORE_REPOSITORY = "GenesisMeshLabs/genesismesh"
RAW_URL = "https://raw.githubusercontent.com/{repo}/{commit}/{path}"
COMPARE_URL = "https://api.github.com/repos/{repo}/compare/{commit}...main"
ASSET_URL = "https://github.com/{repo}/releases/download/v{version}/{name}"
TAG_COMMIT_URL = "https://api.github.com/repos/{repo}/commits/v{version}"
RELEASES_URL = "https://api.github.com/repos/{repo}/releases?per_page=100"
#: The workflow that signs a release's bundle, at the release's tag (contract-bundle.yml).
SIGNER = "https://github.com/{repo}/.github/workflows/contract-bundle.yml@refs/tags/v{version}"
OIDC_ISSUER = "https://token.actions.githubusercontent.com"
SUMS_NAME = "SHA256SUMS-contract"
COMMIT = re.compile(r"[0-9a-f]{40}")
SHA256 = re.compile(r"[0-9a-f]{64}")
RELEASE_VERSION = re.compile(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)")
STREAM_KEYS = frozenset({"tag_prefix", "version_from", "changelog_root", "release_branch", "paths"})
RECEIPTS_ENV = "GM_CONFORMANCE_RECEIPTS"
CACHE_ENV = "GM_CONTRACT_CACHE"


def _relative(path: Any, what: str, directory: bool = False) -> str:
    """A relative POSIX path inside the checkout; a directory mapping ends in ``/``."""
    if not isinstance(path, str) or path.endswith("/") != directory:
        raise ContractError(f"{CONSUMER_PATH}: {what} {path!r} must be a relative "
                            f"{'directory ending in /' if directory else 'file path'}")
    body = path[:-1] if directory else path
    if not _plain_path(body):
        raise ContractError(f"{CONSUMER_PATH}: {what} {path!r} is not a relative path inside the checkout "
                            "(no drive, backslash, '.', '..', or a name ending in a dot or a space)")
    return path


def _commands(value: Any, what: str) -> list[list[str]]:
    if (not isinstance(value, list) or not all(isinstance(c, list) and c and all(isinstance(a, str) and a for a in c)
                                               for c in value)):
        raise ContractError(f"{CONSUMER_PATH}: {what!r} must be a list of commands, each a non-empty list of strings")
    return value


def load_consumer(repo: Path) -> dict[str, Any]:
    """``contract-bundle/consumer.json``, checked for shape; the mapping is checked against a manifest later."""
    path = repo / CONSUMER_PATH
    if not path.is_file():
        raise ContractError(f"{repo} has no {CONSUMER_PATH}: the consumer commands run in an SDK or gateway checkout")
    data = read_json(path)
    if not isinstance(data, dict) or data.get("schema") != CONSUMER_SCHEMA:
        raise ContractError(f"{CONSUMER_PATH}: schema must be {CONSUMER_SCHEMA!r}")
    unknown = sorted(set(data) - CONSUMER_KEYS)
    missing = sorted({"component", "tiers", "tool_path", "files", "conformance"} - set(data))
    if unknown or missing:
        raise ContractError(f"{CONSUMER_PATH}: unknown keys {unknown}, missing keys {missing}")
    tiers = data["tiers"]
    if (not isinstance(data["component"], str) or not data["component"] or not isinstance(tiers, list) or not tiers
            or not all(isinstance(t, str) for t in tiers) or len(set(tiers)) != len(tiers)):
        raise ContractError(f"{CONSUMER_PATH}: 'component' is a name and 'tiers' a non-empty list without repeats")
    _relative(data["tool_path"], "tool_path")
    if (data["tool_path"].casefold() == CONSUMER_DIR.casefold()
            or data["tool_path"].casefold().startswith(CONSUMER_DIR.casefold() + "/")):
        raise ContractError(f"{CONSUMER_PATH}: tool_path {data['tool_path']!r} is under {CONSUMER_DIR}/, which "
                            "holds the consumer file, the lock and the manifest copy")
    files = data["files"]
    if not isinstance(files, dict) or not files:
        raise ContractError(f"{CONSUMER_PATH}: 'files' maps bundle paths to paths in this checkout")
    for source, dest in files.items():
        directory = source.endswith("/")
        _relative(source, "bundle path", directory)
        _relative(dest, f"destination of {source}", directory)
    _commands(data.get("regenerate", []), "regenerate")
    _commands(data["conformance"], "conformance")
    streams = data.get("streams", {})
    if not isinstance(streams, dict):
        raise ContractError(f"{CONSUMER_PATH}: 'streams' maps stream names to their tags, version and paths")
    for name, spec in streams.items():
        if not isinstance(spec, dict) or set(spec) != STREAM_KEYS:
            raise ContractError(f"{CONSUMER_PATH}: stream {name!r} needs exactly the keys {sorted(STREAM_KEYS)}")
        if not all(isinstance(spec[k], str) and spec[k] for k in ("tag_prefix", "release_branch")):
            raise ContractError(f"{CONSUMER_PATH}: stream {name!r}: tag_prefix and release_branch are non-empty strings")
        file, _, key = spec["version_from"].partition("#") if isinstance(spec["version_from"], str) else ("", "", "")
        _relative(file, f"stream {name!r} version_from")
        if key and not re.fullmatch(r"[A-Za-z_][\w-]*(\.[A-Za-z_][\w-]*)*", key):
            raise ContractError(f"{CONSUMER_PATH}: stream {name!r}: version_from is FILE or FILE#dotted.toml.key")
        if spec["changelog_root"] is not None and spec["changelog_root"] != ".":
            _relative(spec["changelog_root"], f"stream {name!r} changelog_root")
        paths = spec["paths"]
        if not isinstance(paths, list) or not paths:
            raise ContractError(f"{CONSUMER_PATH}: stream {name!r}: 'paths' lists what a release of it ships")
        for path in paths:
            _relative(path, f"stream {name!r} path", isinstance(path, str) and path.endswith("/"))
    policy = data.get("version_policy", {"kind": "follow-core"})
    if not isinstance(policy, dict) or policy.get("kind") not in ("follow-core", "own-major") or (
            policy["kind"] == "follow-core" and set(policy) != {"kind"}) or (
            policy["kind"] == "own-major" and (set(policy) != {"kind", "supports"} or supports_range(policy["supports"]) is None)):
        raise ContractError(f"{CONSUMER_PATH}: version_policy is {{\"kind\": \"follow-core\"}} or "
                            "{\"kind\": \"own-major\", \"supports\": \">=X.Y.Z,<X.Y.Z\"}")
    return data


def version_tuple(version: str) -> tuple[int, int, int]:
    major, minor, patch = (int(p) for p in version.split("."))
    return major, minor, patch


def supports_range(value: Any) -> tuple[tuple[int, int, int], tuple[int, int, int]] | None:
    """``">=A.B.C,<X.Y.Z"`` as (lowest, first excluded), or None when it is not written so."""
    match = re.fullmatch(r">=(\S+),<(\S+)", value) if isinstance(value, str) else None
    if match is None or not all(RELEASE_VERSION.fullmatch(v) for v in match.groups()):
        return None
    low, high = version_tuple(match.group(1)), version_tuple(match.group(2))
    return (low, high) if low < high else None


def mapping(consumer: dict[str, Any], manifest: dict[str, Any]) -> dict[str, str]:
    """Destination -> bundle path for every copy, a directory mapping expanded over the manifest."""
    # Compared without case: on Windows and macOS two spellings name the same file.
    reserved = {p.casefold() for p in (consumer["tool_path"], LOCK_PATH, MANIFEST_COPY_PATH, CONSUMER_PATH)}
    out: dict[str, str] = {}
    seen: set[str] = set()
    for source, dest in consumer["files"].items():
        if source.endswith("/"):
            # sync removes what the bundle drops from a directory copy, so the directory must hold
            # nothing else of the consumer's own: not the tool, the lock or the manifest copy.
            if any(path.startswith(dest.casefold()) for path in (*reserved, CONSUMER_DIR.casefold() + "/")):
                raise ContractError(f"{CONSUMER_PATH}: the directory {dest!r} would hold the tool or "
                                    f"{CONSUMER_DIR}/; copy the bundle into a directory of its own")
            pairs =[(rel, dest + rel[len(source):]) for rel in manifest["files"] if rel.startswith(source)]
        else:
            pairs = [(source, dest)] if source in manifest["files"] else []
        if not pairs:
            raise ContractError(f"{CONSUMER_PATH}: {source!r} names no file of bundle {manifest['bundle_version']}")
        for rel, target in pairs:
            if rel == manifest["tool"]["path"]:
                raise ContractError(f"{CONSUMER_PATH}: the tool is copied to tool_path, not through 'files'")
            if _reserved_name(target, consumer):
                raise ContractError(f"{CONSUMER_PATH}: {target!r} is reserved for the tool, the lock or the manifest")
            if target.casefold() in seen:
                raise ContractError(f"{CONSUMER_PATH}: two bundle files are copied to {target!r}")
            seen.add(target.casefold())
            out[target] = rel
    # One copy cannot be a directory that holds another: tests/x and tests/x/node.json.
    for target in seen:
        if any(other.startswith(target + "/") for other in seen):
            raise ContractError(f"{CONSUMER_PATH}: {target!r} is copied to as a file and holds other copies")
    return dict(sorted(out.items()))


def _reserved_name(rel: str, consumer: dict[str, Any]) -> bool:
    """``rel`` names, in any case, the tool, the lock, the manifest copy or ``contract-bundle/``."""
    folded = rel.casefold()
    names = (consumer["tool_path"], LOCK_PATH, MANIFEST_COPY_PATH, CONSUMER_PATH)
    return folded in {n.casefold() for n in names} or folded.startswith(CONSUMER_DIR.casefold() + "/")


def _reserved_file(repo: Path, path: Path, consumer: dict[str, Any]) -> bool:
    """``path`` (resolved) is, through a link or another spelling, a reserved file or under ``contract-bundle/``."""
    consumer_dir = (repo / CONSUMER_DIR).resolve()
    if path == consumer_dir or consumer_dir in path.parents:
        return True
    for name in (consumer["tool_path"], LOCK_PATH, MANIFEST_COPY_PATH, CONSUMER_PATH):
        other = (repo / name).resolve()
        if path == other or (path.exists() and other.exists() and os.path.samefile(path, other)):
            return True
    return False


def _is_link(path: Path) -> bool:
    """A symbolic link, or on Windows any reparse point (a junction is not ``is_symlink()``)."""
    try:
        status = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISLNK(status.st_mode) or getattr(status, "st_reparse_tag", 0) != 0


def _through_link(repo: Path, rel: str) -> bool:
    """``repo / rel`` is a link (symbolic, or a junction) or lies under one."""
    path = repo
    for part in rel.split("/"):
        path = path / part
        if _is_link(path):
            return True
    return False


def _match_case(path: Path) -> str | None:
    """On a case-insensitive file system, give the file at ``path`` the spelling of ``path``: a copy
    whose destination changed only in case keeps its old name when it is written over. The old name,
    when it renamed the file: git on such a file system does not see a rename by case alone."""
    if not path.is_file():
        return None
    try:
        names = os.listdir(path.parent)
    except OSError:
        return None
    if path.name in names:
        return None
    old = next((n for n in names if n.casefold() == path.name.casefold()), None)
    temporary = path.with_name(path.name + ".gm-contract-rename")
    try:
        os.replace(path, temporary)
    except OSError as exc:
        raise ContractError(f"cannot rename {old} to {path.name} ({exc}); nothing was written") from exc
    try:
        os.replace(temporary, path)
    except OSError as exc:
        # Put the file back under its old name rather than leave the temporary one.
        try:
            os.replace(temporary, path.with_name(old or path.name))
        except OSError:
            pass
        raise ContractError(f"cannot rename {old} to {path.name} ({exc}); nothing was written") from exc
    return old


def _directory_case(repo: Path, dest: str) -> tuple[str, str] | None:
    """(on disk, in consumer.json) for the first directory of ``dest`` that exists spelled another way.

    git keeps a directory's old spelling on a case-insensitive checkout, and a checkout on Linux then
    misses every copy, so sync renames no directory: the user does, with git."""
    parts = dest.split("/")[:-1]
    current = repo
    for depth, part in enumerate(parts):
        try:
            names = os.listdir(current)
        except OSError:
            return None
        if part not in names:
            other = next((n for n in names if n.casefold() == part.casefold() and (current / n).is_dir()), None)
            if other is not None:
                prefix = "/".join(parts[:depth])
                return (f"{prefix}/{other}" if prefix else other), (f"{prefix}/{part}" if prefix else part)
            return None
        current = current / part
    return None


def check_manifest(data: bytes) -> dict[str, Any]:
    """A manifest read from a bundle source: its schema, and a digest that matches its content."""
    try:
        manifest = json.loads(data.decode("utf-8"), object_pairs_hook=_no_duplicates)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ContractError(f"the bundle manifest is not JSON ({exc.__class__.__name__})") from exc
    if not isinstance(manifest, dict) or manifest.get("schema") != MANIFEST_SCHEMA:
        raise ContractError(f"the bundle manifest's schema is not {MANIFEST_SCHEMA!r}")
    try:
        digest = "sha256:" + contract_digest(manifest)
    except (KeyError, TypeError, AttributeError, ValueError, RecursionError) as exc:
        raise ContractError(f"the bundle manifest is incomplete ({exc.__class__.__name__})") from exc
    if manifest.get("contract_digest") != digest:
        raise ContractError("the bundle manifest's contract_digest does not match its content")
    # A manifest that agrees with itself can still be hostile (any commit, a fork's included, is
    # served under the core's name): every path in it must be a plain relative path, and every
    # hash a sha256, before a single file is fetched or written.
    files = manifest.get("files")
    if not isinstance(files, dict) or not files:
        raise ContractError("the bundle manifest lists no files")
    for rel, entry in files.items():
        if not _plain_path(rel):
            raise ContractError(f"the bundle manifest lists an unsafe path {rel!r}")
        if not isinstance(entry, dict) or not isinstance(entry.get("sha256"), str) or not SHA256.fullmatch(entry["sha256"]):
            raise ContractError(f"the bundle manifest has no sha256 for {rel!r}")
    if not isinstance(manifest.get("bundle_version"), str) or not re.fullmatch(r"\d+\.\d+\.\d+", manifest["bundle_version"]):
        raise ContractError("the bundle manifest has no bundle_version X.Y.Z")
    tool = manifest.get("tool")
    if (not isinstance(tool, dict) or not isinstance(tool.get("path"), str) or tool["path"] not in files
            or tool.get("sha256") != files[tool["path"]]["sha256"]):
        raise ContractError("the bundle manifest's tool is not one of its files")
    suites = manifest.get("suites")
    if not isinstance(suites, dict) or not all(isinstance(s, dict) and isinstance(s.get("file"), str)
                                               and s["file"] in files for s in suites.values()):
        raise ContractError("the bundle manifest names a suite file it does not list")
    for name, suite in suites.items():
        required, kinds = suite.get("required"), suite.get("kinds")
        if (not isinstance(required, dict) or not all(isinstance(k, list) and all(isinstance(x, str) for x in k)
                                                      for k in required.values())
                or not isinstance(kinds, dict) or not all(isinstance(n, int) and not isinstance(n, bool)
                                                          for n in kinds.values())):
            raise ContractError(f"the bundle manifest's suite {name!r} needs 'required' (tier -> kinds) and "
                                "'kinds' (kind -> vector count)")
    if not isinstance(manifest.get("tiers"), dict):
        raise ContractError("the bundle manifest has no tiers")
    # Required: a pin to a core commit from before components would bring back a tool that holds
    # no consumer to its tiers. The first commit with them is the oldest a consumer can pin.
    components = manifest.get("components")
    if not isinstance(components, dict) or not components or not all(
            isinstance(t, list) and all(isinstance(x, str) for x in t) for t in components.values()):
        raise ContractError("the bundle manifest has no components (a core commit from before 1.11.0's "
                            "contract consumers cannot be pinned), or they do not map names to lists of tiers")
    return manifest


def consumer_tiers(consumer: dict[str, Any], manifest: dict[str, Any]) -> list[str]:
    """The consumer's tiers, after checking they hold every tier the bundle assigns its component.

    A consumer cannot leave out a tier of its own: the bundle, not ``consumer.json``, says that
    sdk-go is a verifier or that sdk-rust also runs the edge suites. Nor can it rename itself out
    of them: in GitHub Actions a repository named after one of the bundle's components (sdk-rust,
    the gateway, ...) must declare that component (``GITHUB_REPOSITORY``, which a pull request
    can change only by editing the workflow that runs this, where review sees it). A component the
    bundle does not name (an implementation outside the core's five, in a repository of another
    name) declares its tiers itself.
    """
    components = manifest["components"]
    name = consumer["component"]
    repository = os.environ.get("GITHUB_REPOSITORY", "").rpartition("/")[2]
    if repository in components and repository != name:
        raise ContractError(f"{CONSUMER_PATH}: the repository {repository} declares the component {name!r}; "
                            f"bundle {manifest['bundle_version']} assigns {repository} the tiers "
                            f"{sorted(components[repository])}")
    assigned = components.get(name, [])
    missing = sorted(set(assigned) - set(consumer["tiers"]))
    if missing:
        raise ContractError(f"{CONSUMER_PATH}: bundle {manifest['bundle_version']} assigns {consumer['component']} "
                            f"the tiers {sorted(assigned)}; 'tiers' leaves out {missing}")
    return consumer["tiers"]


def _plain_path(path: Any) -> bool:
    """A relative POSIX file path: no drive, no backslash, no empty, ``.`` or ``..`` segment, and no
    segment ending in a dot or a space (on Windows ``tool.py.`` is ``tool.py``)."""
    return (isinstance(path, str) and bool(path) and "\\" not in path and ":" not in path
            and not path.startswith("/")
            and all(part not in ("", ".", "..") and not part.endswith((".", " ")) for part in path.split("/")))


def inside(repo: Path, rel: str) -> Path:
    """``repo / rel``, refusing a path that leaves the checkout (through ``..`` or a symbolic link)."""
    target = (repo / rel).resolve()
    if target != repo.resolve() and repo.resolve() not in target.parents:
        raise ContractError(f"{rel!r} resolves outside the checkout")
    return target


def required_suites(manifest: dict[str, Any], tiers: list[str]) -> dict[str, set[str]]:
    """Suite -> the kinds the given tiers must run, for every suite that requires any."""
    unknown = sorted(set(tiers) - set(manifest["tiers"]))
    if unknown:
        raise ContractError(f"{CONSUMER_PATH}: tiers {unknown} are not in bundle {manifest['bundle_version']} "
                            f"(it has {sorted(manifest['tiers'])})")
    out: dict[str, set[str]] = {}
    for name, suite in manifest["suites"].items():
        kinds = {k for tier in tiers for k in suite["required"].get(tier, [])}
        if kinds:
            out[name] = kinds
    return out


# Fetching (commit pins) -------------------------------------------------------------------------

def cache_dir() -> Path:
    configured = os.environ.get(CACHE_ENV)
    return Path(configured) if configured else Path.home() / ".cache" / "genesis-mesh" / "contract"


def fetch_url(url: str) -> bytes:
    """GET ``url``. A token (GITHUB_TOKEN or GH_TOKEN) is sent to api.github.com and nowhere else."""
    import urllib.error
    import urllib.request

    request = urllib.request.Request(url, headers={"User-Agent": "gm_contract"})
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        # Unredirected: urllib copies ordinary headers onto a redirect, wherever it leads.
        request.add_unredirected_header("Authorization", f"Bearer {token}")
        request.add_header("Accept", "application/vnd.github+json")
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.read()
    except (urllib.error.URLError, OSError) as exc:
        raise ContractError(f"cannot fetch {url} ({exc})") from exc


def on_main(commit: str) -> None:
    """Fail unless ``commit`` is core ``main`` or one of its ancestors (GitHub's compare API)."""
    try:
        compare = json.loads(fetch_url(COMPARE_URL.format(repo=CORE_REPOSITORY, commit=commit)))
    except ValueError as exc:
        raise ContractError(f"GitHub's compare answer is not JSON ({exc})") from exc
    status = compare.get("status") if isinstance(compare, dict) else None
    if status not in ("ahead", "identical"):
        raise ContractError(f"core {commit[:12]} is not on core main (compare status {status!r}): pin a merged commit")


class CommitSource:
    """The bundle at a core commit, read from raw.githubusercontent.com.

    Files are cached by their sha256 and used only when they still hash to it. The manifest is
    cached by commit for ``--offline`` alone: an online sync always fetches it again.
    """

    def __init__(self, commit: str, offline: bool = False) -> None:
        if not COMMIT.fullmatch(commit):
            raise ContractError(f"--core-ref must be a full 40-character commit hash, not {commit!r}")
        self.commit = commit
        self.offline = offline
        self.cache = cache_dir()

    def _fetch(self, rel: str) -> bytes:
        if self.offline:
            raise ContractError(f"--offline: {rel} at {self.commit[:12]} is not in the cache {self.cache}")
        return fetch_url(RAW_URL.format(repo=CORE_REPOSITORY, commit=self.commit, path=rel))

    def manifest_bytes(self) -> bytes:
        cached = self.cache / "commits" / self.commit / "MANIFEST.json"
        data = cached.read_bytes() if self.offline and cached.is_file() else self._fetch(MANIFEST_PATH)
        check_manifest(data)
        if not self.offline:
            cached.parent.mkdir(parents=True, exist_ok=True)
            cached.write_bytes(data)
        return data

    def file(self, rel: str, sha256: str) -> bytes:
        cached = self.cache / "objects" / sha256
        if cached.is_file():
            data = cached.read_bytes()
            if sha256_bytes(data) == sha256:
                return data
        data = self._fetch(rel)
        if sha256_bytes(data) == sha256:
            cached.parent.mkdir(parents=True, exist_ok=True)
            cached.write_bytes(data)
        return data


class PathSource:
    """The bundle in a core checkout on disk (local development; its lock never passes ``verify``)."""

    def __init__(self, root: Path) -> None:
        self.root = core_root(root.resolve())
        self.commit: str | None = None
        try:
            self.commit = subprocess.run(["git", "-C", str(self.root), "rev-parse", "HEAD"], check=True,
                                         capture_output=True, text=True).stdout.strip() or None
        except (OSError, subprocess.CalledProcessError):
            pass

    def manifest_bytes(self) -> bytes:
        path = self.root / MANIFEST_PATH
        if not path.is_file():
            raise ContractError(f"{self.root} has no {MANIFEST_PATH}")
        return path.read_bytes()

    def file(self, rel: str, sha256: str) -> bytes:
        return (self.root / rel).read_bytes()


def archive_name(version: str) -> str:
    return f"genesis-mesh-contract-{version}.tar"


def parse_sums(data: bytes, name: str) -> str:
    """The sha256 ``SHA256SUMS-contract`` gives ``name``: exactly one line names it."""
    try:
        lines = data.decode("ascii").splitlines()
    except UnicodeDecodeError as exc:
        raise ContractError(f"{SUMS_NAME} is not ASCII text") from exc
    found = [m.group(1) for m in (re.fullmatch(r"([0-9a-f]{64}) [ *](\S+)", line) for line in lines)
             if m is not None and m.group(2) == name]
    if len(found) != 1:
        raise ContractError(f"{SUMS_NAME} does not list {name} exactly once")
    return found[0]


def read_archive(data: bytes, version: str) -> dict[str, bytes]:
    """Bundle path -> bytes of a release archive, which holds regular files under one folder only.

    Nothing is extracted to disk: every member is read into memory, so a link, a device, an absolute
    name or a ``..`` never reaches the file system. ``check_manifest`` and the hashes then decide.
    """
    top = archive_name(version)[:-len(".tar")] + "/"
    out: dict[str, bytes] = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tar:
            for member in tar:
                rel = member.name[len(top):] if member.name.startswith(top) else ""
                if not member.isreg() or not _plain_path(rel):
                    raise ContractError(f"{archive_name(version)} holds {member.name!r}, which is not a file "
                                        f"under {top}")
                if rel in out:
                    raise ContractError(f"{archive_name(version)} holds {rel!r} twice")
                handle = tar.extractfile(member)
                if handle is None:
                    raise ContractError(f"{archive_name(version)}: {rel!r} cannot be read")
                out[rel] = handle.read()
    except (tarfile.TarError, EOFError) as exc:
        raise ContractError(f"{archive_name(version)} is not a tar archive ({exc})") from exc
    return out


def verify_signature(blob: Path, version: str) -> None:
    """``cosign verify-blob`` of a release asset against its ``.sigstore.json``, signed by the core's
    contract-bundle workflow at the release's tag. Fails closed when cosign is missing."""
    import shutil

    cosign = shutil.which("cosign")
    if cosign is None:
        raise ContractError("--verify-signature needs cosign on PATH")
    command = [cosign, "verify-blob", "--bundle", f"{blob}.sigstore.json",
               "--certificate-identity", SIGNER.format(repo=CORE_REPOSITORY, version=version),
               "--certificate-oidc-issuer", OIDC_ISSUER, str(blob)]
    try:
        result = subprocess.run(command, capture_output=True, text=True)
    except OSError as exc:
        raise ContractError(f"cannot run cosign ({exc})") from exc
    if result.returncode != 0:
        raise ContractError(f"cosign refuses the signature of {blob.name}: "
                            + (result.stderr.strip() or result.stdout.strip()))


class ReleaseSource:
    """The bundle of core release ``vX.Y.Z``, read from its release assets.

    The archive must be the one ``SHA256SUMS-contract`` lists, and with ``signature`` both files must
    carry the contract-bundle workflow's signature at the tag. Assets are cached by release only
    after every check of a sync passed (the signatures too, when asked), and an offline sync checks
    them all again; the commit of the tag is asked from GitHub every time it is pinned.
    """

    def __init__(self, version: str, offline: bool = False, signature: bool = False,
                 cache_write: bool = True) -> None:
        if not RELEASE_VERSION.fullmatch(version):
            raise ContractError(f"--version must be a release X.Y.Z, not {version!r}")
        self.version = version
        self.offline = offline
        self.signature = signature
        self.cache_write = cache_write and not offline
        self.cache = cache_dir() / "releases" / f"v{version}"
        self._files: dict[str, bytes] | None = None
        self.archive_sha256 = ""
        self.commit: str | None = None

    def _asset(self, name: str) -> bytes:
        path = self.cache / name
        if self.offline:
            if not path.is_file():
                raise ContractError(f"--offline: {name} of v{self.version} is not in the cache {self.cache}")
            return path.read_bytes()
        return fetch_url(ASSET_URL.format(repo=CORE_REPOSITORY, version=self.version, name=name))

    def load(self) -> dict[str, bytes]:
        import tempfile

        if self._files is not None:
            return self._files
        name = archive_name(self.version)
        assets = {SUMS_NAME: self._asset(SUMS_NAME), name: self._asset(name)}
        expected = parse_sums(assets[SUMS_NAME], name)
        data = assets[name]
        if sha256_bytes(data) != expected:
            raise ContractError(f"{name} of v{self.version} does not match {SUMS_NAME}")
        if self.signature:
            with tempfile.TemporaryDirectory(prefix="gm-contract-") as scratch:
                for blob in (SUMS_NAME, name):
                    assets[f"{blob}.sigstore.json"] = self._asset(f"{blob}.sigstore.json")
                    (Path(scratch) / blob).write_bytes(assets[blob])
                    (Path(scratch) / f"{blob}.sigstore.json").write_bytes(assets[f"{blob}.sigstore.json"])
                    verify_signature(Path(scratch) / blob, self.version)
        files = read_archive(data, self.version)
        if MANIFEST_PATH not in files:
            raise ContractError(f"{name} holds no {MANIFEST_PATH}")
        manifest = check_manifest(files[MANIFEST_PATH])
        if manifest["bundle_version"] != self.version:
            raise ContractError(f"{name} holds bundle {manifest['bundle_version']}, not {self.version}")
        listed = {*manifest["files"], MANIFEST_PATH}
        if set(files) != listed:
            extra, missing = sorted(set(files) - listed), sorted(listed - set(files))
            raise ContractError(f"{name} differs from its manifest: extra {extra}, missing {missing}")
        for rel, entry in manifest["files"].items():
            if sha256_bytes(files[rel]) != entry["sha256"]:
                raise ContractError(f"{name}: {rel} does not match its manifest")
        self.archive_sha256 = expected
        self._files = files
        if self.cache_write:
            # Only now: an asset that failed a check never reaches the cache an offline sync reads.
            self.cache.mkdir(parents=True, exist_ok=True)
            for asset, blob in assets.items():
                write_if_changed(self.cache / asset, blob)
        return files

    def tag_commit(self) -> str:
        """The commit of tag ``vX.Y.Z`` (release tags are immutable: a ruleset refuses moving one)."""
        if self.offline:
            raise ContractError("--offline cannot write a lock: it names the commit of the tag, asked from GitHub")
        try:
            data = json.loads(fetch_url(TAG_COMMIT_URL.format(repo=CORE_REPOSITORY, version=self.version)))
        except ValueError as exc:
            raise ContractError(f"GitHub's answer for the commit of v{self.version} is not JSON") from exc
        sha = data.get("sha") if isinstance(data, dict) else None
        if not isinstance(sha, str) or not COMMIT.fullmatch(sha):
            raise ContractError(f"GitHub names no commit for the core tag v{self.version}")
        self.commit = sha
        return sha

    def manifest_bytes(self) -> bytes:
        return self.load()[MANIFEST_PATH]

    def file(self, rel: str, sha256: str) -> bytes:
        return self.load()[rel]


def latest_release() -> str | None:
    """The newest core release (not a draft or a prerelease) whose bundle assets are attached."""
    try:
        releases = json.loads(fetch_url(RELEASES_URL.format(repo=CORE_REPOSITORY)))
    except ValueError as exc:
        raise ContractError("GitHub's list of core releases is not JSON") from exc
    if not isinstance(releases, list):
        raise ContractError("GitHub's list of core releases is not a list")
    found = []
    for release in releases:
        if not isinstance(release, dict) or release.get("draft") or release.get("prerelease"):
            continue
        tag = release.get("tag_name")
        if not isinstance(tag, str) or not tag.startswith("v") or not RELEASE_VERSION.fullmatch(tag[1:]):
            continue
        names = {a.get("name") for a in release.get("assets", []) if isinstance(a, dict)}
        if {archive_name(tag[1:]), SUMS_NAME} <= names:
            found.append(tag[1:])
    return max(found, key=version_tuple) if found else None


Source = CommitSource | PathSource | ReleaseSource


def previous_bundle_hashes(lock: dict[str, Any], source: Source) -> set[str]:
    """The file hashes of the bundle a previous pin named, read from the core: a commit pin's manifest
    at that commit on core main, a release pin's from that release's checked assets.

    The lock and the manifest copy are files a pull request can edit together; a manifest the core
    serves is the core's. Offline, from a core checkout, or for any other pin: nothing, and sync
    leaves the previous copies it cannot vouch for.
    """
    if isinstance(source, PathSource) or source.offline:
        return set()
    if lock.get("source") == "release":
        version = lock.get("bundle_version")
        if (not isinstance(version, str) or not RELEASE_VERSION.fullmatch(version)
                or (isinstance(source, ReleaseSource) and version == source.version)):
            return set()
        try:
            files = ReleaseSource(version, cache_write=False).load()
            pinned = check_manifest(files[MANIFEST_PATH])
        except (ContractError, KeyError):
            return set()
        return {entry["sha256"] for entry in pinned["files"].values()}
    commit = lock.get("core_commit")
    if (lock.get("source") != "commit" or not isinstance(commit, str) or not COMMIT.fullmatch(commit)
            or (isinstance(source, CommitSource) and commit == source.commit)):
        return set()
    try:
        on_main(commit)
        data = fetch_url(RAW_URL.format(repo=CORE_REPOSITORY, commit=commit, path=MANIFEST_PATH))
        old = json.loads(data.decode("utf-8"))
    except (ContractError, UnicodeDecodeError, ValueError, RecursionError):
        return set()
    # Not check_manifest: a pin from before 1.11.0's consumers still names the files it copied.
    files = old.get("files") if isinstance(old, dict) else None
    if not isinstance(files, dict):
        return set()
    return {entry["sha256"] for entry in files.values()
            if isinstance(entry, dict) and isinstance(entry.get("sha256"), str) and SHA256.fullmatch(entry["sha256"])}


def write_if_changed(path: Path, data: bytes) -> bool:
    if path.is_file() and path.read_bytes() == data:
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return True


def _run(command: list[str], repo: Path, env: dict[str, str] | None = None) -> int:
    """Run a consumer.json command in the checkout; the program is looked up on PATH (npm.cmd on Windows)."""
    import shutil

    program = shutil.which(command[0]) or command[0]
    print("+ " + " ".join(command), flush=True)
    try:
        return subprocess.run([program, *command[1:]], cwd=repo, env=env).returncode
    except OSError as exc:
        raise ContractError(f"cannot run {command[0]!r} ({exc})") from exc


def directory_destinations(consumer: dict[str, Any]) -> list[str]:
    return [dest for source, dest in consumer["files"].items() if source.endswith("/")]


def extra_files(repo: Path, consumer: dict[str, Any], copies: dict[str, str]) -> list[str]:
    """Files under a directory mapping that the bundle does not have."""
    extra = []
    for dest in directory_destinations(consumer):
        base = repo / dest
        if base.is_dir():
            extra += [p.relative_to(repo).as_posix() for p in base.rglob("*")
                      if p.is_file() and p.relative_to(repo).as_posix() not in copies]
    return sorted(extra)


def cmd_sync(repo: Path, source: Source, write_lock: bool) -> int:
    consumer = load_consumer(repo)
    manifest_bytes = source.manifest_bytes()
    manifest = check_manifest(manifest_bytes)
    copies = mapping(consumer, manifest)
    required = required_suites(manifest, consumer_tiers(consumer, manifest))
    mapped = set(copies.values())
    unmapped = sorted(name for name in required if manifest["suites"][name]["file"] not in mapped)
    if unmapped:
        raise ContractError(f"{CONSUMER_PATH}: suites required by tiers {consumer['tiers']} are not copied: {unmapped}")

    blobs: dict[str, bytes] = {}
    for rel in sorted({*copies.values(), manifest["tool"]["path"]}):
        data = source.file(rel, manifest["files"][rel]["sha256"])
        if sha256_bytes(data) != manifest["files"][rel]["sha256"]:
            raise ContractError(f"{rel} does not match the bundle manifest (a stale manifest at the source?)")
        blobs[rel] = data

    if isinstance(source, CommitSource) and write_lock:
        if source.offline:
            raise ContractError("--offline cannot write a lock: a lock names a commit checked to be on core main")
        on_main(source.commit)   # before anything is written: a lock names a merged core commit
    if isinstance(source, ReleaseSource) and write_lock:
        source.tag_commit()      # before anything is written: a lock names the commit of the tag
    targets = {dest: inside(repo, dest) for dest in copies}
    for dest, target in targets.items():
        if _reserved_file(repo, target, consumer):
            raise ContractError(f"{CONSUMER_PATH}: {dest!r} is, through a link, the tool, the lock or "
                                f"{CONSUMER_DIR}/")
    # Everything sync writes, checked before the first write: the copies, the manifest copy and the tool.
    written = dict(targets)
    written[MANIFEST_COPY_PATH] = inside(repo, MANIFEST_COPY_PATH)
    if write_lock:
        written[consumer["tool_path"]] = inside(repo, consumer["tool_path"])
        written[LOCK_PATH] = inside(repo, LOCK_PATH)
    for dest, target in written.items():
        if target.is_dir() or any(parent.exists() and not parent.is_dir() for parent in target.parents
                                  if parent == repo or repo in parent.parents):
            raise ContractError(f"{CONSUMER_PATH}: {dest!r} cannot be written: it is a directory, or a file "
                                "stands where one of its directories goes")
        spelled = _directory_case(repo, dest)
        if spelled is not None:
            on_disk, wanted = spelled
            raise ContractError(f"{CONSUMER_PATH}: {dest!r} is under {wanted}/, and the checkout spells it {on_disk}/. "
                                f"Rename the directory with git first (`git mv {on_disk} {wanted}.tmp` and "
                                f"`git mv {wanted}.tmp {wanted}`), or keep its spelling in {CONSUMER_PATH}")
    try:
        previous_lock = read_lock(repo) if (repo / LOCK_PATH).is_file() else {}
    except ContractError:
        previous_lock = {}
    previous = previous_lock.get("files") if isinstance(previous_lock.get("files"), dict) else {}
    # Copies the previous pin made and this one drops. Every check that can refuse runs here, before
    # anything is written: never a path reserved for the tool or the pin, one through a link or
    # junction, or one outside the checkout.
    candidates: list[tuple[str, Path, Any]] = []
    for stale in sorted(set(previous) - set(copies)):
        entry = previous[stale]
        pinned = entry.get("sha256") if isinstance(entry, dict) else None
        if not _plain_path(stale) or _reserved_name(stale, consumer) or _through_link(repo, stale):
            continue
        try:
            path = inside(repo, stale)
        except ContractError:
            print(f"left {stale}: it resolves outside the checkout")
            continue
        if path.is_file() and not _reserved_file(repo, path, consumer):
            candidates.append((stale, path, pinned))
    # Bundle files as the core serves them: this pin's, and the previous pin's from its commit on core
    # main. Never from the lock or the manifest copy on disk, which a pull request can edit together.
    bundle_hashes = {entry["sha256"] for entry in manifest["files"].values()}
    bundle_hashes |= previous_bundle_hashes(previous_lock, source)

    renamed = []
    for dest in targets:
        # The spelling of consumer.json, not the resolved path (Windows keeps the old one).
        old = _match_case(repo / dest)
        if old is not None:
            renamed.append((dest.rsplit("/", 1)[0] + "/" + old if "/" in dest else old, dest))
    removals = []
    for stale, path, pinned in candidates:
        # On a case-insensitive file system a destination that only changed case is the same file.
        if any(target.exists() and os.path.samefile(path, target) for target in targets.values()):
            continue
        # Still byte for byte the bundle file the lock names: a removal loses nothing a sync cannot restore.
        if pinned not in bundle_hashes or sha256_bytes(path.read_bytes()) != pinned:
            print(f"left {stale}: the previous pin listed it, but it is not a copy of a bundle file")
            continue
        removals.append((stale, path))
    try:
        changed = [dest for dest, rel in copies.items() if write_if_changed(targets[dest], blobs[rel])]
    except OSError as exc:
        raise ContractError(f"cannot write a copy ({exc}); {LOCK_PATH} was left as it was") from exc
    tool = blobs[manifest["tool"]["path"]]
    try:
        for stale, path in removals:
            path.unlink()
            changed.append(f"{stale} (removed)")
        if write_if_changed(written[MANIFEST_COPY_PATH], manifest_bytes):
            changed.append(MANIFEST_COPY_PATH)
        if write_lock and write_if_changed(written[consumer["tool_path"]], tool):
            changed.append(consumer["tool_path"])
    except OSError as exc:
        raise ContractError(f"cannot write {CONSUMER_DIR}/ or the tool ({exc}); {LOCK_PATH} was left as it "
                            "was") from exc
    for command in consumer.get("regenerate", []):
        if _run(command, repo) != 0:
            raise ContractError(f"regenerate command failed: {' '.join(command)} ({LOCK_PATH} left as it was)")
    if write_lock:
        lock = {
            "schema": LOCK_SCHEMA,
            "source": ("path" if isinstance(source, PathSource)
                       else "release" if isinstance(source, ReleaseSource) else "commit"),
            "bundle_version": manifest["bundle_version"],
            "core_tag": f"v{source.version}" if isinstance(source, ReleaseSource) else None,
            "core_commit": source.commit,
            "archive": ({"name": archive_name(source.version), "sha256": source.archive_sha256}
                        if isinstance(source, ReleaseSource) else None),
            "manifest_sha256": sha256_bytes(manifest_bytes),
            "contract_digest": manifest["contract_digest"],
            "files": {dest: {"from": rel, "sha256": manifest["files"][rel]["sha256"]} for dest, rel in copies.items()},
            "tool_sha256": sha256_bytes(tool),
        }
        try:
            if write_if_changed(inside(repo, LOCK_PATH), render(lock)):
                changed.append(LOCK_PATH)
        except OSError as exc:
            raise ContractError(f"cannot write {LOCK_PATH} ({exc}): the copies are at bundle "
                                f"{source_label(source, manifest['bundle_version'])} and the lock still names "
                                "the previous pin; fix it and run sync again") from exc
    label = source_label(source, manifest["bundle_version"])
    print(f"bundle {label} ({manifest['contract_digest'][:19]}): "
          + (", ".join(changed) if changed else "nothing changed"))
    for old, new in renamed:
        # git on a case-insensitive checkout (core.ignorecase) keeps the old name in the index, and a
        # Linux checkout of the commit would miss the copy.
        print(f"renamed {old} to {new}: on a case-insensitive checkout git does not see a rename by case, "
              f"so record it: git mv --force {old} {new}")
    if not write_lock:
        print(f"--no-lock: {LOCK_PATH} and {consumer['tool_path']} were left as they are")
    return 0


def pin_label(version: str, commit: str | None) -> str:
    return f"{version}+g{commit[:12]}" if commit else version


def source_label(source: Source, version: str) -> str:
    """A release pin is its version; a commit (or a checkout at one) is ``X.Y.Z+g<sha12>``."""
    return version if isinstance(source, ReleaseSource) else pin_label(version, source.commit)


def lock_label(lock: dict[str, Any]) -> str:
    return lock["bundle_version"] if lock["source"] == "release" else pin_label(lock["bundle_version"], lock["core_commit"])


def read_lock(repo: Path) -> dict[str, Any]:
    path = repo / LOCK_PATH
    if not path.is_file():
        raise ContractError(f"no {LOCK_PATH}: run `gm_contract.py sync` first")
    lock = read_json(path)
    if not isinstance(lock, dict) or lock.get("schema") != LOCK_SCHEMA or set(lock) != LOCK_KEYS:
        raise ContractError(f"{LOCK_PATH}: not a {LOCK_SCHEMA} lock with exactly the keys {sorted(LOCK_KEYS)}")
    if lock["source"] not in ("release", "commit", "path"):
        raise ContractError(f"{LOCK_PATH}: source must be release, commit or path")
    return lock


def verify_offline(repo: Path) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """(consumer, lock, manifest) after checking every copy, the tool and the manifest copy against the lock."""
    consumer = load_consumer(repo)
    lock = read_lock(repo)
    problems: list[str] = []
    if lock["source"] == "path":
        problems.append(f"{LOCK_PATH} pins a local core checkout (source 'path'): sync from a commit or a "
                        "release before committing")
    if lock["source"] == "commit":
        if not (isinstance(lock["core_commit"], str) and COMMIT.fullmatch(lock["core_commit"])):
            problems.append(f"{LOCK_PATH}: a commit pin needs a 40-character core_commit")
        if lock["core_tag"] is not None or lock["archive"] is not None:
            problems.append(f"{LOCK_PATH}: a commit pin has no core_tag or archive")
    if lock["source"] == "release":
        version = lock["bundle_version"]
        archive = lock["archive"]
        if not (isinstance(lock["core_commit"], str) and COMMIT.fullmatch(lock["core_commit"])):
            problems.append(f"{LOCK_PATH}: a release pin needs the 40-character commit of its tag")
        if not isinstance(version, str) or not RELEASE_VERSION.fullmatch(version) or lock["core_tag"] != f"v{version}":
            problems.append(f"{LOCK_PATH}: a release pin names its bundle_version X.Y.Z and its core_tag vX.Y.Z")
        elif (not isinstance(archive, dict) or set(archive) != {"name", "sha256"}
              or archive["name"] != archive_name(version)
              or not (isinstance(archive["sha256"], str) and SHA256.fullmatch(archive["sha256"]))):
            problems.append(f"{LOCK_PATH}: a release pin names its archive {archive_name(version)} and its sha256")
    copy_path = repo / MANIFEST_COPY_PATH
    if not copy_path.is_file():
        raise ContractError(f"no {MANIFEST_COPY_PATH}: run `gm_contract.py sync`")
    manifest_bytes = copy_path.read_bytes()
    manifest = check_manifest(manifest_bytes)
    if sha256_bytes(manifest_bytes) != lock["manifest_sha256"]:
        problems.append(f"{MANIFEST_COPY_PATH} is not the manifest {LOCK_PATH} pins")
    for key in ("bundle_version", "contract_digest"):
        if manifest[key] != lock[key]:
            problems.append(f"{LOCK_PATH} {key} {lock[key]!r} differs from the manifest's {manifest[key]!r}")
    copies = mapping(consumer, manifest)
    expected = {dest: {"from": rel, "sha256": manifest["files"][rel]["sha256"]} for dest, rel in copies.items()}
    if lock["files"] != expected:
        problems.append(f"{LOCK_PATH} files differ from {CONSUMER_PATH} applied to the pinned manifest: "
                        "run `gm_contract.py sync` with the same pin")
    for dest, entry in expected.items():
        path = repo / dest
        if not path.is_file():
            problems.append(f"{dest} is missing")
        elif sha256_bytes(path.read_bytes()) != entry["sha256"]:
            problems.append(f"{dest} differs from {entry['from']} in the pinned bundle (edited, or line endings "
                            "changed: mark it -text in .gitattributes)")
    problems += [f"{extra} is not in the pinned bundle" for extra in extra_files(repo, consumer, copies)]
    tool = repo / consumer["tool_path"]
    tool_sha = sha256_bytes(tool.read_bytes()) if tool.is_file() else None
    if tool_sha != lock["tool_sha256"] or tool_sha != manifest["tool"]["sha256"]:
        problems.append(f"{consumer['tool_path']} is not the tool of the pinned bundle (edited, or line endings "
                        "changed: mark it -text in .gitattributes)")
    mapped = set(copies.values())
    for name in sorted(required_suites(manifest, consumer_tiers(consumer, manifest))):
        if manifest["suites"][name]["file"] not in mapped:
            problems.append(f"suite {name} is required by tiers {consumer['tiers']} and not copied")
    if problems:
        raise ContractError("verify failed:\n  " + "\n  ".join(problems))
    return consumer, lock, manifest


def verify_online(lock: dict[str, Any], signature: bool = False) -> None:
    """A release pin: the release's archive is the pinned one, as its checksum file lists it, and holds
    the pinned manifest, and the tag is the pinned commit. A commit pin: the manifest at that commit
    is the pinned one, and the commit is on core ``main``. A path pin is refused offline already."""
    if lock["source"] == "release":
        source = ReleaseSource(lock["bundle_version"], signature=signature, cache_write=False)
        files = source.load()
        if source.archive_sha256 != lock["archive"]["sha256"]:
            raise ContractError(f"{archive_name(source.version)} of core v{source.version} is not the archive "
                                f"{LOCK_PATH} pins")
        if sha256_bytes(files[MANIFEST_PATH]) != lock["manifest_sha256"]:
            raise ContractError(f"the manifest of core v{source.version} is not the one {LOCK_PATH} pins")
        if source.tag_commit() != lock["core_commit"]:
            raise ContractError(f"core tag v{source.version} is not at the commit {LOCK_PATH} pins")
        return
    if lock["source"] != "commit":
        raise ContractError(f"verify --online checks release and commit pins, not a {lock['source']} pin")
    commit = lock["core_commit"]
    data = fetch_url(RAW_URL.format(repo=CORE_REPOSITORY, commit=commit, path=MANIFEST_PATH))
    if sha256_bytes(data) != lock["manifest_sha256"]:
        raise ContractError(f"the manifest at core {commit[:12]} is not the one {LOCK_PATH} pins")
    on_main(commit)


def cmd_verify(repo: Path, online: bool) -> int:
    consumer, lock, manifest = verify_offline(repo)
    if online:
        verify_online(lock)
    print(f"{consumer['component']}: bundle {lock_label(lock)} "
          f"verified{' online' if online else ''} ({len(lock['files'])} copies)")
    return 0


def _counts(value: Any, what: str) -> dict[str, int]:
    if not isinstance(value, dict) or not all(isinstance(k, str) and type(n) is int and n >= 0 for k, n in value.items()):
        raise ContractError(f"{what}: must map kinds to counts (whole numbers, 0 or more)")
    return value


def check_receipts(repo: Path, consumer: dict[str, Any], manifest: dict[str, Any],
                   receipts: Path) -> dict[str, Any]:
    """The summary of the receipts in ``receipts`` against the manifest; raises on any failure (see A6)."""
    copies = mapping(consumer, manifest)
    by_suite: dict[str, list[tuple[str, dict[str, Any]]]] = {}
    problems: list[str] = []
    if not receipts.is_dir():
        raise ContractError(f"the receipts directory {receipts} does not exist")
    # Receipts are <suite>.<runner>.json at the top of the directory. Anything else (a nested
    # receipt, as a runner writes when its name holds a "/", or a leftover) would go unread.
    files = []
    for path in sorted(receipts.iterdir()):
        if path.name.endswith(".json") and path.is_file() and not path.is_symlink():
            files.append(path)
        else:
            problems.append(f"{path.name}: not a receipt file (receipts are <suite>.<runner>.json files at the top "
                            "of the receipts directory)")
    for path in files:
        receipt = read_json(path)
        if not isinstance(receipt, dict) or receipt.get("schema") != RECEIPT_SCHEMA or set(receipt) != RECEIPT_KEYS:
            problems.append(f"{path.name}: not a {RECEIPT_SCHEMA} receipt with exactly {sorted(RECEIPT_KEYS)}")
            continue
        if not all(isinstance(receipt[key], str) for key in ("suite", "file", "runner")):
            problems.append(f"{path.name}: suite, file and runner must be strings")
            continue
        suite = receipt["suite"]
        if suite not in manifest["suites"]:
            problems.append(f"{path.name}: suite {suite!r} is not in bundle {manifest['bundle_version']}")
            continue
        _counts(receipt["run"], f"{path.name} run")
        _counts(receipt["not_run"], f"{path.name} not_run")
        source = manifest["suites"][suite]["file"]
        dest = receipt["file"]
        if copies.get(dest) != source:
            problems.append(f"{path.name}: {dest!r} is not where {CONSUMER_PATH} copies {source}")
        elif not (repo / dest).is_file() or sha256_bytes((repo / dest).read_bytes()) != manifest["files"][source]["sha256"]:
            problems.append(f"{path.name}: {dest} is not the bundle's {source}")
        by_suite.setdefault(suite, []).append((path.name, receipt))

    required = required_suites(manifest, consumer_tiers(consumer, manifest))
    summary: dict[str, Any] = {}
    for suite in sorted(set(required) | set(by_suite)):
        kinds: dict[str, int] = manifest["suites"][suite]["kinds"]
        entries = by_suite.get(suite, [])
        if not entries:
            problems.append(f"suite {suite}: required by tiers {consumer['tiers']}, and no runner wrote a receipt")
            continue
        run: dict[str, int] = {}
        not_run: dict[str, int] = {}
        for name, receipt in entries:
            for kind in sorted(set(receipt["run"]) | set(receipt["not_run"])):
                if kind not in kinds:
                    problems.append(f"{name}: kind {kind!r} is not in suite {suite}")
            for kind, n in receipt["run"].items():
                run[kind] = run.get(kind, 0) + n
            for kind, n in receipt["not_run"].items():
                not_run[kind] = not_run.get(kind, 0) + n
        for kind, total in kinds.items():
            accounted = run.get(kind, 0) + not_run.get(kind, 0)
            if accounted != total:
                problems.append(f"suite {suite} kind {kind}: {accounted} vectors accounted for "
                                f"({run.get(kind, 0)} run, {not_run.get(kind, 0)} not run), the bundle has {total}")
        for kind in sorted(required.get(suite, set())):
            if run.get(kind, 0) < kinds[kind]:
                problems.append(f"suite {suite} kind {kind}: required, {run.get(kind, 0)} of {kinds[kind]} run")
        summary[suite] = {
            "required": sorted(required.get(suite, set())),
            "run": dict(sorted(run.items())),
            "not_run": dict(sorted(not_run.items())),
            "runners": sorted(receipt["runner"] for _, receipt in entries),
        }
    if problems:
        raise ContractError("receipt-check failed:\n  " + "\n  ".join(problems))
    return summary


def cmd_receipt_check(repo: Path, receipts: Path, json_out: Path | None = None) -> int:
    consumer = load_consumer(repo)
    manifest = check_manifest((repo / MANIFEST_COPY_PATH).read_bytes()) if (repo / MANIFEST_COPY_PATH).is_file() else None
    if manifest is None:
        raise ContractError(f"no {MANIFEST_COPY_PATH}: run `gm_contract.py sync`")
    summary = check_receipts(repo, consumer, manifest, receipts)
    if json_out is not None:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_bytes(render({
            "schema": "gm.contract.conformance/1",
            "component": consumer["component"],
            "tiers": consumer["tiers"],
            "bundle_version": manifest["bundle_version"],
            "contract_digest": manifest["contract_digest"],
            "suites": summary,
        }))
    for suite, entry in summary.items():
        print(f"{suite}: {sum(entry['run'].values())} run, {sum(entry['not_run'].values())} not run"
              + (f" (required: {', '.join(entry['required'])})" if entry["required"] else ""))
    print(f"{consumer['component']}: receipts match bundle {manifest['bundle_version']} for tiers {consumer['tiers']}")
    return 0


def cmd_conformance(repo: Path, receipts: Path | None, json_out: Path | None, lock_check: bool,
                    online: bool = True) -> int:
    """Check the pin (online unless ``online`` is false), run the tests with receipts, then receipt-check.

    Online by default: offline, the lock is checked only against the manifest copy beside it, and a
    pull request can change both together.
    """
    import tempfile

    if lock_check:
        _, lock, _ = verify_offline(repo)
        if online:
            verify_online(lock)
    consumer = load_consumer(repo)
    with tempfile.TemporaryDirectory(prefix="gm-receipts-") as scratch:
        target = receipts.resolve() if receipts is not None else Path(scratch)
        if target.exists() and not target.is_dir():
            raise ContractError(f"{target} is not a directory: give an empty directory for the receipts")
        if target.is_dir() and any(target.iterdir()):
            raise ContractError(f"{target} is not empty: give an empty directory for the receipts")
        target.mkdir(parents=True, exist_ok=True)
        env = {**os.environ, RECEIPTS_ENV: str(target)}
        for command in consumer["conformance"]:
            if _run(command, repo, env) != 0:
                raise ContractError(f"conformance command failed: {' '.join(command)}")
        return cmd_receipt_check(repo, target, json_out)


def cmd_core_ref(repo: Path) -> int:
    lock = read_lock(repo)
    if not (isinstance(lock["core_commit"], str) and COMMIT.fullmatch(lock["core_commit"])):
        raise ContractError(f"{LOCK_PATH} names no 40-character core commit")
    print(lock["core_commit"])
    return 0


# Releases -----------------------------------------------------------------------------------------

def stream_spec(consumer: dict[str, Any], stream: str | None) -> tuple[str, dict[str, Any]]:
    """(name, spec) of a stream: the one named, or else the only one, or the one tagged ``v<version>``."""
    streams = consumer.get("streams") or {}
    if not streams:
        raise ContractError(f"{CONSUMER_PATH} declares no 'streams': name each release stream, its tags, "
                            "version file, changelog and paths")
    if stream is None:
        tagged = [n for n, s in streams.items() if s["tag_prefix"] == "v"]
        if len(streams) != 1 and len(tagged) != 1:
            raise ContractError(f"{CONSUMER_PATH} has the streams {sorted(streams)}: name one with --stream")
        stream = next(iter(streams)) if len(streams) == 1 else tagged[0]
    if stream not in streams:
        raise ContractError(f"{CONSUMER_PATH} has no stream {stream!r} (it has {sorted(streams)})")
    return stream, streams[stream]


def declared_version(repo: Path, spec: dict[str, Any]) -> str:
    """The version the stream's ``version_from`` declares: a whole file, or ``FILE#key`` in a TOML file."""
    import tomllib

    file, _, key = spec["version_from"].partition("#")
    path = inside(repo, file)
    if not path.is_file():
        raise ContractError(f"{file} (version_from) does not exist")
    if not key:
        return path.read_text(encoding="utf-8").strip()
    try:
        value: Any = tomllib.loads(path.read_text(encoding="utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        raise ContractError(f"{file} is not TOML ({exc})") from exc
    for part in key.split("."):
        value = value.get(part) if isinstance(value, dict) else None
    if not isinstance(value, str):
        raise ContractError(f"{file} has no string {key}")
    return value


def changelog_section(text: str, version: str) -> str | None:
    """The body of the ``## ...`` section of ``version`` (``## [X.Y.Z]``, ``## vX.Y.Z`` or ``## X.Y.Z``)."""
    heading = re.compile(rf"## (?:\[{re.escape(version)}\]|v?{re.escape(version)})(?![\w.])")
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if heading.match(line):
            body = []
            for following in lines[i + 1:]:
                if following.startswith("## "):
                    break
                body.append(following)
            return "\n".join(body)
    return None


def _git(repo: Path, *args: str) -> str:
    try:
        return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True,
                              text=True).stdout
    except (OSError, subprocess.CalledProcessError) as exc:
        detail = getattr(exc, "stderr", "") or str(exc)
        raise ContractError(f"git {' '.join(args)} failed: {detail.strip()}") from exc


def previous_tag(repo: Path, prefix: str, version: str) -> str | None:
    """The newest tag ``<prefix>X.Y.Z`` merged into HEAD with a version below ``version``."""
    if _git(repo, "rev-parse", "--is-shallow-repository").strip() == "true":
        raise ContractError("the checkout is shallow: a release check needs the history and its tags "
                            "(actions/checkout with fetch-depth: 0)")
    older = []
    for tag in _git(repo, "tag", "--merged", "HEAD", "--list", f"{prefix}*").split():
        number = tag[len(prefix):]
        if RELEASE_VERSION.fullmatch(number) and version_tuple(number) < version_tuple(version):
            older.append(number)
    return f"{prefix}{max(older, key=version_tuple)}" if older else None


def _version_only(diff: str, versions: tuple[str, str]) -> bool:
    """A ``git diff -U0`` of one file whose every change replaces one version with the other.

    A release commit writes the version wherever the component declares it (``Cargo.lock``,
    ``package.json``, an OpenAPI document): those lines alone are not a change worth a release.
    """
    if "Binary files " in diff or "GIT binary patch" in diff:
        return False
    marks = [re.compile(rf"(?<![\w.]){re.escape(v)}(?![\w.])") for v in versions]

    def plain(line: str) -> str:
        for mark in marks:
            line = mark.sub("\0", line)
        return line

    lines = diff.splitlines()
    removed = sorted(plain(line[1:]) for line in lines if line.startswith("-") and not line.startswith("---"))
    added = sorted(plain(line[1:]) for line in lines if line.startswith("+") and not line.startswith("+++"))
    return bool(removed or added) and removed == added


def release_changes(repo: Path, spec: dict[str, Any], since: str, versions: tuple[str, str]) -> list[str]:
    """Files under the stream's paths changed since ``since``, leaving out the changelog and its
    fragments, and files whose only change is the version (``versions``: the previous and this one)."""
    root = "" if spec["changelog_root"] in (None, ".") else spec["changelog_root"] + "/"
    out = []
    for entry in _git(repo, "-c", "core.quotepath=off", "diff", "--name-status", "--no-renames",
                      f"{since}..HEAD", "--", *spec["paths"]).splitlines():
        status, _, path = entry.partition("\t")
        if not path or path == f"{root}CHANGELOG.md" or path.startswith(f"{root}changelog.d/"):
            continue
        if status == "M" and _version_only(_git(repo, "-c", "core.quotepath=off", "diff", "-U0", "--no-color",
                                                "--no-ext-diff", f"{since}..HEAD", "--", path), versions):
            continue
        out.append(path)
    return out


def cmd_release_check(repo: Path, stream: str | None, version: str, tag: str | None, release: bool) -> int:
    """Hold a stream's version (and, with ``release``, its release) to the pinned bundle.

    Always: the copies match the pin, the stream declares ``version`` and the version is within the
    pin's ceiling. With ``release``: the pin is a released bundle, the stream's changelog has a
    section for the version (when it keeps a changelog) and something changed since the stream's
    previous tag. With ``tag``: it is the stream's tag of the version, and the pin is also checked
    online. Nothing here reads core ``main``.
    """
    if not RELEASE_VERSION.fullmatch(version):
        raise ContractError(f"--version must be a release X.Y.Z, not {version!r}")
    consumer, lock, _ = verify_offline(repo)
    name, spec = stream_spec(consumer, stream)
    problems: list[str] = []
    notes: list[str] = []
    declared = declared_version(repo, spec)
    if declared != version:
        problems.append(f"{spec['version_from']} declares {declared!r}, not {version}")
    bundle = lock["bundle_version"]
    policy = consumer.get("version_policy", {"kind": "follow-core"})
    if policy["kind"] == "follow-core":
        mine, pinned = version_tuple(version), version_tuple(bundle)
        if mine[0] != pinned[0] or mine[1] > pinned[1]:
            problems.append(f"{version} is above the ceiling of the pinned bundle {bundle} (the same major, a minor "
                            "no higher): pin the newer core release's bundle first (`sync --version C.C.C`)")
    else:
        low, high = supports_range(policy["supports"]) or ((0, 0, 0), (0, 0, 0))
        if not low <= version_tuple(bundle) < high:
            problems.append(f"the pinned bundle {bundle} is outside version_policy supports {policy['supports']!r}")
    if tag is not None and tag != f"{spec['tag_prefix']}{version}":
        problems.append(f"the tag {tag} is not stream {name}'s tag of {version} ({spec['tag_prefix']}{version})")
    if release:
        if lock["source"] != "release":
            problems.append(f"a release pins a released bundle, and {LOCK_PATH} pins a {lock['source']}: "
                            "`gm_contract.py sync --version C.C.C` (the core release)")
        if spec["changelog_root"] is not None:
            root = "" if spec["changelog_root"] == "." else spec["changelog_root"] + "/"
            path = repo / f"{root}CHANGELOG.md"
            section = changelog_section(path.read_text(encoding="utf-8"), version) if path.is_file() else None
            if section is None or not section.strip():
                problems.append(f"{root}CHANGELOG.md has no section for {version}, or an empty one")
        since = previous_tag(repo, spec["tag_prefix"], version)
        if since is None:
            notes.append(f"stream {name} has no earlier {spec['tag_prefix']}X.Y.Z tag: its first release, "
                         "so there is nothing to compare it with")
        elif not release_changes(repo, spec, since, (since[len(spec["tag_prefix"]):], version)):
            problems.append(f"nothing but the version changed since {since} under {spec['paths']}: "
                            "no empty releases")
    if problems:
        raise ContractError("release-check failed:\n  " + "\n  ".join(problems))
    if release and tag is not None:
        verify_online(lock)
    for note in notes:
        print(f"note: {note}")
    what = "release" if release else "version"
    print(f"{consumer['component']} {name} {version}: {what} holds to bundle {lock_label(lock)}"
          f"{' (pin checked online)' if release and tag is not None else ''}")
    return 0


def newer_than_pin(newest: str | None, lock: dict[str, Any]) -> bool:
    """A released bundle replaces the pin: a newer version, or the same version as a commit pin."""
    pinned = lock["bundle_version"]
    if newest is None or not isinstance(pinned, str) or not RELEASE_VERSION.fullmatch(pinned):
        return newest is not None
    return (version_tuple(newest) > version_tuple(pinned)
            or (version_tuple(newest) == version_tuple(pinned) and lock["source"] != "release"))


def cmd_latest(repo: Path, as_json: bool, if_newer: bool) -> int:
    """The newest released bundle; with ``if_newer`` printed only when it is newer than the pin."""
    newest = latest_release()
    pinned, newer = None, newest is not None
    if if_newer:
        lock = read_lock(repo)
        pinned = lock["bundle_version"] if RELEASE_VERSION.fullmatch(str(lock["bundle_version"])) else None
        newer = newer_than_pin(newest, lock)
    if as_json:
        print(json.dumps({"latest": newest, "pinned": pinned, "newer": newer} if if_newer else {"latest": newest}))
    elif newest is None:
        print("no core release carries a contract bundle yet", file=sys.stderr)
    elif not if_newer or newer:
        print(newest)
    return 0 if newest is not None or as_json else 1


def cmd_fragment(repo: Path, stream: str | None, version: str | None, write: bool) -> int:
    """The changelog fragment of a new release pin, for the stream's next release ``version``
    (default: the patch after the version the stream declares)."""
    if version is not None and not RELEASE_VERSION.fullmatch(version):
        raise ContractError(f"--version must be a release X.Y.Z, not {version!r}")
    consumer = load_consumer(repo)
    lock = read_lock(repo)
    name, spec = stream_spec(consumer, stream)
    if version is None:
        declared = declared_version(repo, spec)
        if not RELEASE_VERSION.fullmatch(declared):
            raise ContractError(f"{spec['version_from']} declares {declared!r}: name the next release with --version")
        major, minor, patch = version_tuple(declared)
        version = f"{major}.{minor}.{patch + 1}"
    if spec["changelog_root"] is None:
        raise ContractError(f"stream {name} keeps no changelog: a new pin needs no fragment")
    if lock["source"] != "release":
        raise ContractError(f"{LOCK_PATH} pins a {lock['source']}: a fragment describes a released bundle")
    current = declared_version(repo, spec)
    if RELEASE_VERSION.fullmatch(current) and version_tuple(version) <= version_tuple(current):
        raise ContractError(f"{version} is not above {current}, the version stream {name} declares: name its next release")
    bundle = lock["bundle_version"]
    root = "" if spec["changelog_root"] == "." else spec["changelog_root"] + "/"
    rel = f"{root}changelog.d/{version}/contract-bundle-{bundle}.md"
    text = ("### Changed\n\n"
            f"- **Pins contract bundle {bundle}.** The conformance vectors and the contract tool are those of "
            f"core release v{bundle} (`{LOCK_PATH}`, contract digest `{lock['contract_digest']}`).\n")
    if not write:
        print(f"{rel}:\n{text}", end="")
        return 0
    path = inside(repo, rel)
    if path.is_file() and path.read_text(encoding="utf-8") != text:
        raise ContractError(f"{rel} exists with other text: leave it, or remove it and run fragment again")
    write_if_changed(path, text.encode("utf-8"))
    print(f"wrote {rel}")
    return 0


def cmd_status(repo: Path, as_json: bool) -> int:
    """The pin, its source, and the newest released bundle."""
    lock = read_lock(repo)
    newest = latest_release()
    pinned = lock["bundle_version"]
    behind = newer_than_pin(newest, lock)
    state = {"pin": lock_label(lock), "source": lock["source"], "bundle_version": pinned,
             "contract_digest": lock["contract_digest"], "latest": newest, "behind": behind}
    if as_json:
        print(json.dumps(state))
    else:
        drift = (f"behind: core release {newest} carries the bundle to pin" if behind
                 else "no released bundle yet" if newest is None
                 else f"newest released bundle: {newest}")
        print(f"bundle {state['pin']} ({lock['source']} pin); {drift}")
    return 0


def usage(parser: argparse.ArgumentParser, message: str) -> int:
    """A usage error: exit code 2, as argparse gives for the errors it finds itself."""
    parser.print_usage(sys.stderr)
    print(f"{parser.prog}: error: {message}", file=sys.stderr)
    return 2


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="gm_contract.py", description=__doc__.split("\n\n")[0])
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[1],
                        help="The checkout to act on (default: the one holding this file)")
    sub = parser.add_subparsers(dest="command", required=True)
    manifest = sub.add_parser("manifest", help="Write contract/MANIFEST.json and the package's digest (core only)")
    manifest.add_argument("--check", action="store_true", help="Fail when the committed manifest is stale")
    archive = sub.add_parser("archive", help="Build the release archive and SHA256SUMS-contract (core only)")
    archive.add_argument("--out", type=Path, required=True)
    sync = sub.add_parser("sync", help="Copy a bundle into this consumer and pin it")
    pin = sync.add_mutually_exclusive_group(required=True)
    pin.add_argument("--version", metavar="X.Y.Z", help="A core release: its bundle assets")
    pin.add_argument("--latest", action="store_true", help="The newest core release with bundle assets")
    pin.add_argument("--core-ref", metavar="SHA", help="A core commit (40 hex) on main")
    pin.add_argument("--core-path", type=Path, metavar="DIR", help="A core checkout (local development only)")
    sync.add_argument("--no-lock", action="store_true",
                      help="Write the copies and the manifest copy, not the lock or the tool (canaries)")
    sync.add_argument("--offline", action="store_true",
                      help="With --core-ref or --version and --no-lock: use only the cache (a lock needs GitHub)")
    sync.add_argument("--verify-signature", action="store_true",
                      help="With --version or --latest: also check both assets' signatures with cosign")
    verify = sub.add_parser("verify", help="Check the copies, the tool and the manifest copy against the lock")
    verify.add_argument("--online", action="store_true", help="Also check the pin against GitHub")
    conformance = sub.add_parser("conformance", help="Run the conformance commands with receipts, then receipt-check")
    conformance.add_argument("--receipts", type=Path, help="Where the runners write receipts (an empty directory)")
    conformance.add_argument("--json-out", type=Path, help="Write the per-suite summary as JSON")
    conformance.add_argument("--no-lock-check", action="store_true",
                             help="Skip verify (after sync --no-lock: the copies follow the manifest copy)")
    conformance.add_argument("--offline", action="store_true",
                             help="Check the pin offline only (local runs; CI checks it online)")
    receipt = sub.add_parser("receipt-check", help="Compare receipts with the pinned manifest")
    receipt.add_argument("--receipts", type=Path, required=True)
    receipt.add_argument("--json-out", type=Path)
    sub.add_parser("core-ref", help="Print the pinned core commit")
    check = sub.add_parser("release-check", help="Hold a release stream's version (and release) to the pin")
    check.add_argument("--stream", help="The stream in consumer.json (default: the only one, or the one tagged v)")
    check.add_argument("--version", required=True, metavar="X.Y.Z")
    check.add_argument("--tag", help="The tag being released: it must be the stream's tag of the version")
    check.add_argument("--release", action="store_true",
                       help="A release: a released pin, a changelog section and a change since the last tag")
    latest = sub.add_parser("latest", help="Print the newest released bundle")
    latest.add_argument("--json", action="store_true")
    latest.add_argument("--if-newer", action="store_true", help="Print it only when it is newer than the pin")
    fragment = sub.add_parser("fragment", help="The changelog fragment of a new release pin")
    fragment.add_argument("--stream")
    fragment.add_argument("--version", metavar="X.Y.Z",
                          help="The stream's next release (default: the patch after the declared version)")
    fragment.add_argument("--write", action="store_true", help="Write it (default: print it)")
    status = sub.add_parser("status", help="The pin and the newest released bundle")
    status.add_argument("--json", action="store_true")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code or 0)
    if args.command == "sync":
        if args.core_ref is not None and not COMMIT.fullmatch(args.core_ref):
            return usage(parser, f"--core-ref must be a full 40-character commit hash, not {args.core_ref!r}")
        if args.version is not None and not RELEASE_VERSION.fullmatch(args.version):
            return usage(parser, f"--version must be a release X.Y.Z, not {args.version!r}")
        if args.offline and (args.core_path is not None or args.latest):
            return usage(parser, "--offline applies to --core-ref and --version (a checkout is local, and the "
                                 "newest release is asked from GitHub)")
        if args.offline and not args.no_lock:
            return usage(parser, "--offline needs --no-lock: a lock names a commit checked on GitHub")
        if args.verify_signature and args.version is None and not args.latest:
            return usage(parser, "--verify-signature applies to a release pin (--version or --latest)")
    if args.command == "conformance" and args.offline and args.no_lock_check:
        return usage(parser, "--offline says how to check the pin, and --no-lock-check skips that check")
    try:
        repo = args.repo.resolve()
        if args.command == "sync":
            if args.version is not None or args.latest:
                version = args.version or latest_release()
                if version is None:
                    raise ContractError("no core release carries a contract bundle yet: pin a commit (--core-ref)")
                return cmd_sync(repo, ReleaseSource(version, args.offline, args.verify_signature), not args.no_lock)
            if args.core_ref is not None:
                return cmd_sync(repo, CommitSource(args.core_ref, args.offline), not args.no_lock)
            return cmd_sync(repo, PathSource(args.core_path), not args.no_lock)
        if args.command == "verify":
            return cmd_verify(repo, args.online)
        if args.command == "conformance":
            return cmd_conformance(repo, args.receipts, args.json_out, not args.no_lock_check, not args.offline)
        if args.command == "receipt-check":
            return cmd_receipt_check(repo, args.receipts, args.json_out)
        if args.command == "core-ref":
            return cmd_core_ref(repo)
        if args.command == "release-check":
            return cmd_release_check(repo, args.stream, args.version, args.tag, args.release)
        if args.command == "latest":
            return cmd_latest(repo, args.json, args.if_newer)
        if args.command == "fragment":
            return cmd_fragment(repo, args.stream, args.version, args.write)
        if args.command == "status":
            return cmd_status(repo, args.json)
        root = core_root(repo)
        if args.command == "manifest":
            return cmd_manifest(root, args.check)
        return cmd_archive(root, args.out)
    except ContractError as exc:
        print(f"gm_contract: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

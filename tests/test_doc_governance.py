"""Documentation, licensing-matrix, and JSON Schema governance tests.

Uses Python standard library + pytest only (runs optional jsonschema Draft
2020-12 meta-validation if installed). Enforces Gate 8 in
docs/rca-artex-missed-gap.md.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import importlib.util
import json
import pathlib
import re
import subprocess
import tomllib
from typing import Any

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

EXPECTED_TRACK_A_FILES = sorted(
    [
        ".gitignore",
        "README.md",
        "docs/adr/0001-licensing-boundary.md",
        "docs/adr/0002-progressive-autonomy.md",
        "docs/adr/0003-mcp-and-camel-security.md",
        "docs/adr/0004-continuous-autonomous-validation.md",
        "docs/adr/0005-control-plane-resilience-and-self-security.md",
        "docs/adr/0006-cicd-supply-chain-and-ai-spm.md",
        "docs/adr/0007-operator-experience-and-packaging.md",
        "docs/adr/0008-post-quantum-cryptography-and-crypto-agility.md",
        "docs/adr/0009-rust-implementation-and-fips-140-3.md",
        "docs/adr/0010-ices-tee-snapshots-schemas-and-nts.md",
        "docs/architecture/aegismesh-v2.md",
        "docs/compliance-mapping.md",
        "docs/panel-playbook.md",
        "docs/rca-artex-missed-gap.md",
        "docs/schemas/anti-deepfake-verification-record.schema.json",
        "docs/schemas/merkle-flight-recorder-entry.schema.json",
        "tests/test_doc_governance.py",
        "tests/test_tco_calculator.py",
        "tools/tco_calculator.py",
    ]
)

REQUIRED_TRACK_B_FILES = sorted(
    [
        ".gitattributes",
        ".github/workflows/ci.yml",
        "poc/Cargo.lock",
        "poc/Cargo.toml",
        "poc/Dockerfile",
        "poc/README.md",
        "poc/config/statime/ntp.toml",
        "poc/config/vector/vector.toml",
        "poc/config/zeek/pqc_key_share.zeek",
        "poc/crates/aegis-autonomy/Cargo.toml",
        "poc/crates/aegis-camel/Cargo.toml",
        "poc/crates/aegis-cbom/Cargo.toml",
        "poc/crates/aegis-cli/Cargo.toml",
        "poc/crates/aegis-cli/src/lib.rs",
        "poc/crates/aegis-cli/src/ui_assets/app.css",
        "poc/crates/aegis-cli/src/ui_assets/app.js",
        "poc/crates/aegis-cli/src/ui_assets/index.html",
        "poc/crates/aegis-cli/src/web_ui.rs",
        "poc/crates/aegis-cli/tests/serve_ui.rs",
        "poc/crates/aegis-core/Cargo.toml",
        "poc/crates/aegis-ices/Cargo.toml",
        "poc/crates/aegis-mcpd/Cargo.toml",
        "poc/crates/aegis-recorder/Cargo.toml",
        "poc/crates/aegis-tee/Cargo.toml",
        "poc/crates/aegis-ux/Cargo.toml",
        "poc/crates/aegis-validation/Cargo.toml",
        "poc/data/sample_cbom_feeds.json",
        "poc/data/sample_ocsf_24h.ndjson",
        "poc/deny.toml",
        "poc/docker-compose.yml",
        "poc/policies/mcp_policy.cel",
        "poc/rust-toolchain.toml",
    ]
)

EXPECTED_ADR_0001_ROWS = 149
EXPECTED_GENESIS_JCS_LEN = 1558
EXPECTED_GENESIS_LEAF = "sha256:75edbf2843cb2155e4df4e39a7eb5533f57ba2d785bae2a8a05ea0b93f5e37d1"
EXPECTED_GENESIS_NODE = "sha256:ea4495e642a44a5512342f9f2470ba7355311e923d55a644fc5c10c5a3060981"
TURN10_REF_LEAF_HEX = "7e87cd62f4a6dbc2a399fe1591182e6c103c781dd7f90fce3cd6a66bea7b9434"
TURN10_REF_NODE_HEX = "b59479b99b9432a85685634990d905a7e741f5ddcd202a190a68c047f8294145"

SCHEMA_ADVR_PATH = REPO_ROOT / "docs/schemas/anti-deepfake-verification-record.schema.json"
SCHEMA_MERKLE_PATH = REPO_ROOT / "docs/schemas/merkle-flight-recorder-entry.schema.json"
ADR_0001_PATH = REPO_ROOT / "docs/adr/0001-licensing-boundary.md"
ADR_0010_PATH = REPO_ROOT / "docs/adr/0010-ices-tee-snapshots-schemas-and-nts.md"
COMPLIANCE_PATH = REPO_ROOT / "docs/compliance-mapping.md"
README_PATH = REPO_ROOT / "README.md"
PLAYBOOK_PATH = REPO_ROOT / "docs/panel-playbook.md"


def _git_ls_files() -> list[str]:
    out = subprocess.check_output(["git", "ls-files"], cwd=REPO_ROOT).decode("utf-8")
    return sorted(line for line in out.splitlines() if line)


def _all_repo_markdown_paths() -> list[pathlib.Path]:
    return [REPO_ROOT / rel for rel in _git_ls_files() if rel.endswith(".md")]


def _iter_non_code_lines(text: str) -> list[tuple[int, str]]:
    """Return (1-based lineno, line) tuples outside fenced code blocks."""
    result: list[tuple[int, str]] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    for idx, line in enumerate(text.splitlines(), start=1):
        stripped = line.lstrip()
        m = re.match(r"^(`{3,}|~{3,})", stripped)
        if m:
            marker = m.group(1)
            if not in_fence:
                in_fence = True
                fence_char = marker[0]
                fence_len = len(marker)
                continue
            if marker[0] == fence_char and len(marker) >= fence_len and stripped[len(marker) :].strip() == "":
                in_fence = False
                continue
        if not in_fence:
            result.append((idx, line))
    return result


def _extract_fenced_blocks(text: str, lang: str) -> list[tuple[int, str]]:
    """Return (start_lineno, body) for fenced blocks matching ```<lang>."""
    blocks: list[tuple[int, str]] = []
    in_fence = False
    capture = False
    fence_char = ""
    fence_len = 0
    start_line = 0
    buf: list[str] = []
    for idx, line in enumerate(text.splitlines(), start=1):
        stripped = line.lstrip()
        m = re.match(r"^(`{3,}|~{3,})(.*)$", stripped)
        if m and not in_fence:
            marker, info = m.group(1), m.group(2).strip().lower()
            in_fence = True
            fence_char = marker[0]
            fence_len = len(marker)
            capture = info == lang.lower()
            start_line = idx
            buf = []
            continue
        if in_fence:
            close_m = re.match(r"^(`{3,}|~{3,})\s*$", stripped)
            if close_m and close_m.group(1)[0] == fence_char and len(close_m.group(1)) >= fence_len:
                if capture:
                    blocks.append((start_line, "\n".join(buf)))
                in_fence = False
                capture = False
                continue
            if capture:
                buf.append(line)
    assert not in_fence, f"Unclosed code fence starting at line {start_line}"
    return blocks


def _github_slug(heading: str) -> str:
    """Approximate GitHub-flavored Markdown heading anchor slugification."""
    # Strip inline markdown links [text](url) -> text and emphasis/backticks (preserving literal '_').
    s = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", heading)
    s = re.sub(r"(?<!\w)_([^_]+)_(?!\w)", r"\1", s)
    s = s.replace("`", "").replace("*", "")
    s = s.strip().lower()
    # Keep unicode letters/digits, underscores, spaces, and hyphens (matching github-slugger).
    out_chars: list[str] = []
    for ch in s:
        if ch.isalnum() or ch in (" ", "-", "_"):
            out_chars.append(ch)
    slug = "".join(out_chars).replace(" ", "-")
    return slug


def _heading_anchors(md_path: pathlib.Path) -> set[str]:
    anchors: set[str] = set()
    counts: dict[str, int] = {}
    text = md_path.read_text(encoding="utf-8")
    for _, line in _iter_non_code_lines(text):
        m = re.match(r"^#{1,6}\s+(.+?)\s*#*\s*$", line)
        if not m:
            continue
        base = _github_slug(m.group(1))
        seen = counts.get(base, 0)
        anchors.add(base if seen == 0 else f"{base}-{seen}")
        counts[base] = seen + 1
    return anchors


def _split_md_table_row(line: str) -> list[str]:
    trimmed = line.strip()
    assert trimmed.startswith("|") and trimmed.endswith("|"), f"Malformed table row: {line}"
    cells: list[str] = []
    cur: list[str] = []
    escaped = False
    for ch in trimmed[1:-1]:
        if escaped:
            cur.append(ch)
            escaped = False
        elif ch == "\\":
            escaped = True
            cur.append(ch)
        elif ch == "|":
            cells.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    cells.append("".join(cur).strip())
    return cells


def _extract_adr_0001_matrix_rows() -> list[list[str]]:
    text = ADR_0001_PATH.read_text(encoding="utf-8")
    lines = text.splitlines()
    header = "| Component | Canonical repo | License | Commercial SaaS or product safe | Key trap or boundary rule |"
    start = lines.index(header)
    rows: list[list[str]] = []
    for line in lines[start + 2 :]:
        if not line.strip().startswith("|"):
            break
        rows.append(_split_md_table_row(line))
    return rows


def _jcs_canonical_bytes(obj: Any) -> bytes:
    """RFC 8785 JCS bytes for ASCII JSON with integer-only numerics."""
    _assert_no_floats(obj, "root")
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _assert_no_floats(obj: Any, path: str) -> None:
    if isinstance(obj, float):
        raise AssertionError(f"Floating-point value forbidden at {path}: {obj!r}")
    if isinstance(obj, dict):
        for k, v in obj.items():
            _assert_no_floats(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            _assert_no_floats(item, f"{path}[{i}]")


def _ecma_pattern_matches(pattern: str, value: str) -> bool:
    """Match JSON Schema ECMA-262 regex without Python '$' matching before trailing '\\n'."""
    if pattern.startswith("^") and pattern.endswith("$"):
        return re.fullmatch(pattern, value) is not None
    py_pat = re.sub(r"(?<!\\)\$", r"\\Z", pattern)
    return re.search(py_pat, value) is not None


def _mini_validate(instance: Any, schema: dict[str, Any], root: dict[str, Any], path: str = "$") -> list[str]:
    """Minimal pure-stdlib Draft 2020-12 validator covering keywords used in docs/schemas."""
    errors: list[str] = []
    if "$ref" in schema:
        ref = schema["$ref"]
        assert ref.startswith("#/$defs/"), f"Unsupported $ref: {ref}"
        def_name = ref.split("/", 2)[2]
        errors.extend(_mini_validate(instance, root["$defs"][def_name], root, path))

    if "const" in schema:
        expected = schema["const"]
        if instance != expected or type(instance) is not type(expected):
            errors.append(f"{path}: expected const {expected!r}, got {instance!r}")

    if "enum" in schema:
        if not any(instance == v and type(instance) is type(v) for v in schema["enum"]):
            errors.append(f"{path}: {instance!r} not in enum {schema['enum']!r}")

    if "type" in schema:
        allowed = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(_matches_json_type(instance, t) for t in allowed):
            errors.append(f"{path}: expected type {allowed!r}, got {type(instance).__name__}")
            return errors

    if "oneOf" in schema:
        matches = sum(1 for sub in schema["oneOf"] if not _mini_validate(instance, sub, root, path))
        if matches != 1:
            errors.append(f"{path}: expected exactly 1 oneOf match, got {matches}")

    if isinstance(instance, str):
        if "minLength" in schema and len(instance) < schema["minLength"]:
            errors.append(f"{path}: length {len(instance)} < minLength {schema['minLength']}")
        if "maxLength" in schema and len(instance) > schema["maxLength"]:
            errors.append(f"{path}: length {len(instance)} > maxLength {schema['maxLength']}")
        if "pattern" in schema and not _ecma_pattern_matches(schema["pattern"], instance):
            errors.append(f"{path}: {instance!r} does not match pattern {schema['pattern']!r}")

    if isinstance(instance, int) and not isinstance(instance, bool):
        if "minimum" in schema and instance < schema["minimum"]:
            errors.append(f"{path}: {instance} < minimum {schema['minimum']}")
        if "maximum" in schema and instance > schema["maximum"]:
            errors.append(f"{path}: {instance} > maximum {schema['maximum']}")

    if isinstance(instance, list):
        if "minItems" in schema and len(instance) < schema["minItems"]:
            errors.append(f"{path}: len {len(instance)} < minItems {schema['minItems']}")
        if "maxItems" in schema and len(instance) > schema["maxItems"]:
            errors.append(f"{path}: len {len(instance)} > maxItems {schema['maxItems']}")
        if schema.get("uniqueItems"):
            serialized = [json.dumps(x, sort_keys=True) for x in instance]
            if len(serialized) != len(set(serialized)):
                errors.append(f"{path}: array items not unique")
        if "items" in schema:
            for i, item in enumerate(instance):
                errors.extend(_mini_validate(item, schema["items"], root, f"{path}[{i}]"))
        if "contains" in schema:
            if not any(not _mini_validate(item, schema["contains"], root, path) for item in instance):
                errors.append(f"{path}: no item matches contains schema")

    if isinstance(instance, dict):
        props = schema.get("properties", {})
        for req in schema.get("required", []):
            if req not in instance:
                errors.append(f"{path}: missing required key {req!r}")
        if schema.get("additionalProperties") is False:
            extra = sorted(set(instance.keys()) - set(props.keys()))
            if extra:
                errors.append(f"{path}: unexpected additionalProperties {extra!r}")
        for k, sub in props.items():
            if k in instance:
                errors.extend(_mini_validate(instance[k], sub, root, f"{path}.{k}"))

    if "if" in schema:
        cond_ok = not _mini_validate(instance, schema["if"], root, path)
        if cond_ok and "then" in schema:
            errors.extend(_mini_validate(instance, schema["then"], root, path))
        elif not cond_ok and "else" in schema:
            errors.extend(_mini_validate(instance, schema["else"], root, path))

    for sub in schema.get("allOf", []):
        errors.extend(_mini_validate(instance, sub, root, path))

    return errors


def _matches_json_type(val: Any, json_type: str) -> bool:
    if json_type == "null":
        return val is None
    if json_type == "boolean":
        return isinstance(val, bool)
    if json_type == "integer":
        return isinstance(val, int) and not isinstance(val, bool)
    if json_type == "number":
        return isinstance(val, (int, float)) and not isinstance(val, bool)
    if json_type == "string":
        return isinstance(val, str)
    if json_type == "array":
        return isinstance(val, list)
    if json_type == "object":
        return isinstance(val, dict)
    raise AssertionError(f"Unknown JSON Schema type: {json_type}")


def test_expected_track_a_and_track_b_deliverables_and_readme_count() -> None:
    """Verify all 21 Track A files, required Track B poc/ deliverables, zero build artifacts, and README count."""
    required = sorted(set(EXPECTED_TRACK_A_FILES) | set(REQUIRED_TRACK_B_FILES))
    missing_disk = [rel for rel in required if not (REPO_ROOT / rel).is_file()]
    assert not missing_disk, f"Missing required deliverable files: {missing_disk}"

    tracked = _git_ls_files()
    tracked_set = set(tracked)
    missing_git = [rel for rel in required if rel not in tracked_set]
    assert not missing_git, f"Required files not tracked in git: {missing_git}"

    banned_prefixes = ("target/", "poc/target/", ".pytest_cache/", "__pycache__/")
    leaked_artifacts = [p for p in tracked if p.startswith(banned_prefixes)]
    assert not leaked_artifacts, f"Build/cache artifacts tracked in git: {leaked_artifacts}"

    readme = README_PATH.read_text(encoding="utf-8")
    m = re.search(r"Total tracked deliverables:\s*(\d+)\s*files\.", readme)
    assert m is not None, "README.md missing 'Total tracked deliverables: N files.'"
    assert int(m.group(1)) == len(tracked), (
        f"README declares {m.group(1)} tracked files, git ls-files has {len(tracked)}"
    )


def test_track_b_license_boundaries_unsafe_forbid_configs_and_ci_sha_pins() -> None:
    """Enforce ADR 0001, ADR 0006, ADR 0008, ADR 0009, and ADR 0010 invariants across Track B files."""
    # 1. .gitattributes LF enforcement.
    gitattrs = (REPO_ROOT / ".gitattributes").read_text(encoding="utf-8")
    assert "* text=auto eol=lf" in gitattrs

    # 2. Parse all Track B TOML configs with stdlib tomllib.
    for rel in (
        "poc/Cargo.toml",
        "poc/deny.toml",
        "poc/rust-toolchain.toml",
        "poc/config/vector/vector.toml",
        "poc/config/statime/ntp.toml",
    ):
        tomllib.loads((REPO_ROOT / rel).read_text(encoding="utf-8"))

    # 3. Verify Rust Edition 2024, MSRV 1.98.0, and zero unsafe in safe workspace crates (ADR 0009).
    ws_toml = tomllib.loads((REPO_ROOT / "poc/Cargo.toml").read_text(encoding="utf-8"))
    assert ws_toml["workspace"]["package"]["edition"] == "2024"
    assert ws_toml["workspace"]["package"]["rust-version"] == "1.98.0"
    assert ws_toml["workspace"]["lints"]["rust"]["unsafe_code"] == "forbid"

    crate_roots = sorted((REPO_ROOT / "poc/crates").glob("*/src/*.rs"))
    assert len(crate_roots) >= 11
    for rs_path in crate_roots:
        if rs_path.name in ("lib.rs", "main.rs"):
            first_line = rs_path.read_text(encoding="utf-8").splitlines()[0]
            assert first_line == "#![forbid(unsafe_code)]", (
                f"{rs_path.relative_to(REPO_ROOT)} must start with #![forbid(unsafe_code)]"
            )

    # 4. Docker Compose & Dockerfile hygiene: zero MinIO, no :latest, immutable @sha256: digests (ADR 0001/0005/0006).
    digest_pin_re = re.compile(r"@sha256:[0-9a-f]{64}$")
    compose = (REPO_ROOT / "poc/docker-compose.yml").read_text(encoding="utf-8")
    for line in compose.splitlines():
        stripped = line.strip()
        if stripped.startswith("image:"):
            img_ref = stripped.split("image:", 1)[1].strip()
            assert "minio/" not in img_ref.lower(), f"Archived AGPL-3.0 MinIO banned: {stripped}"
            assert ":latest" not in img_ref, f"Mutable :latest image tag forbidden: {stripped}"
            assert digest_pin_re.search(img_ref), f"Image not pinned to @sha256: digest: {stripped}"
    assert "rustfs/rustfs:1.0.7@sha256:" in compose

    dockerfile = (REPO_ROOT / "poc/Dockerfile").read_text(encoding="utf-8")
    for line in dockerfile.splitlines():
        stripped = line.strip()
        if stripped.startswith("FROM "):
            from_ref = stripped.split()[1]
            assert digest_pin_re.search(from_ref), f"Dockerfile FROM not pinned to @sha256: digest: {stripped}"

    # 4b. CEL policy syntax hygiene: CEL uses `//` comments (never `#`) and standard `in` list membership.
    cel_text = (REPO_ROOT / "poc/policies/mcp_policy.cel").read_text(encoding="utf-8")
    hash_comments = [ln for ln in cel_text.splitlines() if ln.lstrip().startswith("#")]
    assert not hash_comments, f"Invalid `#` comments in CEL policy (use `//`): {hash_comments}"
    assert ".aud.contains(" not in cel_text, "Use strict CEL `in` list membership for `aud`, not `.contains()`"
    assert " in request.auth.claims.aud" in cel_text

    # 4c. Vector 0.44+ config hygiene: http_server uses `decoding.codec`, no duplicate verbose route.
    vec_toml = tomllib.loads((REPO_ROOT / "poc/config/vector/vector.toml").read_text(encoding="utf-8"))
    http_src = vec_toml["sources"]["ocsf_http_ingest"]
    assert "encoding" not in http_src, "Vector http_server deprecated `encoding`; use `decoding.codec`"
    assert http_src["decoding"]["codec"] == "json"
    assert vec_toml["sinks"]["clickhouse_verbose"]["inputs"] == ["route_priority._unmatched"]

    # 5. Statime crates.io collision guard (ADR 0010 Box 5) & deny.toml allowlist (`Unicode-3.0` scoped to exceptions).
    deny = tomllib.loads((REPO_ROOT / "poc/deny.toml").read_text(encoding="utf-8"))
    for lic in ("Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "MIT", "MIT-0", "MPL-2.0", "OpenSSL"):
        assert lic in deny["licenses"]["allow"], f"Missing required ADR 0009 license `{lic}` in deny.toml"
    assert "Unicode-3.0" not in deny["licenses"]["allow"], "Unicode-3.0 must be scoped via [[licenses.exceptions]]"
    unicode_excs = [e["name"] for e in deny["licenses"]["exceptions"] if "Unicode-3.0" in e["allow"]]
    assert "unicode-ident" in unicode_excs and len(unicode_excs) >= 10
    banned_names = {entry["name"] for entry in deny["bans"]["deny"]}
    assert {"statime", "suricata"}.issubset(banned_names)

    # 6. Full 40-char commit SHA pinning on every GitHub Action in CI (ADR 0006 Section 1.2).
    ci_text = (REPO_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    uses_matches = re.findall(r"^\s*-?\s*uses:\s*([^\s#]+)", ci_text, re.MULTILINE)
    assert len(uses_matches) >= 5, "Expected >= 5 GitHub Actions uses: entries in ci.yml"
    sha_pin_re = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$")
    unpinned = [u for u in uses_matches if not sha_pin_re.match(u)]
    assert not unpinned, f"GitHub Actions not pinned to 40-char SHA: {unpinned}"

    # 7. Sample telemetry fixtures parse cleanly (OCSF v1.9.0 & all 5 CBOM feeds).
    ocsf_lines = [
        json.loads(line)
        for line in (REPO_ROOT / "poc/data/sample_ocsf_24h.ndjson").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(ocsf_lines) >= 10
    assert all(row["ocsf_version"] == "1.9.0" for row in ocsf_lines)

    cbom_rows = json.loads((REPO_ROOT / "poc/data/sample_cbom_feeds.json").read_text(encoding="utf-8"))
    feeds = {row["source_feed"] for row in cbom_rows}
    assert feeds == {
        "zeek_passive_wire",
        "host_telemetry",
        "active_ct_probe",
        "pki_id_api",
        "ci_cd_adapter",
    }


def test_formatting_invariants_across_all_deliverables() -> None:
    """Enforce zero CR/CRLF, zero tabs, zero trailing spaces, EOF LF, and <=120-char Python lines."""
    issues: list[str] = []
    for rel in _git_ls_files():
        path = REPO_ROOT / rel
        if not path.is_file():
            continue
        raw = path.read_bytes()
        if b"\r" in raw:
            issues.append(f"{rel}: contains CR/CRLF bytes")
        if b"\t" in raw:
            issues.append(f"{rel}: contains tab character")
        if raw and not raw.endswith(b"\n"):
            issues.append(f"{rel}: missing trailing LF at EOF")
        text = raw.decode("utf-8")
        lines = text.split("\n")[:-1] if text.endswith("\n") else text.split("\n")
        for idx, line in enumerate(lines, start=1):
            if line.endswith(" "):
                issues.append(f"{rel}:{idx}: trailing whitespace")
            if rel.endswith(".py") and len(line) > 120:
                issues.append(f"{rel}:{idx}: Python line length {len(line)} > 120")
    assert not issues, "Formatting failures:\n" + "\n".join(issues[:25])


def test_relative_markdown_links_and_github_anchors() -> None:
    """Verify every relative markdown link and heading anchor across all docs."""
    anchor_cache: dict[pathlib.Path, set[str]] = {}
    link_re = re.compile(r"(?<!!)\[[^\]]+\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
    broken: list[str] = []

    for md_path in _all_repo_markdown_paths():
        text = md_path.read_text(encoding="utf-8")
        for lineno, line in _iter_non_code_lines(text):
            # Replace inline backtick spans with non-empty placeholder so `[`foo`](bar.md)` is still checked.
            cleaned = re.sub(r"`[^`]*`", "code", line)
            for match in link_re.finditer(cleaned):
                target = match.group(1)
                if target.startswith(("http://", "https://", "mailto:", "file://")):
                    continue
                if "#" in target:
                    file_part, anchor_part = target.split("#", 1)
                else:
                    file_part, anchor_part = target, ""
                dest = md_path if not file_part else (md_path.parent / file_part).resolve()
                if not dest.exists():
                    broken.append(f"{md_path.relative_to(REPO_ROOT)}:{lineno}: missing target {target}")
                    continue
                if anchor_part:
                    if dest not in anchor_cache:
                        anchor_cache[dest] = _heading_anchors(dest)
                    if anchor_part not in anchor_cache[dest]:
                        broken.append(
                            f"{md_path.relative_to(REPO_ROOT)}:{lineno}: missing anchor #{anchor_part} in {dest.name}"
                        )
    assert not broken, "Broken relative markdown links/anchors:\n" + "\n".join(broken)


def test_markdown_table_column_consistency() -> None:
    """Check every markdown pipe table has consistent column counts across header, separator, and body."""
    sep_cell_re = re.compile(r"^:?-{3,}:?$")
    errors: list[str] = []

    for md_path in _all_repo_markdown_paths():
        non_code = _iter_non_code_lines(md_path.read_text(encoding="utf-8"))
        i = 0
        while i < len(non_code):
            lineno, line = non_code[i]
            if line.strip().startswith("|") and line.strip().endswith("|"):
                block = [(lineno, line)]
                j = i + 1
                while j < len(non_code) and non_code[j][1].strip().startswith("|"):
                    block.append(non_code[j])
                    j += 1
                if len(block) >= 2:
                    header_cols = len(_split_md_table_row(block[0][1]))
                    sep_cells = _split_md_table_row(block[1][1])
                    if len(sep_cells) != header_cols or not all(sep_cell_re.match(c) for c in sep_cells):
                        errors.append(
                            f"{md_path.relative_to(REPO_ROOT)}:{block[1][0]}: invalid separator row ({len(sep_cells)})"
                        )
                    for r_line, r_text in block[2:]:
                        r_cols = len(_split_md_table_row(r_text))
                        if r_cols != header_cols:
                            errors.append(
                                f"{md_path.relative_to(REPO_ROOT)}:{r_line}: expected {header_cols} cols, got {r_cols}"
                            )
                i = j
                continue
            i += 1
    assert not errors, "Markdown table column errors:\n" + "\n".join(errors)


def test_adr_0001_row_count_parity_uniqueness_and_license_rules() -> None:
    """Verify ADR 0001 exact count parity, unique components, 1-tool-per-row, and zero archived Yes."""
    adr_text = ADR_0001_PATH.read_text(encoding="utf-8")
    decl_m = re.search(r"covers all \*\*(\d+)\*\* individual upstream component entries", adr_text)
    assert decl_m is not None, "ADR 0001 missing declared component count"
    declared = int(decl_m.group(1))

    rows = _extract_adr_0001_matrix_rows()
    assert len(rows) == declared == EXPECTED_ADR_0001_ROWS

    # Parity across README.md and docs/panel-playbook.md.
    readme_text = README_PATH.read_text(encoding="utf-8")
    assert f"{EXPECTED_ADR_0001_ROWS}-entry 1-tool-per-row license policy" in readme_text

    playbook_text = PLAYBOOK_PATH.read_text(encoding="utf-8")
    assert f"all {EXPECTED_ADR_0001_ROWS} audited entries" in playbook_text

    # Unique component names (case-insensitive).
    names = [row[0].strip().lower() for row in rows]
    assert len(names) == len(set(names)), "Duplicate component names in ADR 0001 matrix"

    # Strict 1-tool-per-row repo column & zero archived/retired entries marked Yes.
    bundling_errors: list[str] = []
    archived_yes: list[str] = []
    for comp, repo, lic, safe, _notes in rows:
        # Remove italic lineage notes like *(mirror: ...)* or *(formerly ...)* before bundling check.
        repo_primary = re.sub(r"\*\([^)]*\)\*", "", repo)
        if "," in repo_primary or " / " in repo_primary:
            bundling_errors.append(f"{comp}: repo column appears bundled: {repo}")
        backtick_repos = re.findall(r"`([^`]+)`", repo_primary)
        if len(backtick_repos) > 1 and comp != "ARTEX":
            bundling_errors.append(f"{comp}: multiple repos in primary repo column: {backtick_repos}")

        if re.search(r"\b(archived|retired)\b", f"{repo} {lic}", re.IGNORECASE):
            if safe.strip().lower().startswith("yes"):
                archived_yes.append(f"{comp}: commercial-safe={safe!r}, license={lic!r}")

    assert not bundling_errors, "Multi-tool repo bundling detected:\n" + "\n".join(bundling_errors)
    assert not archived_yes, "Archived/retired repo marked commercial-safe Yes:\n" + "\n".join(archived_yes)


def test_compliance_mapping_no_passive_wire_overclaim_regressions() -> None:
    """Prevent re-introduction of the 3 retracted passive-wire CBOM overclaims."""
    text = COMPLIANCE_PATH.read_text(encoding="utf-8")
    lower = text.lower()

    banned_phrases = [
        "key-share groups from zeek and suricata 8",
        "passive cbom expiry inventory",
        "fips-validated crypto tracking in cbom",
        "**passive cbom & clm export:**",
    ]
    found = [p for p in banned_phrases if p in lower]
    assert not found, f"Retracted passive-wire overclaim(s) re-introduced: {found}"

    required_qualifiers = [
        "Zeek v9.0.2+",
        "Suricata 8.0.8",
        "RFC 8446",
        "invisible on passive wire packets",
        "CNSA 2.0",
        "EU CIR",
        "UK `NCSC`",
        "Reg. (EU) 2024/1689",
        "SB 2979",
    ]
    missing = [q for q in required_qualifiers if q not in text]
    assert not missing, f"Missing required v2.4 compliance qualifier(s): {missing}"


def test_mermaid_blocks_no_raw_html_tag_swallowing() -> None:
    """Reject raw unescaped HTML-like tags (e.g. <T>) in Mermaid labels that DOMPurify silently strips."""
    bad: list[str] = []
    tag_re = re.compile(r"<(?!/?br\s*/?>)[A-Za-z/][^>]*>")
    for md_path in _all_repo_markdown_paths():
        text = md_path.read_text(encoding="utf-8")
        for start_line, body in _extract_fenced_blocks(text, "mermaid"):
            hits = tag_re.findall(body)
            if hits:
                bad.append(f"{md_path.relative_to(REPO_ROOT)}:{start_line}: {hits}")
    assert not bad, "Unescaped HTML-like tag(s) in Mermaid block (escape as &lt;...&gt;):\n" + "\n".join(bad)


def test_all_fenced_json_blocks_parse_cleanly() -> None:
    """Every fenced ```json block across all tracked markdown files must be valid JSON."""
    total_blocks = 0
    errors: list[str] = []
    for md_path in _all_repo_markdown_paths():
        text = md_path.read_text(encoding="utf-8")
        for lineno, body in _extract_fenced_blocks(text, "json"):
            total_blocks += 1
            try:
                json.loads(body)
            except json.JSONDecodeError as exc:
                errors.append(f"{md_path.relative_to(REPO_ROOT)}:{lineno}: {exc}")
    assert total_blocks >= 4, f"Expected >= 4 fenced json blocks across docs, found {total_blocks}"
    assert not errors, "Invalid JSON code blocks:\n" + "\n".join(errors)


def _check_additional_properties_false(node: Any, path: str, in_conditional: bool = False) -> list[str]:
    issues: list[str] = []
    if not isinstance(node, dict):
        return issues
    if not in_conditional and (node.get("type") == "object" or "properties" in node):
        if node.get("additionalProperties") is not False:
            issues.append(f"{path}: missing additionalProperties: false")
    for k, v in node.items():
        if k in ("if", "then", "else"):
            issues.extend(_check_additional_properties_false(v, f"{path}.{k}", in_conditional=True))
        elif k in ("properties", "$defs") and isinstance(v, dict):
            for sub_k, sub_v in v.items():
                issues.extend(_check_additional_properties_false(sub_v, f"{path}.{k}.{sub_k}", in_conditional))
        elif k in ("allOf", "anyOf", "oneOf") and isinstance(v, list):
            for idx, sub_v in enumerate(v):
                issues.extend(_check_additional_properties_false(sub_v, f"{path}.{k}[{idx}]", in_conditional))
        elif k == "items" and isinstance(v, dict):
            issues.extend(_check_additional_properties_false(v, f"{path}.items", in_conditional))
    return issues


def _find_number_types(node: Any, path: str) -> list[str]:
    hits: list[str] = []
    if isinstance(node, dict):
        t = node.get("type")
        if t == "number" or (isinstance(t, list) and "number" in t):
            hits.append(path)
        for k, v in node.items():
            hits.extend(_find_number_types(v, f"{path}.{k}"))
    elif isinstance(node, list):
        for i, item in enumerate(node):
            hits.extend(_find_number_types(item, f"{path}[{i}]"))
    return hits


def test_schemas_draft_2020_12_and_strict_invariants() -> None:
    """Validate structural invariants of both Draft 2020-12 JSON Schemas."""
    advr = json.loads(SCHEMA_ADVR_PATH.read_text(encoding="utf-8"))
    merkle = json.loads(SCHEMA_MERKLE_PATH.read_text(encoding="utf-8"))

    draft_uri = "https://json-schema.org/draft/2020-12/schema"
    assert advr["$schema"] == draft_uri
    assert merkle["$schema"] == draft_uri

    assert not _check_additional_properties_false(advr, "advr")
    assert not _check_additional_properties_false(merkle, "merkle")

    # Anti-deepfake hard guards.
    assert advr["properties"]["biometric_data_inline"]["const"] is False
    guardrails = advr["properties"]["legal_guardrails"]["properties"]
    assert guardrails["automated_sole_basis_rejection"]["const"] is False
    expected_regimes = [
        "EU_GDPR",
        "EU_AI_ACT",
        "UK_GDPR",
        "US_CA_CCPA_ADMT",
        "US_IL_BIPA",
        "US_TX_CUBI",
        "US_WA_BIOMETRIC",
    ]
    assert advr["properties"]["applicable_regimes"]["items"]["enum"] == expected_regimes
    assert "not_applicable_webrtc" in advr["properties"]["c2pa_provenance_status"]["enum"]
    assert len(advr["allOf"]) == 5

    # Merkle zero-float entry_core, integer skew, safe integer ceiling, and PQC sig enums.
    entry_core_schema = merkle["properties"]["entry_core"]
    assert not _find_number_types(entry_core_schema, "entry_core")
    clock_props = entry_core_schema["properties"]["clock_sync"]["properties"]
    assert clock_props["estimated_skew_us"]["type"] == "integer"
    assert entry_core_schema["properties"]["leaf_index"]["maximum"] == 9007199254740991
    assert entry_core_schema["properties"]["tree_size"]["maximum"] == 9007199254740991
    expected_algs = [
        "Ed25519",
        "ES256",
        "ES384",
        "ML-DSA-44",
        "ML-DSA-65",
        "ML-DSA-87",
        "SLH-DSA-SHA2-128s",
        "SLH-DSA-SHAKE-128s",
    ]
    assert merkle["$defs"]["detached_signature"]["properties"]["alg"]["enum"] == expected_algs

    # Optional jsonschema meta-validation if installed in the environment.
    if importlib.util.find_spec("jsonschema") is not None:
        import jsonschema  # type: ignore[import-not-found]

        jsonschema.Draft202012Validator.check_schema(advr)
        jsonschema.Draft202012Validator.check_schema(merkle)


@pytest.mark.parametrize(
    ("value", "should_match"),
    [
        ("sha256:" + "a" * 64, True),
        ("sha384:" + "0" * 96, True),
        ("sha512:" + "f" * 128, True),
        ("sha3-256:" + "9" * 64, True),
        ("blake3:" + "b" * 64, True),
        ("sha256:" + "a" * 63, False),
        ("sha256:" + "a" * 65, False),
        ("sha384:" + "0" * 95, False),
        ("sha384:" + "0" * 97, False),
        ("sha512:" + "f" * 127, False),
        ("sha512:" + "f" * 129, False),
        ("sha256:" + "A" * 64, False),
        ("md5:" + "a" * 32, False),
        ("a" * 64, False),
        ("sha256:" + "a" * 64 + "\n", False),
    ],
)
def test_digest_regex_boundaries(value: str, should_match: bool) -> None:
    """Exercise positive and negative length/charset cases on the schema digest regex."""
    merkle = json.loads(SCHEMA_MERKLE_PATH.read_text(encoding="utf-8"))
    advr = json.loads(SCHEMA_ADVR_PATH.read_text(encoding="utf-8"))
    pattern = merkle["$defs"]["digest"]["pattern"]
    assert pattern == advr["$defs"]["digest"]["pattern"]
    assert bool(re.fullmatch(pattern, value)) is should_match


@pytest.mark.parametrize(
    ("value", "should_match"),
    [
        ("hmac-sha256:" + "a" * 64, True),
        ("hmac-sha384:" + "c" * 96, True),
        ("hmac-sha512:" + "e" * 128, True),
        ("blake3-keyed:" + "1" * 64, True),
        ("hmac-sha256:" + "a" * 63, False),
        ("hmac-sha256:" + "a" * 65, False),
        ("hmac-sha384:" + "c" * 95, False),
        ("hmac-sha512:" + "e" * 127, False),
        ("blake3-keyed:" + "1" * 63, False),
        ("blake3-keyed:" + "1" * 65, False),
        ("sha256:" + "a" * 64, False),
        ("hmac-sha256:" + "A" * 64, False),
        ("alice@example.com", False),
    ],
)
def test_keyed_pseudonym_regex_boundaries(value: str, should_match: bool) -> None:
    """Exercise positive and negative cases on the keyed/salted pseudonym regex."""
    advr = json.loads(SCHEMA_ADVR_PATH.read_text(encoding="utf-8"))
    pattern = advr["$defs"]["keyed_pseudonym"]["pattern"]
    assert bool(re.fullmatch(pattern, value)) is should_match


def test_anti_deepfake_conditional_rules_and_rejections() -> None:
    """Validate valid and invalid anti-deepfake instances against all 5 conditional rules."""
    schema = json.loads(SCHEMA_ADVR_PATH.read_text(encoding="utf-8"))
    base_bipa: dict[str, Any] = {
        "schema_version": "2.4.0",
        "record_id": "advr-2026-12-05-cand01",
        "tenant_id": "tenant-acme-prod",
        "recorded_at": "2026-12-05T19:00:00Z",
        "subject_pseudonym": "hmac-sha256:" + "1" * 64,
        "pseudonym_key_id": "kms://acme-prod/pseudonym-2026-q4",
        "verification_context": "candidate_hiring",
        "applicable_regimes": ["US_IL_BIPA", "EU_GDPR"],
        "biometric_data_inline": False,
        "external_biometric_vault_ref": "vault://acme-biometric-us/entries/abc12345",
        "c2pa_provenance_status": "not_applicable_webrtc",
        "consent": {
            "obtained": True,
            "method": "electronic_signature",
            "recorded_at": "2026-12-05T18:55:00Z",
            "notice_version": "bipa-sb2979-v2.1",
            "retention_schedule_disclosed": True,
        },
        "geo_opt_out": {
            "opted_out": False,
            "jurisdiction_code": "US-IL",
            "reason_code": None,
            "alternative_workflow_used": False,
        },
        "liveness_check": {
            "executed": True,
            "provider_id": "vendor-liveness-v1",
            "modality": "nfc_document_and_passive_liveness",
            "risk_band": "low",
        },
        "hardware_integrity_signals": {
            "virtual_camera_detected": False,
            "ip_kvm_hid_edid_anomaly": False,
            "unauthorized_rmm_detected": False,
            "proxy_rtt_mismatch_ms": 12,
            "shipping_address_cluster_flag": False,
        },
        "webauthn_l3": {
            "present": False,
            "backup_eligible": None,
            "backup_state": None,
            "user_verified": None,
            "origin": None,
            "target": None,
            "action_hash": None,
            "authenticator_aaguid": None,
        },
        "retention": {
            "max_days": 1095,
            "destruction_trigger": "earlier_of_purpose_satisfied_or_3yr",
            "scheduled_purge_at": "2029-12-04T19:00:00Z",
        },
        "legal_guardrails": {
            "automated_sole_basis_rejection": False,
            "continuous_webcam_recording": False,
            "keystroke_logging": False,
        },
        "outcome": {
            "decision": "verified",
            "human_reviewer_pseudonym": None,
            "reviewed_at": None,
            "rationale_code": "pass_baseline",
            "appeal_channel": {"available": False, "contact_uri": None, "window_days": None},
        },
        "signature_set": [
            {
                "alg": "Ed25519",
                "key_id": "kms://acme-prod/advr-ed25519",
                "signed_at": "2026-12-05T19:00:01Z",
                "sig_b64": "QUFBQUFBQUFBQUFBQUFBQQ==",
            }
        ],
    }
    assert _mini_validate(base_bipa, schema, schema) == []

    # Reject inline biometric data.
    bad_inline = copy.deepcopy(base_bipa)
    bad_inline["biometric_data_inline"] = True
    assert _mini_validate(bad_inline, schema, schema)

    # Reject automated sole-basis rejection.
    bad_auto = copy.deepcopy(base_bipa)
    bad_auto["legal_guardrails"]["automated_sole_basis_rejection"] = True
    assert _mini_validate(bad_auto, schema, schema)

    # Reject BIPA retention > 1095 days or wrong destruction trigger.
    bad_bipa_days = copy.deepcopy(base_bipa)
    bad_bipa_days["retention"]["max_days"] = 1096
    assert _mini_validate(bad_bipa_days, schema, schema)

    bad_bipa_trigger = copy.deepcopy(base_bipa)
    bad_bipa_trigger["retention"]["destruction_trigger"] = "fixed_audit_window"
    assert _mini_validate(bad_bipa_trigger, schema, schema)

    # Reject non-opted-out candidate hiring with clickwrap instead of electronic/wet signature (SB 2979).
    bad_consent = copy.deepcopy(base_bipa)
    bad_consent["consent"]["method"] = "clickwrap_non_biometric"
    assert _mini_validate(bad_consent, schema, schema)

    # Reject non-null vault ref & stale biometric modality/risk_band on geo_opt_out; accept clean opt-out.
    opt_out = copy.deepcopy(base_bipa)
    opt_out["geo_opt_out"] = {
        "opted_out": True,
        "jurisdiction_code": "DE",
        "reason_code": "works_council_restriction",
        "alternative_workflow_used": True,
    }
    opt_out["liveness_check"]["executed"] = False
    assert _mini_validate(opt_out, schema, schema)  # vault ref still non-null
    opt_out["external_biometric_vault_ref"] = None
    assert _mini_validate(opt_out, schema, schema)  # stale biometric modality & risk_band rejected
    opt_out["liveness_check"]["provider_id"] = None
    opt_out["liveness_check"]["modality"] = None
    opt_out["liveness_check"]["risk_band"] = None
    opt_out["consent"] = {
        "obtained": False,
        "method": None,
        "recorded_at": None,
        "notice_version": None,
        "retention_schedule_disclosed": False,
    }
    assert _mini_validate(opt_out, schema, schema) == []

    # Reject trailing newline on keyed pseudonym (ECMA-262 '$' parity) and non-multiple-of-4 base64 sig_b64.
    bad_nl = copy.deepcopy(base_bipa)
    bad_nl["subject_pseudonym"] = base_bipa["subject_pseudonym"] + "\n"
    assert _mini_validate(bad_nl, schema, schema)

    bad_b64 = copy.deepcopy(base_bipa)
    bad_b64["signature_set"][0]["sig_b64"] = "A" * 17
    assert _mini_validate(bad_b64, schema, schema)

    # Reject human_rejected without appeal channel; accept with reviewer + appeal channel.
    rejected = copy.deepcopy(base_bipa)
    rejected["outcome"]["decision"] = "human_rejected"
    assert _mini_validate(rejected, schema, schema)
    rejected["outcome"]["human_reviewer_pseudonym"] = "blake3-keyed:" + "2" * 64
    rejected["outcome"]["reviewed_at"] = "2026-12-05T19:15:00Z"
    rejected["outcome"]["appeal_channel"] = {
        "available": True,
        "contact_uri": "https://hr.acme.internal/appeals",
        "window_days": 30,
    }
    assert _mini_validate(rejected, schema, schema) == []

    # Privileged action requires WebAuthn L3 BE=0, BS=0, UV=true.
    priv = copy.deepcopy(base_bipa)
    priv["verification_context"] = "kill_switch_override"
    priv["applicable_regimes"] = ["EU_GDPR"]
    priv["webauthn_l3"] = {
        "present": True,
        "backup_eligible": True,  # Invalid BE=1
        "backup_state": False,
        "user_verified": True,
        "origin": "https://console.acme.internal",
        "target": "tenant-acme-prod",
        "action_hash": "sha256:" + "3" * 64,
        "authenticator_aaguid": "00000000-0000-0000-0000-000000000001",
    }
    assert _mini_validate(priv, schema, schema)
    priv["webauthn_l3"]["backup_eligible"] = False
    assert _mini_validate(priv, schema, schema) == []

    # Reject unknown extra key (additionalProperties: false).
    bad_extra = copy.deepcopy(base_bipa)
    bad_extra["raw_face_embedding"] = [0.1, 0.2]
    assert _mini_validate(bad_extra, schema, schema)

    if importlib.util.find_spec("jsonschema") is not None:
        import jsonschema  # type: ignore[import-not-found]

        v = jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker())
        for good in (base_bipa, opt_out, rejected, priv):
            assert list(v.iter_errors(good)) == []
        for bad in (bad_inline, bad_auto, bad_bipa_days, bad_bipa_trigger, bad_consent, bad_b64, bad_extra):
            assert list(v.iter_errors(bad))


def test_merkle_genesis_vector_jcs_and_rfc9162_digests() -> None:
    """Recompute RFC 8785 JCS + RFC 9162 (0x00/0x01) digests on ADR 0010 genesis vector."""
    schema = json.loads(SCHEMA_MERKLE_PATH.read_text(encoding="utf-8"))
    adr10_blocks = _extract_fenced_blocks(ADR_0010_PATH.read_text(encoding="utf-8"), "json")
    merkle_entries = [json.loads(body) for _, body in adr10_blocks if '"entry_core"' in body]
    assert len(merkle_entries) == 1, "Expected exactly 1 Merkle genesis vector JSON block in ADR 0010"

    entry = merkle_entries[0]
    assert _mini_validate(entry, schema, schema) == []

    core = entry["entry_core"]
    assert core["leaf_index"] == 0
    assert core["tree_size"] == core["leaf_index"] + 1 == 1
    assert core["prev_entry_digest"] is None

    jcs_bytes = _jcs_canonical_bytes(core)
    assert len(jcs_bytes) == EXPECTED_GENESIS_JCS_LEN

    leaf_raw = hashlib.sha256(b"\x00" + jcs_bytes).digest()
    leaf_digest = "sha256:" + leaf_raw.hex()
    assert leaf_digest == EXPECTED_GENESIS_LEAF
    assert entry["leaf_digest"] == leaf_digest
    assert entry["checkpoint"]["root_digest"] == leaf_digest

    node_raw = hashlib.sha256(b"\x01" + leaf_raw + leaf_raw).digest()
    node_digest = "sha256:" + node_raw.hex()
    assert node_digest == EXPECTED_GENESIS_NODE

    # Domain separation checks (RFC 9162) & Turn 10 reference internal-node parity.
    assert leaf_raw != hashlib.sha256(jcs_bytes).digest()
    assert node_raw != hashlib.sha256(b"\x00" + leaf_raw + leaf_raw).digest()
    t10_leaf = bytes.fromhex(TURN10_REF_LEAF_HEX)
    assert hashlib.sha256(b"\x01" + t10_leaf + t10_leaf).hexdigest() == TURN10_REF_NODE_HEX

    # All signature_set entries must be strict RFC 4648 padded base64.
    for sig in entry["signature_set"]:
        assert base64.b64decode(sig["sig_b64"], validate=True)

    # Verify append invariant rejects leaf_index >= 1 with null prev_entry_digest.
    bad_append = copy.deepcopy(entry)
    bad_append["entry_core"]["leaf_index"] = 1
    bad_append["entry_core"]["tree_size"] = 2
    assert _mini_validate(bad_append, schema, schema)
    bad_append["entry_core"]["prev_entry_digest"] = leaf_digest
    assert _mini_validate(bad_append, schema, schema) == []

    # Reject re_signed_with_slh_dsa=true without matching SLH-DSA worm_archive_resign signature.
    bad_resign = copy.deepcopy(entry)
    bad_resign["checkpoint"]["re_signed_with_slh_dsa"] = True
    assert _mini_validate(bad_resign, schema, schema)
    good_resign = copy.deepcopy(bad_resign)
    good_resign["signature_set"].append(
        {
            "alg": "SLH-DSA-SHA2-128s",
            "key_id": "kms://acme-prod/worm-slhdsa-2026",
            "signed_at": "2026-12-05T19:01:00Z",
            "scope": "worm_archive_resign",
            "sig_b64": "Q0NDQ0NDQ0NDQ0NDQ0NDQw==",
        }
    )
    assert _mini_validate(good_resign, schema, schema) == []

    # Reject trailing newline on digest (ECMA-262 '$' parity) and invalid base64 length.
    bad_nl = copy.deepcopy(entry)
    bad_nl["leaf_digest"] = leaf_digest + "\n"
    assert _mini_validate(bad_nl, schema, schema)

    bad_b64 = copy.deepcopy(entry)
    bad_b64["signature_set"][0]["sig_b64"] = "A" * 17
    assert _mini_validate(bad_b64, schema, schema)

    # Reject float estimated_skew_us and leaf_index above 2^53 - 1.
    bad_float = copy.deepcopy(entry)
    bad_float["entry_core"]["clock_sync"]["estimated_skew_us"] = 1.5
    assert _mini_validate(bad_float, schema, schema)

    bad_max_int = copy.deepcopy(bad_append)
    bad_max_int["entry_core"]["leaf_index"] = 9007199254740992
    assert _mini_validate(bad_max_int, schema, schema)

    if importlib.util.find_spec("jsonschema") is not None:
        import jsonschema  # type: ignore[import-not-found]

        v = jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker())
        for good in (entry, bad_append, good_resign):
            assert list(v.iter_errors(good)) == []
        for bad in (bad_resign, bad_b64, bad_float, bad_max_int):
            assert list(v.iter_errors(bad))


def test_ear_draft04_composite_jwt_contract_in_adr_0010() -> None:
    """Verify ADR 0010 composite CPU+GPU EAR JWT matches rust-ear v0.6.0 wire format and fail-closed rules."""
    adr10_blocks = _extract_fenced_blocks(ADR_0010_PATH.read_text(encoding="utf-8"), "json")
    ear_blocks = [json.loads(body) for _, body in adr10_blocks if '"eat_profile"' in body]
    assert len(ear_blocks) == 1, "Expected exactly 1 EAR draft-04 JWT JSON block in ADR 0010"

    jwt_body = ear_blocks[0]
    assert jwt_body["eat_profile"] == "tag:github.com,2024:confidential-containers/Trustee"
    assert jwt_body["iss"] == "CoCo-Attestation-Service"
    assert jwt_body["ear_status"] == "affirming"
    assert "ear_raw_evidence" not in jwt_body, "rust-ear v0.6.0 rejects ear_raw_evidence: null; omit when absent"
    assert 0 < jwt_body["exp"] - jwt_body["iat"] <= 300
    assert "ear_verifier_id" in jwt_body

    expected_ar4si_keys = {
        "instance-identity",
        "configuration",
        "executables",
        "file-system",
        "hardware",
        "runtime-opaque",
        "storage-opaque",
        "sourced-data",
    }
    submods = jwt_body["submods"]
    assert set(submods.keys()) == {"cpu0", "gpu0"}
    for name in ("cpu0", "gpu0"):
        mod = submods[name]
        assert mod["ear_status"] == "affirming"
        tv = mod["ear_trustworthiness_vector"]
        assert isinstance(tv, dict) and set(tv.keys()) == expected_ar4si_keys
        assert isinstance(mod["ear_appraisal_policy_ids"], list) and mod["ear_appraisal_policy_ids"]
        assert isinstance(mod["ear_attester_claims"], dict) and mod["ear_attester_claims"]
        assert isinstance(mod["ear_verifier_claims"], dict) and mod["ear_verifier_claims"]

    cpu_claims = submods["cpu0"]["ear_attester_claims"]
    runtime_data = cpu_claims["runtime_data"]
    expected_report = "sha256:" + hashlib.sha256(_jcs_canonical_bytes(runtime_data)).hexdigest()
    assert cpu_claims["report_data"] == expected_report
    cpu_nonce = runtime_data["challenge_nonce"]
    gpu_nonce = submods["gpu0"]["ear_attester_claims"]["spdm_nonce"]
    assert cpu_nonce and cpu_nonce == gpu_nonce

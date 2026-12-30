"""Validate and export the narrow public evidence for the controlled hosted demo."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
from importlib.metadata import distributions
from pathlib import Path
from uuid import UUID

EXPECTED = {
    "semgrep-ce:securescan.python.dangerous-eval": "error",
    "semgrep-ce:securescan.python.sql-fstring-execute": "error",
    "semgrep-ce:securescan.python.subprocess-shell-true": "error",
    "semgrep-ce:securescan.python.unsafe-pickle-load": "error",
    "semgrep-ce:securescan.python.unsafe-yaml-load": "error",
    "semgrep-ce:securescan.python.requests-verify-false": "warning",
}
MESSAGE = "Semgrep rule match"
DEMO_AUTHORITIES = ("gitleaks", "semgrep-ce")
SARIF_SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/cs01/schemas/sarif-schema-2.1.0.json"
HOSTED_ENRY_SHA256 = "cc46ada4e532f765b5fe9896fd603fc256fe0a212519dab34981791b91833158"
PROOF_DOMAIN = b"securescan-policy-decision-proof-v1\0"
_SHA256 = re.compile("[0-9a-f]{64}")


class EvidenceError(ValueError):
    """Only fixed, collector-owned diagnostic messages may reach the log."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise EvidenceError(message)


def canonical_json(data: object) -> bytes:
    return (
        json.dumps(
            data, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(",", ":")
        ).encode()
        + b"\n"
    )


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_json(path: Path, data: object) -> None:
    path.write_bytes(canonical_json(data))


def read_json(path: Path) -> dict:
    require(path.stat().st_size <= 8 * 1024 * 1024, "oversized evidence")
    value = json.loads(path.read_bytes())
    require(isinstance(value, dict), "expected an evidence object")
    return value


def demo_sarif(document: dict) -> tuple[dict, list[str]]:
    """Project the exact verified fixture result fields into uploadable SARIF."""
    require(
        document["version"] == "2.1.0" and document["$schema"] == SARIF_SCHEMA,
        "unexpected SARIF format",
    )
    (run,) = document["runs"]
    driver = run["tool"]["driver"]
    require(driver["name"] == "SecureScan", "unexpected SARIF tool")
    declared = [item["id"] for item in driver["rules"]]
    results = []
    fingerprints = []
    seen = set()
    seen_fingerprints = set()
    for result in run["results"]:
        rule = result["ruleId"]
        require(rule not in seen and declared.count(rule) == 1, "duplicate or undeclared rule")
        seen.add(rule)
        fingerprint = result["partialFingerprints"]["securescanFindingId/v1"]
        properties = result["properties"]
        require(
            bool(_SHA256.fullmatch(fingerprint))
            and fingerprint not in seen_fingerprints
            and properties["securescanFindingId"] == fingerprint,
            "invalid fixture fingerprint",
        )
        seen_fingerprints.add(fingerprint)
        (location,) = result["locations"]
        physical = location["physicalLocation"]
        # The baseline and candidate contain the same pinned dispatch workflow.
        # Validate its single Checkov result before projecting only app.py to SARIF.
        if rule == "checkov:CKV_GHA_7":
            require(
                result["level"] == "none"
                and result["message"] == {"text": (
                    "The build output cannot be affected by user parameters other than the "
                    "build entry point and the top-level source location. GitHub Actions "
                    "workflow_dispatch inputs MUST be empty."
                )}
                and properties["securescanAuthority"] == "checkov"
                and properties["securescanPriority"] == "UNRANKED"
                and properties["securescanCheckovFramework"] == "github_actions"
                and properties["securescanCheckovResource"] == "on(SecureScan hosted security gate)"
                and physical == {
                    "artifactLocation": {"uri": ".github/workflows/securescan.yml"},
                    "region": {"startLine": 9, "endLine": 16},
                },
                "unexpected baseline workflow finding",
            )
            continue
        require(rule in EXPECTED, "unexpected rule outside the reviewed fixture")
        require(
            result["message"] == {"text": MESSAGE} and result["level"] == EXPECTED[rule],
            "unexpected source finding message or level",
        )
        require(physical["artifactLocation"] == {"uri": "app.py"}, "unexpected fixture path")
        region = physical["region"]
        require(
            set(region) <= {"startLine", "startColumn", "endLine"}
            and all(type(n) is int and 0 < n <= 200 for n in region.values())
            and region["startLine"] <= region["endLine"],
            "invalid fixture location",
        )
        fingerprints.append(fingerprint)
        results.append(
            {
                "ruleId": rule,
                "level": EXPECTED[rule],
                "message": {"text": MESSAGE},
                "partialFingerprints": {"securescanFindingId/v1": fingerprint},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": "app.py"},
                            "region": region,
                        }
                    }
                ],
            }
        )
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SecureScan",
                        "rules": [
                            {"id": rule, "shortDescription": {"text": MESSAGE}}
                            for rule in sorted(seen.intersection(EXPECTED))
                        ],
                    }
                },
                "results": results,
            }
        ],
    }, fingerprints


def set_demo_policy(project: str, lineage: str) -> None:
    from securescan.cli.source import create_source_cli_services
    from securescan.product_core.policy import DEFAULT_POLICY

    with create_source_cli_services() as services:
        if services.policy is None:
            raise ValueError("policy service unavailable")
        definition = DEFAULT_POLICY.model_dump(mode="json")
        definition["required_authorities"] = list(DEMO_AUTHORITIES)
        version = services.policy.update_policy(
            project_id=project, lineage_id=lineage, expected_version=1, definition=definition
        )
        require(version.version == 2, "unexpected demo policy version")


def collect(args: argparse.Namespace) -> None:
    from securescan.scanners.checkov.binding import CHECKOV_TOOLCHAIN_DIGEST, CHECKOV_VERSION
    from securescan.scanners.gitleaks.binding import GITLEAKS_EXECUTABLE_SHA256, GITLEAKS_VERSION
    from securescan.scanners.syft.binding import SYFT_EXECUTABLE_SHA256, SYFT_VERSION

    for identity in (args.baseline_run, args.project, args.lineage):
        require(str(UUID(identity)) == identity, "invalid scope identifier")
    require(bool(_SHA256.fullmatch(args.bundle)), "invalid bundle identifier")
    require(
        bool(_SHA256.fullmatch(args.toolchain_manifest_sha)), "invalid toolchain manifest digest"
    )
    record = {
        "scenario": args.scenario,
        "exit_code": args.exit,
        "project_id": args.project,
        "lineage_id": args.lineage,
        "baseline_run_id": args.baseline_run,
        "intelligence_bundle_id": args.bundle,
        "required_authorities": list(DEMO_AUTHORITIES),
    }
    decision = Path("decision")
    upload = None
    if args.scenario == "missing-baseline":
        require(
            args.exit == 2
            and not decision.exists()
            and read_json(Path("decision.stderr"))["error"]["code"] == "CI_BASELINE_REQUIRED",
            "missing-baseline control did not fail closed",
        )
        record.update(decision="ERROR", code="CI_BASELINE_REQUIRED")
    else:
        expected = {0: "PASS", 1: "FAIL"}.get(args.exit)
        require(expected is not None, "SecureScan CI returned an execution error before SARIF validation")
        result = read_json(decision / "ci-result.json")
        proof = read_json(decision / "decision-proof.json")
        promotion = read_json(Path("promotion.json"))
        proof_bytes = canonical_json(proof)
        require(
            result["decision"] == proof["result"] == expected
            and result["exit_code"] == args.exit
            and result["project_id"] == proof["project_id"] == args.project
            and result["lineage_id"]
            == proof["lineage_id"]
            == promotion["lineage_id"]
            == args.lineage
            and result["baseline_revision"]
            == proof["baseline"]["revision"]
            == promotion["revision"]
            == 1
            and result["baseline_id"]
            == proof["baseline"]["baseline_id"]
            == promotion["baseline_id"]
            and proof["baseline"]["run_id"] == promotion["run_id"] == args.baseline_run
            and result["intelligence_bundle_id"] == proof["intelligence_bundle_id"] == args.bundle
            and result["candidate_run_id"] == proof["candidate_run_id"] != args.baseline_run
            and proof["policy"]["version"] == 2
            and result["policy_decision_proof_sha256"] == digest(proof_bytes)
            and result["policy_decision_proof_id"] == digest(PROOF_DOMAIN + proof_bytes),
            "decision proof or scope mismatch",
        )
        original = decision / "results.sarif"
        upload, fingerprints = demo_sarif(read_json(original))
        violations = {
            item.get("finding_id") for item in proof["decisions"] if item["kind"] == "VIOLATION"
        }
        uploaded = upload["runs"][0]["results"]
        errors = {
            item["partialFingerprints"]["securescanFindingId/v1"]
            for item in uploaded if item["level"] == "error"
        }
        require(
            len(fingerprints) == (len(EXPECTED) if args.exit == 1 else 0),
            "unexpected source finding count for gate decision",
        )
        require(violations == errors, "policy violations do not match source error fingerprints")
        record.update(
            decision=expected,
            baseline_revision=1,
            baseline_id=result["baseline_id"],
            candidate_run_id=result["candidate_run_id"],
            decision_proof_sha256=digest(proof_bytes),
            authoritative_sarif_sha256=digest(original.read_bytes()),
            uploaded_findings=fingerprints,
        )
    # The reviewed manifest identifies the inputs verified before any tools run.
    # Keep arbitrary reports, proof messages, raw logs and source out of GitHub artifacts.
    directory = Path("evidence")
    directory.mkdir(mode=0o700)
    write_json(directory / "gate.json", record)
    write_json(
        directory / "runtime.json",
        {
            "python": platform.python_version(),
            "machine": platform.machine(),
            "runner_image": os.environ.get("ImageOS"),  # noqa: SIM112 - GitHub runner variable
            "runner_image_version": os.environ.get("ImageVersion"),  # noqa: SIM112
            "engine_sha": args.engine_sha,
            "baseline_sha": args.baseline_sha,
            "candidate_sha": args.candidate_sha,
            "toolchain_manifest_sha256": args.toolchain_manifest_sha,
            "images": [args.semgrep, args.postgres],
            "verified_bindings": {
                "enry": {"sha256": HOSTED_ENRY_SHA256},
                "gitleaks": {"sha256": GITLEAKS_EXECUTABLE_SHA256, "version": GITLEAKS_VERSION},
                "syft": {"sha256": SYFT_EXECUTABLE_SHA256, "version": SYFT_VERSION},
                "checkov": {
                    "toolchain_digest": CHECKOV_TOOLCHAIN_DIGEST,
                    "version": CHECKOV_VERSION,
                },
            },
            "packages": sorted((dist.metadata["Name"], dist.version) for dist in distributions()),
        },
    )
    if upload is not None:
        write_json(directory / "results.sarif", upload)
    (directory / "summary.md").write_text(
        f"## SecureScan demonstration\n\nDecision **{record['decision']}** "
        f"with exit **{args.exit}** on baseline run `{args.baseline_run}`.\n",
        encoding="utf-8",
    )
    (directory / "SHA256SUMS").write_text(
        "".join(
            f"{digest(path.read_bytes())}  {path.name}\n" for path in sorted(directory.iterdir())
        ),
        encoding="ascii",
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("enry-sha256")
    policy = commands.add_parser("set-demo-policy")
    policy.add_argument("project")
    policy.add_argument("lineage")
    retain = commands.add_parser("collect")
    for name in (
        "scenario",
        "exit",
        "baseline_run",
        "project",
        "lineage",
        "bundle",
        "semgrep",
        "postgres",
        "engine_sha",
        "baseline_sha",
        "candidate_sha",
        "toolchain_manifest_sha",
    ):
        retain.add_argument(name, type=int if name == "exit" else str)
    args = parser.parse_args()
    try:
        if args.command == "enry-sha256":
            print(HOSTED_ENRY_SHA256)
        elif args.command == "set-demo-policy":
            set_demo_policy(args.project, args.lineage)
        else:
            collect(args)
    except EvidenceError as exc:
        parser.exit(2, f"Hosted evidence verification failed: {exc}\n")
    except (KeyError, OSError, TypeError, ValueError):
        parser.exit(2, "Hosted evidence verification failed: missing or malformed evidence.\n")


if __name__ == "__main__":
    main()

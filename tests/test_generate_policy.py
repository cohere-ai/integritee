"""Tests for the generate-policy action.

Covers artifact fetching (firmware, versioned TDX baselines), initdata
measurement, and Rego policy rendering.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import re
import subprocess
import sys
from collections.abc import Iterable
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
ACTION_ROOT = REPO_ROOT / ".github" / "actions" / "generate-policy"
sys.path.insert(0, str(ACTION_ROOT))

# The schema of machine-types.yaml, by deployment, besides the optional gpu
# (and, on bare metal, the gpus that comes with it).
# Changing the table's structure means updating these sets and the table;
# nothing else should need to name a field.
MACHINE_TYPE_FIELDS = {
    "peerpod": {"provider", "deployment", "tee", "ram_gib"},
    "baremetal": {"provider", "deployment", "tee", "platforms"},
}
# cvm-measure's --platform file format, which each bare-metal platforms entry
# follows.
BAREMETAL_PLATFORM_FIELDS = {
    "name", "cpuid_1_eax", "cpuid_1_edx", "phys_bits", "guest_phys_bits", "gpu_bars",
}

from generate_policy import fetch  # noqa: E402
from generate_policy import generate  # noqa: E402
from generate_policy import ita  # noqa: E402
from generate_policy import manifest_contract  # noqa: E402
from generate_policy import measure  # noqa: E402
from generate_policy.fetch import KataRelease  # noqa: E402

TEMPLATE = ita.TEMPLATE


def test_computes_rtmr3_directly_from_initdata():
    assert measure.compute_initdata_rtmr3(b"test") == (
        "e6c7526759cbdca9a11ba0bf7efe6d2193308532a85ba7e969889200de"
        "19583f4d3746983b22bf4638d571ec8aeabb85"
    )


def test_computes_pcr8_as_cvm_measure_does():
    assert measure.compute_initdata_pcr8(b'algorithm = "sha384"\n') == (
        "633c03ff85c6f3a62be58e87b3989cbb406c399b5e24093962e0e68d2def0a44"
    )


def test_every_machine_type_declares_the_expected_fields():
    """Pin the schema of machine-types.yaml.

    An exact field match rejects a missing field, a stray one, and a typo like
    ram_gb, none of which the consuming code would notice until it read the
    entry.
    """
    table = generate.load_machine_types()
    assert table, "machine-types.yaml must not be empty"

    def fields(entry: dict) -> set[str]:
        expected = set(MACHINE_TYPE_FIELDS[entry["deployment"]])
        if "gpu" in entry:
            expected.add("gpu")
            if entry["deployment"] == "baremetal":
                expected.add("gpus")
        return expected

    mismatched = {
        machine_type: sorted(set(entry) ^ fields(entry))
        for machine_type, entry in table.items()
        if set(entry) != fields(entry)
    }
    assert not mismatched, (
        f"machine-types.yaml entries disagree with the expected schema: "
        f"{mismatched}"
    )
    assert all(
        set(platform) == BAREMETAL_PLATFORM_FIELDS
        for entry in table.values()
        for platform in entry.get("platforms", [])
    )


def _kata_config(tmp_path, base: str, drop_in: str = "") -> Path:
    config = tmp_path / "configuration.toml"
    config.write_text(base)
    if drop_in:
        (tmp_path / "config.d").mkdir()
        (tmp_path / "config.d" / "50-test.toml").write_text(drop_in)
    return config


KATA_SIZING = """
[hypervisor.qemu]
overhead_vcpus = 0.5
overhead_memory = 512
[runtime]
static_sandbox_resource_mgmt = true
"""


@pytest.mark.parametrize(
    "vcpus, ram_gib, expected",
    [
        # Captured on OCI: limits 50500m / 788736Mi gave -smp 51 -m 789248M.
        (50.5, 770.25, (51, 789248)),
        # vCPUs round up, to at least one; memory rounds up to an even MiB.
        (4, 120, (5, 123392)),
        (0.1, 76293 / 1024, (1, 76806)),
        # Kata floors to whole MiB, even past half of one.
        (4, 120 + 0.7 / 1024, (5, 123392)),
    ],
)
def test_kata_vm_size_adds_kata_overheads(tmp_path, vcpus, ram_gib, expected):
    config = _kata_config(tmp_path, KATA_SIZING)
    assert measure.kata_vm_size(config, vcpus, ram_gib) == expected


def test_kata_vm_size_reads_the_overheads_through_drop_ins(tmp_path):
    config = _kata_config(
        tmp_path, KATA_SIZING, "[hypervisor.qemu]\noverhead_vcpus = 1.0\n",
    )
    assert measure.kata_vm_size(config, 50.5, 770.25) == (52, 789248)


def test_kata_vm_size_needs_static_sizing(tmp_path):
    config = _kata_config(tmp_path, KATA_SIZING.replace("true", "false"))
    with pytest.raises(ValueError, match="static_sandbox_resource_mgmt"):
        measure.kata_vm_size(config, 50.5, 770.25)


def test_manifest_contract_version_boundaries():
    assert manifest_contract.SCHEMA_VERSION == 2
    for version in (None, 3, 1.0, True):
        with pytest.raises(ValueError, match="unsupported manifest schema_version"):
            manifest_contract.schema_version(
                {"schema_version": version, "targets": []}
            )
    assert manifest_contract.schema_version({"targets": []}) == 0
    assert manifest_contract.schema_version(
        {"schema_version": 1, "targets": []}
    ) == 1
    with pytest.raises(ValueError, match="'sources' is a required property"):
        manifest_contract.manifest_targets(
            {"schema_version": 2, "targets": [{"model": "cmp-l"}]}
        )

    machine_types = manifest_contract.load_machine_types()
    legacy_target = {"machine_type": "a3-highgpu-1g"}

    assert manifest_contract.target_provider(
        legacy_target, machine_types, 0
    ) == "gcp"
    for version in (1, manifest_contract.SCHEMA_VERSION):
        with pytest.raises(ValueError, match="provider is required"):
            manifest_contract.target_provider(legacy_target, machine_types, version)
    with pytest.raises(ValueError, match="does not match"):
        manifest_contract.target_provider(
            {**legacy_target, "provider": "azure"},
            machine_types,
            manifest_contract.SCHEMA_VERSION,
        )


def test_policy_template_uses_nras_v3_gpu_claims():
    policy = TEMPLATE.read_text()

    assert 'input.nvgpu["x-nvidia-overall-att-result"] == true' in policy
    assert "count(input.nvgpu.claim_details) > 0" in policy
    assert "every gpu_key in object.keys(input.nvgpu.claim_details)" in policy
    assert 'gpu["x-nvidia-gpu-attestation-report-cert-chain"]' in policy
    assert 'gpu["x-nvidia-gpu-driver-rim-cert-chain"]' in policy
    assert 'gpu["x-nvidia-gpu-vbios-rim-cert-chain"]' in policy


def test_nras_v3_gcp_mismatch_workaround_is_narrow():
    policy = TEMPLATE.read_text()

    assert 'input.nvgpu["x-nvidia-overall-att-result"] == false' in policy
    assert "count(input.nvgpu.claim_details) == 1" in policy
    assert "count(records) == 1" in policy
    assert "record.index == 9" in policy
    assert 'record.measurementSource == "Firmware"' in policy
    assert "record.goldenSize == 48" in policy
    assert "record.runtimeSize == 48" in policy
    assert 'record.goldenValue == "4b3ed0f834d10fef' in policy
    assert 'record.runtimeValue == "c80a9b62ce0d4118' in policy
    assert "x-nvidia-mismatch-indexes" not in policy
    assert policy.count("gpu.secboot == true") == 3


def test_policy_template_uses_csp_rim_for_mrtd():
    """MRTD must be checked via the ITA CSP RIM catalog, not pinned values."""
    policy = TEMPLATE.read_text()

    assert "import data.public.intel.ita.tdxutils" in policy
    assert (
        "import data.public.google.gcp.tdx.rims.mrtd as gcpmrtds"
        in policy
    )
    assert "tdxutils.is_mrtd(input.tdx, gcpmrtds.measurements)" in policy
    assert "tdx.tdx_mrtd ==" not in policy
    assert "tdx.tdx_rtmr0 ==" not in policy


def _contents(value: dict) -> dict:
    encoded = base64.b64encode(json.dumps(value).encode()).decode()
    wrapped = "\n".join(
        encoded[index:index + 60]
        for index in range(0, len(encoded), 60)
    )
    return {"content": wrapped}


def test_github_api_errors_include_response_details(monkeypatch):
    monkeypatch.setattr(
        fetch.subprocess,
        "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(
            args[0],
            1,
            stdout="",
            stderr="gh: API rate limit exceeded (HTTP 403)",
        ),
    )

    with pytest.raises(RuntimeError, match="API rate limit exceeded"):
        fetch._gh_api("/repos/owner/repo/contents/file")


def test_firmware_cache_is_verified(tmp_path, monkeypatch):
    firmware = b"expected firmware"
    digest = hashlib.sha384(firmware).hexdigest()
    destination = tmp_path / "firmware.fd"
    destination.write_bytes(b"wrong firmware")
    run = Mock()
    monkeypatch.setattr(fetch.subprocess, "run", run)

    with pytest.raises(ValueError, match="firmware hash mismatch"):
        fetch.fetch_firmware(digest, destination)

    assert not destination.exists()
    run.assert_not_called()


def test_firmware_download_is_timed_verified_and_atomic(tmp_path, monkeypatch):
    firmware = b"expected firmware"
    digest = hashlib.sha384(firmware).hexdigest()
    destination = tmp_path / "firmware.fd"
    calls = []

    def fake_run(args, *, check):
        calls.append((args, check))
        Path(args[args.index("-o") + 1]).write_bytes(firmware)

    monkeypatch.setattr(fetch.subprocess, "run", fake_run)

    fetch.fetch_firmware(digest, destination)

    assert destination.read_bytes() == firmware
    args, check = calls[0]
    assert check is True
    assert args[args.index("--connect-timeout") + 1] == "10"
    assert args[args.index("--max-time") + 1] == "120"
    assert args[args.index("-o") + 1] != str(destination)


def test_fetches_all_firmware_and_event_versions(monkeypatch):
    repo = "cohere-ai/cohere-cc-baselines"
    machine = "a3-highgpu-1g"
    firmware_a = "a" * 96
    firmware_f = "f" * 96
    responses = {
        f"/repos/{repo}/contents/baselines/gcp/tdx/defaults.json":
            _contents({
                machine: {
                    "firmware_sha384": firmware_a,
                    "version": "v2",
                },
            }),
        f"/repos/{repo}/contents/baselines/gcp/tdx/versions": [
            {"type": "dir", "name": firmware_f},
            {"type": "dir", "name": firmware_a},
        ],
        f"/repos/{repo}/contents/baselines/gcp/tdx/versions/{firmware_a}": [
            {"type": "dir", "name": "v2"},
            {"type": "dir", "name": "v1"},
        ],
        f"/repos/{repo}/contents/baselines/gcp/tdx/versions/{firmware_f}": [
            {"type": "dir", "name": "v1"},
        ],
    }
    for firmware, version in (
        (firmware_a, "v1"),
        (firmware_a, "v2"),
        (firmware_f, "v1"),
    ):
        path = (
            f"/repos/{repo}/contents/baselines/gcp/tdx/versions/"
            f"{firmware}/{version}/{machine}.json"
        )
        responses[path] = _contents({
            "machine_type": machine,
            "firmware_sha384": firmware,
            "events": [{"rtmr": 0, "label": version}],
        })

    def fake_run(cmd, **kwargs):
        assert cmd[:2] == ["gh", "api"]
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout=json.dumps(responses[cmd[2]]),
            stderr="",
        )

    monkeypatch.setattr(fetch.subprocess, "run", fake_run)

    variants = fetch.fetch_baseline_variants(repo, machine)

    assert [
        (variant["firmware_sha384"], variant["version"])
        for variant in variants
    ] == [
        (firmware_a, "v2"),
        (firmware_a, "v1"),
        (firmware_f, "v1"),
    ]
    assert all("/versions/" in variant["baseline_ref"] for variant in variants)


def test_falls_back_to_legacy_canonical_when_defaults_are_absent(monkeypatch):
    repo = "cohere-ai/cohere-cc-baselines"
    machine = "a3-highgpu-1g"
    firmware = "a" * 96

    def fake_run(cmd, **kwargs):
        if cmd[2].endswith(("/defaults.json", "/versions")):
            return subprocess.CompletedProcess(
                cmd,
                1,
                stdout="",
                stderr="gh: Not Found (HTTP 404)",
            )
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout=json.dumps(_contents({
                "firmware_sha384": firmware,
                "events": [],
            })),
            stderr="",
        )

    monkeypatch.setattr(fetch.subprocess, "run", fake_run)

    assert fetch.fetch_baseline_variants(repo, machine) == [{
        "version": "current",
        "firmware_sha384": firmware,
        "baseline": {"firmware_sha384": firmware, "events": []},
        "baseline_ref": (
            f"{repo}/baselines/gcp/tdx/{machine}.json"
        ),
    }]


def test_matches_legacy_canonical_to_identical_version(monkeypatch):
    repo = "cohere-ai/cohere-cc-baselines"
    machine = "a3-highgpu-1g"
    firmware = "a" * 96
    baseline = {
        "machine_type": machine,
        "firmware_sha384": firmware,
        "events": [{"rtmr": 0, "label": "event"}],
    }
    responses = {
        f"/repos/{repo}/contents/baselines/gcp/tdx/{machine}.json":
            _contents(baseline),
        f"/repos/{repo}/contents/baselines/gcp/tdx/versions": [
            {"type": "dir", "name": firmware},
        ],
        f"/repos/{repo}/contents/baselines/gcp/tdx/versions/{firmware}": [
            {"type": "dir", "name": "v1"},
        ],
        (
            f"/repos/{repo}/contents/baselines/gcp/tdx/versions/"
            f"{firmware}/v1/{machine}.json"
        ): _contents(baseline),
    }

    def fake_run(cmd, **kwargs):
        if cmd[2].endswith("/defaults.json"):
            return subprocess.CompletedProcess(
                cmd,
                1,
                stdout="",
                stderr="gh: Not Found (HTTP 404)",
            )
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout=json.dumps(responses[cmd[2]]),
            stderr="",
        )

    monkeypatch.setattr(fetch.subprocess, "run", fake_run)

    variants = fetch.fetch_baseline_variants(repo, machine)

    assert len(variants) == 1
    assert variants[0]["version"] == "v1"
    assert variants[0]["baseline"] == baseline


def test_render_rims_covers_every_baseline_variant(tmp_path):
    measurements_v1 = {
        "mrtd": "a" * 96,
        "rtmr0": "b" * 96,
        "rtmr1": "c" * 96,
        "rtmr2": "d" * 96,
        "rtmr3": "e" * 96,
    }
    measurements_v2 = {
        **measurements_v1,
        "rtmr1": "1" * 96,
    }
    target = {
        "model": "cmp-l",
        "added": "2026-10-21",
        "measurements": measurements_v1,
        "baseline_variants": [
            {"version": "v1", "measurements": measurements_v1},
            {"version": "v2", "measurements": measurements_v2},
            {"version": "v3", "measurements": measurements_v2},
        ],
    }

    names = ita.render_rims(
        [target],
        ["580.159.04", "570.1", "580.159.04"],
        [],
        [],
        "public.test",
        tmp_path / "packed",
        version="v0.0.23",
    )

    assert sorted(names) == [
        "public.test.gcp.platform", "public.test.gcp.rtmr3.s000",
        "public.test.kata.platform", "public.test.release",
    ]
    assert ita.load_rims(tmp_path / "packed") == {
        "public.test.release": {"version": "v0.0.23"},
        "public.test.gcp.rtmr3.s000": {"rtmr3": ["e" * 96]},
        "public.test.kata.platform": {
            "mrtd_rtmr0_rtmr1_rtmr2": [], "nvidia_driver_versions": [],
        },
        "public.test.gcp.platform": {
            "rtmr1_rtmr2": [
                {"rtmr1": "1" * 96, "rtmr2": "d" * 96},
                {"rtmr1": "c" * 96, "rtmr2": "d" * 96},
            ],
            "nvidia_driver_versions": ["570.1", "580.159.04"],
        },
    }


def test_rendered_policy_keeps_static_platform_identity_in_base_checks(tmp_path):
    output = tmp_path / "policy.rego"

    ita.render_policy(NAMESPACE, [f"{NAMESPACE}.gcp.rtmr3.s000"], output)
    policy = output.read_text()

    assert policy.count("gcp_tdx_base_checks if {") == 1
    assert policy.count("kata_tdx_base_checks if {") == 1
    assert "gcp_tcb_level_not_revoked" in policy
    assert "tdx.tdx_is_debuggable == false" in policy
    # Only GCP, whose TCB freshness rules are off, needs a SEAM SVN floor.
    assert policy.count("tdx_seamsvn") == 1
    assert "tdx.tdx_seamsvn >= 271" in policy

    # MRTD is verified via the ITA CSP RIM catalog in tdx_base_checks.
    assert policy.count("tdxutils.is_mrtd(input.tdx, gcpmrtds.measurements)") == 1
    assert "tdx.tdx_mrtd ==" not in policy
    assert "tdx.tdx_rtmr0 ==" not in policy

    # Fields constant across every target belong to the base checks alone,
    # once per branch that pins them. Another occurrence would make one a
    # per-target value instead. MRCONFIGID is zero only on GCP; Kata's is the
    # initdata digest, read from its RIMs.
    for field, branches in (
        ("tdx_mrsignerseam", 2),
        ("tdx_mrconfigid", 1),
        ("tdx_mrownerconfig", 2),
        ("tdx_seam_attributes", 2),
        ("tdx_td_attributes", 2),
    ):
        assert policy.count(f"tdx.{field} ==") == branches, field

    # ITA rejects a policy comparing a TDX claim with anything but a literal,
    # which opa accepts.
    assert not re.findall(r"tdx\.tdx_\w+ == [A-Za-z_]", policy.replace("== false", ""))

    # Pinning either of these would break on any TDX module update.
    assert "tdx.tdx_mrseam ==" not in policy
    assert "tdx.tdx_tee_tcb_svn ==" not in policy


def _unsupported_machine_type() -> str:
    """A machine type ITA cannot appraise, taken from the table itself."""
    renderer = ita.ItaRenderer(baselines_repo="", output_dir=Path("/nonexistent"))
    return next(
        machine_type
        for machine_type, entry in generate.load_machine_types().items()
        if renderer.cannot_appraise(entry)
    )


def _tdx_target() -> dict:
    measurements = {field: "a" * 96 for field in ita.GCP_PLATFORM_FIELDS}
    measurements["rtmr3"] = "b" * 96
    return {
        "model": "cmp-l",
        "added": "2026-10-21",
        "measurements": measurements,
        "baseline_variants": [{
            "version": "v1",
            "firmware_sha384": "1" * 96,
            "measurements": measurements,
        }],
    }


@pytest.mark.parametrize("nonce", [False, True])
def test_only_a_nonce_makes_identical_renders_differ(tmp_path, nonce):
    """ITA refuses a second policy with the same content: an unchanged policy
    has to render identically to be reused, and the nonce lets identical
    renders coexist."""
    first, second = tmp_path / "first.rego", tmp_path / "second.rego"
    ita.render_policy(NAMESPACE, ["s000"], first, nonce)
    ita.render_policy(NAMESPACE, ["s000"], second, nonce)

    assert (first.read_text() != second.read_text()) is nonce


@pytest.mark.parametrize(
    "name",
    [
        "public.test\nimport data.x",
        "public.1test",
        "a." * 10 + "a",
        "a" * 129,
    ],
)
def test_rim_names_follow_ita_rules(tmp_path, name):
    with pytest.raises(ValueError, match="invalid ITA RIM name"):
        ita.render_policy(name, ["s000"], tmp_path / "policy.rego")
    with pytest.raises(ValueError, match="invalid ITA RIM name"):
        ita.render_policy("public.test", [name], tmp_path / "policy.rego")


FIXTURES = Path(__file__).parent / "fixtures"

# ITA supplies data.public.intel.ita.tdxutils and the CSP RIM catalogs on the
# server only; loading them locally as a bundle lets opa check/eval exercise
# the rest of the policy.
RIM_STUBS = [FIXTURES / "ita-rim-stub.rego", FIXTURES / "gcp-mrtd-rims.json"]


NAMESPACE = "public.test"


def _render_module(
    tmp_path: Path,
    targets: list[dict],
    listed: list[str] | None = None,
    version: str = "",
    kata_targets: Iterable[dict] = (),
    kata_driver_versions: Iterable[str] = (),
) -> list[Path]:
    """Render a policy and its RIMs for opa to load standalone.

    The policy lists every rendered RTMR3 RIM unless listed names a subset,
    by shard. ITA supplies the package declaration, so the uploaded file
    carries none.
    """
    rim_dir = tmp_path / "rims"
    rim_names = ita.render_rims(
        targets,
        ["580.159.04"] if targets else [],
        kata_targets,
        kata_driver_versions,
        NAMESPACE,
        rim_dir,
        version=version,
    )
    if listed is not None:
        prefix = ita.gcp_rtmr3_prefix(NAMESPACE)
        rim_names = [f"{prefix}.{shard}" for shard in listed]

    policy = tmp_path / "policy.rego"
    ita.render_policy(NAMESPACE, rim_names, policy)
    module = tmp_path / "module.rego"
    module.write_text("package integritee\n\n" + policy.read_text())

    data = tmp_path / "rims.json"
    data.write_text(json.dumps(ita.rims_document(ita.load_rims(rim_dir))))
    return [module, data]


@pytest.mark.parametrize(
    "targets",
    [[], [_tdx_target()]],
    ids=["zero-targets", "one-target"],
)
def test_rendered_policy_compiles(tmp_path, opa, targets):
    """A section substituted to nothing leaves its name undefined, which Rego
    rejects as an unsafe variable rather than a policy that denies. This is the
    check that the template's defaults hold that off.
    """
    result = subprocess.run(
        [opa, "check", *RIM_STUBS, str(_render_module(tmp_path, targets)[0])],
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0, result.stderr


def _opa_eval(
    opa: str,
    files: list[Path],
    query: str,
    input_file: Path | None = None,
):
    """Evaluate a query, returning None where the rule is undefined."""
    command = [opa, "eval"]
    for path in [*RIM_STUBS, *files]:
        command += ["--data", str(path)]
    command.append(query)
    if input_file:
        command += ["--input", str(input_file)]
    result = subprocess.run(command, capture_output=True, text=True, check=True)

    entries = json.loads(result.stdout).get("result")
    if not entries:
        return None
    return entries[0]["expressions"][0]["value"]


def test_policy_exports_the_release_version(tmp_path, opa):
    files = _render_module(tmp_path, [], version="v0.0.23")

    assert _opa_eval(opa, files, "data.integritee.exportOnMatch") == {
        "integritee_version": "v0.0.23"
    }


def test_policy_with_no_targets_denies(tmp_path, opa):
    """Loading is not the property that matters; denying is.

    With no generated blocks there is no input that can satisfy the platform or
    workload rules, so the defaults must resolve them to false and carry that
    through to match.
    """
    document = _opa_eval(opa, _render_module(tmp_path, []), "data.integritee")

    assert document["matches_gcp_tdx_platform"] is False
    assert document["matches_gcp_tdx_workload"] is False
    assert document["matches_kata_tdx_registers"] is False
    assert document["matches_kata_tdx_mrconfigid"] is False
    assert document["match"] is False


def _accepting_nvgpu_input(tmp_path: Path, driver: str) -> Path:
    """Claims satisfying every NRAS check, leaving the driver the only variable."""
    valid = {"x-nvidia-cert-status": "valid", "x-nvidia-cert-ocsp-status": "good"}
    flags = [
        "x-nvidia-gpu-attestation-report-nonce-match",
        "x-nvidia-gpu-arch-check",
        "x-nvidia-gpu-attestation-report-parsed",
        "x-nvidia-gpu-attestation-report-signature-verified",
        "x-nvidia-gpu-attestation-report-cert-chain-fwid-match",
    ] + [
        f"x-nvidia-gpu-{kind}-rim-{state}"
        for kind in ("driver", "vbios")
        for state in (
            "fetched",
            "measurements-available",
            "schema-validated",
            "signature-verified",
            "version-match",
        )
    ]
    gpu = {flag: True for flag in flags}
    gpu.update({
        "hwmodel": "GH100",
        "secboot": True,
        "dbgstat": "disabled",
        "measres": "success",
        "x-nvidia-gpu-driver-version": driver,
        "x-nvidia-gpu-attestation-report-cert-chain": valid,
        "x-nvidia-gpu-driver-rim-cert-chain": valid,
        "x-nvidia-gpu-vbios-rim-cert-chain": valid,
    })

    path = tmp_path / "input.json"
    path.write_text(json.dumps({
        "nvgpu": {
            "x-nvidia-overall-att-result": True,
            "claim_details": {"GPU-0": gpu},
        },
    }))
    return path


@pytest.mark.parametrize(
    "driver, accepted",
    [("580.159.04", True), ("999.99.99", False)],
)
def test_gpu_driver_version_must_be_one_the_policy_lists(
    tmp_path,
    opa,
    driver,
    accepted,
):
    """The driver check reads the platform RIM, so it has to enforce both ways.

    An unlisted version leaves the rule undefined rather than false, which
    fails the enclosing body just the same.
    """
    value = _opa_eval(
        opa,
        _render_module(tmp_path, [_tdx_target()]),
        "data.integritee.matches_gcp_nvgpu",
        _accepting_nvgpu_input(tmp_path, driver),
    )

    if accepted:
        assert value is True
    else:
        assert value is None


@pytest.mark.parametrize(
    "mutate",
    [
        {"dbgstat": "enabled"},
        {"x-nvidia-gpu-attestation-report-cert-chain": {
            "x-nvidia-cert-status": "valid",
            "x-nvidia-cert-ocsp-status": "revoked",
        }},
        {"x-nvidia-gpu-driver-rim-cert-chain": {
            "x-nvidia-cert-status": "valid",
            "x-nvidia-cert-ocsp-status": "revoked",
        }},
        {"x-nvidia-gpu-vbios-rim-cert-chain": {
            "x-nvidia-cert-status": "valid",
            "x-nvidia-cert-ocsp-status": "revoked",
        }},
    ],
    ids=["debug-enabled", "device-cert", "driver-rim-cert", "vbios-rim-cert"],
)
def test_gpu_debug_and_revocation_are_refused(tmp_path, opa, mutate):
    """A revoked signer passes x-nvidia-cert-status, so OCSP is what catches it.

    Both paths are covered: the mismatch fallback shares this rule, so neither
    can admit a device the primary path would refuse.
    """
    input_file = _accepting_nvgpu_input(tmp_path, "580.159.04")
    claims = json.loads(input_file.read_text())
    claims["nvgpu"]["claim_details"]["GPU-0"].update(mutate)
    input_file.write_text(json.dumps(claims))

    value = _opa_eval(
        opa,
        _render_module(tmp_path, [_tdx_target()]),
        "data.integritee.matches_gcp_nvgpu",
        input_file,
    )

    assert value is None


RTMR3_VALUES = [hashlib.sha384(str(i).encode()).hexdigest() for i in range(50)]


def _tdx_input(tmp_path: Path, rtmr1: str, rtmr2: str, rtmr3: str) -> Path:
    path = tmp_path / "input.json"
    path.write_text(json.dumps({
        "tdx": {"tdx_rtmr1": rtmr1, "tdx_rtmr2": rtmr2, "tdx_rtmr3": rtmr3},
    }))
    return path


def _two_platform_target() -> dict:
    """Two released pairs, (c, d) and (e, f), and RTMR3 values 0 to 9."""
    variants = [
        {"measurements": {"rtmr1": r1 * 96, "rtmr2": r2 * 96, "rtmr3": rtmr3}}
        for r1, r2 in (("c", "d"), ("e", "f"))
        for rtmr3 in RTMR3_VALUES[:10]
    ]
    return {
        "model": "cmp-l",
        "added": "2026-10-21",
        "measurements": {},
        "baseline_variants": variants,
    }


@pytest.mark.parametrize(
    "rtmr1, rtmr2, accepted",
    [("c", "d", True), ("e", "f", True), ("c", "f", False), ("e", "d", False)],
)
def test_gcp_platform_pair_is_matched_within_one_entry(
    tmp_path, opa, rtmr1, rtmr2, accepted
):
    """Each field of a mixed pair is released, but no entry has both."""
    value = _opa_eval(
        opa,
        _render_module(tmp_path, [_two_platform_target()]),
        "data.integritee.matches_gcp_tdx_platform",
        _tdx_input(tmp_path, rtmr1 * 96, rtmr2 * 96, RTMR3_VALUES[0]),
    )

    assert value is accepted


@pytest.mark.parametrize(
    "rtmr3, accepted",
    [(value, True) for value in RTMR3_VALUES[:10]]
    + [(RTMR3_VALUES[10], False)],
)
def test_workload_matches_a_value_in_any_rtmr3_rim(
    tmp_path, opa, monkeypatch, rtmr3, accepted
):
    monkeypatch.setattr(ita, "SHARD_RIM_CAPACITY", 4)
    files = _render_module(tmp_path, [_two_platform_target()])

    value = _opa_eval(
        opa,
        files,
        "data.integritee.matches_gcp_tdx_workload",
        _tdx_input(tmp_path, "c" * 96, "d" * 96, rtmr3),
    )

    assert value is accepted


@pytest.mark.parametrize(
    "listed, accepted",
    [(["s000", "s001"], True), (["s001"], False), (["s000", "s099"], True)],
)
def test_only_listed_rtmr3_rims_are_read(
    tmp_path, opa, monkeypatch, listed, accepted
):
    """The prefix import exposes every RIM under it; the list bounds it."""
    monkeypatch.setattr(ita, "SHARD_RIM_CAPACITY", 5)

    value = _opa_eval(
        opa,
        _render_module(tmp_path, [_two_platform_target()], listed=listed),
        "data.integritee.matches_gcp_tdx_workload",
        _tdx_input(tmp_path, "c" * 96, "d" * 96, RTMR3_VALUES[0]),
    )

    assert value is accepted


POLICY_ID = "3f2c1a9e-8b7d-4c6e-9a1f-0e2d3c4b5a69"
POLICY_HASH = "c29tZSBwb2xpY3kgaGFzaA=="
TOKEN_POLICY_HASH = base64.b64encode(POLICY_HASH.encode()).decode()


def _rp_token(**overrides) -> dict:
    gpu = {"x-nvidia-gpu-driver-version": "580.159.04"}
    return {
        "policy_ids_matched": [
            {"id": POLICY_ID, "version": "v1", "hash": TOKEN_POLICY_HASH},
        ],
        "tdx": {
            "tdx_rtmr1": "c" * 96,
            "tdx_rtmr2": "d" * 96,
            "tdx_rtmr3": RTMR3_VALUES[0],
        },
        "nvgpu": {"claim_details": {"GPU-0": gpu}},
        **overrides,
    }


@pytest.mark.parametrize(
    "token, accepted",
    [
        (_rp_token(), True),
        (_rp_token(policy_ids_matched=[{"id": POLICY_ID, "hash": POLICY_HASH}]),
         False),
        (_rp_token(policy_ids_matched=[
            {"id": "0" * 8 + POLICY_ID[8:], "hash": TOKEN_POLICY_HASH},
        ]), False),
        (_rp_token(tdx={**_rp_token()["tdx"], "tdx_rtmr2": "f" * 96}), False),
        (_rp_token(tdx={**_rp_token()["tdx"], "tdx_rtmr3": RTMR3_VALUES[10]}),
         False),
        (_rp_token(nvgpu={"claim_details": {}}), False),
        (_rp_token(nvgpu={"claim_details": {
            "GPU-0": {"x-nvidia-gpu-driver-version": "580.159.04"},
            "GPU-1": {"x-nvidia-gpu-driver-version": "999.99.99"},
        }}), False),
    ],
    ids=[
        "accepted",
        "other-hash",
        "other-policy",
        "mixed-pair",
        "unlisted-rtmr3",
        "no-gpu",
        "one-unlisted-driver",
    ],
)
def test_rp_policy_accepts_only_this_release(
    tmp_path, opa, monkeypatch, token, accepted
):
    monkeypatch.setattr(ita, "SHARD_RIM_CAPACITY", 4)
    rim_dir = tmp_path / "rims"
    ita.render_rims(
        [_two_platform_target()], ["580.159.04"], [], [], NAMESPACE, rim_dir
    )
    policy = tmp_path / "rp.rego"
    ita.render_rp_policy(rim_dir, POLICY_ID, POLICY_HASH, policy)
    data = tmp_path / "rims.json"
    data.write_text(json.dumps(ita.rims_document(ita.load_rims(rim_dir))))
    token_file = tmp_path / "token.json"
    token_file.write_text(json.dumps(token))

    value = _opa_eval(opa, [policy, data], "data.ita_rp.allow", token_file)

    assert value is accepted


@pytest.mark.parametrize(
    "policy_id, policy_hash",
    [(POLICY_ID + '"\nallow := true #', POLICY_HASH),
     (POLICY_ID, POLICY_HASH + '"\nallow := true #')],
)
def test_rp_policy_rejects_invalid_policy_identity(
    tmp_path, policy_id, policy_hash
):
    with pytest.raises(ValueError, match="invalid ITA policy"):
        ita.render_rp_policy(
            tmp_path, policy_id, policy_hash, tmp_path / "rp.rego"
        )


KATA_CLAIMS = json.loads((FIXTURES / "ita-kata-tdx-claims.json").read_text())


def _kata_target() -> dict:
    """A measured Kata target booting the live token's TD."""
    tdx = KATA_CLAIMS["tdx"]
    return {
        "kata_tdx": {"live": {
            name: tdx[f"tdx_{name}"] for name in generate.KATA_TDX_REGISTERS
        }},
        "initdata_sha384": tdx["tdx_mrconfigid"],
    }


KATA_DRIVER = "595.91.07"


def _kata_token(tmp_path: Path, mutate=None, **claims) -> Path:
    """The live Kata token's claims, with a TCB date that never ages out."""
    token = copy.deepcopy(KATA_CLAIMS)
    recent = datetime.now(timezone.utc) - timedelta(days=30)
    token["tdx"]["attester_tcb_date"] = recent.strftime("%Y-%m-%dT00:00:00Z")
    token.update(claims)
    if mutate:
        mutate(token)
    path = tmp_path / "token.json"
    path.write_text(json.dumps(token))
    return path


def _kata_gpu(**fields):
    return lambda token: token["nvgpu"]["claim_details"]["GPU-1"].update(fields)


@pytest.mark.parametrize(
    "mutate, accepted",
    [
        (None, True),
        # The registers are accepted only as the set the RIM entry holds.
        (lambda token: token["tdx"].update(tdx_rtmr0="0" * 96), False),
        # A GCP TD's MRCONFIGID.
        (lambda token: token["tdx"].update(tdx_mrconfigid="0" * 96), False),
        (lambda token: token["tdx"].update(tdx_mrowner="1" * 96), False),
        (lambda token: token["tdx"].update(
            attester_tcb_status="OutOfDate", attester_tcb_date="2024-01-01T00:00:00Z",
        ), False),
        (_kata_gpu(hwmodel="GH100"), False),
        # Accepted by the GCP branch only.
        (_kata_gpu(**{"x-nvidia-gpu-driver-version": "580.159.04"}), False),
    ],
    ids=[
        "live", "other-rtmr0", "zero-mrconfigid", "mr-owner", "tcb-too-old",
        "h100", "gcp-driver",
    ],
)
def test_policy_appraises_a_live_kata_tdx_token(tmp_path, opa, mutate, accepted):
    """Both branches are populated, so a Kata TD passes on its own values."""
    files = _render_module(
        tmp_path, [_tdx_target()],
        kata_targets=[_kata_target()], kata_driver_versions=[KATA_DRIVER],
    )
    token = _kata_token(tmp_path, mutate)

    assert (_opa_eval(opa, files, "data.integritee.match", token) is True) is accepted
    # Its MRTD is in no CSP catalog and its MRCONFIGID isn't zero.
    assert _opa_eval(opa, files, "data.integritee.matches_gcp_tdx", token) is None


@pytest.mark.parametrize(
    "mutate, accepted",
    [
        (None, True),
        (lambda token: token["tdx"].update(tdx_mrconfigid="0" * 96), False),
        (_kata_gpu(**{"x-nvidia-gpu-driver-version": "580.159.04"}), False),
    ],
    ids=["live", "unlisted-mrconfigid", "gcp-driver"],
)
def test_rp_policy_accepts_a_live_kata_token(tmp_path, opa, mutate, accepted):
    rim_dir = tmp_path / "rims"
    ita.render_rims(
        [_two_platform_target()], ["580.159.04"],
        [_kata_target()], [KATA_DRIVER],
        NAMESPACE, rim_dir,
    )
    policy = tmp_path / "rp.rego"
    ita.render_rp_policy(rim_dir, POLICY_ID, POLICY_HASH, policy)
    data = tmp_path / "rims.json"
    data.write_text(json.dumps(ita.rims_document(ita.load_rims(rim_dir))))
    token = _kata_token(tmp_path, mutate, policy_ids_matched=[
        {"id": POLICY_ID, "version": "v1", "hash": TOKEN_POLICY_HASH},
    ])

    assert _opa_eval(opa, [policy, data], "data.ita_rp.allow", token) is accepted


@pytest.mark.parametrize("missing_field", ita.GCP_PLATFORM_FIELDS)
def test_gcp_platform_rim_requires_every_measurement(missing_field):
    measurements = {
        field: "a" * 96
        for field in ita.GCP_PLATFORM_FIELDS
    }
    del measurements[missing_field]

    with pytest.raises(
        ValueError,
        match=f"invalid or missing TDX register: {missing_field}",
    ):
        ita.gcp_platform_rim([measurements], [])


def test_rtmr3s_are_placed_oldest_target_first(tmp_path, monkeypatch):
    monkeypatch.setattr(ita, "SHARD_RIM_CAPACITY", 2)
    newer, older = _tdx_target(), _tdx_target()
    newer["added"], older["added"] = "2026-11-02", "2026-11-01"
    newer["measurements"] = {**newer["measurements"], "rtmr3": RTMR3_VALUES[0]}
    older["measurements"] = {**older["measurements"], "rtmr3": RTMR3_VALUES[1]}
    third = {**older, "measurements": {
        **older["measurements"], "rtmr3": RTMR3_VALUES[2],
    }}
    del third["added"]
    for target in (newer, older, third):
        del target["baseline_variants"]

    ita.render_rims([newer, older, third], [], [], [], NAMESPACE, tmp_path)

    rims = ita.load_rims(tmp_path)
    # An undated target counts as oldest; RIM content is sorted.
    assert rims[f"{NAMESPACE}.gcp.rtmr3.s000"] == {
        "rtmr3": sorted(RTMR3_VALUES[1:3])
    }
    assert rims[f"{NAMESPACE}.gcp.rtmr3.s001"] == {"rtmr3": [RTMR3_VALUES[0]]}


def test_rtmr3s_stay_in_the_last_release_rims(tmp_path, monkeypatch):
    monkeypatch.setattr(ita, "SHARD_RIM_CAPACITY", 2)
    target = _tdx_target()
    del target["baseline_variants"]
    last_rims = {
        f"{NAMESPACE}.gcp.rtmr3.s000": {"rtmr3": [RTMR3_VALUES[1]]},
        f"{NAMESPACE}.gcp.rtmr3.s001": {"rtmr3": [target["measurements"]["rtmr3"]]},
        f"{NAMESPACE}.gcp.platform": {},
    }

    ita.render_rims([target], [], [], [], NAMESPACE, tmp_path, last_rims)

    rims = ita.load_rims(tmp_path)
    assert rims[f"{NAMESPACE}.gcp.rtmr3.s000"] == {"rtmr3": []}
    assert rims[f"{NAMESPACE}.gcp.rtmr3.s001"] == last_rims[f"{NAMESPACE}.gcp.rtmr3.s001"]


def test_kata_mrconfigids_stay_in_the_last_release_rims(tmp_path, monkeypatch):
    monkeypatch.setattr(ita, "SHARD_RIM_CAPACITY", 2)
    kata = _kata_target()
    prefix = ita.kata_mrconfigid_prefix(NAMESPACE)
    last_rims_file = tmp_path / "ita_rims.json"
    last_rims_file.write_text(json.dumps(ita.rims_document({
        f"{prefix}.s000": {"mrconfigid": [RTMR3_VALUES[1]]},
        f"{prefix}.s001": {"mrconfigid": [kata["initdata_sha384"]]},
        f"{NAMESPACE}.kata.platform": {},
    })))
    renderer = ita.ItaRenderer(
        baselines_repo="unused",
        output_dir=tmp_path,
        last_rims_file=last_rims_file,
        rim_namespace=NAMESPACE,
    )

    ita.render_rims(
        [], [], [kata], [], NAMESPACE, tmp_path / "rims", renderer._last_rims()
    )

    rims = ita.load_rims(tmp_path / "rims")
    assert rims[f"{prefix}.s000"] == {"mrconfigid": []}
    assert rims[f"{prefix}.s001"] == {"mrconfigid": [kata["initdata_sha384"]]}


def _rtmr3_rims(**shards: str) -> dict[str, dict]:
    return {
        f"{NAMESPACE}.gcp.rtmr3.{name}": {"rtmr3": sorted(values)}
        for name, values in shards.items()
    }


def test_missing_rim_dir_fails(tmp_path):
    with pytest.raises(ValueError, match="RIM directory not found"):
        ita.load_rims(tmp_path / "missing")


def test_last_shard_rims_come_back_out_of_the_rims_document():
    rtmr3_rims = _rtmr3_rims(s000="a", s001="b")
    document = ita.rims_document({
        **rtmr3_rims,
        f"{NAMESPACE}.gcp.platform": {"rtmr1_rtmr2": []},
    })
    prefix = ita.gcp_rtmr3_prefix(NAMESPACE)

    assert document["public"]["test"]["gcp"]["rtmr3"]["s001"] == {"rtmr3": ["b"]}
    assert ita.last_shard_rims(document, prefix) == rtmr3_rims
    assert ita.last_shard_rims(document, "cohere_testing.r1_1.gcp.rtmr3") == {}

    document["public"]["test"]["gcp"]["rtmr3"]["zz"] = {"rtmr3": []}
    with pytest.raises(ValueError, match="unexpected RIM names"):
        ita.last_shard_rims(document, prefix)


def test_rims_document_rejects_a_rim_nested_in_another():
    with pytest.raises(ValueError, match="prefix of another RIM"):
        ita.rims_document({"ns.a": {}, "ns.a.b": {}})


def test_rtmr3_values_stay_in_their_rim_across_releases(monkeypatch):
    monkeypatch.setattr(ita, "SHARD_RIM_CAPACITY", 3)
    last = _rtmr3_rims(s000="abc", s001="def", s002="g")

    def update(values: str) -> dict[str, dict]:
        return ita.update_shard_rims(
            last, list(values), ita.gcp_rtmr3_prefix(NAMESPACE), "rtmr3"
        )

    # The RIM that lost b takes the first new value, the emptiest the next.
    assert update("acdefgxy") == _rtmr3_rims(s000="acx", s001="def", s002="gy")
    # An emptied middle RIM stays; an emptied last RIM goes.
    assert update("abcg") == _rtmr3_rims(s000="abc", s001="", s002="g")
    assert update("abcdef") == _rtmr3_rims(s000="abc", s001="def")
    # Without a last release, values pack in order.
    assert ita.update_shard_rims(
        {}, list("abcd"), ita.gcp_rtmr3_prefix(NAMESPACE), "rtmr3"
    ) == _rtmr3_rims(s000="abc", s001="d")


def test_platform_rim_warns_near_its_limit(capsys):
    registers = [{name: f"{i:096x}" for name in generate.KATA_TDX_REGISTERS}
                 for i in range(2)]
    size = len(ita.rim_bytes(ita.kata_platform_rim(registers, [])))

    ita.kata_platform_rim(registers, [], max_bytes=size * 2)
    assert "::warning::" not in capsys.readouterr().out
    ita.kata_platform_rim(registers, [], max_bytes=size + 1)
    assert "::warning::platform RIM is" in capsys.readouterr().out


@pytest.mark.parametrize("field", ita.SHARD_FIELDS)
def test_full_shard_fits_a_rim(field):
    shard = {field: ["f" * 96] * ita.SHARD_RIM_CAPACITY}

    assert len(ita.rim_bytes(shard)) <= ita.RIM_MAX_BYTES


def test_rtmr3_rims_reject_invalid_measurements(tmp_path):
    target = _tdx_target()
    del target["baseline_variants"]
    target["measurements"] = {**target["measurements"], "rtmr3": "A" * 96}

    with pytest.raises(ValueError, match="TDX register: rtmr3"):
        ita.render_rims([target], [], [], [], NAMESPACE, tmp_path)


def test_generate_policy_measures_and_records_each_baseline(
    tmp_path,
    monkeypatch,
):
    firmware = "a" * 96
    variants = [
        {
            "version": version,
            "firmware_sha384": firmware,
            "baseline": {
                "firmware_sha384": firmware,
                "events": [{"rtmr": 0, "label": version}],
            },
            "baseline_ref": f"owner/baselines/versions/{firmware}/{version}/a3.json",
        }
        for version in ("v1", "v2")
    ]
    baseline_calls = []

    def fake_baseline_variants(repo, machine):
        baseline_calls.append((repo, machine))
        return variants

    monkeypatch.setattr(ita, "fetch_baseline_variants", fake_baseline_variants)
    firmware_calls = []
    monkeypatch.setattr(
        ita,
        "fetch_firmware",
        lambda *args: firmware_calls.append(args),
    )
    uki_calls = []
    monkeypatch.setattr(
        generate,
        "fetch_uki",
        lambda *args: uki_calls.append(args),
    )
    digest_calls = []

    def fake_oci_digest(ref):
        digest_calls.append(ref)
        return "sha256:123"

    monkeypatch.setattr(generate, "fetch_oci_digest", fake_oci_digest)
    monkeypatch.setattr(
        ita,
        "resolve_nvidia_driver_versions",
        lambda targets, artifacts: ["580.159.04"],
    )

    measurement_calls = []
    rtmr3_calls = []
    monkeypatch.setattr(
        ita,
        "compute_initdata_rtmr3",
        lambda initdata: rtmr3_calls.append(initdata) or "6" * 96,
    )
    baseline_hash_calls = []
    real_sha256 = hashlib.sha256

    def tracked_sha256(data):
        baseline_hash_calls.append(data)
        return real_sha256(data)

    monkeypatch.setattr(ita.hashlib, "sha256", tracked_sha256)

    def fake_measurements(*, baseline_path, output_dir, **kwargs):
        output_dir.mkdir(parents=True)
        (output_dir / "initdata.toml").write_text("test")
        version = baseline_path.stem
        measurement_calls.append(version)
        return {
            "mrtd": "1" * 96,
            "rtmr0": ("2" if version == "v1" else "3") * 96,
            "rtmr1": ("4" if version == "v1" else "7") * 96,
            "rtmr2": "5" * 96,
        }

    monkeypatch.setattr(ita, "compute_tdx_measurements", fake_measurements)

    manifest = tmp_path / "manifest.yaml"
    initdata = b"test"
    initdata_sha384 = hashlib.sha384(initdata).hexdigest()
    initdata_dir = tmp_path / "initdata"
    initdata_dir.mkdir()
    (initdata_dir / f"{initdata_sha384}.toml").write_bytes(initdata)
    second_initdata = b"other"
    second_sha384 = hashlib.sha384(second_initdata).hexdigest()
    (initdata_dir / f"{second_sha384}.toml").write_bytes(second_initdata)
    manifest.write_text(
        "targets:\n"
        "  - model: cmp-l\n"
        "    added: '2026-10-21'\n"
        "    machine_type: a3-highgpu-1g\n"
        "    podvm_image_tag: image-tag\n"
        f"    initdata_file: initdata/{initdata_sha384}.toml\n"
        f"    initdata_sha384: {initdata_sha384}\n"
        f"    sources: [{'b' * 40}]\n"
        "  - model: cmp-l-old\n"
        "    added: '2026-10-22'\n"
        "    machine_type: a3-highgpu-1g\n"
        "    podvm_image_tag: image-tag\n"
        f"    initdata_file: initdata/{second_sha384}.toml\n"
        f"    initdata_sha384: {second_sha384}\n"
        f"    sources: [{'b' * 40}]\n"
        "  - model: cmp-l-snp\n"
        f"    machine_type: {_unsupported_machine_type()}\n"
        "    podvm_image_tag: image-tag\n"
        f"    initdata_file: initdata/{initdata_sha384}.toml\n"
        f"    initdata_sha384: {initdata_sha384}\n"
        f"    sources: [{'b' * 40}]\n"
    )
    predicate = tmp_path / "predicate.json"
    predicate.write_text("{}")
    renderer = ita.ItaRenderer(
        baselines_repo="owner/baselines",
        output_dir=tmp_path / "policies",
        rim_namespace="cohere_testing.r1_1",
    )

    generate.generate_policy(
        manifest_file=manifest,
        podvm_image="ghcr.io/owner/podvm",
        artifacts_dir=tmp_path / "artifacts",
        renderers=[renderer],
        predicate_file=predicate,
    )

    policy = renderer.policy_file
    assert policy.name == "ita_policy.rego"
    predicate_targets = json.loads(predicate.read_text())["targets"]
    # The SNP target is dropped, and dropped before the baseline lookup below:
    # its machine type has no TDX baselines, so reaching that call would fail.
    assert [item["model"] for item in predicate_targets] == [
        "cmp-l",
        "cmp-l-old",
    ]
    target = predicate_targets[0]
    assert [item["version"] for item in target["baseline_variants"]] == [
        "v1",
        "v2",
    ]
    # The manifest carries no machine attributes; every field of the table
    # entry is resolved at generation time and must reach the signed predicate.
    machine = generate.load_machine_types()["a3-highgpu-1g"]
    assert {field: target[field] for field in machine} == machine
    assert baseline_calls == [
        ("owner/baselines", "a3-highgpu-1g"),
    ]
    assert len(baseline_hash_calls) == 2
    assert len(firmware_calls) == 1
    assert len(uki_calls) == 1
    assert digest_calls == ["ghcr.io/owner/podvm:image-tag"]
    assert rtmr3_calls == [initdata, second_initdata]
    assert measurement_calls == ["v1", "v2"]
    rim_names = json.loads(predicate.read_text())["ita_rims"]
    assert rim_names == [
        "cohere_testing.r1_1.gcp.platform",
        "cohere_testing.r1_1.gcp.rtmr3.s000",
        "cohere_testing.r1_1.kata.platform",
        "cohere_testing.r1_1.release",
    ]
    assert "import data.cohere_testing.r1_1.gcp.rtmr3 as" in policy.read_text()
    rtmr3_rim = renderer.rim_dir / "cohere_testing.r1_1.gcp.rtmr3.s000.json"
    assert json.loads(rtmr3_rim.read_text())["rtmr3"] == sorted(
        {item["measurements"]["rtmr3"] for item in predicate_targets}
    )
    rims_document = json.loads(renderer.rims_file.read_text())
    assert rims_document["cohere_testing"]["r1_1"]["gcp"]["rtmr3"]["s000"] == (
        json.loads(rtmr3_rim.read_text())
    )


@pytest.mark.parametrize(
    ("rim_namespace", "error"),
    [("", "is required"), ("cohere-testing.1", "invalid ITA RIM name")],
)
def test_ita_renderer_requires_a_valid_rim_namespace(
    tmp_path, rim_namespace, error
):
    renderer = ita.ItaRenderer(
        baselines_repo="owner/baselines",
        output_dir=tmp_path,
        rim_namespace=rim_namespace,
    )
    with pytest.raises(ValueError, match=error):
        renderer.render([], context=None)


class _StubRenderer:
    """A renderer that records its targets instead of measuring them."""

    def __init__(self, name: str, tee: str | None, output_dir: Path):
        self.name = name
        self.tee = tee
        self.output_dir = output_dir
        self.seen: list[str] = []
        self.considered_providers: list[str] = []

    @property
    def policy_files(self) -> list[Path]:
        return [self.output_dir / f"{self.name}.rego"]

    def cannot_appraise(self, machine: dict) -> str | None:
        self.considered_providers.append(machine["provider"])
        if self.tee is None or machine["tee"] == self.tee:
            return None
        return f"{self.name} appraises {self.tee}, not {machine['tee']}"

    def render(self, targets, context) -> generate.RenderResult:
        self.seen = [resolved.target["model"] for resolved in targets]
        return generate.RenderResult(
            outputs={f"{self.name}-policy-file": str(self.policy_files[0])},
            predicate_targets={
                resolved.index: {f"appraised_by_{self.name}": True}
                for resolved in targets
            },
        )


def test_each_renderer_sees_only_what_it_appraises(
    tmp_path,
    monkeypatch,
    capsys,
):
    """The seam two attestation services meet at.

    Each renderer is handed its own subset, a target appraised by more than
    one accumulates into a single predicate entry rather than appearing once
    per renderer, and every path and count reaches the workflow.
    """
    digest = "a" * 96
    source = "b" * 40
    manifest = tmp_path / "manifest.yaml"
    manifest.write_text(
        "schema_version: 1\n"
        "targets:\n"
        "  - model: cmp-l\n"
        "    provider: gcp\n"
        "    machine_type: a3-highgpu-1g\n"
        "    podvm_image_tag: test\n"
        f"    initdata_file: initdata/{digest}.toml\n"
        f"    initdata_sha384: {digest}\n"
        f"    sources: [{source}]\n"
        "  - model: cmp-l-snp\n"
        "    provider: azure\n"
        f"    machine_type: {_unsupported_machine_type()}\n"
        "    podvm_image_tag: test\n"
        f"    initdata_file: initdata/{digest}.toml\n"
        f"    initdata_sha384: {digest}\n"
        f"    sources: [{source}]\n"
    )
    predicate = tmp_path / "predicate.json"
    github_output = tmp_path / "github-output"
    monkeypatch.setenv("GITHUB_OUTPUT", str(github_output))
    tdx = _StubRenderer("tdx", "tdx", tmp_path)
    every = _StubRenderer("every", None, tmp_path)

    generate.generate_policy(
        manifest_file=manifest,
        podvm_image="ghcr.io/owner/podvm",
        artifacts_dir=tmp_path / "artifacts",
        renderers=[tdx, every],
        predicate_file=predicate,
    )

    assert tdx.seen == ["cmp-l"]
    assert every.seen == ["cmp-l", "cmp-l-snp"]
    assert tdx.considered_providers == ["gcp", "azure"]
    assert every.considered_providers == ["gcp", "azure"]
    written = json.loads(predicate.read_text())
    # Manifest order, and one entry per target rather than per renderer.
    assert written["targets"] == [
        {"appraised_by_tdx": True, "appraised_by_every": True},
        {"appraised_by_every": True},
    ]
    assert written["target_counts"] == {"tdx": 1, "every": 2}
    assert github_output.read_text().splitlines() == [
        f"tdx-policy-file={tmp_path / 'tdx.rego'}",
        "tdx-target-count=1",
        f"every-policy-file={tmp_path / 'every.rego'}",
        "every-target-count=2",
    ]
    assert (
        "::notice::Skipping cmp-l-snp: tdx appraises tdx"
        in capsys.readouterr().out
    )



def test_a_run_covering_nothing_fails(tmp_path, capsys):
    """The one floor on target counts, and it spans every requested type.

    A single policy covering nothing is a legitimate revocation, so the run
    only fails when no requested type matched anything and no policy it
    produced could admit a node.
    """
    manifest = tmp_path / "manifest.yaml"
    digest = "a" * 96
    manifest.write_text(
        "targets:\n"
        "  - model: cmp-l-snp\n"
        f"    machine_type: {_unsupported_machine_type()}\n"
        "    podvm_image_tag: test\n"
        f"    initdata_file: initdata/{digest}.toml\n"
        f"    initdata_sha384: {digest}\n"
        f"    sources: [{'b' * 40}]\n"
    )

    with pytest.raises(SystemExit) as failure:
        generate.generate_policy(
            manifest_file=manifest,
            podvm_image="ghcr.io/owner/podvm",
            artifacts_dir=tmp_path / "artifacts",
            renderers=[_StubRenderer("tdx", "tdx", tmp_path)],
        )

    assert failure.value.code == 1
    assert "no manifest target matched any requested policy type" in (
        capsys.readouterr().err
    )


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("ita", ["ita"]),
        (" ita,trustee ", ["ita", "trustee"]),
        ("ita\ttrustee ita", ["ita", "trustee"]),
    ],
)
def test_policy_types_accepts_a_separated_list(raw, expected):
    assert generate.parse_policy_types(raw, {"ita", "trustee"}) == expected


@pytest.mark.parametrize("raw", ["", "   ", "ITA", "ita trustee-cpu"])
def test_policy_types_rejects_anything_it_cannot_generate(raw):
    """An empty or misspelled value must fail rather than emit nothing.

    Silently generating no policy is the failure mode this input exists to
    rule out, since a release would then ship without one.
    """
    with pytest.raises(ValueError, match="policy"):
        generate.parse_policy_types(raw, {"ita", "trustee"})


def test_stale_policies_are_cleared_before_a_run(tmp_path, capsys):
    """Including for a type this run was not asked to generate.

    A leftover file would otherwise be attested and released as current, so
    clearing covers every type the action can emit, not just the requested
    ones.
    """
    unrequested = _StubRenderer("trustee", None, tmp_path)
    stale = unrequested.policy_files[0]
    stale.write_text("# from a previous run\n")
    bystander = tmp_path / "predicate.json"
    bystander.write_text("{}")

    generate.clear_policies([unrequested])

    assert not stale.exists()
    assert bystander.exists()
    assert str(stale) in capsys.readouterr().out


def test_policy_output_dir_is_workspace_relative(monkeypatch):
    """Because the paths this action reports are used from the host.

    Inside the container the workspace is /github/workspace, a path that does
    not exist on the runner, so an absolute path here would be reported to
    steps that then cannot find the file it names.
    """
    monkeypatch.setenv("GITHUB_WORKSPACE", "/github/workspace")

    output_dir = generate.policy_output_dir()

    assert not output_dir.is_absolute()
    assert "github/workspace" not in str(output_dir)


# Kata host and guest releases.


GUEST_SIGNER = (
    "https://github.com/cohere-ai/kata-containers/.github/workflows/"
    "cohere-kata-guest-release.yaml@refs/tags/kata-guest-v4.4.0-cohere.1"
)


HOST_SIGNER = (
    "https://github.com/cohere-ai/kata-containers/.github/workflows/"
    "cohere-kata-host-release.yaml@refs/tags/"
)
HOST_DIGEST = "sha256:" + "c" * 64


def _fake_kata_registry(monkeypatch, signer: str, release_file: tuple[str, str]):
    """Stand in for gh and oras on one Kata release: gh verifies it as signed
    by signer, oras resolves its tag to HOST_DIGEST and pulls release_file."""
    calls = []

    def run(command, **kwargs):
        calls.append(command)
        stdout = ""
        if command[0] == "gh":
            stdout = json.dumps([{"verificationResult": {"signature": {
                "certificate": {"subjectAlternativeName": signer}}}}])
        elif command[:2] == ["oras", "resolve"]:
            stdout = HOST_DIGEST + "\n"
        elif command[:2] == ["oras", "pull"]:
            out = Path(command[command.index("-o") + 1])
            out.mkdir(parents=True)
            (out / release_file[0]).write_text(release_file[1])
        return subprocess.CompletedProcess(command, 0, stdout, "")

    monkeypatch.setattr(fetch.subprocess, "run", run)
    return calls


def test_kata_guest_tag_comes_from_its_signer(tmp_path, monkeypatch):
    """The pod names only a digest, so the release tag is the signer's."""
    calls = _fake_kata_registry(
        monkeypatch, GUEST_SIGNER, ("guest.json", '{"host_release": "kata-host-v1"}'),
    )

    guest = fetch.fetch_kata_guest("sha256:" + "a" * 64, tmp_path / "guest")

    assert guest.tag == "kata-guest-v4.4.0-cohere.1"
    assert guest.dir == tmp_path / "guest" / ("a" * 64)
    assert guest.info == {"host_release": "kata-host-v1"}
    gh = calls[0]
    assert gh[gh.index("--cert-identity-regex") + 1] == fetch.KATA_GUEST_SIGNER
    assert "--deny-self-hosted-runners" in gh
    # The identity gh is told to require refuses anything but a release tag.
    assert re.fullmatch(fetch.KATA_GUEST_SIGNER, GUEST_SIGNER)
    assert not re.fullmatch(
        fetch.KATA_GUEST_SIGNER, GUEST_SIGNER.replace("tags/kata-guest-v", "heads/v")
    )


HOST_JSON = ("host.json", '{"host_release": "kata-host-v1"}')


def test_kata_host_is_kept_by_digest(tmp_path, monkeypatch):
    """A guest names its host by tag, and the host is kept by digest."""
    _fake_kata_registry(monkeypatch, HOST_SIGNER + "kata-host-v1", HOST_JSON)

    host = fetch.fetch_kata_host("kata-host-v1", tmp_path / "host")

    assert (host.tag, host.digest) == ("kata-host-v1", HOST_DIGEST)
    assert host.dir == tmp_path / "host" / ("c" * 64)


@pytest.mark.parametrize(
    "signed_on, error",
    [
        ("kata-host-v2", "signed on kata-host-v2, not kata-host-v1"),
        # Not a release tag, so the signer's identity does not match at all.
        ("v1", "expected one release tag"),
    ],
)
def test_kata_host_must_be_signed_on_the_tag_it_is_named_by(
    tmp_path, monkeypatch, signed_on, error,
):
    _fake_kata_registry(monkeypatch, HOST_SIGNER + signed_on, HOST_JSON)

    with pytest.raises(ValueError, match=error):
        fetch.fetch_kata_host("kata-host-v1", tmp_path / "host")


CONFIG = "/opt/kata/share/defaults/kata-containers/runtimes/rt/configuration-rt.toml"
GUESTS = "/opt/kata/share/kata-containers/guests"


def _kata_host(tmp_path: Path) -> KataRelease:
    config = tmp_path / "host" / "root" / CONFIG.lstrip("/")
    (config.parent / "config.d").mkdir(parents=True)
    config.write_text("[hypervisor.qemu]\n")
    (config.parent / "config.d" / "50-cohere.toml").write_text("")
    return KataRelease("kata-host-v1", "sha256:h", tmp_path / "host", {
        "host_release": "kata-host-v1",
        "config_path": CONFIG,
        "guest_install_root": GUESTS,
    })


def _kata_guest(tmp_path: Path, name: str, **info) -> KataRelease:
    guest_dir = tmp_path / name
    guest_dir.mkdir()
    for file in ("vmlinuz", "60-guest.toml", "guest.json"):
        (guest_dir / file).write_text(name)
    guest_id = info.pop("guest_id", hashlib.sha256(name.encode()).hexdigest())
    return KataRelease(f"kata-guest-{name}", f"sha256:{name}", guest_dir, {
        "host_release": "kata-host-v1",
        "guest_id": guest_id,
        "install_dir": f"{GUESTS}/{guest_id}",
        "config_d": str(Path(CONFIG).parent / "config.d"),
        "drop_in": "60-guest.toml",
        **info,
    })


def _context(tmp_path, monkeypatch, guests: list[KataRelease]):
    host = _kata_host(tmp_path)
    by_digest = {guest.digest: guest for guest in guests}
    hosts_fetched = []
    monkeypatch.setattr(
        generate, "fetch_kata_guest", lambda digest, dest: by_digest[digest]
    )
    monkeypatch.setattr(
        generate, "fetch_kata_host",
        lambda tag, dest: hosts_fetched.append(tag) or host,
    )
    context = generate.GenerationContext(
        manifest_file=tmp_path / "manifest.yaml",
        podvm_image="unused",
        artifacts_dir=tmp_path / "artifacts",
    )
    return context, hosts_fetched


def test_kata_guests_share_their_host_without_mixing(tmp_path, monkeypatch):
    first, second = _kata_guest(tmp_path, "g1"), _kata_guest(tmp_path, "g2")
    context, hosts_fetched = _context(tmp_path, monkeypatch, [first, second])

    trees = [context.get_kata_tree(g.digest) for g in (first, second, first)]

    assert hosts_fetched == ["kata-host-v1"]
    assert trees[0] is trees[2]
    for tree, guest in zip(trees, (first, second)):
        name = guest.dir.name
        installed = (
            tree.kata_dir / "share" / "kata-containers" / "guests"
            / guest.info["guest_id"]
        )
        assert sorted(p.name for p in installed.iterdir()) == ["vmlinuz"]
        assert tree.kata_config.name == "configuration-rt.toml"
        config_d = tree.kata_config.parent / "config.d"
        assert sorted(p.name for p in config_d.iterdir()) == [
            "50-cohere.toml", "60-guest.toml",
        ]
        assert (config_d / "60-guest.toml").read_text() == name


@pytest.mark.parametrize(
    "info, message",
    [
        # Lexically under the guest root, but resolving outside it.
        ({"install_dir": f"{GUESTS}/../../../etc"}, "is not its guest_id"),
        ({"drop_in": "../60-guest.toml"}, "is not a file name"),
        ({"config_d": "/opt/kata/other/config.d"}, "config.d"),
    ],
)
def test_a_kata_guest_must_fit_its_host(tmp_path, monkeypatch, info, message):
    guest = _kata_guest(tmp_path, "g1", **info)
    context, _ = _context(tmp_path, monkeypatch, [guest])

    with pytest.raises(ValueError, match=message):
        context.get_kata_tree(guest.digest)



@pytest.mark.parametrize(
    "machine, appraisable",
    [
        ({"provider": "gcp", "deployment": "peerpod", "tee": "tdx"}, True),
        ({"provider": "oci", "deployment": "peerpod", "tee": "tdx"}, False),
        ({"provider": "oci", "deployment": "baremetal", "tee": "tdx"}, True),
        ({"provider": "gcp", "deployment": "baremetal", "tee": "tdx"}, True),
        ({"provider": "azure", "deployment": "peerpod", "tee": "azsnp"}, False),
    ],
)
def test_ita_appraises_gcp_tdx_peer_pods_and_kata_tdx_bare_metal(
    machine, appraisable,
):
    reason = ita.ItaRenderer(
        baselines_repo="owner/baselines", output_dir=Path("/nonexistent"),
    ).cannot_appraise(machine)

    assert (reason is None) is appraisable

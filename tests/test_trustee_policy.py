"""Tests for the Trustee policy pair.

Centred on appraisal rather than on the shape of the templates: the policies
are evaluated against captured Azure SEV-SNP and remote NRAS claims, so a
test fails when the policy admits the wrong evidence rather than when someone
rewords a rule. Structural checks are kept to the two things evaluation
cannot see, injection and line length.

opa only ever runs on rendered output. A raw template holds bare ${...}
lines and is not valid Rego.
"""

from __future__ import annotations

import copy
import hashlib
import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
ACTION_ROOT = REPO_ROOT / ".github" / "actions" / "generate-policy"
FIXTURES = Path(__file__).parent / "fixtures"
sys.path.insert(0, str(ACTION_ROOT))

from generate_policy import generate  # noqa: E402
from generate_policy import measure  # noqa: E402
from generate_policy import trustee  # noqa: E402

# Affirming values the CPU policy assigns when everything matches. rats-cert
# treats 2..=31 as affirming, so a denial shows up as the template's default.
AFFIRMING = {"executables": 3, "hardware": 2, "configuration": 2}
DENIED = {"executables": 33, "hardware": 97, "configuration": 36}

POLICY_VERSION = "v1.2.3"


def _claims(name: str) -> dict:
    """Load a claims fixture as a verifier would emit it."""
    claims = json.loads((FIXTURES / name).read_text())
    claims.pop("_comment", None)
    return claims


def _pcrs(claims: dict) -> dict:
    """The cvm-measure output that produced a fixture's vTPM claims.

    Derived from the claims rather than written out again, so a rendered
    policy and the evidence it is tested against cannot drift apart. This is
    also the zero-padding mapping in reverse: pcr04 in the claim, pcr4 out of
    cvm-measure.
    """
    tpm = claims["az-snp-vtpm"]["tpm"]
    return {
        source: tpm[claim]
        for source, claim in {**trustee.IMAGE_PCRS, "pcr8": "pcr08"}.items()
    }


def _cpu_policy(
    tmp_path: Path,
    images: list[tuple[str, dict]],
    initdata: list[tuple[str, str]],
    policy_version: str | None = POLICY_VERSION,
) -> Path:
    path = tmp_path / trustee.CPU_POLICY_FILE
    trustee.render_cpu_policy(
        [trustee.generate_image_block(tag, pcrs) for tag, pcrs in images],
        [
            trustee.generate_initdata_block(model, model[:12], pcr8)
            for model, pcr8 in initdata
        ],
        policy_version,
        path,
    )
    return path


def _gpu_policy(tmp_path: Path, versions: list[str]) -> Path:
    path = tmp_path / trustee.GPU_POLICY_FILE
    trustee.render_gpu_policy(versions, POLICY_VERSION, path)
    return path


def _appraise(
    opa: str,
    policy: Path,
    claims: dict,
    tmp_path: Path,
    rule: str = "trust_claims",
):
    """Evaluate one rule, by default trust_claims, against a set of claims."""
    input_file = tmp_path / "input.json"
    input_file.write_text(json.dumps(claims))
    result = subprocess.run(
        [
            opa, "eval", "--data", str(policy), "--input", str(input_file),
            f"data.policy.{rule}",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(result.stdout)["result"][0]["expressions"][0]["value"]


@pytest.fixture
def snp_claims() -> dict:
    return _claims("azure-snp-claims.json")


@pytest.fixture
def gpu_claims() -> dict:
    return _claims("nvidia-nras-claims.json")


@pytest.fixture
def cpu_policy(tmp_path, snp_claims) -> Path:
    pcrs = _pcrs(snp_claims)
    return _cpu_policy(
        tmp_path,
        [("release-image", pcrs)],
        [("cat2508rws-l", pcrs["pcr8"])],
    )


def test_cpu_policy_affirms_the_node_it_was_generated_from(
    opa,
    tmp_path,
    cpu_policy,
    snp_claims,
):
    """The load-bearing test: good evidence reaches an affirming appraisal.

    Also the check that every AR4SI claim TNG requires at startup is present,
    and that no ${PLACEHOLDER} survived, since neither would parse.
    """
    claims = _appraise(opa, cpu_policy, snp_claims, tmp_path)

    assert claims == {
        **AFFIRMING,
        "file-system": 0,
        "instance-identity": 0,
        "runtime-opaque": 0,
        "storage-opaque": 0,
        "sourced-data": 0,
    }


@pytest.mark.parametrize(
    "path, value, denied",
    [
        (["az-snp-vtpm", "tpm", "pcr04"], "0" * 64, "executables"),
        (["az-snp-vtpm", "tpm", "pcr05"], "0" * 64, "executables"),
        (["az-snp-vtpm", "tpm", "pcr09"], "0" * 64, "executables"),
        (["az-snp-vtpm", "tpm", "pcr11"], "0" * 64, "executables"),
        # Top level rather than under the attester, since transform_claims
        # lifts it there before the policy ever sees it.
        (["init_data"], "0" * 64, "configuration"),
        (["az-snp-vtpm", "policy_debug_allowed"], "true", "configuration"),
        (["az-snp-vtpm", "policy_migrate_ma"], "true", "configuration"),
        (["az-snp-vtpm", "platform_smt_enabled"], "true", "configuration"),
        (["az-snp-vtpm", "reported_tcb_snp"], "22", "hardware"),
    ],
)
def test_cpu_policy_denies_mutated_evidence(
    opa,
    tmp_path,
    cpu_policy,
    snp_claims,
    path,
    value,
    denied,
):
    """One mutation at a time, so each check is shown to carry its dimension."""
    mutated = copy.deepcopy(snp_claims)
    claim = mutated
    for key in path[:-1]:
        claim = claim[key]
    claim[path[-1]] = value

    appraised = _appraise(opa, cpu_policy, mutated, tmp_path)

    assert appraised[denied] == DENIED[denied]
    for dimension, affirming in AFFIRMING.items():
        if dimension != denied:
            assert appraised[dimension] == affirming


@pytest.mark.parametrize(
    "bootloader, affirms",
    [("10", True), ("11", True), ("9", False), ("2", False)],
)
def test_tcb_floors_compare_numerically(
    opa,
    tmp_path,
    cpu_policy,
    snp_claims,
    bootloader,
    affirms,
):
    """Without to_number these floors are vacuous, which fails open.

    Every claim is a string and Rego orders numbers before strings, so a bare
    `>= 10` holds for any string at all. "9" is the case that makes the
    difference visible: it fails numerically and passes lexically.
    """
    snp_claims["az-snp-vtpm"]["reported_tcb_bootloader"] = bootloader

    appraised = _appraise(opa, cpu_policy, snp_claims, tmp_path)

    assert (appraised["hardware"] == 2) is affirms


def test_a_disk_that_never_existed_is_rejected(opa, tmp_path, snp_claims):
    """Two images, and evidence mixing registers from both.

    The four image registers are measured from one disk.raw, so they are
    asserted in a single rule. Split into separate rules they would each be
    satisfiable independently and this combination would be admitted.
    """
    first = _pcrs(snp_claims)
    second = {name: "b" * 64 for name in first}
    policy = _cpu_policy(
        tmp_path,
        [("image-a", first), ("image-b", second)],
        [("cat2508rws-l", first["pcr8"])],
    )
    chimera = copy.deepcopy(snp_claims)
    chimera["az-snp-vtpm"]["tpm"]["pcr05"] = second["pcr5"]

    assert _appraise(opa, policy, snp_claims, tmp_path)["executables"] == 3
    assert _appraise(opa, policy, chimera, tmp_path)["executables"] == 33


def test_any_approved_image_pairs_with_any_approved_initdata(
    opa,
    tmp_path,
    snp_claims,
):
    """The one cross-product that is intended rather than tolerated.

    A model's initdata places no constraint on which approved image version
    the host runs, which is what turns N x M blocks into N + M.
    """
    pcrs = _pcrs(snp_claims)
    other_initdata = "c" * 64
    policy = _cpu_policy(
        tmp_path,
        [("image-a", pcrs), ("image-b", {name: "b" * 64 for name in pcrs})],
        [("cat2508rws-l", pcrs["pcr8"]), ("cmp-l", other_initdata)],
    )
    crossed = copy.deepcopy(snp_claims)
    crossed["init_data"] = other_initdata

    appraised = _appraise(opa, policy, crossed, tmp_path)

    assert appraised["executables"] == 3
    assert appraised["configuration"] == 2


@pytest.mark.parametrize(
    "driver, affirms",
    [("580.173.02", True), ("580.173.03", False)],
)
def test_gpu_policy_pins_the_driver_the_image_ships(
    opa,
    tmp_path,
    gpu_claims,
    driver,
    affirms,
):
    """No fallback tier, so a driver outside the set denies as it does on ITA."""
    policy = _gpu_policy(tmp_path, [driver])

    appraised = _appraise(opa, policy, gpu_claims, tmp_path)

    assert appraised["hardware"] == 2
    assert appraised["executables"] == 3
    assert (appraised["configuration"] == 2) is affirms


def test_gpu_policy_denies_a_debuggable_device(opa, tmp_path, gpu_claims):
    """A check ITA lacks, so nothing else in the suite would catch its loss."""
    gpu_claims["nvidia"]["dbgstat"] = "enabled"

    policy = _gpu_policy(tmp_path, ["580.173.02"])

    assert _appraise(opa, policy, gpu_claims, tmp_path)["configuration"] == 36


@pytest.mark.parametrize(
    "chain, denied",
    [
        ("x-nvidia-gpu-attestation-report-cert-chain", "hardware"),
        ("x-nvidia-gpu-driver-rim-cert-chain", "executables"),
        ("x-nvidia-gpu-vbios-rim-cert-chain", "executables"),
    ],
)
def test_gpu_policy_denies_a_revoked_certificate(
    opa,
    tmp_path,
    gpu_claims,
    chain,
    denied,
):
    """Every chain, not just the device's.

    A revoked RIM signing certificate passes x-nvidia-cert-status, so without
    the OCSP check a RIM NVIDIA has disowned would still license the
    measurements compared against it.
    """
    gpu_claims["nvidia"][chain]["x-nvidia-cert-ocsp-status"] = "revoked"

    policy = _gpu_policy(tmp_path, ["580.173.02"])

    assert _appraise(opa, policy, gpu_claims, tmp_path)[denied] == DENIED[denied]


@pytest.fixture
def mismatch_claims(gpu_claims) -> dict:
    """The Azure index 9 firmware mismatch as NRAS reports it in prod."""
    gpu = gpu_claims["nvidia"]
    del gpu["secboot"], gpu["dbgstat"]
    gpu["measres"] = "fail"
    gpu["x-nvidia-overall-att-result"] = False
    gpu["x-nvidia-mismatch-measurement-records"] = [{
        "index": 9,
        "measurementSource": "Firmware",
        "goldenSize": 48,
        "goldenValue": "059b32e712a153f490dbfb7976a9e275d789e28bd4803c357def2b6123327c430526bfaecc200f496d4e149fc5eade03",
        "runtimeSize": 48,
        "runtimeValue": "a88ad47656c234338b2bc2055d04d61e07f08f2deecab303f2f7309fdeae239728d4ec1fa0279eb36c6ab782a289bdbd",
    }]
    return gpu_claims


def test_gpu_policy_waives_the_azure_firmware_mismatch(
    opa,
    tmp_path,
    mismatch_claims,
):
    policy = _gpu_policy(tmp_path, ["580.173.02"])

    appraised = _appraise(opa, policy, mismatch_claims, tmp_path)

    assert {k: appraised[k] for k in AFFIRMING} == AFFIRMING


@pytest.mark.parametrize(
    "mutate, denied",
    [
        (lambda g: g["x-nvidia-mismatch-measurement-records"][0].update(
            runtimeValue="0" * 96), "executables"),
        (lambda g: g["x-nvidia-mismatch-measurement-records"][0].update(
            index=7), "executables"),
        (lambda g: g["x-nvidia-mismatch-measurement-records"].append(
            dict(g["x-nvidia-mismatch-measurement-records"][0], index=10)),
         "executables"),
        # Under claims 4.0, an opaque-data mismatch is not waived with it.
        (lambda g: g.update({"x-nvidia-mismatch-opaque-data-records": [{}]}),
         "executables"),
        (lambda g: g.update(dbgstat="enabled"), "configuration"),
        (lambda g: g.update(secboot=False), "configuration"),
    ],
)
def test_gpu_policy_firmware_waiver_is_narrow(
    opa,
    tmp_path,
    mismatch_claims,
    mutate,
    denied,
):
    mutate(mismatch_claims["nvidia"])
    policy = _gpu_policy(tmp_path, ["580.173.02"])

    assert _appraise(opa, policy, mismatch_claims, tmp_path)[denied] == DENIED[denied]


def test_policies_matching_nothing_still_load_and_deny(
    opa,
    tmp_path,
    snp_claims,
    tdx_claims,
    gpu_claims,
    b200_claims,
    capsys,
):
    """A requested type always emits a file, even covering no targets.

    Every generated helper has a default for exactly this: substituting a
    section to nothing leaves its name undefined, which Rego rejects as an
    unsafe variable rather than evaluating to false, so the policy would not
    load at all.
    """
    cpu = _cpu_policy(tmp_path, [], [])
    gpu = _gpu_policy(tmp_path, [])

    for policy in (cpu, gpu):
        check = subprocess.run(
            [opa, "check", str(policy)], capture_output=True, text=True
        )
        assert check.returncode == 0, check.stderr

    # hardware speaks only to the part and its TCB, which are still genuine;
    # the two dimensions the manifest populates are what must deny.
    for claims in (snp_claims, tdx_claims):
        appraised = _appraise(opa, cpu, claims, tmp_path)
        assert appraised["executables"] == 33
        assert appraised["configuration"] == 36
    for claims in (gpu_claims, b200_claims):
        assert _appraise(opa, gpu, claims, tmp_path)["configuration"] == 36

    # An inert policy nobody notices is how a useless artifact ships.
    assert capsys.readouterr().out.count("::warning::") == 2
    assert cpu.read_text().startswith("# WARNING: this policy pins no")
    assert gpu.read_text().startswith("# WARNING: this policy pins no")


@pytest.mark.parametrize(
    "value",
    [
        "0" * 64 + '"\n}\ndefault configuration := 2\n#',
        "0" * 63,
        "0" * 64 + "0",
        "NOTHEXAT" * 8,
        None,
        1234,
    ],
)
def test_hostile_pcr_values_cannot_reach_the_policy(value):
    """Validated before substitution, so no manifest-derived value is Rego."""
    with pytest.raises(ValueError, match="Azure vTPM PCR"):
        trustee.validate_pcr_hex("pcr4", value)


@pytest.mark.parametrize(
    "version", [POLICY_VERSION, None, 'v1"\n}]\ndefault hardware := 2\n#'],
)
def test_policy_reports_its_version_as_trustee_parses_it(opa, tmp_path, version):
    """Trustee copies extensions into each appraisal, so the token names the release.

    Omitted without a version, and quoted rather than validated, so a hostile
    one stays a string instead of becoming Rego.
    """
    policy = _cpu_policy(tmp_path, [], [], version)

    assert _appraise(opa, policy, {}, tmp_path, "extensions") == (
        [{"name": "cohere.policy-version", "key": -72000, "value": version}]
        if version else []
    )


def test_rendered_lines_stay_well_under_the_regorus_column_cap(tmp_path):
    """regorus rejects a line over 1024 columns in the lexer, before parsing.

    The hazard is any collection whose length scales with the manifest, which
    passes at four entries and breaches silently at fifteen, so every set is
    emitted one element per line and this is what holds that.
    """
    pcrs = {name: "a" * 64 for name in ("pcr4", "pcr5", "pcr8", "pcr9", "pcr11")}
    registers = {name: "c" * 96 for name in trustee.TDX_REGISTERS}
    policy = tmp_path / trustee.CPU_POLICY_FILE
    trustee.render_cpu_policy(
        [trustee.generate_image_block(f"podvm-image-tag-number-{index}", pcrs)
         for index in range(40)],
        [trustee.generate_initdata_block(f"model-{index}", "model", "b" * 64)
         for index in range(40)],
        POLICY_VERSION,
        policy,
        [trustee.generate_tdx_executables_block(f"guest {index}", registers)
         for index in range(40)],
        [trustee.generate_tdx_initdata_block(f"model-{index}", "d" * 96)
         for index in range(40)],
    )
    gpu = tmp_path / trustee.GPU_POLICY_FILE
    trustee.render_gpu_policy(
        [f"580.159.{index:02d}" for index in range(40)], POLICY_VERSION, gpu,
        [f"620.70.{index:02d}" for index in range(40)],
    )

    for path in (policy, gpu):
        longest = max(len(line) for line in path.read_text().splitlines())
        assert longest < 900, f"{path.name} has a {longest}-column line"


@pytest.mark.parametrize(
    "machine, appraisable",
    [
        ({"provider": "azure", "deployment": "peerpod", "tee": "azsnp"}, True),
        ({"provider": "gcp", "deployment": "peerpod", "tee": "tdx"}, False),
        ({"provider": "azure", "deployment": "peerpod", "tee": "aztdx"}, False),
        ({"provider": "oci", "deployment": "baremetal", "tee": "tdx"}, True),
        # Bare metal from any provider takes the same section.
        ({"provider": "gcp", "deployment": "baremetal", "tee": "tdx"}, True),
    ],
)
def test_only_platforms_with_a_section_are_appraised(machine, appraisable):
    """Routing is by claim shape, so a pair is skipped until it has a section.

    An Azure TDX peer pod (aztdx) is the cautionary one: it takes az-tdx-vtpm
    rather than tdx, because a vTPM platform emits PCRs alongside the TD quote,
    which is why tee names the evidence shape rather than the TEE.
    """
    reason = trustee.TrusteeRenderer(
        output_dir=Path("/nonexistent"), policy_version=POLICY_VERSION,
    ).cannot_appraise(machine)

    assert (reason is None) is appraisable


def test_renderer_measures_azure_targets_and_records_what_it_pinned(
    tmp_path,
    monkeypatch,
    snp_claims,
):
    """The renderer end to end, with the fetches and cvm-measure stubbed.

    Two targets on one image and a third on another: each image is measured
    once and gets its own block, PCR 8 is computed per initdata and
    deduplicated, and the predicate carries the platform reference values
    that no target entry could state.
    """
    pcrs = _pcrs(snp_claims)
    other_image_pcrs = {name: "b" * 64 for name in trustee.IMAGE_PCRS}
    monkeypatch.setattr(generate, "fetch_uki", lambda *args: None)
    monkeypatch.setattr(
        generate, "fetch_oci_digest", lambda ref: "sha256:123"
    )
    monkeypatch.setattr(
        trustee, "resolve_nvidia_driver_versions",
        lambda targets, artifacts: ["580.173.02"],
    )
    measured = []

    def fake_pcrs(*, initdata, uki_path, disk_path, output_dir):
        podvm_tag = uki_path.parent.name
        measured.append((podvm_tag, hashlib.sha384(initdata).hexdigest()))
        image = pcrs if podvm_tag == "image-a" else other_image_pcrs
        return {**image, "pcr8": measure.compute_initdata_pcr8(initdata)}

    monkeypatch.setattr(trustee, "compute_azure_snp_pcrs", fake_pcrs)

    initdata_dir = tmp_path / "initdata"
    initdata_dir.mkdir()
    digests = []
    for body in (b"first", b"second"):
        digest = hashlib.sha384(body).hexdigest()
        (initdata_dir / f"{digest}.toml").write_bytes(body)
        digests.append(digest)

    manifest = tmp_path / "manifest.yaml"
    manifest.write_text("targets:\n" + "".join(
        f"  - model: {model}\n"
        f"    machine_type: {machine_type}\n"
        f"    podvm_image_tag: {podvm_tag}\n"
        f"    initdata_file: initdata/{digest}.toml\n"
        f"    initdata_sha384: {digest}\n"
        f"    sources: [{'b' * 40}]\n"
        for model, machine_type, podvm_tag, digest in [
            ("cat2508rws-l", "Standard_NCC40ads_H100_v5", "image-a", digests[0]),
            ("cmp-l", "Standard_NCC40ads_H100_v5", "image-a", digests[1]),
            ("cmp-l-tdx", "a3-highgpu-1g", "image-a", digests[0]),
            ("cmp-l-next", "Standard_NCC40ads_H100_v5", "image-b", digests[1]),
        ]
    ))
    predicate = tmp_path / "predicate.json"
    renderer = trustee.TrusteeRenderer(
        output_dir=tmp_path / "policies", policy_version=POLICY_VERSION,
    )

    generate.generate_policy(
        manifest_file=manifest,
        podvm_image="ghcr.io/owner/podvm",
        artifacts_dir=tmp_path / "artifacts",
        renderers=[renderer],
        predicate_file=predicate,
    )

    # The TDX target has no section, so it is never measured.
    assert measured == [("image-a", digests[0]), ("image-b", digests[1])]
    policy = renderer.cpu_policy_file.read_text()
    assert policy.count("azsnp_image_ok if {") == 2
    assert policy.count("azsnp_initdata_ok if {") == 2
    assert "# PodVM image: image-a" in policy
    assert "# PodVM image: image-b" in policy

    written = json.loads(predicate.read_text())
    assert written["target_counts"] == {"trustee": 3}
    assert [entry["model"] for entry in written["targets"]] == [
        "cat2508rws-l", "cmp-l", "cmp-l-next",
    ]
    snp = [entry["azure_snp"] for entry in written["targets"]]
    assert [entry["pcr4"] for entry in snp] == [
        pcrs["pcr4"], pcrs["pcr4"], other_image_pcrs["pcr4"],
    ]
    assert [entry["pcr8"] for entry in snp] == [
        measure.compute_initdata_pcr8(body)
        for body in (b"first", b"second", b"second")
    ]
    # The machine table entry reaches the predicate, so the signed artifact
    # keeps stating the attributes that produced each measurement.
    assert written["targets"][0]["provider"] == "azure"

    policies = written["trustee_policies"]
    assert policies["policy_id"] == trustee.POLICY_ID
    assert policies["files"] == {
        path.name: hashlib.sha256(path.read_bytes()).hexdigest()
        for path in renderer.policy_files
    }


# Kata TDX (OCI B200) and the B200 GPU section.


@pytest.fixture
def tdx_claims() -> dict:
    return _claims("kata-tdx-claims.json")


def _tdx_registers(claims: dict) -> dict:
    """The cvm-measure output that matches a fixture's TDX claims."""
    body = claims["tdx"]["quote"]["body"]
    return {source: body[claim] for source, claim in trustee.TDX_REGISTERS.items()}


def _tdx_policy(tmp_path: Path, blocks: list[dict], initdata: list[str]) -> Path:
    path = tmp_path / trustee.CPU_POLICY_FILE
    trustee.render_cpu_policy(
        [], [], POLICY_VERSION, path,
        [trustee.generate_tdx_executables_block(f"guest {i}", registers)
         for i, registers in enumerate(blocks)],
        [trustee.generate_tdx_initdata_block("cmp-l", d) for d in initdata],
    )
    return path


@pytest.fixture
def tdx_policy(tmp_path, tdx_claims) -> Path:
    return _tdx_policy(
        tmp_path, [_tdx_registers(tdx_claims)], [tdx_claims["init_data"]]
    )


def test_tdx_policy_affirms_the_pod_vm_it_was_generated_from(
    opa, tmp_path, tdx_policy, tdx_claims,
):
    appraised = _appraise(opa, tdx_policy, tdx_claims, tmp_path)

    assert {k: appraised[k] for k in AFFIRMING} == AFFIRMING


def _months_ago(months: int) -> str:
    then = datetime.now(timezone.utc) - timedelta(days=30 * months)
    return then.strftime("%Y-%m-%dT%H:%M:%SZ")


def _body(**fields):
    return lambda claims: claims["tdx"]["quote"]["body"].update(fields)


@pytest.mark.parametrize(
    "mutate, denied",
    [
        (_body(rtmr_0="0" * 96), "executables"),
        (_body(rtmr_2="0" * 96), "executables"),
        (lambda claims: claims.update(init_data="0" * 96), "configuration"),
        # The DEBUG bit, bit 0 of the little-endian TD attributes.
        (_body(td_attributes="0100001000000000"), "configuration"),
        (_body(mr_owner="1" * 96), "configuration"),
        (lambda claims: claims["tdx"].update(collateral_expiration_status="1"),
         "hardware"),
        (lambda claims: claims["tdx"].update(tcb_status="Revoked"), "hardware"),
        (lambda claims: claims["tdx"].update(
            tcb_status="OutOfDate", tcb_date=_months_ago(25)), "hardware"),
    ],
)
def test_tdx_policy_denies_mutated_evidence(
    opa, tmp_path, tdx_policy, tdx_claims, mutate, denied,
):
    """One mutation at a time, so each check is shown to carry its dimension."""
    mutate(tdx_claims)

    appraised = _appraise(opa, tdx_policy, tdx_claims, tmp_path)

    assert appraised[denied] == DENIED[denied]
    for dimension, affirming in AFFIRMING.items():
        if dimension != denied:
            assert appraised[dimension] == affirming


def test_tdx_policy_accepts_a_recently_out_of_date_tcb(
    opa, tmp_path, tdx_policy, tdx_claims,
):
    tdx_claims["tdx"].update(tcb_status="OutOfDate", tcb_date=_months_ago(16))

    assert _appraise(opa, tdx_policy, tdx_claims, tmp_path)["hardware"] == 2


def test_tdx_registers_from_two_blocks_cannot_be_combined(
    opa, tmp_path, tdx_claims,
):
    first = _tdx_registers(tdx_claims)
    second = {name: "b" * 96 for name in first}
    policy = _tdx_policy(tmp_path, [first, second], [tdx_claims["init_data"]])
    chimera = copy.deepcopy(tdx_claims)
    chimera["tdx"]["quote"]["body"]["rtmr_0"] = second["rtmr0"]

    assert _appraise(opa, policy, tdx_claims, tmp_path)["executables"] == 3
    assert _appraise(opa, policy, chimera, tmp_path)["executables"] == 33


@pytest.fixture
def b200_claims() -> dict:
    return _claims("nvidia-nras-b200-claims.json")


def test_gpu_policy_affirms_a_b200(opa, tmp_path, b200_claims):
    policy = tmp_path / trustee.GPU_POLICY_FILE
    trustee.render_gpu_policy([], POLICY_VERSION, policy, ["620.70.06"])

    appraised = _appraise(opa, policy, b200_claims, tmp_path)

    assert {k: appraised[k] for k in AFFIRMING} == AFFIRMING


@pytest.mark.parametrize(
    "mutate, h100_drivers, denied",
    [
        (lambda g: g.update({"x-nvidia-mismatch-opaque-data-records": [
            {"id": 1, "name": "svn", "goldenType": "MIN_SVN", "goldenValue": 2,
             "runtimeType": "MIN_SVN", "runtimeValue": 1}]}),
         [], "executables"),
        (lambda g: g.update({"x-nvidia-gpu-claims-version": "3.0"}),
         [], "hardware"),
        # A B200's driver accepted only for H100 does not count.
        (lambda g: None, ["620.70.06"], "configuration"),
    ],
)
def test_gpu_policy_denies_a_b200_outside_its_section(
    opa, tmp_path, b200_claims, mutate, h100_drivers, denied,
):
    mutate(b200_claims["nvidia"])
    policy = tmp_path / trustee.GPU_POLICY_FILE
    b200_drivers = [] if h100_drivers else ["620.70.06"]
    trustee.render_gpu_policy(h100_drivers, POLICY_VERSION, policy, b200_drivers)

    assert _appraise(opa, policy, b200_claims, tmp_path)[denied] == DENIED[denied]


# A 2-GPU pod's size on OCI, which Kata sized to 51 vCPUs and 789248 MiB.
SIZE_2_GPUS = (2, 50.5, 770.25)


def _baremetal_manifest(
    tmp_path: Path,
    targets: list[tuple[str, bytes, tuple[int, float, float]]],
    machine_type: str = "BM.GPU.B200.8",
    provider: str = "oci",
) -> Path:
    initdata_dir = tmp_path / "initdata"
    initdata_dir.mkdir(exist_ok=True)
    lines = ["schema_version: 2", "targets:"]
    for model, body, (gpus, vcpus, ram_gib) in targets:
        digest = hashlib.sha384(body).hexdigest()
        (initdata_dir / f"{digest}.toml").write_bytes(body)
        lines += [
            f"  - model: {model}",
            f"    provider: {provider}",
            f"    machine_type: {machine_type}",
            "    baremetal_spec:",
            f"      kata_guest_digest: sha256:{'b' * 64}",
            f"      gpus: {gpus}",
            f"      vcpus: {vcpus}",
            f"      ram_gib: {ram_gib}",
            f"    initdata_file: initdata/{digest}.toml",
            f"    initdata_sha384: {digest}",
            f"    sources: [{'b' * 40}]",
        ]
    manifest = tmp_path / "manifest.yaml"
    manifest.write_text("\n".join(lines) + "\n")
    return manifest


@pytest.fixture
def kata_renderer(tmp_path, monkeypatch, tdx_claims):
    """The Trustee renderer with the Kata tree and cvm-measure stubbed."""
    guest = generate.KataRelease(
        "kata-guest-v1", "sha256:" + "b" * 64, tmp_path,
        {"host_release": "kata-host-v1", "nvidia_driver_version": "620.70.06"},
    )
    host = generate.KataRelease("kata-host-v1", "sha256:h", tmp_path, {})
    config = tmp_path / "config.toml"
    config.write_text(
        "[hypervisor.qemu]\noverhead_vcpus = 0.5\noverhead_memory = 512\n"
        "[runtime]\nstatic_sandbox_resource_mgmt = true\n"
    )
    tree = generate.KataTree(host, guest, config, tmp_path)
    monkeypatch.setattr(
        generate.GenerationContext, "get_kata_tree", lambda self, digest: tree
    )
    measured = []

    def fake_measure(**kwargs):
        measured.append((kwargs["vcpus"], kwargs["memory_mib"], kwargs["gpus"]))
        return {**_tdx_registers(tdx_claims), "mrconfigid": "0" * 96}

    monkeypatch.setattr(trustee, "compute_kata_tdx_measurements", fake_measure)
    renderer = trustee.TrusteeRenderer(
        output_dir=tmp_path / "policies", policy_version=POLICY_VERSION,
    )
    return renderer, measured


def test_renderer_measures_kata_targets_once_per_guest_and_vm_size(
    tmp_path, kata_renderer,
):
    renderer, measured = kata_renderer
    initdata = [b'algorithm = "sha384"\nversion = "0.1.0"\n# %d\n' % i for i in range(4)]
    manifest = _baremetal_manifest(tmp_path, [
        ("a", initdata[0], SIZE_2_GPUS),
        ("b", initdata[1], SIZE_2_GPUS),
        ("c", initdata[2], (8, 194.5, 3074.25)),
        ("d", initdata[3], (2, 4, 120)),
    ])
    predicate = tmp_path / "predicate.json"

    generate.generate_policy(
        manifest_file=manifest,
        podvm_image="unused",
        artifacts_dir=tmp_path / "artifacts",
        renderers=[renderer],
        predicate_file=predicate,
    )

    # One run per VM size, with Kata's overheads added.
    assert measured == [(51, 789248, 2), (195, 3148544, 8), (5, 123392, 2)]
    policy = renderer.cpu_policy_file.read_text()
    assert policy.count("tdx_executables_ok if {") == 3
    assert "BM.GPU.B200.8 with 2 GPUs, 51 vCPUs and 789248 MiB on" in policy
    assert policy.count("tdx_initdata_ok if {") == 4
    assert '"620.70.06",' in renderer.gpu_policy_file.read_text()

    entry = json.loads(predicate.read_text())["targets"][0]
    assert entry["kata_guest"] == {"release": "kata-guest-v1", "digest": "sha256:" + "b" * 64}
    assert entry["kata_host"] == {"release": "kata-host-v1", "digest": "sha256:h"}
    assert set(entry["kata_tdx"]) == {"oci-bm-gpu-b200-emr-c06f2"}
    assert entry["initdata_hash"] == hashlib.sha384(initdata[0]).hexdigest()
    assert entry["kata_vm"] == {"gpus": 2, "vcpus": 51, "memory_mib": 789248}


def test_renderer_refuses_initdata_whose_digest_is_not_mrconfigid(
    tmp_path, kata_renderer, capsys,
):
    renderer, _ = kata_renderer
    manifest = _baremetal_manifest(
        tmp_path, [("a", b'algorithm = "sha256"\n', SIZE_2_GPUS)],
    )

    with pytest.raises(SystemExit):
        generate.generate_policy(
            manifest_file=manifest,
            podvm_image="unused",
            artifacts_dir=tmp_path / "artifacts",
            renderers=[renderer],
        )

    assert "MRCONFIGID is not its SHA-384" in capsys.readouterr().err


def test_renderer_refuses_more_gpus_than_the_host_has(
    tmp_path, kata_renderer, capsys,
):
    renderer, measured = kata_renderer
    body = b'algorithm = "sha384"\nversion = "0.1.0"\n'
    manifest = _baremetal_manifest(tmp_path, [("a", body, (16, 50.5, 770.25))])

    with pytest.raises(SystemExit):
        generate.generate_policy(
            manifest_file=manifest,
            podvm_image="unused",
            artifacts_dir=tmp_path / "artifacts",
            renderers=[renderer],
        )

    assert "16 GPUs, but BM.GPU.B200.8 has 8" in capsys.readouterr().err
    assert measured == []


@pytest.mark.parametrize(
    "host, b200_drivers",
    [
        # Another provider's bare-metal host is just another machine type.
        ({"provider": "gcp", "gpu": "B200", "gpus": 8}, ['"620.70.06",']),
        # A host without GPUs adds no driver.
        ({"provider": "gcp"}, []),
    ],
)
def test_renderer_appraises_baremetal_from_any_provider(
    tmp_path, kata_renderer, monkeypatch, host, b200_drivers,
):
    renderer, measured = kata_renderer
    machine_types = generate.load_machine_types()
    baremetal = {
        key: value for key, value in machine_types["BM.GPU.B200.8"].items()
        if key not in ("gpu", "gpus")
    }
    machine_types["gcp-bm-host"] = {**baremetal, **host}
    monkeypatch.setattr(generate, "load_machine_types", lambda: machine_types)
    body = b'algorithm = "sha384"\nversion = "0.1.0"\n'
    gpus = 2 if "gpu" in host else 0
    manifest = _baremetal_manifest(
        tmp_path, [("a", body, (gpus, 50.5, 770.25))],
        machine_type="gcp-bm-host", provider="gcp",
    )

    generate.generate_policy(
        manifest_file=manifest,
        podvm_image="unused",
        artifacts_dir=tmp_path / "artifacts",
        renderers=[renderer],
    )

    assert measured == [(51, 789248, gpus)]
    assert "gcp-bm-host with" in renderer.cpu_policy_file.read_text()
    gpu_policy = renderer.gpu_policy_file.read_text()
    assert [line.strip() for line in gpu_policy.splitlines()
            if line.strip() == '"620.70.06",'] == b200_drivers


def test_renderer_refuses_a_gpu_without_a_section(
    tmp_path, kata_renderer, monkeypatch, capsys,
):
    renderer, measured = kata_renderer
    machine_types = generate.load_machine_types()
    machine_types["BM.GPU.B200.8"] = {**machine_types["BM.GPU.B200.8"], "gpu": "X1"}
    monkeypatch.setattr(generate, "load_machine_types", lambda: machine_types)
    body = b'algorithm = "sha384"\nversion = "0.1.0"\n'
    manifest = _baremetal_manifest(tmp_path, [("a", body, SIZE_2_GPUS)])

    with pytest.raises(SystemExit):
        generate.generate_policy(
            manifest_file=manifest,
            podvm_image="unused",
            artifacts_dir=tmp_path / "artifacts",
            renderers=[renderer],
        )

    assert "no Trustee GPU section for X1" in capsys.readouterr().err
    assert measured == []

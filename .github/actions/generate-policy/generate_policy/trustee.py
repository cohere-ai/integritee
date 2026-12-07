"""The Trustee renderer: Azure SEV-SNP peer pods and bare-metal Kata TDX
targets measured with cvm-measure.

Emits the pair of Rego files that Trustee's attestation service loads, one
per TEE class. Nothing is uploaded anywhere: these ship as release assets
covered by the same Sigstore attestation as the ITA policy.

Unlike ITA, which appraises one evidence shape, Trustee routes evidence to a
verifier per attester and each verifier's claims land under its own input
key. So the CPU policy is sectioned by attester and a target's machine type,
by its (deployment, tee) pair, decides which section its reference values go
in: az-snp-vtpm and tdx today. Adding one means a row in ATTESTERS, a
placeholder pair in the template, and a block builder here.
"""

from __future__ import annotations

import hashlib
import json
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from .fetch import KataRelease
from .generate import (
    GenerationContext,
    PodVMArtifact,
    RenderResult,
    ResolvedTarget,
    resolve_nvidia_driver_versions,
    to_nvat_driver_version,
)
from .measure import (
    compute_azure_snp_pcrs,
    compute_initdata_pcr8,
    compute_kata_tdx_measurements,
    kata_vm_size,
)

CPU_TEMPLATE = Path(__file__).parent / "trustee-cpu-template.rego"
GPU_TEMPLATE = Path(__file__).parent / "trustee-gpu-template.rego"

# Trustee resolves a policy as {dir}/{policy_id}_{tee_class}.rego, so the
# prefix is half of a contract whose other half is the policy id a deployment
# is configured with. It is a constant rather than an action input for that
# reason: a caller-chosen value would only invite the two to drift.
POLICY_ID = "trustee_policy"
CPU_POLICY_FILE = f"{POLICY_ID}_cpu.rego"
GPU_POLICY_FILE = f"{POLICY_ID}_gpu.rego"

# Which Trustee verifier produced a target's evidence, and so which input key
# and template section its reference values belong to, by the machine type's
# (deployment, tee). The tee names the evidence shape, not just the TEE: Azure
# wraps SEV-SNP in a vTPM (azsnp), and an Azure TDX peer pod would be aztdx
# (az-tdx-vtpm) rather than tdx. A GCP peer pod's plain TD quote is
# (peerpod, tdx), which has no section yet. Adding one means confirming which
# verifier upstream routes its evidence to.
ATTESTERS = {
    ("peerpod", "azsnp"): "az-snp-vtpm",
    ("baremetal", "tdx"): "tdx",
}
# The GPU policy's sections, by machine type gpu.
GPU_SECTIONS = ("H100", "B200")

AZSNP = "az-snp-vtpm"
TDX = "tdx"

# Which registers make up an image's identity, and what az-snp-vtpm calls each
# one. Mapped explicitly because getting it wrong yields a policy that compiles
# and silently never matches.
#
# The zero padding is Trustee's claim spelling rather than a TPM convention, so
# it is translated here instead of upstream: cvm-measure names its output after
# the hardware, as it does with mrtd and rtmr0 on the TDX side.
IMAGE_PCRS = {
    "pcr4": "pcr04",
    "pcr5": "pcr05",
    "pcr9": "pcr09",
    "pcr11": "pcr11",
}
INITDATA_PCR = "pcr8"

POLICY_VERSION_PLACEHOLDER = "${POLICY_VERSION_EXTENSION}"

IMAGE_PLACEHOLDER = "${AZSNP_IMAGE_BLOCKS}"
INITDATA_PLACEHOLDER = "${AZSNP_INITDATA_BLOCKS}"
TDX_EXECUTABLES_PLACEHOLDER = "${TDX_EXECUTABLES_BLOCKS}"
TDX_INITDATA_PLACEHOLDER = "${TDX_INITDATA_BLOCKS}"
CPU_PLACEHOLDERS = (
    POLICY_VERSION_PLACEHOLDER,
    IMAGE_PLACEHOLDER,
    INITDATA_PLACEHOLDER,
    TDX_EXECUTABLES_PLACEHOLDER,
    TDX_INITDATA_PLACEHOLDER,
)

H100_DRIVER_VERSIONS_PLACEHOLDER = "${H100_DRIVER_VERSIONS}"
B200_DRIVER_VERSIONS_PLACEHOLDER = "${B200_DRIVER_VERSIONS}"
GPU_PLACEHOLDERS = (
    POLICY_VERSION_PLACEHOLDER,
    H100_DRIVER_VERSIONS_PLACEHOLDER,
    B200_DRIVER_VERSIONS_PLACEHOLDER,
)

# The cvm-measure registers a Kata TD's executables block asserts, and what
# the tdx verifier names each under quote.body. MRCONFIGID is left out: it is
# the initdata digest, asserted through init_data claim promoted by Trustee.
TDX_REGISTERS = {
    "mrtd": "mr_td",
    "rtmr0": "rtmr_0",
    "rtmr1": "rtmr_1",
    "rtmr2": "rtmr_2",
}

# Azure vTPM PCRs are SHA-256, so 64 hex characters. Never confuse these with
# the SNP report's launch measurement, which is base64 of 48 bytes: SEV-SNP
# has no PCRs.
PCR_RE = re.compile(r"^[0-9a-f]{64}$")
# TDX registers are SHA-384, so 96 hex characters.
TDX_REGISTER_RE = re.compile(r"^[0-9a-f]{96}$")

def empty_policy_header(covered: str) -> str:
    """Say so in the file itself, since an inert policy is easy to miss."""
    return (
        f"# WARNING: this policy pins no {covered}, because no manifest target\n"
        "# reached it. Every generated section is empty, so it admits nothing.\n"
        "\n"
    )


def validate_pcr_hex(field_name: str, value: object) -> str:
    if not isinstance(value, str) or not PCR_RE.fullmatch(value):
        raise ValueError(f"invalid or missing Azure vTPM PCR: {field_name}")
    return value


def validate_tdx_register(field_name: str, value: object) -> str:
    if not isinstance(value, str) or not TDX_REGISTER_RE.fullmatch(value):
        raise ValueError(f"invalid or missing TDX register: {field_name}")
    return value


def generate_policy_version_extension(policy_version: str | None) -> str:
    """Emit the version as an extensions entry, or nothing without one.

    Left out rather than given a sentinel, so a token never carries a value
    that looks like a version but is not one.
    """
    if not policy_version:
        return ""
    return "\n".join([
        "\t{",
        '\t\t"name": "cohere.policy-version",',
        '\t\t"key": -72000,', # private use in the CWT claims registry
        f'\t\t"value": {json.dumps(policy_version)},',
        "\t},",
    ])


def generate_driver_versions_block(versions: list[str]) -> str:
    return "\n".join(f"\t{json.dumps(version)}," for version in versions)


def generate_image_block(podvm_tag: str, pcrs: dict) -> str:
    """Emit one image's four registers as a single conjunctive rule.

    Fused rather than split per register because all four are measured from
    one disk.raw. Separate rules would each be satisfiable independently, with
    nothing recording which definition satisfied which, so they would admit
    one image's UKI beside another's partition table: a disk that has never
    existed.
    """
    lines = [f"# PodVM image: {podvm_tag}", "azsnp_image_ok if {"]
    for source, claim in IMAGE_PCRS.items():
        value = validate_pcr_hex(source, pcrs.get(source))
        lines.append(f"\tazsnp.tpm.{claim} == {json.dumps(value)}")
    lines.append("}")
    return "\n".join(lines)


def generate_initdata_block(model: str, initdata_label: str, pcr8: str) -> str:
    pcr8 = validate_pcr_hex(INITDATA_PCR, pcr8)
    return "\n".join([
        f"# Model: {model} (Initdata: {initdata_label})",
        "azsnp_initdata_ok if {",
        f"\tinput.init_data == {json.dumps(pcr8)}",
        "}",
    ])


def generate_tdx_executables_block(label: str, registers: dict) -> str:
    """Emit one Kata TD's boot registers as a single conjunctive rule.

    Fused because no register belongs to the host or the guest alone: RTMR0
    covers the host's OVMF and QEMU but also the guest's disks, through the
    device layout, so split rules would admit combinations never booted.
    """
    lines = [f"# {label}", "tdx_executables_ok if {"]
    for source, claim in TDX_REGISTERS.items():
        value = validate_tdx_register(source, registers.get(source))
        lines.append(f"\ttdx.quote.body.{claim} == {json.dumps(value)}")
    lines.append("}")
    return "\n".join(lines)


def generate_tdx_initdata_block(model: str, digest: str) -> str:
    digest = validate_tdx_register("mrconfigid", digest)
    return "\n".join([
        f"# Model: {model}",
        "tdx_initdata_ok if {",
        f"\tinput.init_data == {json.dumps(digest)}",
        "}",
    ])


def render_cpu_policy(
    image_blocks: list[str],
    initdata_blocks: list[str],
    policy_version: str | None,
    output_path: Path,
    tdx_executables_blocks: list[str] = (),
    tdx_initdata_blocks: list[str] = (),
) -> None:
    """Render the CPU policy, which is mandatory for every appraised peer."""
    policy = _substitute(CPU_TEMPLATE, CPU_PLACEHOLDERS, {
        POLICY_VERSION_PLACEHOLDER:
            generate_policy_version_extension(policy_version),
        IMAGE_PLACEHOLDER: "\n\n".join(image_blocks),
        INITDATA_PLACEHOLDER: "\n\n".join(initdata_blocks),
        TDX_EXECUTABLES_PLACEHOLDER: "\n\n".join(tdx_executables_blocks),
        TDX_INITDATA_PLACEHOLDER: "\n\n".join(tdx_initdata_blocks),
    })

    if not image_blocks and not tdx_executables_blocks:
        print(
            "::warning::Trustee CPU policy matched no targets; "
            "it admits nothing"
        )
        policy = empty_policy_header("pod VM image or Kata guest") + policy

    _write(output_path, policy)
    print(
        f"Generated Trustee CPU policy with {len(image_blocks)} Azure image "
        f"block(s), {len(tdx_executables_blocks)} TDX executables block(s) "
        f"and {len(initdata_blocks) + len(tdx_initdata_blocks)} initdata "
        f"block(s) -> {output_path}"
    )


def render_gpu_policy(
    h100_driver_versions: list[str],
    policy_version: str | None,
    output_path: Path,
    b200_driver_versions: list[str] = (),
) -> None:
    """Render the GPU policy, which is consulted per TEE class.

    Rendered whether or not any target has a GPU: Trustee treats a missing
    non-CPU policy as acceptable, so omitting the file would quietly stop the
    GPU being appraised rather than fail.
    """
    policy = _substitute(GPU_TEMPLATE, GPU_PLACEHOLDERS, {
        POLICY_VERSION_PLACEHOLDER:
            generate_policy_version_extension(policy_version),
        H100_DRIVER_VERSIONS_PLACEHOLDER:
            generate_driver_versions_block(h100_driver_versions),
        B200_DRIVER_VERSIONS_PLACEHOLDER:
            generate_driver_versions_block(b200_driver_versions),
    })

    if not h100_driver_versions and not b200_driver_versions:
        print(
            "::warning::Trustee GPU policy accepts no driver version; "
            "it admits nothing"
        )
        policy = empty_policy_header("NVIDIA driver version") + policy

    _write(output_path, policy)
    print(
        f"Generated Trustee GPU policy "
        f"(H100 drivers={', '.join(h100_driver_versions) or 'none'}, "
        f"B200 drivers={', '.join(b200_driver_versions) or 'none'}) "
        f"-> {output_path}"
    )


def _substitute(
    template_path: Path,
    placeholders: tuple[str, ...],
    values: dict[str, str],
) -> str:
    template = template_path.read_text()
    for placeholder in placeholders:
        if placeholder not in template:
            raise ValueError(
                f"{template_path.name} does not contain {placeholder}"
            )
        template = template.replace(placeholder, values[placeholder])
    return template


def _write(output_path: Path, policy: str) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(policy)


@dataclass
class TrusteeRenderer:
    """Renders the Rego policy pair a Trustee attestation service loads."""

    name = "trustee"

    # Run configuration.
    output_dir: Path
    policy_version: str | None

    # Per-run cache of the image registers by PodVM tag. Only PCR 8 depends on
    # initdata, so each image is measured once however many targets use it.
    _image_pcrs: dict[str, dict] = field(
        default_factory=dict, init=False, repr=False
    )
    # Per-run cache of Kata TDX registers by (guest digest, machine type,
    # platform variant), which are all that determine them.
    _kata_registers: dict[tuple, dict] = field(
        default_factory=dict, init=False, repr=False
    )

    @property
    def cpu_policy_file(self) -> Path:
        return self.output_dir / CPU_POLICY_FILE

    @property
    def gpu_policy_file(self) -> Path:
        return self.output_dir / GPU_POLICY_FILE

    @property
    def policy_files(self) -> list[Path]:
        return [self.cpu_policy_file, self.gpu_policy_file]

    def cannot_appraise(self, machine: dict) -> str | None:
        if (machine["deployment"], machine["tee"]) in ATTESTERS:
            return None
        return (
            f"no Trustee section for ({machine['deployment']}, {machine['tee']})"
        )

    def render(
        self,
        targets: list[ResolvedTarget],
        context: GenerationContext,
    ) -> RenderResult:
        image_blocks: list[str] = []
        initdata_blocks: list[str] = []
        seen_images: set[str] = set()
        seen_initdata: set[str] = set()
        predicate_targets: dict[int, dict] = {}

        tdx_executables_blocks: list[str] = []
        tdx_initdata_blocks: list[str] = []
        seen_tdx: set[tuple] = set()
        driver_versions: dict[str, set[str]] = {gpu: set() for gpu in GPU_SECTIONS}

        for resolved in targets:
            gpu = resolved.machine.get("gpu")
            if gpu is not None and gpu not in GPU_SECTIONS:
                raise ValueError(
                    f"{resolved.target['model']}: no Trustee GPU section for "
                    f"{gpu}"
                )
            attester = ATTESTERS[
                (resolved.machine["deployment"], resolved.machine["tee"])
            ]
            if attester == TDX:
                variants, entry, guest = self._measure_kata_target(
                    resolved, context
                )
                predicate_targets[resolved.index] = entry
                if gpu is not None and entry["kata_vm"]["gpus"]:
                    driver_versions[gpu].add(to_nvat_driver_version(
                        guest.info["nvidia_driver_version"]
                    ))
                vm = entry["kata_vm"]
                shape = (vm["gpus"], vm["vcpus"], vm["memory_mib"])
                for variant, registers in variants.items():
                    key = (
                        guest.digest, resolved.target["machine_type"], shape,
                        variant,
                    )
                    if key not in seen_tdx:
                        seen_tdx.add(key)
                        tdx_executables_blocks.append(
                            generate_tdx_executables_block(
                                f"Kata guest {guest.tag} on "
                                f"{guest.info['host_release']}, "
                                f"{resolved.target['machine_type']} with "
                                f"{shape[0]} GPUs, {shape[1]} vCPUs and "
                                f"{shape[2]} MiB on {variant}",
                                registers,
                            )
                        )
                digest = resolved.target["initdata_sha384"]
                if digest not in seen_initdata:
                    seen_initdata.add(digest)
                    tdx_initdata_blocks.append(generate_tdx_initdata_block(
                        resolved.target["model"], digest,
                    ))
                continue
            # A target reaching here already resolved to an attester, so
            # anything else is a section that was mapped without being written.
            if attester != AZSNP:
                raise ValueError(f"no block builder for attester {attester}")

            pcrs, entry = self._measure_target(resolved, context)
            predicate_targets[resolved.index] = entry
            if gpu is not None:
                driver_versions[gpu].update(resolve_nvidia_driver_versions(
                    [resolved.target], context.artifacts_dir,
                ))

            podvm_tag = resolved.target["peerpod_spec"]["podvm_image_tag"]
            if podvm_tag not in seen_images:
                seen_images.add(podvm_tag)
                image_blocks.append(generate_image_block(podvm_tag, pcrs))

            pcr8 = pcrs.get(INITDATA_PCR)
            if pcr8 not in seen_initdata:
                seen_initdata.add(pcr8)
                initdata_blocks.append(generate_initdata_block(
                    resolved.target["model"],
                    resolved.target.get("initdata_sha384", "unknown")[:12],
                    pcr8,
                ))

        render_cpu_policy(
            image_blocks,
            initdata_blocks,
            self.policy_version,
            self.cpu_policy_file,
            tdx_executables_blocks,
            tdx_initdata_blocks,
        )
        render_gpu_policy(
            sorted(driver_versions["H100"]),
            self.policy_version,
            self.gpu_policy_file,
            sorted(driver_versions["B200"]),
        )

        return RenderResult(
            outputs={
                "trustee-cpu-policy-file": str(self.cpu_policy_file),
                "trustee-gpu-policy-file": str(self.gpu_policy_file),
                # How a consumer learns which directory to configure. Sharing
                # it with the ITA policy is safe, since Trustee builds exact
                # paths from the policy id and tee class and never reads a file
                # carrying another prefix.
                "trustee-policy-dir": str(self.output_dir),
            },
            predicate_targets=predicate_targets,
            predicate_metadata={"trustee_policies": self._describe_policies()},
        )

    def _measure_kata_target(
        self,
        resolved: ResolvedTarget,
        context: GenerationContext,
    ) -> tuple[dict[str, dict], dict, KataRelease]:
        """Measure a Kata TDX target on each of its machine type's platforms.

        Kata sizes the VM from the target's GPUs, vCPUs and memory, plus the
        overheads in the host release's config, so results are shared by every
        target on the same guest, machine type and VM size. MRCONFIGID is not
        measured: Kata sets it to the initdata digest, which for a sha384
        initdata is the target's initdata_sha384.
        """
        target, machine = resolved.target, resolved.machine
        print(f"\n{'=' * 60}")
        print(f"Target {resolved.index}: {target['model']}")
        print(f"{'=' * 60}")

        initdata = context.get_initdata(target)
        algorithm = tomllib.loads(initdata.decode()).get("algorithm")
        if algorithm != "sha384":
            raise ValueError(
                f"{target['model']}: initdata declares algorithm "
                f"{algorithm!r}, so MRCONFIGID is not its SHA-384"
            )
        spec = target["baremetal_spec"]
        gpus = spec["gpus"]
        if gpus > machine.get("gpus", 0):
            raise ValueError(
                f"{target['model']}: {gpus} GPUs, but {target['machine_type']} "
                f"has {machine.get('gpus', 0)}"
            )
        tree = context.get_kata_tree(spec["kata_guest_digest"])
        vcpus, memory_mib = kata_vm_size(
            tree.kata_config, spec["vcpus"], spec["ram_gib"],
        )

        variants: dict[str, dict] = {}
        for platform in machine["platforms"]:
            key = (
                tree.guest.digest, target["machine_type"], gpus, vcpus,
                memory_mib, platform["name"],
            )
            registers = self._kata_registers.get(key)
            if registers is None:
                kata = context.artifacts_dir / "kata"
                platform_file = kata / "platforms" / f"{platform['name']}.json"
                platform_file.parent.mkdir(parents=True, exist_ok=True)
                platform_file.write_text(json.dumps(platform, indent=2) + "\n")
                measured = compute_kata_tdx_measurements(
                    kata_config=tree.kata_config,
                    kata_dir=tree.kata_dir,
                    platform_file=platform_file,
                    vcpus=vcpus,
                    memory_mib=memory_mib,
                    gpus=gpus,
                    output_dir=kata / "measurements" / "-".join(
                        [
                            tree.guest.digest.removeprefix("sha256:")[:12],
                            *map(str, key[1:]),
                        ]
                    ),
                )
                registers = {
                    name: validate_tdx_register(name, measured.get(name))
                    for name in TDX_REGISTERS
                }
                self._kata_registers[key] = registers
            else:
                print(
                    f"  Reusing Kata TDX registers for {key[1]} with {gpus} "
                    f"GPUs, {vcpus} vCPUs and {memory_mib} MiB on {key[5]}"
                )
            variants[platform["name"]] = registers

        return variants, {
            **target,
            **machine,
            "kata_vm": {"gpus": gpus, "vcpus": vcpus, "memory_mib": memory_mib},
            "kata_host": {
                "release": tree.host.tag, "digest": tree.host.digest,
            },
            "kata_guest": {
                "release": tree.guest.tag, "digest": tree.guest.digest,
            },
            "initdata_hash": target["initdata_sha384"],
            "kata_tdx": variants,
        }, tree.guest

    def _describe_policies(self) -> dict:
        """What the signed predicate records about this pair of policies.

        A digest per file so the predicate says which released asset it is
        describing.
        """
        return {
            "policy_id": POLICY_ID,
            "files": {
                path.name: hashlib.sha256(path.read_bytes()).hexdigest()
                for path in self.policy_files
            },
        }

    def _get_image_pcrs(
        self,
        podvm_tag: str,
        podvm: PodVMArtifact,
        initdata: bytes,
        pcr8: str,
        output_dir: Path,
    ) -> dict:
        image_pcrs = self._image_pcrs.get(podvm_tag)
        if image_pcrs is not None:
            print(f"  Reusing image PCRs for {podvm_tag}")
            return image_pcrs

        print(f"  Computing image PCRs for {podvm_tag}...")
        computed = compute_azure_snp_pcrs(
            initdata=initdata,
            uki_path=podvm.uki_path / "BOOTX64.EFI",
            disk_path=podvm.uki_path / "disk.tar.gz",
            output_dir=output_dir,
        )
        # Every other target's PCR 8 comes from compute_initdata_pcr8 alone,
        # so it has to agree with cvm-measure on the one target measured.
        if computed.get(INITDATA_PCR) != pcr8:
            raise ValueError(
                f"{podvm_tag}: cvm-measure PCR 8 disagrees with the initdata "
                "extend computed for it"
            )
        image_pcrs = {
            name: value
            for name, value in computed.items()
            if name != INITDATA_PCR
        }
        self._image_pcrs[podvm_tag] = image_pcrs
        return image_pcrs

    def _measure_target(
        self,
        resolved: ResolvedTarget,
        context: GenerationContext,
    ) -> tuple[dict, dict]:
        target = resolved.target
        model = target["model"]
        podvm_tag = target["peerpod_spec"]["podvm_image_tag"]

        print(f"\n{'=' * 60}")
        print(f"Target {resolved.index}: {model}")
        print(f"{'=' * 60}")

        podvm = context.get_podvm(podvm_tag)
        try:
            initdata = context.get_initdata(target)
        except ValueError as error:
            raise ValueError(f"{model}: {error}") from error

        output_dir = (
            context.artifacts_dir / f"target-{resolved.index}" / "azure-snp"
        )
        pcr8 = compute_initdata_pcr8(initdata)
        pcrs = {
            **self._get_image_pcrs(podvm_tag, podvm, initdata, pcr8, output_dir),
            INITDATA_PCR: pcr8,
        }
        output_dir.mkdir(parents=True, exist_ok=True)
        (output_dir / "initdata.toml").write_bytes(initdata)
        (output_dir / "measurements.json").write_text(
            json.dumps(pcrs, indent=2) + "\n"
        )

        return pcrs, {
            **target,
            **resolved.machine,
            "podvm_image": podvm.ref,
            "podvm_digest": podvm.digest,
            "initdata_hash": target["initdata_sha384"],
            "azure_snp": pcrs,
        }

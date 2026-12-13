"""Compute a single target's measurements using cvm-measure.

One function per cvm-measure subcommand rather than one parameterized by TEE:
the subcommands do not take the same inputs, because the registers they predict
are not derived from the same things.
"""

from __future__ import annotations

import hashlib
import json
import math
import struct
import subprocess
import sys
import tomllib
from pathlib import Path


def compute_initdata_rtmr3(initdata: bytes) -> str:
    """Compute the single RTMR3 extend performed for CoCo initdata."""
    initdata_digest = hashlib.sha384(initdata).digest()
    return hashlib.sha384(bytes(48) + initdata_digest).hexdigest()


def compute_initdata_pcr8(initdata: bytes) -> str:
    """Compute the single Azure vTPM PCR 8 extend performed for CoCo initdata.

    PCR 8 is SHA-256, so the sha384 digest is cut to its first 32 bytes.
    """
    initdata_digest = hashlib.sha384(initdata).digest()
    return hashlib.sha256(bytes(32) + initdata_digest[:32]).hexdigest()


def resolve_initdata(target: dict, manifest_file: Path) -> bytes:
    """Load and verify file-backed target initdata."""
    if "initdata_b64" in target:
        raise ValueError("initdata_b64 is not supported")

    digest = target.get("initdata_sha384")
    relative = target.get("initdata_file")
    expected_relative = f"initdata/{digest}.toml"
    if (
        not isinstance(digest, str)
        or len(digest) != 96
        or any(character not in "0123456789abcdef" for character in digest)
        or relative != expected_relative
    ):
        raise ValueError("target has invalid file-backed initdata")

    initdata_path = manifest_file.parent / expected_relative
    if not initdata_path.is_file():
        raise ValueError(f"initdata file does not exist: {relative}")
    initdata = initdata_path.read_bytes()
    actual_digest = hashlib.sha384(initdata).hexdigest()
    if actual_digest != digest:
        raise ValueError(
            f"initdata digest mismatch: expected {digest}, got {actual_digest}"
        )
    return initdata


def compute_tdx_measurements(
    ram_gib: int,
    initdata: bytes,
    firmware_path: Path,
    baseline_path: Path,
    uki_path: Path,
    disk_path: Path,
    output_dir: Path,
) -> dict:
    """Compute TDX measurements and write measurements.json."""
    output_dir.mkdir(parents=True, exist_ok=True)

    initdata_toml = output_dir / "initdata.toml"
    initdata_toml.write_bytes(initdata)

    return _run_cvm_measure([
        "cvm-measure", "tdx",
        "--firmware", str(firmware_path),
        "--uki", str(uki_path),
        "--disk", str(disk_path),
        "--baseline", str(baseline_path),
        "--ram", str(ram_gib),
        "--initdata", str(initdata_toml),
        "--output-format", "json",
    ], output_dir)


def compute_azure_snp_pcrs(
    initdata: bytes,
    uki_path: Path,
    disk_path: Path,
    output_dir: Path,
) -> dict:
    """Compute Azure SEV-SNP vTPM PCRs and write measurements.json.

    No firmware and no baseline, unlike the TDX path: Azure publishes no
    firmware blob, and every register this predicts is a function of the image
    bytes or of the initdata. Guest memory does not enter into it either, so
    no --ram.
    """
    output_dir.mkdir(parents=True, exist_ok=True)

    initdata_toml = output_dir / "initdata.toml"
    initdata_toml.write_bytes(initdata)

    return _run_cvm_measure([
        "cvm-measure", "azure-snp",
        "--uki", str(uki_path),
        "--disk", str(disk_path),
        "--initdata", str(initdata_toml),
        "--output-format", "json",
    ], output_dir)


def kata_vm_size(
    kata_config: Path, vcpus: float, ram_gib: float,
) -> tuple[int, int]:
    """The vCPUs and MiB of memory Kata gives QEMU for a pod of this size.

    Follows runtime-rs's static sandbox sizing (resource/src/cpu_mem/
    initial_size.rs) and its -smp (hypervisor/src/qemu/cmdline_generator.rs).
    Kata adds overhead_vcpus and overhead_memory from its config to the pod's
    limits, floors memory to whole MiB and rounds it up to an even MiB, and
    passes QEMU the vCPUs rounded up. Kata holds vCPUs as f32, so they are
    summed in f32.
    """
    config = _load_kata_config(kata_config)
    runtime = config.get("runtime", {})
    if runtime.get("static_sandbox_resource_mgmt") is not True:
        raise ValueError(
            f"{kata_config}: static_sandbox_resource_mgmt is not true, so Kata "
            "does not size the VM from the pod's limits"
        )
    hypervisor = config["hypervisor"][runtime.get("hypervisor_name", "qemu")]
    for key in ("overhead_vcpus", "overhead_memory"):
        if key not in hypervisor:
            raise ValueError(f"{kata_config}: {key} is not set")

    total_vcpus = _f32(_f32(hypervisor["overhead_vcpus"]) + _f32(vcpus))
    ram_mib = math.floor(ram_gib * 1024)
    ram_mib += ram_mib % 2
    return (
        math.ceil(max(total_vcpus, 1.0)),
        hypervisor["overhead_memory"] + ram_mib,
    )


def _f32(value: float) -> float:
    return struct.unpack("f", struct.pack("f", value))[0]


def _load_kata_config(path: Path) -> dict:
    """A Kata config with its config.d drop-ins merged over it in name order,
    as Kata and cvm-measure read it.

    Kept here rather than imported from cvm-measure, whose internals aren't an
    API, so sizing and its tests don't need cvm-measure installed."""
    config = tomllib.loads(path.read_text())
    drop_in_dir = path.parent / "config.d"
    if drop_in_dir.is_dir():
        for drop_in in sorted(drop_in_dir.glob("*.toml")):
            config = _merge(config, tomllib.loads(drop_in.read_text()))
    return config


def _merge(base: dict, over: dict) -> dict:
    merged = dict(base)
    for key, value in over.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def compute_kata_tdx_measurements(
    kata_config: Path,
    kata_dir: Path,
    platform_file: Path,
    vcpus: int,
    ram_mib: int,
    gpus: int,
    output_dir: Path,
) -> dict:
    """Compute a Kata TDX pod VM's registers and write measurements.json.

    No initdata: MRCONFIGID is the initdata's digest itself, so it needs no
    measuring.
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    return _run_cvm_measure([
        "cvm-measure", "kata-tdx",
        "--kata-config", str(kata_config),
        "--kata-dir", str(kata_dir),
        "--platform", str(platform_file),
        "--vcpus", str(vcpus),
        "--memory-mib", str(ram_mib),
        "--gpus", str(gpus),
        "--output-format", "json",
    ], output_dir)


def _run_cvm_measure(cmd: list[str], output_dir: Path) -> dict:
    print(f"  $ {' '.join(cmd)}")
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, check=True)
    except subprocess.CalledProcessError as exc:
        if exc.stdout:
            print(exc.stdout, file=sys.stdout)
        if exc.stderr:
            print(exc.stderr, file=sys.stderr)
        raise

    measurements_file = output_dir / "measurements.json"
    measurements_file.write_text(result.stdout)

    measurements = json.loads(result.stdout)
    print(f"  Measurements: {json.dumps(measurements, indent=2)}")
    return measurements

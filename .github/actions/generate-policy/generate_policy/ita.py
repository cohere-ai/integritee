"""The ITA renderer: GCP TDX peer pods measured with cvm-measure tdx, and Kata
TDX bare metal measured with cvm-measure kata-tdx.

Everything narrower than the shared pipeline lives here: the TDX evidence
filter, the versioned baseline and OVMF firmware fetches that only a GCP
measurement needs, and the Rego this service accepts. ITA enforces a
restricted Rego subset, so prefer constructs the template has already
shipped over ones that merely ought to work.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import uuid
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path

from .fetch import fetch_baseline_variants, fetch_firmware
from .generate import (
    KATA_TDX_REGISTERS,
    GenerationContext,
    RenderResult,
    ResolvedTarget,
    resolve_nvidia_driver_versions,
    to_nvat_driver_version,
    validate_tdx_register,
)
from .measure import compute_initdata_rtmr3, compute_tdx_measurements

TEMPLATE = Path(__file__).parent / "ita-template.rego"
RP_TEMPLATE = Path(__file__).parent / "ita-rp-template.rego"

# The action names its own output. For ITA the name only has to be stable, so
# that the release workflow and prepare-assets have nothing to keep in
# agreement.
POLICY_FILE = "ita_policy.rego"
RP_POLICY_FILE = "ita_rp_policy.rego"
RIMS_FILE = "ita_rims.json"

NONCE_PLACEHOLDER = "${POLICY_NONCE}"
RIM_NAMESPACE_PLACEHOLDER = "${RIM_NAMESPACE}"
GCP_RTMR3_RIM_NAMES_PLACEHOLDER = "${GCP_RTMR3_RIM_NAMES}"
KATA_MRCONFIGID_RIM_NAMES_PLACEHOLDER = "${KATA_MRCONFIGID_RIM_NAMES}"
POLICY_ID_PLACEHOLDER = "${POLICY_ID}"
POLICY_HASH_PLACEHOLDER = "${POLICY_HASH}"

# ITA policy IDs are UUIDs; its policy_hash is base64.
POLICY_ID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
POLICY_HASH_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")

RIM_DIR_NAME = "ita-rims"

# ITA's RIM name rules: dot-separated, <= 128 characters, <= 10 segments,
# each starting with a letter.
RIM_SEGMENT_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")
RIM_NAME_MAX_LENGTH = 128
RIM_NAME_MAX_SEGMENTS = 10
# update_shard_rims names shards s000..sNNN and relies on that ordering.
SHARD_NAME_RE = re.compile(r"^s\d{3}$")

# ITA's CSP RIM catalog currently provides MRTD values only. MRTD is verified
# by the template's gcp_mrtd_matches_csp_rim rule; RTMR0 is no longer pinned.
# RTMR1/RTMR2 pairs are accepted through the GCP platform RIM.
GCP_PLATFORM_FIELDS = ["rtmr1", "rtmr2"]
# TDX measurements are SHA-384 digests.
MEASUREMENT_HEX_DIGITS = 96

# The machine types ITA can appraise. GCP TDX peer pods, by (provider,
# deployment, tee): the firmware and baseline inputs describe GCP
# specifically. Kata TDX bare metal, by (deployment, tee), on any provider:
# cvm-measure kata-tdx reads the host from the machine type's platforms.
GCP_PLATFORM = ("gcp", "peerpod", "tdx")
KATA_PLATFORM = ("baremetal", "tdx")

# Each branch's RIMs sit under its own prefix in the namespace.
GCP_RIMS = "gcp"
KATA_RIMS = "kata"


def validate_rim_name(name: str) -> str:
    segments = name.split(".")
    if (
        len(name) > RIM_NAME_MAX_LENGTH
        or len(segments) > RIM_NAME_MAX_SEGMENTS
        or not all(RIM_SEGMENT_RE.fullmatch(part) for part in segments)
    ):
        raise ValueError(f"invalid ITA RIM name: {name!r}")
    return name


def generate_rim_names_block(variable: str, names: Iterable[str]) -> str:
    """Emit the shards the policy reads under one prefix as a rule-local set.

    Listing them bounds the prefix import: a RIM under the prefix that is not
    listed is never read, and a listed name with no RIM matches nothing.
    """
    names = [validate_rim_name(name) for name in names]
    if not names:
        return f"    {variable} := {{}}"
    entries = ",\n".join(f"        {json.dumps(name)}" for name in names)
    return "\n".join([f"    {variable} := {{", entries, "    }"])


def generate_nonce_rule() -> str:
    nonce = str(uuid.uuid4())
    return f'integritee_nonce := "{nonce}"'


# ITA rejects RIM content over 20480 bytes, counted as rim_bytes produces them.
RIM_MAX_BYTES = 20 * 1024
SHARD_VALUE_BYTES = MEASUREMENT_HEX_DIGITS + len('"", ')
# The fields whose values are sharded across RIMs.
SHARD_FIELDS = ("rtmr3", "mrconfigid")
# Number of values per shard, sized so any field's shard fits.
SHARD_RIM_CAPACITY = (
    RIM_MAX_BYTES - max(len(json.dumps({field: []})) for field in SHARD_FIELDS)
) // SHARD_VALUE_BYTES


def rim_bytes(content: dict) -> bytes:
    """RIM content exactly as uploaded.

    ITA's RIM `hash` is base64 SHA-384 over the bytes it receives. Upload
    sends content through requests, which serializes with `json.dumps`
    defaults, so the release assets use those bytes and match the hash.
    """
    return json.dumps(content).encode()


def load_rims(rim_dir: Path) -> dict[str, dict]:
    """Read a directory of <rim name>.json files, as render_rims writes it."""
    if not rim_dir.is_dir():
        raise ValueError(f"RIM directory not found: {rim_dir}")
    return {
        path.stem: json.loads(path.read_bytes())
        for path in sorted(rim_dir.glob("*.json"))
    }


def rims_document(rims: Mapping[str, dict]) -> dict:
    """Every RIM nested at its name, one level per dot, where an ITA policy
    finds it as data.<name>."""
    document: dict = {}
    for name in sorted(rims):
        if any(other.startswith(f"{name}.") for other in rims):
            raise ValueError(f"RIM {name} is a prefix of another RIM")
        *parents, leaf = validate_rim_name(name).split(".")
        node = document
        for part in parents:
            node = node.setdefault(part, {})
        node[leaf] = rims[name]
    return document


def last_shard_rims(document: Mapping, prefix: str) -> dict[str, dict]:
    """The shards in a rims_document under prefix, by name; none if it has
    none there."""
    node = document
    for part in prefix.split("."):
        node = node.get(part, {})
    bad = [s for s in node if not SHARD_NAME_RE.fullmatch(s)]
    if bad:
        raise ValueError(f"unexpected RIM names under {prefix}: {bad}")
    return {f"{prefix}.{short}": rim for short, rim in node.items()}


def update_shard_rims(
    last_shard_rims: Mapping[str, dict],
    values: list[str],
    prefix: str,
    field: str,
) -> dict[str, dict]:
    """Return this release's shards under prefix, {name: {field: [...]}}.

    last_shard_rims: the last release's shards under prefix, in the same
        shape, or {} without one.
    values: every value this release accepts, oldest target first.

    A value never moves between RIMs, so ITA can apply a release's writes in
    any order without rejecting one that both releases accept.
    """
    last_shards = {
        name.removeprefix(f"{prefix}."): set(rim[field])
        for name, rim in last_shard_rims.items()
    }

    # 1. Prune: drop values this release no longer accepts. The shards that
    #    lost one are modified, so ITA rewrites them anyway.
    shards = {
        name: shard & set(values) for name, shard in last_shards.items()
    }
    modified = {name for name in shards if shards[name] != last_shards[name]}

    # 2. Fill: place new values oldest first, into modified shards, then the
    #    emptiest, then new shards at the end.
    kept = set().union(*shards.values())
    fill_order = sorted(
        shards, key=lambda n: (n not in modified, len(shards[n]), n)
    )
    for value in values:
        if value in kept:
            continue
        name = next(
            (n for n in fill_order if len(shards[n]) < SHARD_RIM_CAPACITY),
            None,
        )
        if name is None:
            name = f"s{len(shards):03d}"
            shards[name] = set()
            fill_order.append(name)
        shards[name].add(value)

    # 3. Drop empty shards at the end. Empty ones in the middle stay, so names
    #    remain s000..sNNN and later releases refill them.
    while shards and not shards[max(shards)]:
        del shards[max(shards)]

    return {
        validate_rim_name(f"{prefix}.{name}"): {field: sorted(shard)}
        for name, shard in sorted(shards.items())
    }


def gcp_platform_rim(
    platform_measurements: Iterable[Mapping[str, str]],
    driver_versions: Iterable[str],
    max_bytes: int = RIM_MAX_BYTES,
) -> dict:
    """The GCP platform RIM: accepted RTMR1/RTMR2 pairs and GPU driver versions.

    RTMR1 and RTMR2 are only accepted together, so they stay one entry; driver
    versions are accepted with any pair.
    """
    pairs = sorted({
        tuple(
            validate_tdx_register(field, measurements.get(field))
            for field in GCP_PLATFORM_FIELDS
        )
        for measurements in platform_measurements
    })
    return _fitting_rim({
        "rtmr1_rtmr2": [dict(zip(GCP_PLATFORM_FIELDS, pair)) for pair in pairs],
        "nvidia_driver_versions": sorted(set(driver_versions)),
    }, max_bytes)


def kata_platform_rim(
    registers: Iterable[Mapping[str, str]],
    driver_versions: Iterable[str],
    max_bytes: int = RIM_MAX_BYTES,
) -> dict:
    """The Kata platform RIM: accepted MRTD/RTMR0/RTMR1/RTMR2 sets and GPU
    driver versions.

    RTMR0 depends on the guest, the VM size and the host, so the four are only
    accepted together; driver versions are accepted with any set.
    """
    entries = sorted({
        tuple(
            validate_tdx_register(field, measured.get(field))
            for field in KATA_TDX_REGISTERS
        )
        for measured in registers
    })
    return _fitting_rim({
        "mrtd_rtmr0_rtmr1_rtmr2": [
            dict(zip(KATA_TDX_REGISTERS, entry)) for entry in entries
        ],
        "nvidia_driver_versions": sorted(set(driver_versions)),
    }, max_bytes)


def _fitting_rim(rim: dict, max_bytes: int) -> dict:
    size = len(rim_bytes(rim))
    if size > max_bytes:
        raise ValueError(f"platform RIM exceeds {max_bytes} bytes")
    # Platform RIMs are not sharded, so warn well before one stops a release.
    if size > max_bytes * 0.8:
        print(f"::warning::platform RIM is {size} of {max_bytes} bytes")
    return rim


def _render_template(
    template: Path,
    replacements: Mapping[str, str],
    output_path: Path,
) -> None:
    policy = template.read_text()
    for placeholder, value in replacements.items():
        if placeholder not in policy:
            raise ValueError(f"{template.name} does not contain {placeholder}")
        policy = policy.replace(placeholder, value)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(policy)


def gcp_rtmr3_prefix(rim_namespace: str) -> str:
    return f"{rim_namespace}.{GCP_RIMS}.rtmr3"


def kata_mrconfigid_prefix(rim_namespace: str) -> str:
    return f"{rim_namespace}.{KATA_RIMS}.mrconfigid"


def shard_short_names(prefix: str, rim_names: Iterable[str]) -> list[str]:
    """The shards among rim_names under prefix, without the prefix."""
    return [
        name.removeprefix(f"{prefix}.")
        for name in rim_names
        if name.startswith(f"{prefix}.")
    ]


def _rim_replacements(
    rim_namespace: str,
    rim_names: Iterable[str],
) -> dict[str, str]:
    rim_names = [validate_rim_name(name) for name in rim_names]
    return {
        RIM_NAMESPACE_PLACEHOLDER: validate_rim_name(rim_namespace),
        GCP_RTMR3_RIM_NAMES_PLACEHOLDER: generate_rim_names_block(
            "gcp_rtmr3_rim_names",
            shard_short_names(gcp_rtmr3_prefix(rim_namespace), rim_names),
        ),
        KATA_MRCONFIGID_RIM_NAMES_PLACEHOLDER: generate_rim_names_block(
            "kata_mrconfigid_rim_names",
            shard_short_names(kata_mrconfigid_prefix(rim_namespace), rim_names),
        ),
    }


def render_policy(
    rim_namespace: str,
    rim_names: Iterable[str],
    output_path: Path,
    nonce: bool = False,
) -> None:
    """Render the Rego policy reading the named RIMs under rim_namespace.

    rim_names are full RIM names; the policy lists the shards among them.
    Without nonce the policy depends only on its inputs.
    """
    _render_template(
        TEMPLATE,
        {
            **_rim_replacements(rim_namespace, rim_names),
            NONCE_PLACEHOLDER: generate_nonce_rule() if nonce else "",
        },
        output_path,
    )
    print(f"Generated ITA policy reading {rim_namespace} -> {output_path}")


def render_rp_policy(
    rim_dir: Path,
    policy_id: str,
    policy_hash: str,
    output_path: Path,
) -> None:
    """Render the RP policy for the RIMs in rim_dir.

    The namespace comes from the release RIM, so the RP policy reads the same
    RIMs as the ITA policy rendered with them. policy_id and policy_hash are
    what ITA returned for the uploaded policy, so they are only known after
    the upload. The token's policy_ids_matched entries carry the hash
    base64-encoded once more.
    """
    if not POLICY_ID_RE.fullmatch(policy_id):
        raise ValueError(f"invalid ITA policy ID: {policy_id!r}")
    if not POLICY_HASH_RE.fullmatch(policy_hash):
        raise ValueError(f"invalid ITA policy hash: {policy_hash!r}")
    rim_names = sorted(path.stem for path in rim_dir.glob("*.json"))
    namespaces = [
        name.removesuffix(".release")
        for name in rim_names
        if name.endswith(".release")
    ]
    if len(namespaces) != 1:
        raise ValueError(f"expected one release RIM in {rim_dir}")
    _render_template(
        RP_TEMPLATE,
        {
            **_rim_replacements(namespaces[0], rim_names),
            POLICY_ID_PLACEHOLDER: json.dumps(policy_id),
            POLICY_HASH_PLACEHOLDER: json.dumps(
                base64.b64encode(policy_hash.encode()).decode()
            ),
        },
        output_path,
    )
    print(f"Generated ITA RP policy for {policy_id} -> {output_path}")


def _variant_measurements(target: Mapping) -> list[Mapping[str, str]]:
    """Measurements per baseline variant, or the target's own without any."""
    variants = target.get("baseline_variants")
    if not variants:
        return [target["measurements"]]
    return [variant["measurements"] for variant in variants]


def _oldest_first(targets: Iterable[Mapping]) -> list[Mapping]:
    # The sort is stable, so targets added the same day keep manifest order.
    # added is optional in the schema; undated targets count as oldest.
    return sorted(targets, key=lambda target: target.get("added", ""))


def render_rims(
    gcp_targets: Iterable[Mapping],
    gcp_driver_versions: Iterable[str],
    kata_targets: Iterable[Mapping],
    kata_driver_versions: Iterable[str],
    rim_namespace: str,
    output_dir: Path,
    last_rims: Mapping[str, dict] | None = None,
    version: str = "",
) -> list[str]:
    """Write every RIM the policy reads to output_dir/<name>.json.

    Each branch's targets are measured, with their drivers. Every branch's
    RIMs are written, so a branch without targets admits nothing. Returns the
    RIM names. last_rims maps
    each RIM name the last release uploaded to its content; each shard value
    it holds stays in the same RIM. The release RIM records version, for
    tokens to carry as information only.

    An empty target list is a legitimate input, not a failure: RIMs with no
    values admit nothing, which is what revoking every target looks like.
    """
    gcp_variants = [
        measurements
        for target in _oldest_first(gcp_targets)
        for measurements in _variant_measurements(target)
    ]
    rtmr3_values = list(dict.fromkeys(
        validate_tdx_register("rtmr3", variant.get("rtmr3"))
        for variant in gcp_variants
    ))
    kata_targets = _oldest_first(kata_targets)
    mrconfigid_values = list(dict.fromkeys(
        validate_tdx_register("mrconfigid", target["initdata_sha384"])
        for target in kata_targets
    ))
    rims = {}
    for prefix, values, field_name in (
        (gcp_rtmr3_prefix(rim_namespace), rtmr3_values, "rtmr3"),
        (kata_mrconfigid_prefix(rim_namespace), mrconfigid_values, "mrconfigid"),
    ):
        last = {
            name: rim
            for name, rim in (last_rims or {}).items()
            if name.startswith(f"{prefix}.")
        }
        rims.update(update_shard_rims(last, values, prefix, field_name))
    rims[validate_rim_name(f"{rim_namespace}.{GCP_RIMS}.platform")] = (
        gcp_platform_rim(gcp_variants, gcp_driver_versions)
    )
    rims[validate_rim_name(f"{rim_namespace}.{KATA_RIMS}.platform")] = kata_platform_rim(
        [
            registers
            for target in kata_targets
            for registers in target["kata_tdx"].values()
        ],
        kata_driver_versions,
    )
    rims[validate_rim_name(f"{rim_namespace}.release")] = {"version": version}
    output_dir.mkdir(parents=True, exist_ok=True)
    for name, rim in rims.items():
        (output_dir / f"{name}.json").write_bytes(rim_bytes(rim))
    print(f"Generated {len(rims)} ITA RIM(s) -> {output_dir}")
    return list(rims)


@dataclass(frozen=True)
class PreparedBaseline:
    version: str
    firmware_sha384: str
    ref: str
    path: Path
    sha256: str
    firmware_path: Path


@dataclass
class ItaRenderer:
    """Renders the Rego policy and RIMs uploaded to Intel Trust Authority."""

    name = "ita"

    # Run configuration.
    baselines_repo: str
    output_dir: Path
    last_rims_file: Path | None = None
    # The policy imports each branch's RIMs under <namespace>.gcp and
    # <namespace>.kata, reading only the shards it lists. Callers that upload
    # must not share one, or they overwrite each other's RIMs.
    rim_namespace: str = ""
    version: str = ""
    nonce: bool = False

    # Per-run caches. Only a TDX measurement reads these, so they belong to
    # the renderer rather than the shared context.
    _baselines: dict[str, list[PreparedBaseline]] = field(
        default_factory=dict, init=False, repr=False
    )
    _firmware: dict[str, Path] = field(
        default_factory=dict, init=False, repr=False
    )
    _gcp_platform_measurements: dict[tuple, dict] = field(
        default_factory=dict, init=False, repr=False
    )

    @property
    def policy_file(self) -> Path:
        return self.output_dir / POLICY_FILE

    @property
    def rim_dir(self) -> Path:
        return self.output_dir / RIM_DIR_NAME

    @property
    def rims_file(self) -> Path:
        return self.output_dir / RIMS_FILE

    @property
    def policy_files(self) -> list[Path]:
        # The RIM count varies per run, so every RIM file present is stale.
        return [
            self.policy_file,
            self.output_dir / RP_POLICY_FILE,
            self.rims_file,
            *sorted(self.rim_dir.glob("*.json")),
        ]

    def cannot_appraise(self, machine: dict) -> str | None:
        platform = (machine["provider"], machine["deployment"], machine["tee"])
        if platform == GCP_PLATFORM or platform[1:] == KATA_PLATFORM:
            return None
        return (
            "ITA appraises GCP TDX peer pods and Kata TDX bare metal, not "
            f"{' '.join(platform)}"
        )

    def render(
        self,
        targets: list[ResolvedTarget],
        context: GenerationContext,
    ) -> RenderResult:
        if not self.rim_namespace:
            raise ValueError("ita-rim-namespace is required for ITA policies")
        validate_rim_name(self.rim_namespace)
        gcp_targets: dict[int, dict] = {}
        kata_targets: dict[int, dict] = {}
        kata_driver_versions: list[str] = []
        for resolved in targets:
            if resolved.machine["deployment"] == "baremetal":
                entry, driver = self._measure_kata_target(resolved, context)
                kata_targets[resolved.index] = entry
                if driver is not None:
                    kata_driver_versions.append(driver)
            else:
                gcp_targets[resolved.index] = self._measure_gcp_target(
                    resolved, context
                )
        if not targets:
            print(
                "::warning::ITA policy matched no TDX targets; "
                "it admits nothing"
            )
        gcp_measured = list(gcp_targets.values())
        rim_names = render_rims(
            gcp_measured,
            resolve_nvidia_driver_versions(
                gcp_measured, context.artifacts_dir
            ),
            list(kata_targets.values()),
            kata_driver_versions,
            self.rim_namespace,
            self.rim_dir,
            self._last_rims(),
            self.version,
        )
        self.rims_file.write_text(
            json.dumps(rims_document(load_rims(self.rim_dir)), indent=2)
            + "\n"
        )
        render_policy(
            self.rim_namespace,
            rim_names,
            self.policy_file,
            self.nonce,
        )
        return RenderResult(
            outputs={
                "ita-policy-file": str(self.policy_file),
                "ita-rim-dir": str(self.rim_dir),
                "ita-rims-file": str(self.rims_file),
            },
            predicate_targets={**gcp_targets, **kata_targets},
            predicate_metadata={"ita_rims": sorted(rim_names)},
        )

    def _last_rims(self) -> dict[str, dict] | None:
        """The last release's shards, by name, from its ita_rims.json."""
        if not self.last_rims_file:
            return None
        document = json.loads(self.last_rims_file.read_bytes())
        return {
            name: rim
            for prefix in (
                gcp_rtmr3_prefix(self.rim_namespace),
                kata_mrconfigid_prefix(self.rim_namespace),
            )
            for name, rim in last_shard_rims(document, prefix).items()
        }

    def _measure_kata_target(
        self,
        resolved: ResolvedTarget,
        context: GenerationContext,
    ) -> tuple[dict, str | None]:
        """Measure a Kata target: its predicate entry and, with GPUs, driver.

        The measurement is the context's, so the Trustee renderer reuses it
        and both write the same predicate entry.
        """
        _, entry, guest = context.measure_kata_target(resolved)
        if resolved.machine.get("gpu") is None or not entry["kata_vm"]["gpus"]:
            return entry, None
        return entry, to_nvat_driver_version(guest.info["nvidia_driver_version"])

    def _get_firmware(
        self,
        firmware_sha384: str,
        context: GenerationContext,
    ) -> Path:
        path = self._firmware.get(firmware_sha384)
        if path is None:
            path = (
                context.artifacts_dir
                / "firmware"
                / f"{firmware_sha384}.fd"
            )
            fetch_firmware(firmware_sha384, path)
            self._firmware[firmware_sha384] = path
        return path

    def _get_baselines(
        self,
        machine_type: str,
        context: GenerationContext,
    ) -> list[PreparedBaseline]:
        baselines = self._baselines.get(machine_type)
        if baselines is not None:
            print(f"  Reusing baseline variants for {machine_type}")
            return baselines

        baselines = []
        for variant in fetch_baseline_variants(
            self.baselines_repo,
            machine_type,
        ):
            version = variant["version"]
            firmware_sha384 = variant["firmware_sha384"]
            path = (
                context.artifacts_dir
                / "baselines"
                / machine_type
                / firmware_sha384
                / f"{version}.json"
            )
            path.parent.mkdir(parents=True, exist_ok=True)
            data = (
                json.dumps(variant["baseline"], indent=2) + "\n"
            ).encode()
            path.write_bytes(data)
            baselines.append(PreparedBaseline(
                version=version,
                firmware_sha384=firmware_sha384,
                ref=variant["baseline_ref"],
                path=path,
                sha256=hashlib.sha256(data).hexdigest(),
                firmware_path=self._get_firmware(firmware_sha384, context),
            ))
        self._baselines[machine_type] = baselines
        return baselines

    def _get_gcp_platform_measurements(
        self,
        *,
        machine_type: str,
        ram_gib: int,
        initdata: bytes,
        podvm_tag: str,
        uki_path: Path,
        baseline: PreparedBaseline,
        output_dir: Path,
    ) -> dict:
        key = (
            machine_type,
            ram_gib,
            podvm_tag,
            baseline.firmware_sha384,
            baseline.sha256,
        )
        measurements = self._gcp_platform_measurements.get(key)
        if measurements is not None:
            print(
                f"  Reusing platform measurements for "
                f"{baseline.firmware_sha384[:12]}/{baseline.version}"
            )
            return measurements

        print(
            f"  Computing platform measurements for "
            f"{baseline.firmware_sha384[:12]}/{baseline.version}..."
        )
        computed = compute_tdx_measurements(
            ram_gib=ram_gib,
            initdata=initdata,
            firmware_path=baseline.firmware_path,
            baseline_path=baseline.path,
            uki_path=uki_path / "BOOTX64.EFI",
            disk_path=uki_path / "disk.tar.gz",
            output_dir=output_dir,
        )
        measurements = {
            field: value
            for field, value in computed.items()
            if field != "rtmr3"
        }
        self._gcp_platform_measurements[key] = measurements
        return measurements

    def _measure_gcp_target(
        self,
        resolved: ResolvedTarget,
        context: GenerationContext,
    ) -> dict:
        target = resolved.target
        model = target["model"]
        machine_type = target["machine_type"]
        podvm_tag = target["peerpod_spec"]["podvm_image_tag"]
        target_dir = context.artifacts_dir / f"target-{resolved.index}"

        print(f"\n{'=' * 60}")
        print(f"Target {resolved.index}: {model}")
        print(f"{'=' * 60}")

        ram_gib = resolved.machine["ram_gib"]
        baselines = self._get_baselines(machine_type, context)
        podvm = context.get_podvm(podvm_tag)
        try:
            initdata = context.get_initdata(target)
        except ValueError as error:
            raise ValueError(f"{model}: {error}") from error

        rtmr3 = compute_initdata_rtmr3(initdata)
        measured_variants: list[dict] = []
        for baseline in baselines:
            output_dir = (
                target_dir / baseline.firmware_sha384 / baseline.version
            )
            platform_measurements = self._get_gcp_platform_measurements(
                machine_type=machine_type,
                ram_gib=ram_gib,
                initdata=initdata,
                podvm_tag=podvm_tag,
                uki_path=podvm.uki_path,
                baseline=baseline,
                output_dir=output_dir,
            )
            measurements = {
                **platform_measurements,
                "rtmr3": rtmr3,
            }
            output_dir.mkdir(parents=True, exist_ok=True)
            (output_dir / "initdata.toml").write_bytes(initdata)
            (output_dir / "measurements.json").write_text(
                json.dumps(measurements, indent=2) + "\n"
            )
            measured_variants.append({
                "version": baseline.version,
                "firmware_sha384": baseline.firmware_sha384,
                "baseline_ref": baseline.ref,
                "baseline_sha256": baseline.sha256,
                "measurements": measurements,
            })

        primary_variant = measured_variants[0]
        return {
            **target,
            "measurements": primary_variant["measurements"],
            "baseline_variants": measured_variants,
            **resolved.machine,
            "podvm_image": podvm.ref,
            "podvm_digest": podvm.digest,
            "firmware_sha384": primary_variant["firmware_sha384"],
            "baseline_ref": primary_variant["baseline_ref"],
            "baseline_sha256": primary_variant["baseline_sha256"],
            "initdata_hash": target["initdata_sha384"],
        }

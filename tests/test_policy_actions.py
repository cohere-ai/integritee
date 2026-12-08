from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import importlib.util
import json
import re
import sys
import types
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock

import pytest
import yaml

REPO_ROOT = Path(__file__).parent.parent
TEST_SHA = "a" * 40
AZURE_IMAGE = (
    "/subscriptions/test/resourceGroups/test/providers/Microsoft.Compute/"
    "galleries/test/Images/podvm-azure/Versions/2026.924.1790266523"
)


def load_action(name: str, relative_path: str):
    spec = importlib.util.spec_from_file_location(
        name,
        REPO_ROOT / relative_path,
    )
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def install_http_import_stubs(monkeypatch) -> None:
    requests = types.ModuleType("requests")
    requests.Session = Mock
    adapters = types.ModuleType("requests.adapters")
    adapters.HTTPAdapter = Mock
    retry = types.ModuleType("urllib3.util.retry")
    retry.Retry = Mock
    monkeypatch.setitem(sys.modules, "requests", requests)
    monkeypatch.setitem(sys.modules, "requests.adapters", adapters)
    monkeypatch.setitem(sys.modules, "urllib3.util.retry", retry)


def rendered_cc_model(
    name: str,
    *,
    provider: str | None = "gcp",
    runtime_class: str | None = "kata-remote",
    machine_type: str | None = "a3-highgpu-1g",
    image: str | None = "projects/test/global/images/podvm-gcp",
    initdata: str | None = "",
    confidential: bool = True,
    workload_count: int = 1,
    workload_name: str | None = None,
    gpu_label: str = "h100-80g",
    limits: tuple = (),
    init_limits: tuple = (),
    guest: str | None = None,
) -> str:
    if initdata == "":
        initdata = base64.b64encode(f"policy = '{name}'\n".encode()).decode()
    documents: list[dict] = [{"apiVersion": "v1", "kind": "ConfigMap"}]
    for index in range(workload_count):
        labels = {
            "cohere.com/confidential-compute": "true" if confidential else "false",
            "cohere.com/gpu": gpu_label,
        }
        if provider is not None:
            labels["cohere.com/provider"] = provider
        annotations = {}
        if machine_type is not None:
            annotations[
                "io.katacontainers.config.hypervisor.machine_type"
            ] = machine_type
        if image is not None:
            annotations["io.katacontainers.config.hypervisor.image"] = image
        if initdata is not None:
            annotations[
                "io.katacontainers.config.hypervisor.cc_init_data"
            ] = initdata
        if guest is not None:
            annotations["io.katacontainers.config.hypervisor.guest_digest"] = guest
        template_spec = {}
        for key, containers in (
            ("containers", limits), ("initContainers", init_limits),
        ):
            if containers:
                template_spec[key] = [
                    {"name": f"c{i}"}
                    if limit is None
                    else {"name": f"c{i}", "resources": {"limits": limit}}
                    for i, limit in enumerate(containers)
                ]
        if runtime_class is not None:
            template_spec["runtimeClassName"] = runtime_class
        documents.append(
            {
                "apiVersion": "apps/v1",
                "kind": "StatefulSet",
                "metadata": {
                    "name": workload_name or (
                        name if workload_count == 1 else f"{name}-{index}"
                    ),
                    "labels": labels,
                },
                "spec": {
                    "template": {
                        "metadata": {"annotations": annotations},
                        "spec": template_spec,
                    }
                },
            }
        )
    return yaml.safe_dump_all(documents, sort_keys=False)


def run_local_derive(
    derive,
    root: Path,
    output: Path,
    monkeypatch,
    *,
    listed: list[str] | None = None,
    builds: dict[str, str] | None = None,
    existing_models: list[str] | None = None,
    generated_dir: str | None = None,
    calls: list | None = None,
) -> list:
    listed = listed or []
    builds = builds or {}
    generated_dir = generated_dir or derive.DEFAULT_GENERATED_DIR
    existing_models = existing_models if existing_models is not None else list(builds)
    calls = calls if calls is not None else []
    catalog_path = root / derive.MODEL_CATALOG
    catalog_path.parent.mkdir(parents=True, exist_ok=True)
    catalog_path.write_text(
        yaml.safe_dump({"models": [{"id": model_id} for model_id in listed]})
    )
    for model_id in existing_models:
        (root / generated_dir / model_id).mkdir(parents=True, exist_ok=True)

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        if command[:2] == ["kustomize", "build"]:
            stdout = builds[Path(command[2]).name]
        else:
            raise AssertionError(f"unexpected command: {command}")
        return types.SimpleNamespace(returncode=0, stdout=stdout, stderr="")

    monkeypatch.setattr(derive, "resolve_local_ref", lambda _root: TEST_SHA)
    monkeypatch.setattr(derive.subprocess, "run", fake_run)
    argv = [
        "derive.py",
        "--blobheart-dir",
        str(root),
        "--generated-dir",
        generated_dir,
        "--output",
        str(output),
    ]
    monkeypatch.setattr(sys, "argv", argv)
    derive.main()
    return calls


def test_derive_provider_specific_targets_and_plain_build_commands(
    tmp_path,
    monkeypatch,
):
    derive = load_action(
        "derive_manifest_provider_targets",
        ".github/actions/derive-manifest/derive.py",
    )
    output = tmp_path / "manifest.yaml"
    monkeypatch.setenv("GH_TOKEN", "must-not-reach-kustomize")
    builds = {
        "cmp-l-cc": rendered_cc_model("cmp-l-cc"),
        "cmp-l-azure-cc": rendered_cc_model(
            "cmp-l-azure-cc",
            provider="azure",
            runtime_class="kata-remote-azure",
            machine_type="Standard_NCC40ads_H100_v5",
            image=AZURE_IMAGE,
        ),
        "unlisted-l-cc": "not: valid: yaml",
    }
    listed = ["cmp-l-cc", "cmp-l-azure-cc"]

    calls = run_local_derive(
        derive,
        tmp_path,
        output,
        monkeypatch,
        listed=listed,
        builds=builds,
        generated_dir="k8s/geofence-models/custom/generated",
    )

    manifest = yaml.safe_load(output.read_text())
    assert manifest["schema_version"] == 2
    targets = manifest["targets"]
    assert [target["model"] for target in targets] == ["cmp-l", "cmp-l-azure"]
    assert [target["machine_type"] for target in targets] == [
        "a3-highgpu-1g",
        "Standard_NCC40ads_H100_v5",
    ]
    assert [target["peerpod_spec"] for target in targets] == [
        {"podvm_image_tag": "podvm-gcp"},
        {"podvm_image_tag": "podvm-azure"},
    ]
    assert [target["provider"] for target in targets] == ["gcp", "azure"]
    assert all(target["sources"] == [TEST_SHA] for target in targets)
    expected_initdata = b"policy = 'cmp-l-cc'\n"
    expected_digest = hashlib.sha384(expected_initdata).hexdigest()
    assert targets[0]["initdata_sha384"] == expected_digest
    assert targets[0]["initdata_file"] == f"initdata/{expected_digest}.toml"
    assert (tmp_path / targets[0]["initdata_file"]).read_bytes() == expected_initdata
    build_calls = [call for call in calls if call[0][:2] == ["kustomize", "build"]]
    assert [Path(call[0][2]).name for call in build_calls] == listed
    assert all("custom/generated" in call[0][2] for call in build_calls)
    assert all(len(call[0]) == 3 for call in build_calls)
    assert all(call[1]["cwd"] == tmp_path for call in build_calls)
    assert all(call[1]["env"]["GIT_ALLOW_PROTOCOL"] == "" for call in build_calls)
    assert all("GH_TOKEN" not in call[1]["env"] for call in build_calls)


@pytest.mark.parametrize(
    ("rendered", "expected_count"),
    [
        (rendered_cc_model("cmp-l-cc", confidential=False), 0),
        (rendered_cc_model("cmp-l-cc", workload_count=2), 2),
    ],
)
def test_derive_requires_exactly_one_confidential_statefulset(
    rendered,
    expected_count,
):
    derive = load_action(
        f"derive_manifest_workload_count_{expected_count}",
        ".github/actions/derive-manifest/derive.py",
    )

    with pytest.raises(ValueError, match=f"found {expected_count}"):
        derive.extract_target_fields(
            "cmp-l-cc",
            rendered,
            derive.load_machine_types(),
        )


@pytest.mark.parametrize(
    ("model_id", "kwargs", "message"),
    [
        ("cmp-l-cc", {"provider": None}, "cohere.com/provider"),
        ("cmp-l-cc", {"machine_type": None}, "hypervisor.machine_type"),
        ("cmp-l-cc", {"image": None}, "hypervisor.image"),
        ("cmp-l-cc", {"initdata": None}, "hypervisor.cc_init_data"),
        ("cmp-l-cc", {"runtime_class": None}, "runtimeClassName"),
        ("cmp-l-cc", {"provider": "aws"}, "unsupported field"),
        (
            "cmp-l-azure-cc",
            {
                "provider": "azure",
                "runtime_class": "kata-remote",
                "machine_type": "Standard_NCC40ads_H100_v5",
            },
            "kata-remote-azure",
        ),
        (
            "cmp-l-azure-cc",
            {
                "provider": "azure",
                "runtime_class": "kata-remote-azure",
                "machine_type": "a3-highgpu-1g",
            },
            "does not match",
        ),
        (
            "cmp-l-azure-cc",
            {
                "provider": "azure",
                "runtime_class": "kata-remote-azure",
                "machine_type": "unknown-machine",
            },
            "unknown machine_type",
        ),
        (
            "cmp-l-azure-cc",
            {
                "provider": "azure",
                "runtime_class": "kata-remote-azure",
                "machine_type": "Standard_NCC40ads_H100_v5",
                "image": "/subscriptions/test/versions/2026.924.1790266523",
            },
            "Azure gallery image ID",
        ),
        ("cmp-l-cc", {"workload_name": "other-l-cc"}, "other-l-cc"),
    ],
)
def test_derive_rejects_invalid_rendered_target(model_id, kwargs, message):
    derive = load_action(
        f"derive_manifest_invalid_target_{message}",
        ".github/actions/derive-manifest/derive.py",
    )

    with pytest.raises(ValueError, match=message):
        derive.extract_target_fields(
            model_id,
            rendered_cc_model(model_id, **kwargs),
            derive.load_machine_types(),
        )


GUEST_DIGEST = "sha256:" + "b" * 64
OCI_LIMITS = {"cohere.com/cc-gpu-2": 1, "cpu": "50500m", "memory": "788736Mi"}


def rendered_oci_model(name: str, **kwargs) -> str:
    """A rendered OCI B200 model, which names its Kata guest by digest."""
    return rendered_cc_model(
        name,
        **{
            "provider": "oci",
            "runtime_class": "kata-qemu-nvidia-gpu-tdx-runtime-rs",
            "machine_type": None,
            "image": None,
            "gpu_label": "b200",
            "limits": (OCI_LIMITS, None),
            "guest": GUEST_DIGEST,
            **kwargs,
        },
    )


def test_derive_baremetal_target_from_pod_limits_and_guest_digest(
    tmp_path, monkeypatch,
):
    derive = load_action(
        "derive_manifest_oci_target",
        ".github/actions/derive-manifest/derive.py",
    )
    output = tmp_path / "manifest.yaml"
    builds = {
        "cmp-l-cc": rendered_cc_model("cmp-l-cc"),
        "cmp-l-azure-cc": rendered_cc_model(
            "cmp-l-azure-cc",
            provider="azure",
            runtime_class="kata-remote-azure",
            machine_type="Standard_NCC40ads_H100_v5",
            image=AZURE_IMAGE,
        ),
        # Limits add up across app containers, in any quantity form.
        "cmp-l-oci-cc": rendered_oci_model(
            "cmp-l-oci-cc",
            limits=(
                None,
                {"cohere.com/cc-gpu-4": "2", "cpu": 50, "memory": "760Gi"},
                {"cpu": "0.5", "memory": "256Mi"},
            ),
        ),
    }

    run_local_derive(
        derive, tmp_path, output, monkeypatch, listed=list(builds), builds=builds
    )

    manifest = yaml.safe_load(output.read_text())
    assert manifest["schema_version"] == 2
    gcp, azure, oci = manifest["targets"]
    assert "baremetal_spec" not in gcp and "baremetal_spec" not in azure
    assert list(oci) == [
        "model",
        "provider",
        "machine_type",
        "baremetal_spec",
        "initdata_file",
        "initdata_sha384",
        "added",
        "sources",
    ]
    assert oci["model"] == "cmp-l-oci"
    assert oci["provider"] == "oci"
    # A bare-metal chart names no host, so derive assumes the only one.
    assert oci["machine_type"] == "BM.GPU.B200.8"
    assert oci["baremetal_spec"] == {
        "kata_guest_digest": GUEST_DIGEST, "gpus": 8, "vcpus": 50.5,
        "ram_gib": 760.25,
    }

    validator = load_action(
        "validate_manifest_oci_target",
        ".github/actions/validate-manifest/validate_manifest.py",
    )
    assert validator.validate_manifest(output) == []


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"guest": None}, "hypervisor.guest_digest"),
        ({"guest": "b" * 64}, "is not sha256:<64 hex>"),
        ({"guest": "sha256:" + "B" * 64}, "is not sha256:<64 hex>"),
        ({"limits": ({**OCI_LIMITS, "cohere.com/cc-gpu-2": "1.5"},)},
         "invalid cohere.com/cc-gpu-2 limit"),
        ({"limits": ({**OCI_LIMITS, "cohere.com/cc-gpu-2": True},)},
         "invalid cohere.com/cc-gpu-2 limit"),
        ({"limits": ({**OCI_LIMITS, "nvidia.com/gpu": 2},)}, "not nvidia.com/gpu"),
        ({"limits": ({"cohere.com/cc-gpu-2": 1, "memory": "1Gi"},)},
         "need CPU and memory limits"),
        ({"limits": ({"cohere.com/cc-gpu-2": 1, "cpu": "1"},)},
         "need CPU and memory limits"),
        ({"limits": ({**OCI_LIMITS, "cpu": "1.2.3"},)}, "invalid cpu limit"),
        ({"limits": ({**OCI_LIMITS, "memory": "1GB"},)}, "invalid memory limit"),
        ({"init_limits": ({"memory": "1Gi"},)}, "init container"),
        ({"limits": ()}, "spec.template.spec.containers"),
        ({"runtime_class": "kata-remote"}, "kata-qemu-nvidia-gpu-tdx-runtime-rs"),
    ],
)
def test_derive_rejects_invalid_baremetal_target(kwargs, message):
    derive = load_action(
        f"derive_manifest_invalid_oci_{message}",
        ".github/actions/derive-manifest/derive.py",
    )

    with pytest.raises(ValueError, match=re.escape(message)):
        derive.extract_target_fields(
            "cmp-l-oci-cc",
            rendered_oci_model("cmp-l-oci-cc", **kwargs),
            derive.load_machine_types(),
        )


@pytest.mark.parametrize(
    ("limits", "size"),
    [
        ({"cohere.com/cc-gpu-2": 1, "cpu": "50500m", "memory": "788736Mi"},
         (2, 50.5, 770.25)),
        ({"cohere.com/cc-gpu-1": 1, "cpu": 4, "memory": "120Gi"}, (1, 4, 120)),
        # Memory is read to the MiB, as Kata reads it; a pod may have no GPU.
        ({"cpu": "100m", "memory": "80G"}, (0, 0.1, 76293 / 1024)),
    ],
)
def test_derive_reads_baremetal_pod_size_from_limits(limits, size):
    derive = load_action(
        f"derive_manifest_baremetal_size_{limits['cpu']}",
        ".github/actions/derive-manifest/derive.py",
    )

    spec = derive.extract_target_fields(
        "cmp-l-oci-cc",
        rendered_oci_model("cmp-l-oci-cc", limits=(limits,)),
        derive.load_machine_types(),
    )["targets"][0]["baremetal_spec"]

    assert (spec["gpus"], spec["vcpus"], spec["ram_gib"]) == size


def test_derive_writes_a_target_per_baremetal_machine_type_it_fits():
    """A bare-metal chart names no host, so every host with GPUs enough gets a
    target, under the host's provider."""
    derive = load_action(
        "derive_manifest_baremetal_hosts",
        ".github/actions/derive-manifest/derive.py",
    )
    machine_types = derive.load_machine_types()
    host = machine_types["BM.GPU.B200.8"]
    machine_types["gcp-bm"] = {**host, "provider": "gcp"}
    machine_types["one-gpu-bm"] = {**host, "gpus": 1}
    model = rendered_oci_model(
        "cmp-l-oci-cc", limits=({**OCI_LIMITS, "cohere.com/cc-gpu-2": 1},),
    )

    targets = derive.extract_target_fields(
        "cmp-l-oci-cc", model, machine_types,
    )["targets"]

    assert [(t["provider"], t["machine_type"]) for t in targets] == [
        ("oci", "BM.GPU.B200.8"), ("gcp", "gcp-bm"),
    ]
    with pytest.raises(ValueError, match="no bare-metal machine type has"):
        derive.extract_target_fields(
            "cmp-l-oci-cc", model, {"one-gpu-bm": machine_types["one-gpu-bm"]},
        )


SPEC_BAREMETAL = {
    "kata_guest_digest": GUEST_DIGEST, "gpus": 2, "vcpus": 50.5, "ram_gib": 770.25,
}


def test_manifest_schema_takes_exactly_one_spec():
    validator = load_action(
        "validate_manifest_one_spec",
        ".github/actions/validate-manifest/validate_manifest.py",
    )
    digest = "a" * 96
    base = {
        "model": "cmp-l",
        "initdata_file": f"initdata/{digest}.toml",
        "initdata_sha384": digest,
        "sources": [TEST_SHA],
    }
    oci = {**base, "provider": "oci", "machine_type": "BM.GPU.B200.8"}
    gcp = {**base, "provider": "gcp", "machine_type": "a3-highgpu-1g"}
    peerpod = {"podvm_image_tag": "podvm-tag"}

    def errors(target: dict) -> list[str]:
        return validator.validate_schema({"schema_version": 2, "targets": [target]})

    assert errors({**oci, "baremetal_spec": SPEC_BAREMETAL}) == []
    assert errors({**oci, "baremetal_spec": {**SPEC_BAREMETAL, "gpus": 0}}) == []
    assert errors({**gcp, "peerpod_spec": peerpod}) == []
    # A model is written into Rego comments, so a line break would end one.
    for model in ("cmp-l\nallow := true", "cmp-l\n"):
        assert errors({**gcp, "peerpod_spec": peerpod, "model": model})
    assert errors(oci)
    assert errors({**oci, "baremetal_spec": SPEC_BAREMETAL, "peerpod_spec": peerpod})
    assert errors({**oci, "kata_guest_digest": GUEST_DIGEST})
    for field, value in (
        ("kata_guest_digest", "sha256:short"), ("vcpus", "50.5"), ("gpus", -1),
        ("podvm_image_tag", "t"),
    ):
        assert errors({**oci, "baremetal_spec": {**SPEC_BAREMETAL, field: value}})
    assert errors({**gcp, "peerpod_spec": {**peerpod, "gpus": 1}})
    assert errors({**gcp, "podvm_image_tag": "t"})


@pytest.mark.parametrize(
    "spec, message",
    [
        ({"peerpod_spec": {"podvm_image_tag": "t"}}, "is baremetal, so the target needs"),
        ({"baremetal_spec": {**SPEC_BAREMETAL, "gpus": 16}}, "16 GPUs, but machine_type"),
    ],
)
def test_manifest_target_must_fit_its_machine_type(tmp_path, spec, message):
    """Both readers hold a target to its machine type: generate and merge
    through load_manifest_targets, and validate-manifest on the committed file."""
    contract = load_action(
        "manifest_contract_spec_deployment",
        ".github/actions/generate-policy/generate_policy/manifest_contract.py",
    )
    validator = load_action(
        "validate_manifest_spec_deployment",
        ".github/actions/validate-manifest/validate_manifest.py",
    )
    initdata = b"test"
    digest = hashlib.sha384(initdata).hexdigest()
    (tmp_path / "initdata").mkdir()
    (tmp_path / "initdata" / f"{digest}.toml").write_bytes(initdata)
    document = {"schema_version": 2, "targets": [{
        "model": "cmp-l", "provider": "oci", "machine_type": "BM.GPU.B200.8",
        **spec,
        "initdata_file": f"initdata/{digest}.toml", "initdata_sha384": digest,
        "sources": [TEST_SHA],
    }]}
    manifest = tmp_path / "manifest.yaml"
    manifest.write_text(yaml.safe_dump(document))

    with pytest.raises(ValueError, match=message):
        contract.load_manifest_targets(document, contract.load_machine_types())
    assert any(message in error for error in validator.validate_manifest(manifest))


def test_target_hash_covers_content_but_not_bookkeeping():
    merge = load_action(
        "merge_manifest_hash_fields",
        ".github/actions/merge-manifest/merge-manifest.py",
    )
    digest = "a" * 96
    target = {
        "model": "cmp-l-oci",
        "provider": "oci",
        "machine_type": "BM.GPU.B200.8",
        "baremetal_spec": SPEC_BAREMETAL,
        "initdata_file": f"initdata/{digest}.toml",
        "initdata_sha384": digest,
        "added": "2026-12-05",
        "sources": [TEST_SHA],
    }
    same = {**target, "added": "2027-01-01", "sources": ["b" * 40]}
    assert merge.target_hash(target) == merge.target_hash(same)
    # As YAML reads a hand-written 770 rather than a derived 770.0.
    whole = {**target, "baremetal_spec": {**SPEC_BAREMETAL, "ram_gib": 770.0}}
    assert merge.target_hash(whole) == merge.target_hash(
        {**whole, "baremetal_spec": {**SPEC_BAREMETAL, "ram_gib": 770}}
    )

    changed = [
        {**target, "model": "other"},
        {**target, "initdata_sha384": "b" * 96,
         "initdata_file": f"initdata/{'b' * 96}.toml"},
        *(
            {**target, "baremetal_spec": {**SPEC_BAREMETAL, field: value}}
            for field, value in (
                ("kata_guest_digest", "sha256:" + "c" * 64), ("gpus", 0),
                ("vcpus", 26.5), ("ram_gib", 386.25),
            )
        ),
        {
            **{k: v for k, v in target.items() if k != "baremetal_spec"},
            "provider": "gcp", "machine_type": "a3-highgpu-1g",
            "peerpod_spec": {"podvm_image_tag": "podvm-tag"},
        },
    ]
    hashes = {merge.target_hash(t) for t in [target, *changed]}
    assert len(hashes) == 1 + len(changed)


def test_merge_keeps_baremetal_targets_apart_by_guest(
    tmp_path, monkeypatch, capsys,
):
    merge = load_action(
        "merge_manifest_baremetal_guests",
        ".github/actions/merge-manifest/merge-manifest.py",
    )
    digest = "a" * 96
    target = {
        "model": "cmp-l-oci",
        "provider": "oci",
        "machine_type": "BM.GPU.B200.8",
        "baremetal_spec": SPEC_BAREMETAL,
        "initdata_file": f"initdata/{digest}.toml",
        "initdata_sha384": digest,
        "sources": [TEST_SHA],
    }
    other_guest = {**SPEC_BAREMETAL, "kata_guest_digest": "sha256:" + "c" * 64}
    base = tmp_path / "base.yaml"
    new = tmp_path / "new.yaml"
    output = tmp_path / "merged.yaml"
    merge.write_manifest(base, [target])
    merge.write_manifest(new, [
        {**target, "sources": ["b" * 40]},
        {**target, "baremetal_spec": other_guest},
    ])
    monkeypatch.setattr(sys, "argv", [
        "merge-manifest.py", "--base", str(base), "--new", str(new),
        "--output", str(output),
    ])

    merge.main()

    targets = yaml.safe_load(output.read_text())["targets"]
    assert [t["baremetal_spec"]["kata_guest_digest"] for t in targets] == [
        GUEST_DIGEST, "sha256:" + "c" * 64,
    ]
    assert targets[0]["sources"] == [TEST_SHA, "b" * 40]


@pytest.mark.parametrize(
    ("listed", "existing_models", "message"),
    [
        (["missing-l-cc"], [], "missing-l-cc"),
        (["cmp-l"], None, "no confidential models"),
    ],
)
def test_derive_rejects_invalid_catalog_layout(
    listed, existing_models, message, tmp_path, monkeypatch, capsys
):
    derive = load_action(
        f"derive_manifest_invalid_layout_{listed[0]}",
        ".github/actions/derive-manifest/derive.py",
    )
    output = tmp_path / "manifest.yaml"

    with pytest.raises(SystemExit, match="1"):
        run_local_derive(
            derive,
            tmp_path,
            output,
            monkeypatch,
            listed=listed,
            existing_models=existing_models,
        )

    assert message in capsys.readouterr().err
    assert not output.exists()


def test_manifest_v2_validation_boundary():
    validator = load_action(
        "validate_manifest_current_schema",
        ".github/actions/validate-manifest/validate_manifest.py",
    )
    manifest_path = REPO_ROOT / "attestation-policy/policy-manifest.yaml"

    assert yaml.safe_load(manifest_path.read_text())["schema_version"] == 2
    assert validator.validate_manifest(manifest_path) == []
    document = yaml.safe_load(manifest_path.read_text())
    document["targets"][0].pop("provider")
    assert any(
        "'provider' is a required property" in error
        for error in validator.validate_schema(document)
    )
    assert any(
        "schema_version" in error
        for error in validator.validate_schema({"targets": []})
    )
    assert any(
        "schema_version" in error
        for error in validator.validate_schema(
            {"schema_version": 1.0, "targets": document["targets"]}
        )
    )
    # Readers upgrade a v1 manifest, but the committed one must be current.
    assert validator.validate_schema(
        {"schema_version": 1, "targets": document["targets"]}
    ) == ["manifest schema_version is 1; expected 2"]


def test_merge_upgrades_legacy_manifest_and_hashes_provider(tmp_path):
    merge = load_action(
        "merge_manifest_schema_upgrade",
        ".github/actions/merge-manifest/merge-manifest.py",
    )
    digest = "a" * 96
    target = {
        "model": "cmp-l",
        "machine_type": "a3-highgpu-1g",
        "podvm_image_tag": "podvm-tag",
        "initdata_file": f"initdata/{digest}.toml",
        "initdata_sha384": digest,
        "sources": [TEST_SHA],
        "ram_gib": 234,
    }
    legacy_path = tmp_path / "legacy.yaml"
    legacy_path.write_text(yaml.safe_dump({"targets": [target]}))

    targets = merge.load_manifest(legacy_path, merge.load_machine_types())
    assert targets[0]["provider"] == "gcp"
    assert "ram_gib" not in targets[0]
    assert "podvm_image_tag" not in targets[0]
    assert targets[0]["peerpod_spec"] == {"podvm_image_tag": "podvm-tag"}
    assert merge.target_hash(targets[0]) != merge.target_hash(
        {**targets[0], "provider": "azure"}
    )

    output = tmp_path / "merged.yaml"
    merge.write_manifest(output, targets)
    assert yaml.safe_load(output.read_text()) == {
        "schema_version": 2,
        "targets": targets,
    }


@pytest.mark.parametrize(
    ("document", "message"),
    [
        (
            {"models": [{"id": "cmp-l-cc"}, {"id": "cmp-l-cc"}]},
            "duplicate model ID",
        ),
        ({"models": [{"id": "cmp-l-cc other"}]}, "invalid model ID"),
        ({"models": [{"id": "../cmp-l-cc"}]}, "invalid model ID"),
        ({"models": ["cmp-l-cc"]}, "must be a mapping"),
        ({"not-models": []}, "expected models list"),
    ],
)
def test_derive_validates_model_catalog(document, message):
    derive = load_action(
        f"derive_manifest_list_{message.split()[0]}",
        ".github/actions/derive-manifest/derive.py",
    )

    with pytest.raises(ValueError, match=message):
        derive.parse_model_catalog(document)


def test_derive_decodes_gzip_safely():
    derive = load_action(
        "derive_manifest_safe_initdata",
        ".github/actions/derive-manifest/derive.py",
    )
    content = b"x" * (derive.MAX_INITDATA_BYTES + 1)
    encoded = base64.b64encode(gzip.compress(content)).decode()
    with pytest.raises(ValueError, match="decoded cc_init_data exceeds"):
        derive.decode_initdata(encoded)

    encoded = base64.b64encode(
        gzip.compress(b"first") + gzip.compress(b"second")
    ).decode()
    assert derive.decode_initdata(encoded) == b"firstsecond"

    encoded = base64.b64encode(b"\x1f\x8bnot-gzip").decode()
    with pytest.raises(ValueError, match="invalid cc_init_data"):
        derive.decode_initdata(encoded)


def test_derivation_installer_pins_kustomize():
    installer = (
        REPO_ROOT / ".github/actions/derive-manifest/install-tools.sh"
    ).read_text()
    assert 'KUSTOMIZE_VERSION="5.8.1"' in installer
    assert installer.count("sha256sum --check --status") == 1


@pytest.mark.parametrize(
    "generated_dir",
    ["../generated", "/tmp/generated", "generated", "k8s/other/generated"],
)
def test_derive_rejects_generated_directory_outside_model_tree(generated_dir):
    derive = load_action(
        "derive_manifest_generated_directory_boundary",
        ".github/actions/derive-manifest/derive.py",
    )

    with pytest.raises(ValueError, match="must be under"):
        derive._generated_path(generated_dir)


def test_derive_rejects_symlinked_generated_directory(tmp_path):
    derive = load_action(
        "derive_manifest_generated_directory_symlink",
        ".github/actions/derive-manifest/derive.py",
    )
    generated = tmp_path / derive.DEFAULT_GENERATED_DIR
    generated.parent.mkdir(parents=True)
    generated.symlink_to(tmp_path, target_is_directory=True)

    with pytest.raises(ValueError, match="must not contain symlinks"):
        derive.derive_manifest(
            tmp_path,
            TEST_SHA,
            derive.DEFAULT_GENERATED_DIR,
            tmp_path / "manifest.yaml",
            tmp_path / "initdata",
        )


def test_derive_remote_source_uses_sparse_partial_checkout_at_exact_sha(
    tmp_path,
    monkeypatch,
):
    derive = load_action(
        "derive_manifest_remote_checkout",
        ".github/actions/derive-manifest/derive.py",
    )
    destination = tmp_path / "blobheart"
    calls = []

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        return f"{TEST_SHA}\n" if command[-2:] == ["rev-parse", "HEAD"] else ""

    monkeypatch.setattr(derive, "run_command", fake_run)

    assert derive.checkout_remote_ref(TEST_SHA, destination) == destination
    git_prefix = ["git", "-C", str(destination)]
    assert [call[0] for call in calls] == [
        git_prefix + ["init", "--quiet"],
        git_prefix
        + [
            "remote",
            "add",
            "origin",
            f"https://github.com/{derive.BLOBHEART_REPO}.git",
        ],
        git_prefix
        + ["sparse-checkout", "set", str(derive.BLOBHEART_MODELS_DIR)],
        git_prefix
        + ["fetch", "--depth=1", "--filter=blob:none", "origin", TEST_SHA],
        git_prefix + ["checkout", "--detach", TEST_SHA],
        git_prefix + ["rev-parse", "HEAD"],
    ]
    assert all(
        "gh auth git-credential" in " ".join(call[1]["env"].values())
        for call in calls
    )


def test_derive_remote_source_rejects_unexpected_checked_out_sha(
    tmp_path,
    monkeypatch,
):
    derive = load_action(
        "derive_manifest_remote_checkout_mismatch",
        ".github/actions/derive-manifest/derive.py",
    )

    def fake_run(command, **_kwargs):
        return f"{'b' * 40}\n" if command[-2:] == ["rev-parse", "HEAD"] else ""

    monkeypatch.setattr(derive, "run_command", fake_run)

    with pytest.raises(RuntimeError, match=f"expected {TEST_SHA}"):
        derive.checkout_remote_ref(TEST_SHA, tmp_path / "blobheart")


def test_local_derivation_uses_checkout_commit(monkeypatch, tmp_path):
    derive = load_action(
        "derive_manifest_local_ref",
        ".github/actions/derive-manifest/derive.py",
    )
    run = Mock(returncode=0, stdout=f"{TEST_SHA}\n", stderr="")
    monkeypatch.setattr(derive.subprocess, "run", Mock(return_value=run))

    assert derive.resolve_local_ref(tmp_path) == TEST_SHA


def test_prune_refuses_to_write_empty_manifest(tmp_path, monkeypatch):
    prune = load_action(
        "prune_manifest",
        ".github/actions/prune-manifest/prune.py",
    )
    manifest = tmp_path / "policy-manifest.yaml"
    original = (
        "targets:\n"
        "  - model: cmp-l\n"
        "    sources:\n"
        "      - abc123\n"
    )
    manifest.write_text(original)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "prune.py",
            "--manifest",
            str(manifest),
            "--retire",
            "abc123",
        ],
    )

    with pytest.raises(SystemExit, match="at least one target must remain"):
        prune.main()

    assert manifest.read_text() == original


def test_prune_deletes_initdata_orphaned_by_removed_targets(tmp_path, monkeypatch):
    prune = load_action(
        "prune_initdata",
        ".github/actions/prune-manifest/prune.py",
    )
    orphan, kept = "c" * 96, "d" * 96
    targets = [
        {"initdata_file": f"initdata/{digest}.toml", "initdata_sha384": digest,
         "sources": sources}
        for digest, sources in ((orphan, [TEST_SHA]), (kept, [TEST_SHA, "b" * 40]))
    ]
    initdata = tmp_path / "initdata"
    initdata.mkdir()
    for target in targets:
        (initdata / Path(target["initdata_file"]).name).touch()
    manifest = tmp_path / "policy-manifest.yaml"
    manifest.write_text(yaml.dump({"targets": targets}))
    monkeypatch.setattr(
        sys,
        "argv",
        ["prune.py", "--manifest", str(manifest), "--retire", TEST_SHA],
    )

    prune.main()

    survivors = yaml.safe_load(manifest.read_text())["targets"]
    assert [target["initdata_sha384"] for target in survivors] == [kept]
    assert [path.name for path in initdata.iterdir()] == [f"{kept}.toml"]


def test_auto_prune_retires_a_ref_a_grace_period_after_the_next_is_added():
    expired_refs = load_action(
        "auto_prune_expired_refs",
        ".github/workflows/auto-prune/expired_refs.py",
    )
    now = datetime(2026, 10, 23, 14, tzinfo=timezone.utc)
    added = {
        "old": now - timedelta(days=10),
        "previous": now - timedelta(days=5),
        "recent": now - timedelta(days=3),
        "newest": now - timedelta(days=2, hours=23),
    }

    assert expired_refs.refs_to_retire(added, added, now, timedelta(days=3)) == [
        "old",
        "previous",
    ]
    assert expired_refs.refs_to_retire(
        {"newest": now}, {"newest": now}, now, timedelta(0),
    ) == []


def test_auto_prune_orders_refs_by_blobheart_merge_not_manifest_add():
    expired_refs = load_action(
        "auto_prune_expired_refs",
        ".github/workflows/auto-prune/expired_refs.py",
    )
    now = datetime(2026, 10, 23, 14, tzinfo=timezone.utc)
    merged = {"older": now - timedelta(days=9), "newer": now - timedelta(days=8)}
    out_of_order = {"older": now - timedelta(days=6), "newer": now - timedelta(days=7)}
    together = {"older": now - timedelta(days=6), "newer": now - timedelta(days=6)}

    for added in (out_of_order, together):
        assert expired_refs.refs_to_retire(
            merged, added, now, timedelta(days=5),
        ) == ["older"]


@pytest.mark.parametrize("status", ["ahead", "identical"])
def test_blobheart_ref_validation_accepts_main_ancestors(status, monkeypatch):
    manage = load_action(
        f"add_from_blobheart_{status}",
        ".github/workflows/add-from-blobheart/manage.py",
    )
    run = Mock(return_value=Mock(stdout=f"{status}\n"))
    monkeypatch.setattr(manage, "run", run)
    ref = "a" * 40

    manage.validate(
        argparse.Namespace(blobheart_refs=ref, dry_run="false")
    )

    assert f"{ref}...main" in run.call_args.args[2]
    assert run.call_args.kwargs["timeout"] == 30


def test_blobheart_ref_validation_rejects_feature_commit(monkeypatch):
    manage = load_action(
        "add_from_blobheart_diverged",
        ".github/workflows/add-from-blobheart/manage.py",
    )
    monkeypatch.setattr(
        manage,
        "run",
        Mock(return_value=Mock(stdout="diverged\n")),
    )

    with pytest.raises(SystemExit, match="is not an ancestor of main"):
        manage.validate(
            argparse.Namespace(
                blobheart_refs="a" * 40,
                dry_run="false",
            )
        )


def test_release_manifest_downloads_into_directory(tmp_path, monkeypatch):
    verify = load_action(
        "verify_against_policy",
        ".github/actions/verify-against-policy/verify.py",
    )
    calls = []

    def fake_gh(*args, token=None):
        calls.append(args)
        if args[:2] == ("release", "view"):
            return "v1.2.3"
        download_dir = Path(args[args.index("--dir") + 1])
        (download_dir / "policy-manifest.yaml").write_text("targets: []\n")
        return ""

    monkeypatch.setattr(verify, "gh", fake_gh)

    manifest, tag = verify.fetch_release_manifest(tmp_path, "token")

    assert tag == "v1.2.3"
    assert manifest == tmp_path / "integritee-release" / "policy-manifest.yaml"
    download_call = calls[1]
    assert "--dir" in download_call
    assert "--clobber" in download_call
    assert "--output" not in download_call


def test_policy_coverage_failure_explains_release_race():
    verify = load_action(
        "verify_policy_failure_message",
        ".github/actions/verify-against-policy/verify.py",
    )

    message = verify.coverage_failure_message(
        "v1.2.3",
        2,
        "cmp-l-cc,e4-l-cc",
        local_manifest=False,
    )

    assert "Latest Integritee policy release is not ready" in message
    assert "2 target(s) are not covered by v1.2.3: cmp-l-cc,e4-l-cc" in message
    assert "policy release may still be running" in message
    assert verify.RELEASE_WORKFLOW_URL in message
    assert "rerun the deployment" in message


def test_local_policy_coverage_failure_does_not_suggest_waiting():
    verify = load_action(
        "verify_local_policy_failure_message",
        ".github/actions/verify-against-policy/verify.py",
    )

    message = verify.coverage_failure_message(
        "local",
        1,
        "cmp-l-cc",
        local_manifest=True,
    )

    assert message == (
        "ERROR: Local policy verification failed. "
        "1 target(s) are not covered by local: cmp-l-cc"
    )
    assert verify.RELEASE_WORKFLOW_URL not in message


def _load_workflow(name: str) -> dict:
    return yaml.safe_load(
        (REPO_ROOT / f".github/workflows/{name}.yaml").read_text()
    )


def test_workflows_use_explicit_publish_gates():
    """Each workflow splits generate from publish, with write credentials
    only in the publish job, behind the release environment."""

    release = _load_workflow("release-policy")
    add = _load_workflow("add-from-blobheart")
    prune = _load_workflow("prune-from-blobheart")

    # release-policy: publish only on main, gated by the release environment.
    release_publish = release["jobs"]["publish"]
    assert release_publish["environment"] == "release"
    assert "refs/heads/main" in release_publish["if"]
    assert (
        "push" in release_publish["if"]
        or "inputs.publish" in release_publish["if"]
    )
    assert release["jobs"]["cleanup"]["environment"] == "release"
    release_generate = release["jobs"]["generate"]
    assert "ITA_ADMIN_API_KEY" not in str(release_generate)
    assert "CC_POLICY_APP" not in str(release_generate)

    # add-from-blobheart: generate has no write credentials, publish has
    # the release environment and the CC_POLICY_APP token. Publish always
    # pushes to main (no PR path) and only runs on main.
    add_generate = add["jobs"]["generate"]
    assert "CC_POLICY_APP" not in str(add_generate)
    add_publish = add["jobs"]["publish"]
    assert add_publish["environment"] == "release"
    assert "refs/heads/main" in add_publish["if"]
    assert "CC_POLICY_APP" in str(add_publish)

    # prune-from-blobheart: same pattern.
    prune_job = prune["jobs"]["prune"]
    assert "CC_POLICY_APP" not in str(prune_job)
    prune_publish = prune["jobs"]["publish"]
    assert prune_publish["environment"] == "release"
    assert "CC_POLICY_APP" in str(prune_publish)


def test_resolved_release_version_is_a_step_output(tmp_path, monkeypatch):
    manage = load_action(
        "release_manage",
        ".github/workflows/release-policy/manage.py",
    )
    github_output = tmp_path / "github-output"
    monkeypatch.setenv("GITHUB_OUTPUT", str(github_output))

    manage.resolve_version(argparse.Namespace(requested="v1.2.3"))

    assert github_output.read_text() == "version=v1.2.3\n"
    workflow = (
        REPO_ROOT / ".github/workflows/release-policy.yaml"
    ).read_text()
    assert not any(
        line.strip().startswith("VERSION: ${{ inputs.version")
        for line in workflow.splitlines()
    )

    # The predicate and the Trustee policies both state the version, and only
    # the resolved one may reach either. Trustee would quietly drop it from
    # every appraisal if the generate step stopped passing it.
    resolved = "${{ steps.version.outputs.version }}"
    steps = {
        step.get("id") or step.get("name"): step
        for step in _load_workflow("release-policy")["jobs"]["generate"]["steps"]
    }
    assert "version" in steps
    assert steps["Initialize predicate"]["env"]["VERSION"] == resolved
    assert steps["generate"]["uses"] == "./.github/actions/generate-policy"
    assert steps["generate"]["with"].get("version") == resolved


@pytest.mark.parametrize(
    ("tags", "expected"),
    [
        ([], "v0.0.1"),
        (["v0.0.1a87", "v0.0.1a88"], "v0.0.1"),
        (["v0.0.1a88", "v0.0.1"], "v0.0.2"),
        (["v0.0.9", "v0.0.10", "v0.0.1a99", "actions-v9.9.9"], "v0.0.11"),
        (["v0.1.3", "v0.0.20"], "v0.1.4"),
    ],
)
def test_next_policy_release_version(tags, expected):
    manage = load_action(
        "release_manage_next",
        ".github/workflows/release-policy/manage.py",
    )

    assert manage.next_version_from(tags) == expected


@pytest.mark.parametrize(
    ("tags", "sha_tags", "expected"),
    [
        ([], [], ("actions-v1.0.0", True)),
        (
            ["actions-v1.0.9", "actions-v1.0.10", "v0.0.1a1"],
            [],
            ("actions-v1.0.11", True),
        ),
        (
            ["actions-v1.0.9", "actions-v2.3.4"],
            ["actions-v2.3.4"],
            ("actions-v2.3.4", False),
        ),
    ],
)
def test_resolve_action_release_version(tags, sha_tags, expected):
    manage = load_action(
        "release_actions_manage",
        ".github/workflows/release-actions/manage.py",
    )

    assert manage.resolve_version(tags, sha_tags) == expected


@pytest.mark.parametrize(
    ("relative_path", "request_method"),
    [
        (".github/actions/fetch-ita-policy/fetch.py", "get"),
        (".github/actions/delete-ita-policy/delete.py", "delete"),
    ],
)
def test_ita_read_and_delete_requests_have_timeouts(
    relative_path,
    request_method,
    tmp_path,
    monkeypatch,
):
    install_http_import_stubs(monkeypatch)
    action = load_action(f"ita_{request_method}", relative_path)
    response = Mock(ok=True, status_code=200)
    response.json.return_value = {
        "policy": "package policy",
        "policy_name": "test-policy",
    }
    session = Mock()
    getattr(session, request_method).return_value = response
    monkeypatch.setattr(action, "ita_session", lambda: session)
    monkeypatch.setenv("POLICY_ID", "test-policy-id")
    monkeypatch.setenv("ITA_API_KEY", "test-api-key")
    monkeypatch.setenv("ITA_API_URL", "https://example.com")
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))

    action.main()

    request = getattr(session, request_method)
    assert request.call_args.kwargs["timeout"] == 30


def _policy_upload(tmp_path, monkeypatch, content, **env):
    """Run the policy upload against an ITA holding `package policy` and an
    unrelated policy. Its list ignores the name filter, as ITA does for an
    unknown parameter, so only the action's own name check can pick one."""
    install_http_import_stubs(monkeypatch)
    upload = load_action(
        "ita_upload_policy", ".github/actions/upload-ita-policy/upload.py"
    )
    policy = tmp_path / "policy.rego"
    policy.write_text(content)
    stored = {
        "policy_id": "stored-id",
        "policy_name": upload.policy_name_for("package policy\n"),
        "policy": "package policy\n",
        "policy_hash": "c3RvcmVk",
    }
    unrelated = {"policy_id": "other-id", "policy_name": "other",
                 "policy": "package other\n", "policy_hash": "b3RoZXI="}
    base = "https://example.com/management/v1/policies"
    responses = {base: [unrelated, stored], f"{base}/stored-id": stored}
    written = Mock(ok=True, json=Mock(return_value={
        "policy_id": "new-id", "policy_hash": "bmV3",
    }))
    session = Mock()
    session.get.side_effect = lambda url, **kwargs: Mock(
        ok=True, json=Mock(return_value=responses[url])
    )
    session.put.return_value = written
    session.post.return_value = written
    monkeypatch.setattr(upload, "ita_session", lambda: session)
    monkeypatch.setenv("POLICY_FILE", str(policy))
    monkeypatch.setenv("ITA_API_KEY", "test-api-key")
    monkeypatch.setenv("ITA_API_URL", "https://example.com")
    monkeypatch.delenv("POLICY_ID", raising=False)
    monkeypatch.delenv("POLICY_NAME", raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)

    upload.main()
    for request in (session.get, session.put, session.post):
        if request.called:
            assert request.call_args.kwargs["timeout"] == 30
    return upload, session


def test_ita_upload_reuses_the_policy_named_for_this_content(
    tmp_path, monkeypatch, capsys
):
    _, session = _policy_upload(tmp_path, monkeypatch, "package policy\n")

    session.put.assert_not_called()
    session.post.assert_not_called()
    assert capsys.readouterr().out == (
        "policy-id=stored-id\npolicy-hash=c3RvcmVk\n"
    )


@pytest.mark.parametrize("policy_name", [None, "custom"])
def test_ita_upload_creates_a_policy_for_new_content(
    tmp_path, monkeypatch, capsys, policy_name
):
    env = {"POLICY_NAME": policy_name} if policy_name else {}
    upload, session = _policy_upload(
        tmp_path, monkeypatch, "package new\n", **env
    )

    assert session.post.call_args.kwargs["json"]["policy_name"] == (
        policy_name or upload.policy_name_for("package new\n")
    )
    assert capsys.readouterr().out == "policy-id=new-id\npolicy-hash=bmV3\n"


def test_ita_upload_overwrites_the_given_policy(tmp_path, monkeypatch):
    upload, session = _policy_upload(
        tmp_path, monkeypatch, "package new\n", POLICY_ID="stored-id"
    )

    assert session.put.call_args.kwargs["json"] == {
        "policy_id": "stored-id",
        "policy_name": upload.policy_name_for("package new\n"),
        "policy": "package new\n",
    }
    session.post.assert_not_called()


def _rim_upload(tmp_path, monkeypatch, stored_hash=None):
    """The RIM upload action over files `same`, `changed` and `new`.

    ITA already holds `same` unchanged and an older `changed`. Writes return
    stored_hash, or the hash of what was sent.
    """
    install_http_import_stubs(monkeypatch)
    upload = load_action(
        "ita_upload_rims", ".github/actions/upload-ita-rims/upload.py"
    )
    for name in ("same", "changed", "new"):
        (tmp_path / f"{name}.json").write_bytes(
            json.dumps({"rtmr3": [name]}).encode()
        )

    def written(*args, **kwargs):
        sent = json.dumps(kwargs["json"]["content"]).encode()
        return Mock(ok=True, json=Mock(return_value={
            "hash": stored_hash or upload.rim_hash(sent),
        }))

    session = Mock()
    session.get.return_value = Mock(ok=True, json=Mock(return_value=[
        {"id": "id-same", "name": "same",
         "hash": upload.rim_hash((tmp_path / "same.json").read_bytes())},
        {"id": "id-changed", "name": "changed", "hash": "older"},
    ]))
    session.post.side_effect = written
    session.put.side_effect = written
    monkeypatch.setattr(upload, "ita_session", lambda: session)
    monkeypatch.setenv("RIM_DIR", str(tmp_path))
    monkeypatch.setenv("ITA_API_KEY", "test-api-key")
    monkeypatch.setenv("ITA_API_URL", "https://example.com")
    return upload, session


def test_rim_upload_writes_only_what_differs(tmp_path, monkeypatch, capsys):
    upload, session = _rim_upload(tmp_path, monkeypatch)

    upload.main()

    assert session.post.call_args.kwargs["json"] == {
        "name": "new", "content": {"rtmr3": ["new"]},
    }
    assert session.put.call_args.args == (
        "https://example.com/management/v1/rims/id-changed",
    )
    assert session.post.call_count == session.put.call_count == 1
    for request in (session.get, session.post, session.put):
        assert request.call_args.kwargs["timeout"] == 30
    assert capsys.readouterr().out == "written=2\n"


def test_rim_upload_rerun_writes_only_what_a_failed_run_missed(
    tmp_path, monkeypatch
):
    upload, session = _rim_upload(tmp_path, monkeypatch)
    stored = {rim["name"]: rim for rim in session.get.return_value.json()}
    session.get.side_effect = lambda *a, **k: Mock(
        ok=True, json=Mock(return_value=list(stored.values()))
    )
    write = session.put.side_effect
    post_results = iter([Mock(ok=False, status_code=500), None])

    def put(url, **kwargs):
        response = write(url, **kwargs)
        stored["changed"] = {**stored["changed"], **response.json()}
        return response

    session.put.side_effect = put
    session.post.side_effect = lambda *a, **k: next(post_results) or write(
        *a, **k
    )

    with pytest.raises(SystemExit):
        upload.main()
    upload.main()

    # The rerun skips `changed`, written before the failure.
    assert session.put.call_count == 1
    assert session.post.call_count == 2


def test_rim_upload_fails_when_ita_stores_other_content(tmp_path, monkeypatch):
    upload, _ = _rim_upload(tmp_path, monkeypatch, stored_hash="other")

    with pytest.raises(SystemExit):
        upload.main()


def test_rim_upload_fails_when_ita_lists_no_hash(tmp_path, monkeypatch):
    upload, session = _rim_upload(tmp_path, monkeypatch)
    session.get.return_value.json.return_value[0].pop("hash")

    with pytest.raises(SystemExit):
        upload.main()
    session.put.assert_not_called()
    session.post.assert_not_called()


def test_rim_delete_removes_only_the_named_rims(monkeypatch, capsys):
    install_http_import_stubs(monkeypatch)
    delete = load_action(
        "ita_delete_rims", ".github/actions/delete-ita-rims/delete.py"
    )
    session = Mock()
    session.get.return_value = Mock(ok=True, json=Mock(return_value=[
        {"id": "id-old", "name": "ns.v1.platform"},
        {"id": "id-raced", "name": "ns.v1.rtmr3.s000"},
        {"id": "id-live", "name": "ns.v2.platform"},
    ]))
    session.delete.side_effect = lambda url, **_: Mock(
        ok="raced" not in url, status_code=404 if "raced" in url else 204,
    )
    monkeypatch.setattr(delete, "ita_session", lambda: session)
    monkeypatch.setenv("RIM_NAMES", "ns.v1.platform ns.v1.rtmr3.s000 ns.v1.gone")
    monkeypatch.setenv("ITA_API_KEY", "test-api-key")
    monkeypatch.setenv("ITA_API_URL", "https://example.com")

    delete.main()

    assert [call.args[0] for call in session.delete.call_args_list] == [
        "https://example.com/management/v1/rims/id-old",
        "https://example.com/management/v1/rims/id-raced",
    ]
    assert capsys.readouterr().out == "deleted=1\n"


@pytest.mark.parametrize(
    ("previous", "current", "expected"),
    [
        # Blue-green: a new set and policy, so all of the previous goes.
        ({"policy_id": "p1", "ita_rims": ["ns.v1.a", "ns.v1.b"]},
         {"policy_id": "p2", "ita_rims": ["ns.v2.a"]},
         ("p1", ["ns.v1.a", "ns.v1.b"])),
        # Shared names and an unchanged policy stay.
        ({"policy_id": "p1", "ita_rims": ["ns.a", "ns.b"]},
         {"policy_id": "p1", "ita_rims": ["ns.a"]},
         ("", ["ns.b"])),
        ({}, {"policy_id": "p1", "ita_rims": ["ns.a"]}, ("", [])),
        # A predicate from before RIMs were released.
        ({"policy_id": "p1"}, {"policy_id": "p2", "ita_rims": ["ns.a"]},
         ("p1", [])),
    ],
    ids=["new-set", "shared", "first-release", "no-rims"],
)
def test_cleanup_deletes_what_the_previous_release_alone_used(
    previous, current, expected
):
    manage = load_action(
        "release_manage_superseded",
        ".github/workflows/release-policy/manage.py",
    )

    assert manage.superseded(previous, [current]) == expected


@pytest.mark.parametrize("warn_only", [False, True])
def test_orphans_are_what_the_release_predicate_does_not_record(
    tmp_path, monkeypatch, capsys, warn_only
):
    install_http_import_stubs(monkeypatch)
    delete = load_action(
        "ita_delete_orphans", ".github/actions/delete-ita-orphans/delete.py"
    )
    listed = {
        "rims": [
            {"id": f"id-{name}", "name": name}
            for name in ("ns.a", "ns.b", "other.c")
        ],
        "policies": [
            {"policy_name": "integritee-1", "policy_id": "p1"},
            {"policy_name": "integritee-2", "policy_id": "p2"},
            {"policy_name": "someone-else", "policy_id": "p3"},
        ],
    }
    session = Mock()
    session.get.side_effect = lambda url, **_: Mock(
        ok=True, json=Mock(return_value=listed[url.rsplit("/", 1)[1]])
    )
    session.delete.return_value = Mock(ok=True, status_code=204)
    monkeypatch.setattr(delete, "ita_session", lambda: session)
    predicate = tmp_path / "predicate.json"
    predicate.write_text(json.dumps({"policy_id": "p1", "ita_rims": ["ns.a"]}))
    monkeypatch.setenv("PREDICATE_FILE", str(predicate))
    monkeypatch.setenv("RIM_PREFIX", "ns.")
    monkeypatch.setenv("POLICY_PREFIX", "integritee-")
    monkeypatch.setenv("WARN_ONLY", str(warn_only).lower())
    monkeypatch.setenv("ITA_API_KEY", "test-api-key")
    monkeypatch.setenv("ITA_API_URL", "https://example.com")

    delete.main()

    deleted = [call.args[0] for call in session.delete.call_args_list]
    warned = capsys.readouterr().out.count("::warning::")
    if warn_only:
        assert (deleted, warned) == ([], 2)
    else:
        assert deleted == [
            "https://example.com/management/v1/policies/p2",
            "https://example.com/management/v1/rims/id-ns.b",
        ]
        assert warned == 0


def test_release_cleanup_only_warns_about_orphans():
    action = yaml.safe_load(
        (REPO_ROOT / ".github/actions/delete-ita-orphans/action.yml")
        .read_text()
    )
    step = action["runs"]["steps"][0]
    assert step["env"]["WARN_ONLY"] == "${{ inputs.warn-only }}"

    cleanup = _load_workflow("release-policy")["jobs"]["cleanup"]["steps"]
    [orphans] = [
        step for step in cleanup
        if step.get("uses") == "./.github/actions/delete-ita-orphans"
    ]
    assert orphans["with"]["warn-only"] == "true"


def test_orphan_cleanup_refuses_a_predicate_without_ita_state(
    tmp_path, monkeypatch
):
    install_http_import_stubs(monkeypatch)
    delete = load_action(
        "ita_delete_orphans_guard",
        ".github/actions/delete-ita-orphans/delete.py",
    )
    session = Mock()
    monkeypatch.setattr(delete, "ita_session", lambda: session)
    predicate = tmp_path / "predicate.json"
    predicate.write_text(json.dumps({"policy_id": "p1"}))
    monkeypatch.setenv("PREDICATE_FILE", str(predicate))

    with pytest.raises(SystemExit):
        delete.main()
    assert not session.method_calls


def test_cleanup_rerun_targets_its_previous_release_and_keeps_the_latest():
    manage = load_action(
        "release_manage_cleanup_tags",
        ".github/workflows/release-policy/manage.py",
    )
    tags = ["v3", "v2", "v1"]

    assert manage.cleanup_tags(tags, "v2") == ("v1", "v3")
    assert manage.cleanup_tags(tags, "v1") == (None, "v3")
    previous = {"policy_id": "p1", "ita_rims": ["ns.v1.a"]}
    latest = {"policy_id": "p1", "ita_rims": ["ns.v1.a"]}
    assert manage.superseded(previous, [{"policy_id": "p2"}, latest]) == ("", [])
    with pytest.raises(SystemExit):
        manage.cleanup_tags(tags, "v4")


@pytest.mark.parametrize(
    ("tags", "downloaded"),
    [([], []), (["v1"], []), (["v2", "v1"], ["v2"])],
    ids=["no-release", "no-rims", "rims"],
)
def test_last_rims_come_from_the_latest_release(
    tmp_path, monkeypatch, tags, downloaded
):
    manage = load_action(
        "release_manage_last_rims",
        ".github/workflows/release-policy/manage.py",
    )
    github_output = tmp_path / "github-output"
    monkeypatch.setenv("GITHUB_OUTPUT", str(github_output))
    rim_dir = tmp_path / "rims"
    predicates = {"v2": {"ita_rims": ["ns.a", "ns.b"]}, "v1": {}}
    monkeypatch.setattr(manage, "release_tags", lambda: tags)
    monkeypatch.setattr(manage, "release_predicate", predicates.get)
    downloads = []

    def fake_run(*command, capture_output=False):
        downloads.append(command[3])
        (rim_dir / "ita_rims.json").write_text("{}")
        return ""

    monkeypatch.setattr(manage, "run", fake_run)

    manage.download_last_rims(argparse.Namespace(output_dir=rim_dir))

    assert downloads == downloaded
    expected = rim_dir / "ita_rims.json" if downloaded else ""
    assert github_output.read_text() == f"rims-file={expected}\n"


@pytest.mark.parametrize(
    ("provider", "image", "expected"),
    [
        ("azure", AZURE_IMAGE, "podvm-azure"),
        ("azure", AZURE_IMAGE + "/extra", None),
        ("gcp", "projects/p/global/images/podvm-gcp", "podvm-gcp"),
        ("gcp", "projects/p/global/images/family/podvm-gcp", None),
        ("gcp", "podvm-gcp", None),
    ],
)
def test_derive_podvm_image_tag_requires_exact_image_path(
    provider,
    image,
    expected,
):
    derive = load_action(
        "derive_manifest_podvm_image_tag",
        ".github/actions/derive-manifest/derive.py",
    )

    if expected is None:
        with pytest.raises(ValueError, match="image"):
            derive._podvm_image_tag("cmp-l-cc", provider, image)
    else:
        assert derive._podvm_image_tag("cmp-l-cc", provider, image) == expected


def _legacy_target(**overrides) -> dict:
    digest = "a" * 96
    return {
        "model": "cmp-l",
        "machine_type": "a3-highgpu-1g",
        "podvm_image_tag": "podvm-tag",
        "initdata_file": f"initdata/{digest}.toml",
        "initdata_sha384": digest,
        "sources": [TEST_SHA],
        **overrides,
    }


def test_merge_rejects_legacy_initdata_b64_before_normalizing(tmp_path, capsys):
    merge = load_action(
        "merge_manifest_rejects_initdata_b64",
        ".github/actions/merge-manifest/merge-manifest.py",
    )
    legacy_path = tmp_path / "legacy.yaml"
    legacy_path.write_text(
        yaml.safe_dump({"targets": [_legacy_target(initdata_b64="dGVzdA==")]})
    )

    with pytest.raises(SystemExit):
        merge.load_manifest(legacy_path, merge.load_machine_types())
    assert "initdata_b64 is not supported" in capsys.readouterr().err


def test_generate_applies_legacy_upgrade_check(tmp_path, capsys):
    from generate_policy import generate

    manifest = tmp_path / "manifest.yaml"
    target = _legacy_target()
    del target["sources"]
    manifest.write_text(yaml.safe_dump({"targets": [target]}))

    with pytest.raises(SystemExit):
        generate.load_targets(manifest, generate.load_machine_types())
    assert "legacy manifest cannot be upgraded" in capsys.readouterr().err


@pytest.mark.parametrize(
    "new_input",
    ["a.yaml b.yaml", "a.yaml\nb.yaml\n", "  a.yaml\n\n\tb.yaml  "],
)
def test_merge_action_splits_new_input_on_any_whitespace(tmp_path, new_input):
    import subprocess

    action = yaml.safe_load(
        (REPO_ROOT / ".github/actions/merge-manifest/action.yml").read_text()
    )
    script = next(
        step["run"] for step in action["runs"]["steps"]
        if step.get("id") == "merge"
    )
    split = script.split("python3", 1)[0]
    result = subprocess.run(
        ["bash", "-c", split + 'printf "%s\\n" "${NEW_FILES[@]}"'],
        env={"NEW_MANIFESTS": new_input, "PATH": "/usr/bin:/bin"},
        capture_output=True,
        text=True,
        check=True,
    )
    assert result.stdout.splitlines() == ["a.yaml", "b.yaml"]


def test_prune_publish_clears_initdata_before_applying_the_artifact():
    """download-artifact adds and overwrites but never deletes, so publishing
    over an uncleared checkout commits every retired target's initdata back."""
    steps = _load_workflow("prune-from-blobheart")["jobs"]["publish"]["steps"]
    download = next(
        i for i, step in enumerate(steps)
        if step.get("with", {}).get("name") == "pruned-policy-manifest"
    )

    assert any(
        "rm -rf attestation-policy/initdata" in step.get("run", "")
        for step in steps[:download]
    )

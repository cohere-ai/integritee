# Integritee

Public integrity ledger for Cohere's confidential computing models.

This repository contains:

- **Policy manifest and initdata** (`attestation-policy/`) -- content-addressed
  workload inputs imported from Blobheart
- **Policy automation actions** (`.github/actions/`) -- derive, validate,
  measure, upload, and verify policies
- **CI workflow** (`.github/workflows/release-policy.yaml`) -- automated pipeline that generates policies, computes measurements, uploads to Intel Trust Authority, and publishes Sigstore-signed releases

## How It Works

```
Blobheart podspec ─► genpolicy ─► Kata policy + initdata
                                     │
                                     ▼
                       PodVM image + initdata (+ OVMF and baseline, TDX only)
                                     │
                    ┌────────────────┴────────────────┐
                    ▼                                 ▼
     cvm-measure tdx ─► MRTD + RTMR[0-3]   cvm-measure azure-snp ─► vTPM PCR 4/5/8/9/11
                    │                                 │
                    ▼                                 ▼
             ita_policy.rego                trustee_policy_{cpu,gpu}.rego
                    │                                 │
                    ▼                                 │
      Upload to ITA ─► policy_id                      │
                    │                                 │
                    └────────────────┬────────────────┘
                                     ▼
                    in-toto attestation (measurements + policies + chain)
                                     │
                                     ▼
                        Sigstore keyless sign ─► Rekor entry
                                     │
                                     ▼
                       GitHub Release with all artifacts
```

The two branches differ in where the policy ends up, not in how it is built.
The ITA policy is uploaded and referenced by id; the Trustee pair is only ever
released for Trustee AS consumption. Both are covered by the same signed 
attestation.

Bare-metal Kata TDX targets take both branches: integritee pulls the target's
Kata guest release and the host release it was built for, checks both were
signed by cohere-ai/kata-containers' release workflows on protected tags, and
runs `cvm-measure kata-tdx` for MRTD + RTMR[0-2], which both policies pin.

### Using the Trustee policies

Download `trustee_policy_cpu.rego` and `trustee_policy_gpu.rego` into one
directory and use the Trustee attestation service with
`policy_ids: ["trustee_policy"]`. Each appraisal in the resulting EAR token
carries the release version as `cohere.policy-version`.

## For Auditors

Every release contains:

- `ita_policy.rego` -- the composite ITA appraisal policy that was uploaded
- `ita_rims.json` -- every RIM uploaded to ITA, each nested at its name, one
  level per dot: RIM `public.cohere.v1.gcp.platform` is at
  `public` → `cohere` → `v1` → `gcp` → `platform`, where ITA policies read
  it as `data.public.cohere.v1.gcp.platform`. GCP peer pods' RIMs are under
  `gcp` and bare-metal Kata TDX's under `kata`. The predicate's `ita_rims` lists the
  names. The bytes uploaded for a RIM are Python's `json.dumps` of its
  content with default separators, and ITA's RIM hash is the base64 SHA-384
  of those bytes. RIMs keep their names across releases and are updated in
  place, and a GCP RTMR3 or a Kata MRCONFIGID stays in the RIM it was first
  placed in. The `release`
  RIM holds the release version, which ITA tokens carry for information only
  as `policy_defined_claims.integritee_version`
- `ita_rp_policy.rego` -- the relying-party policy, Rego a relying party
  evaluates against an ITA token's claims with `ita_rims.json` as data. It
  allows a token only if ITA appraised it with this release's ITA policy and
  its measurements are in those RIMs. Any Rego engine can evaluate it, with
  the token's verified claims as input, e.g.
  `opa eval -d ita_rp_policy.rego -d ita_rims.json -i claims.json 'data.ita_rp.allow'`;
  anything but `true` is a denial
- `trustee_policy_cpu.rego` -- the Trustee CPU appraisal policy, for Azure SEV-SNP
  peer pods and bare-metal Kata TDX
- `trustee_policy_gpu.rego` -- the Trustee GPU appraisal policy (uses NRAS), with
  H100 and B200 sections
- `policy-manifest.yaml` -- every workload the policies cover
- `policy-manifest-bundle.tar.gz` -- the manifest plus its content-addressed initdata
- `predicate.json` -- in-toto predicate: per-target measurements and baseline refs
  (for bare-metal targets, `kata_host` and `kata_guest`, each release's tag and
  digest, `kata_vm`, the VM's measured size, and `kata_tdx`, its registers per
  host platform),
  `cvm_measure_version`, the `policy_id`, the `ita_rims` names, how many targets each policy covers,
  a `trustee_policies` block with each file's digest and the Azure platform
  reference values it accepts, the manifest commit, and the chain link
- `attestation-bundle.sigstore.json` -- one Sigstore bundle over every policy
  and RIM, verifiable against public Rekor

The Azure policy pins exact `cvm-measure` references with no degrade path. A
reboot lets `systemd-repart` rewrite the partition UUID, which moves PCR 5 and
is expected to fail attestation; pod VMs are created per pod and destroyed, so
first boot is the normal case.

The predicate includes a `previous_rekor_log_index` field that chains releases
together, forming a linked list in the public Rekor transparency log.

## Generating Policies

`.github/actions/generate-policy` reads the manifest, measures every target it
can appraise, and renders one Rego policy per attestation service. Callers
choose which services to generate for and pass no output path:

```yaml
- id: generate
  uses: ./.github/actions/generate-policy
  with:
    manifest-file: attestation-policy/policy-manifest.yaml
    github-token: ${{ steps.app-token.outputs.token }}
    output-artifacts-dir: artifacts
    policy-types: ita trustee    # space- or comma-separated: ita, trustee
    predicate-file: predicate.json
    version: v0.0.2              # optional, reported in Trustee appraisals
    ita-last-rims-file: last-rims/ita_rims.json  # optional, the last release's RIMs to update in place
    ita-rim-namespace: cohere_testing.r1_1  # required with ita, the RIM name prefix
```

Releases write RIMs under `public.cohere.v1`. Any other caller that uploads
its RIMs passes its own namespace, e.g. `cohere_testing.r<run_id>_<attempt>`

The action writes to `generated-policies/` in the workspace and reports
`ita-policy-file`, `ita-rim-dir`, `ita-rims-file`, `trustee-cpu-policy-file`,
`trustee-gpu-policy-file`, `trustee-policy-dir` and a target count per type,
so every later step reads a path the generator wrote rather than a literal it
has to keep in agreement.
Reported paths are workspace-relative, since the action runs in a container
where the workspace is `/github/workspace` and the steps that consume them do
not. Filenames are the action's to choose because Trustee resolves them by name;
the directory is cleared before each run, so a type left out of `policy-types`
cannot leave a stale policy behind to be attested as current.

A requested policy is always written, even when it matched no target -- an
empty policy admits nothing, which is what revoking withdrawn targets looks
like. The run fails only when *no* requested type matched anything, since then
no policy it produced could admit a node at all.

### Policy manifest

`attestation-policy/policy-manifest.yaml` (schema v2) lists one target per
confidential model, derived from Blobheart by `derive-manifest`. Every target
records its `model`, `provider`, `machine_type`, initdata and the Blobheart
commits it came from, plus exactly one spec saying what it boots. The spec must
match its machine type's `deployment`, and the pod's runtime class decides
which one derive writes:

- `peerpod_spec`: a peer pod (runtime class `kata-remote` on GCP,
  `kata-remote-azure` on Azure) names its pod VM image in `podvm_image_tag`.
- `baremetal_spec`: a bare-metal Kata pod (runtime class
  `kata-qemu-nvidia-gpu-tdx-runtime-rs`) names its Kata guest release in
  `kata_guest_digest`, the `kata-guest` OCI manifest digest from the pod's
  `io.katacontainers.config.hypervisor.guest_digest` annotation. Kata sizes the pod VM
  from the pod's limits, so the spec also records the app containers' summed
  limits: `gpus`, from its `cohere.com/cc-gpu-<N>` partitions of N GPUs (0 if
  none), and its CPU and memory as `vcpus` and `ram_gib`. CPU and memory limits
  are required. From Kubernetes 1.38, kubelet sizes the sandbox only if every
  container, init containers included, sets both limits, so the confidential
  charts and derive must change before our clusters upgrade (see the TODO in
  `derive.py`). A bare-metal chart names no host, so derive writes one target per
  bare-metal machine type with GPUs enough for the pod, under that machine
  type's provider.

Readers upgrade a v0 or v1 manifest on load, moving `podvm_image_tag` into
`peerpod_spec`; target hashes don't change. `validate-manifest` accepts only
the current version.

### Machine types

Hardware facts live in
`.github/actions/generate-policy/generate_policy/machine-types.yaml`, keyed by
the manifest's `machine_type` rather than repeated on every target:

- `provider` (`gcp`, `azure`, `oci`) is where the guest runs; every target
  repeats it and must match.
- `deployment` (`peerpod`, `baremetal`) is how pods reach a TEE, and decides
  which spec a target carries.
- `tee` is the evidence the host produces: `tdx` for a plain TD quote, `azsnp`
  for Azure's SEV-SNP behind a vTPM. With `deployment` it decides which
  policies can appraise a target. ITA appraises GCP TDX peer pods and
  bare-metal Kata TDX, so a target on anything else is skipped with a notice instead of measured, before any
  baseline lookup that would fail for it. The Trustee renderer maps
  `(deployment, tee)` to a verifier -- today `(peerpod, azsnp)` to
  `az-snp-vtpm` and `(baremetal, tdx)` to `tdx` -- and skips a pair it has no
  section for.
- `gpu` (`H100`, `B200`), if the host has GPUs, decides which section of the
  Trustee GPU policy a target's NVIDIA driver goes in.
- `ram_gib` (peer pods) feeds `cvm-measure tdx --ram`, since MRTD covers the
  RAM topology through the TD Handover Block.

A bare-metal entry is the host shape, e.g. `BM.GPU.B200.8`. It records the
host's `gpus`, the most a target may ask for (with `gpu`; a host without GPUs
leaves both out), and `platforms`: the host facts
`cvm-measure kata-tdx` takes as its `--platform` file. The pod VM's size comes
from the target: generate adds the overheads in the Kata host release's config
to the target's, as Kata does (`ceil(overhead_vcpus + vcpus)` vCPUs, and
`overhead_memory` plus the memory in MiB rounded up to even), and measures
that.

Adding an entry does not create a policy target. Targets come from the manifest;
the table is consulted only for the machine types they name, and an unknown one
fails generation.

Adding a provider means a row here plus, for Trustee, confirming which verifier
upstream routes that evidence to, and naming its `tee` for it: an Azure TDX
peer pod would be `aztdx`, taking `az-tdx-vtpm` rather than `tdx`, because a
vTPM platform emits PCRs alongside the TD quote, which is a different claim
shape rather than different values.

No target says which attestation service it belongs to, deliberately. That
choice lives in policy consumer configuration and nothing in the podspec
exposes it, so each policy enumerates every target whose hardware it can
appraise. A target listed in a policy nothing currently exercises is inert
rather than dangerous: these policies are permissive by enumeration, so an
accepted value matches nothing unless something presents evidence for it.

### Editing the templates

The ITA template renders through a restricted Rego subset that ITA enforces,
so plain OPA accepting a construct proves nothing. Prefer using constructs 
with release history.

The Trustee templates render through regorus, which rejects any line over 1024
columns in the lexer, before parsing. Every multi-value set is therefore
emitted one element per line: an inline literal passes at four entries and
breaches silently at roughly fifteen.


## Repository Structure

```
attestation-policy/
  policy-manifest.yaml            # Workloads included in the policy
  initdata/                       # Content-addressed workload initdata
.github/
  actions/                        # Policy automation actions
    generate-policy/
      generate_policy/
        generate.py               # Shared pipeline: manifest, machine types, PodVM, predicate
        ita.py                    # ITA renderer
        ita-template.rego         # ITA policy template
        trustee.py                # Trustee renderer
        trustee-cpu-template.rego # Trustee CPU policy template
        trustee-gpu-template.rego # Trustee GPU policy template
        machine-types.yaml        # Hardware facts per machine type
  workflows/
    release-policy.yaml           # Main attestation workflow
```

## Triggering a Release

```bash
gh workflow run release-policy.yaml \
  -f version=v0.0.1 \
  -f reason="Updated container image for command-r-plus"
```

## License

Apache License 2.0

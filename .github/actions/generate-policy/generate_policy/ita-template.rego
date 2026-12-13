# ITA TDX+NVGPU appraisal policy, for GCP TDX peer pods and Kata TDX bare
# metal.
#
# Each kind of TD has its own branch and its own RIMs under
# ${RIM_NAMESPACE}.gcp and ${RIM_NAMESPACE}.kata, uploaded and released with
# this policy, and a token passes only by matching one branch whole. The
# branches cannot cross: GCP leaves MRCONFIGID zero, while Kata sets it to
# the initdata digest.
#
# References:
# - https://docs.trustauthority.intel.com/main/articles/articles/ita/concept-gcp-rim.html

import rego.v1
import data.public.intel.ita.tdxutils
import data.public.google.gcp.tdx.rims.mrtd as gcpmrtds
import data.${RIM_NAMESPACE}.gcp.rtmr3 as gcp_rtmr3_rims
import data.${RIM_NAMESPACE}.gcp.platform as gcp_platform_rim
import data.${RIM_NAMESPACE}.kata.mrconfigid as kata_mrconfigid_rims
import data.${RIM_NAMESPACE}.kata.platform as kata_platform_rim
import data.${RIM_NAMESPACE}.release as release_rim

default match := false

# Informational only: the release RIM is updated in place, so an existing
# policy may pick up the new version before the new release is active.
exportOnMatch := {"integritee_version": release_rim.version}

match if {
    matches_gcp_tdx
    matches_gcp_nvgpu
}

match if {
    matches_kata_tdx
    matches_kata_nvgpu
}

${POLICY_NONCE}

##### GCP TDX peer pods
#
# Platform MRTD is verified against the ITA CSP Reference Integrity
# Measurement (RIM) catalog for GCP TDX, which Intel maintains from
# Google's signed endorsements (polled every 7 days). Accepted RTMR1/RTMR2
# pairs, RTMR3 workload values and GPU driver versions come from the
# ${RIM_NAMESPACE}.gcp RIMs. The branch accepts any approved
# platform/workload combination.

# TDX TCB is acceptable if up-to-date OR if out-of-date but within the TTL grace period
# Based on: https://docs.trustauthority.intel.com/main/articles/articles/ita/concept-platform-tcb.html#tcb-ttl-policy
#
# Disabled: GCP refreshes the platform TCB on its own schedule, so an expired
# grace period takes production models offline with no action available to us.
# Attestation currently places no constraint on platform TCB freshness; only
# revoked TCB levels are rejected, by gcp_tcb_level_not_revoked below.
# Re-enable these rules, together with the tcb_level_acceptable reference in
# gcp_tdx_base_checks below, once the host TCB refresh schedule is predictable, or
# replace them with an attester_advisory_ids allowlist.
#
# tcb_level_is_up2date if {
#     # Up-to-date TCB status values
#     tcb_level_up2date := {"UpToDate", "SWHardeningNeeded", "ConfigurationNeeded", "ConfigurationAndSWHardeningNeeded"}
#     tcb_level_up2date[input.tdx.attester_tcb_status]
# }
#
# tcb_level_outofdate_within_ttl if {
#     tcb_level_outofdate := {"OutOfDate", "OutOfDateConfigurationNeeded"}
#     tcb_level_outofdate[input.tdx.attester_tcb_status]
#     attester_tcb_date_ns := time.parse_rfc3339_ns(input.tdx.attester_tcb_date)
#     ttl_period := 6 # months
#     expiry_date_ns := time.add_date(attester_tcb_date_ns, 0, ttl_period, 0)
#     expiry_date_ns > time.now_ns()
# }
#
# tcb_level_acceptable if { tcb_level_is_up2date }
# tcb_level_acceptable if { tcb_level_outofdate_within_ttl }

# A revoked TCB level is never acceptable, independent of the freshness rules
# above. A token carrying no attester_tcb_status claim also fails this rule.
gcp_tcb_level_not_revoked if {
    input.tdx.attester_tcb_status != "Revoked"
}

# Platform MRTD is verified via the ITA CSP RIM catalog (see header); the
# GCP platform RIM pins only RTMR1/RTMR2 per baseline.
gcp_mrtd_matches_csp_rim if {
    tdxutils.is_mrtd(input.tdx, gcpmrtds.measurements)
}

gcp_tdx_base_checks if {
    # tcb_level_acceptable
    gcp_tcb_level_not_revoked
    gcp_mrtd_matches_csp_rim

    tdx := input.tdx
    tdx.tdx_mrsignerseam == "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    tdx.tdx_mrconfigid == "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    # MR_OWNER is not checked: GCP sets it to a per-instance digest of the
    # project, zone and instance ID, which a shared policy cannot pin.
    # https://docs.cloud.google.com/confidential-computing/confidential-vm/docs/tdx-provenance
    tdx.tdx_mrownerconfig == "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    tdx.tdx_seam_attributes == "0000000000000000"
    tdx.tdx_td_attributes == "0000001000000000"
    tdx.tdx_is_debuggable == false
    tdx.tdx_seamsvn >= 271
}

# When the RIMs hold no matching entries, we default to a valid deny-only
# policy.
default matches_gcp_tdx_platform := false

matches_gcp_tdx_platform if {
    some pair in gcp_platform_rim.rtmr1_rtmr2
    pair.rtmr1 == input.tdx.tdx_rtmr1
    pair.rtmr2 == input.tdx.tdx_rtmr2
}

default matches_gcp_tdx_workload := false

matches_gcp_tdx_workload if {
${GCP_RTMR3_RIM_NAMES}
    some name in gcp_rtmr3_rim_names
    some rtmr3 in gcp_rtmr3_rims[name].rtmr3
    rtmr3 == input.tdx.tdx_rtmr3
}

matches_gcp_tdx if {
    gcp_tdx_base_checks
    matches_gcp_tdx_platform
    matches_gcp_tdx_workload
}

# NRAS V3 token format: GPU claims are nested under input.nvgpu.claim_details
# with per-device keys (e.g. "GPU-0"). The top-level x-nvidia-overall-att-result
# summarises the result across all GPUs.
# See: https://docs.trustauthority.intel.com/main/articles/articles/ita/concept-gpu-attestation.html

# One entry per distinct driver version across the manifest's PodVM images.
gcp_gpu_ok(gpu) if {
    gpu.hwmodel == "GH100"
    some version in gcp_platform_rim.nvidia_driver_versions
    version == gpu["x-nvidia-gpu-driver-version"]
    nvgpu_device_base_checks(gpu)
}

nvgpu_device_base_checks(gpu) if {
    gpu.dbgstat == "disabled"

    gpu["x-nvidia-gpu-attestation-report-nonce-match"] == true
    gpu["x-nvidia-gpu-arch-check"] == true
    gpu["x-nvidia-gpu-attestation-report-parsed"] == true
    gpu["x-nvidia-gpu-attestation-report-signature-verified"] == true
    gpu["x-nvidia-gpu-attestation-report-cert-chain"]["x-nvidia-cert-status"] == "valid"
    gpu["x-nvidia-gpu-attestation-report-cert-chain"]["x-nvidia-cert-ocsp-status"] == "good"
    gpu["x-nvidia-gpu-attestation-report-cert-chain-fwid-match"] == true

    # Status alone leaves a revoked signer valid, so every chain is checked
    # against OCSP too, the RIM signers included: a RIM NVIDIA has disowned
    # would otherwise still license the measurements compared against it.
    gpu["x-nvidia-gpu-driver-rim-cert-chain"]["x-nvidia-cert-status"] == "valid"
    gpu["x-nvidia-gpu-driver-rim-cert-chain"]["x-nvidia-cert-ocsp-status"] == "good"
    gpu["x-nvidia-gpu-driver-rim-fetched"] == true
    gpu["x-nvidia-gpu-driver-rim-measurements-available"] == true
    gpu["x-nvidia-gpu-driver-rim-schema-validated"] == true
    gpu["x-nvidia-gpu-driver-rim-signature-verified"] == true
    gpu["x-nvidia-gpu-driver-rim-version-match"] == true

    gpu["x-nvidia-gpu-vbios-rim-cert-chain"]["x-nvidia-cert-status"] == "valid"
    gpu["x-nvidia-gpu-vbios-rim-cert-chain"]["x-nvidia-cert-ocsp-status"] == "good"
    gpu["x-nvidia-gpu-vbios-rim-fetched"] == true
    gpu["x-nvidia-gpu-vbios-rim-measurements-available"] == true
    gpu["x-nvidia-gpu-vbios-rim-schema-validated"] == true
    gpu["x-nvidia-gpu-vbios-rim-signature-verified"] == true
    gpu["x-nvidia-gpu-vbios-rim-version-match"] == true
}

matches_gcp_nvgpu if {
    input.nvgpu["x-nvidia-overall-att-result"] == true
    count(input.nvgpu.claim_details) > 0

    every gpu_key in object.keys(input.nvgpu.claim_details) {
        gpu := input.nvgpu.claim_details[gpu_key]
        gpu.secboot == true
        gpu.measres == "success"
        gcp_gpu_ok(gpu)
    }
}

# Narrow workaround for the deterministic GCP firmware mismatch:
# https://github.com/NVIDIA/nvtrust/issues/132
matches_gcp_nvgpu if {
    input.nvgpu["x-nvidia-overall-att-result"] == false
    count(input.nvgpu.claim_details) == 1

    some gpu_key in object.keys(input.nvgpu.claim_details)
    gpu := input.nvgpu.claim_details[gpu_key]
    gcp_gpu_ok(gpu)
    gpu.secboot == true
    {"fail", "comparison-fail"}[gpu.measres]

    records := gpu["x-nvidia-mismatch-measurement-records"]
    count(records) == 1
    record := records[0]
    record.index == 9
    record.measurementSource == "Firmware"
    record.goldenSize == 48
    record.goldenValue == "4b3ed0f834d10fef95e61615edc5b4e98ec78cff39323993b3218f0cd62507978cf64e4487520bc7e560fde71ea0fc75"
    record.runtimeSize == 48
    record.runtimeValue == "c80a9b62ce0d41184bb1ad0f6334d9400a2d2514ef92003b1c043410f91b7309144325a3e01c58b8bd6e198f5dda3b9b"
}

##### Kata TDX bare metal
#
# MRTD and RTMR0-2 are predicted by cvm-measure kata-tdx and accepted together
# from ${RIM_NAMESPACE}.kata.platform, one entry per (Kata guest, VM size,
# platform variant), since RTMR0 depends on all three. MRCONFIGID is the
# initdata's SHA-384, and any approved guest pairs with any approved initdata.
# RTMR3 is left out: it grows with each image the pod pulls, which the
# initdata's agent policy pins.

# An up-to-date TCB, or one out of date for less than two years. The window
# narrows to six months once our fleet's firmware is upgraded. The TCB status
# covers the TDX module's SVN, so no SEAM SVN floor is needed.
kata_tcb_ok if {
    tcb_level_up2date := {"UpToDate", "SWHardeningNeeded", "ConfigurationNeeded", "ConfigurationAndSWHardeningNeeded"}
    tcb_level_up2date[input.tdx.attester_tcb_status]
}

kata_tcb_ok if {
    tcb_level_outofdate := {"OutOfDate", "OutOfDateConfigurationNeeded"}
    tcb_level_outofdate[input.tdx.attester_tcb_status]
    attester_tcb_date_ns := time.parse_rfc3339_ns(input.tdx.attester_tcb_date)
    expiry_date_ns := time.add_date(attester_tcb_date_ns, 2, 0, 0)
    expiry_date_ns > time.now_ns()
}

# Intel's TDX module, debug off, SEPT_VE_DISABLE on, and no owner set by the
# host.
kata_tdx_base_checks if {
    kata_tcb_ok

    tdx := input.tdx
    tdx.tdx_mrsignerseam == "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    tdx.tdx_seam_attributes == "0000000000000000"
    tdx.tdx_td_attributes == "0000001000000000"
    tdx.tdx_is_debuggable == false
    tdx.tdx_mrowner == "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    tdx.tdx_mrownerconfig == "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
}

default matches_kata_tdx_registers := false

matches_kata_tdx_registers if {
    some entry in kata_platform_rim.mrtd_rtmr0_rtmr1_rtmr2
    entry.mrtd == input.tdx.tdx_mrtd
    entry.rtmr0 == input.tdx.tdx_rtmr0
    entry.rtmr1 == input.tdx.tdx_rtmr1
    entry.rtmr2 == input.tdx.tdx_rtmr2
}

default matches_kata_tdx_mrconfigid := false

matches_kata_tdx_mrconfigid if {
${KATA_MRCONFIGID_RIM_NAMES}
    some name in kata_mrconfigid_rim_names
    some mrconfigid in kata_mrconfigid_rims[name].mrconfigid
    mrconfigid == input.tdx.tdx_mrconfigid
}

matches_kata_tdx if {
    kata_tdx_base_checks
    matches_kata_tdx_registers
    matches_kata_tdx_mrconfigid
}

# One entry per distinct driver version across the manifest's Kata guests.
# ITA requests claims 3.0, under which NRAS finds no RIMs for some newer
# drivers, such as 620 on B200, so a guest with one can never pass here even
# though Trustee admits it. Pairing ITA-verified models with guests whose
# drivers ITA supports is up to the deployment, not this policy.
kata_gpu_ok(gpu) if {
    gpu.hwmodel == "GB100"
    some version in kata_platform_rim.nvidia_driver_versions
    version == gpu["x-nvidia-gpu-driver-version"]
    nvgpu_device_base_checks(gpu)
}

# GPU evidence is required, so a CPU-only Kata TD never passes. Admitting one
# needs the policy to tell CPU-only platform entries apart, which can wait
# until such a target is needed.
#
# The GPU count is not pinned: every GPU the TD reports must pass, which is
# what matters, and pinning it would add a GPU count to every combination of
# guest, VM size and platform the policy accepts.
matches_kata_nvgpu if {
    input.nvgpu["x-nvidia-overall-att-result"] == true
    count(input.nvgpu.claim_details) > 0

    every gpu_key in object.keys(input.nvgpu.claim_details) {
        gpu := input.nvgpu.claim_details[gpu_key]
        gpu.secboot == true
        gpu.measres == "success"
        kata_gpu_ok(gpu)
    }
}

# ITA relying-party policy, evaluated by the relying party against the claims
# of an ITA token, with this release's ita_rims.json loaded as data.
#
# Besides checking that ITA appraised the token with this release's policy, it
# pins the measurements ITA accepted to this release's RIM values. ITA reads
# RIMs at appraisal time and the token does not record their content, so the
# policy match alone does not show which values were accepted. As in the ITA
# policy, a token passes only with one branch's values, GCP's or Kata's.

package ita_rp

import rego.v1
import data.${RIM_NAMESPACE}.gcp.rtmr3 as gcp_rtmr3_rims
import data.${RIM_NAMESPACE}.gcp.platform as gcp_platform_rim
import data.${RIM_NAMESPACE}.kata.mrconfigid as kata_mrconfigid_rims
import data.${RIM_NAMESPACE}.kata.platform as kata_platform_rim

default allow := false

allow if {
    ita_policy_matched
    gcp_platform_matched
    gcp_workload_matched
    gpu_drivers_matched(gcp_platform_rim)
}

allow if {
    ita_policy_matched
    kata_registers_matched
    kata_mrconfigid_matched
    gpu_drivers_matched(kata_platform_rim)
}

ita_policy_matched if {
    some policy in input.policy_ids_matched
    policy.id == ${POLICY_ID}
    policy.hash == ${POLICY_HASH}
}

gcp_platform_matched if {
    some pair in gcp_platform_rim.rtmr1_rtmr2
    pair.rtmr1 == input.tdx.tdx_rtmr1
    pair.rtmr2 == input.tdx.tdx_rtmr2
}

gcp_workload_matched if {
${GCP_RTMR3_RIM_NAMES}
    some name in gcp_rtmr3_rim_names
    input.tdx.tdx_rtmr3 in gcp_rtmr3_rims[name].rtmr3
}

kata_registers_matched if {
    some entry in kata_platform_rim.mrtd_rtmr0_rtmr1_rtmr2
    entry.mrtd == input.tdx.tdx_mrtd
    entry.rtmr0 == input.tdx.tdx_rtmr0
    entry.rtmr1 == input.tdx.tdx_rtmr1
    entry.rtmr2 == input.tdx.tdx_rtmr2
}

kata_mrconfigid_matched if {
${KATA_MRCONFIGID_RIM_NAMES}
    some name in kata_mrconfigid_rim_names
    input.tdx.tdx_mrconfigid in kata_mrconfigid_rims[name].mrconfigid
}

gpu_drivers_matched(platform_rim) if {
    count(input.nvgpu.claim_details) > 0
    every gpu in input.nvgpu.claim_details {
        driver := gpu["x-nvidia-gpu-driver-version"]
        driver in platform_rim.nvidia_driver_versions
    }
}

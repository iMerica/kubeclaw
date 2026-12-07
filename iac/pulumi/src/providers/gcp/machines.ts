/**
 * GCP machine table. Maps (vcpu, memoryGiB) to a Compute Engine machine type.
 * Throws on unmapped shapes. Never rounds.
 *
 * Sources (fetched 2026-12-07):
 *  - C3 shapes: https://docs.cloud.google.com/compute/docs/general-purpose-machines
 *    c3-standard sizes are 4, 8, 22, 44, 88, 176 vCPU (and 192-metal). There is NO c3-standard-16.
 *  - C3 disks: same page. C3 is NVMe-only and supports pd-balanced, pd-ssd and Hyperdisk types.
 *    pd-standard is not supported, so the boot-disk default is pd-balanced.
 *  - Agent Substrate floor is c3-standard-4 (OVERVIEW section 4).
 */
const GCP_MACHINES: ReadonlyArray<{ vcpu: number; memoryGiB: number; type: string }> = [
  { vcpu: 4, memoryGiB: 16, type: "c3-standard-4" },
  { vcpu: 8, memoryGiB: 32, type: "c3-standard-8" },
  // 16 vCPU / 64 GiB is intentionally absent: c3-standard-16 does not exist.
  // Needs a human decision (c3d-standard-16, c3-standard-22, or a different shape). See Phase 1.3 log.
];

export const GCP_DEFAULT_BOOT_DISK_TYPE = "pd-balanced";
/** Smallest worker shape allowed on GCP (Agent Substrate: c3-standard-4 or larger). */
export const GCP_MIN_VCPU = 4;

export function gcpMachineType(vcpu: number, memoryGiB: number): string {
  const m = GCP_MACHINES.find((x) => x.vcpu === vcpu && x.memoryGiB === memoryGiB);
  if (!m) {
    const hint =
      vcpu === 16 && memoryGiB === 64
        ? " (c3-standard-16 does not exist; C3 jumps from 8 to 22 vCPU)"
        : "";
    throw new Error(`no GCP machine type mapped for ${vcpu} vCPU / ${memoryGiB} GiB${hint}`);
  }
  return m.type;
}

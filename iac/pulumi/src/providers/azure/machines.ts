/**
 * Azure machine table. Maps (vcpu, memoryGiB) to a VM size. Throws on unmapped shapes. Never rounds.
 *
 * Source (6.1, Microsoft Learn Dsv5 series, fetched 2026-12-09):
 * https://learn.microsoft.com/en-us/azure/virtual-machines/sizes/general-purpose/dsv5-series
 * Standard_D4s_v5 4/16, D8s_v5 8/32, D16s_v5 16/64. Gen2 and Premium Storage supported; no temp disk;
 * Ephemeral OS disk is NOT supported, so OS disks are Managed. Dsv6 has the same shapes (data-only swap later).
 * Regional availability and vCPU quota are NOT verified (needs `az vm list-skus`, human in 6.4).
 */
const AZURE_MACHINES: ReadonlyArray<{ vcpu: number; memoryGiB: number; type: string }> = [
  { vcpu: 4, memoryGiB: 16, type: "Standard_D4s_v5" },
  { vcpu: 8, memoryGiB: 32, type: "Standard_D8s_v5" },
  { vcpu: 16, memoryGiB: 64, type: "Standard_D16s_v5" },
];

export const AZURE_OS_DISK_TYPE = "Managed";
/**
 * Default OS disk size. AKS would pick P10 128 GiB under 8 vCPU but 256 and 512 GiB for bigger sizes, so the
 * size is always set explicitly. The profile default (100 GiB) is raised to this floor; larger overrides win.
 */
export const AZURE_MIN_OS_DISK_GIB = 128;

export function azureMachineType(vcpu: number, memoryGiB: number): string {
  const m = AZURE_MACHINES.find((x) => x.vcpu === vcpu && x.memoryGiB === memoryGiB);
  if (!m) throw new Error(`no Azure machine type mapped for ${vcpu} vCPU / ${memoryGiB} GiB`);
  return m.type;
}

export function azureOsDiskGiB(bootDiskGiB: number): number {
  return Math.max(bootDiskGiB, AZURE_MIN_OS_DISK_GIB);
}

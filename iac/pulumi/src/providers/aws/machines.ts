/**
 * AWS machine table. Maps (vcpu, memoryGiB) to an EC2 instance type.
 * Throws on unmapped shapes. Never rounds.
 *
 * Source (fetched 2026-12-07): https://aws.amazon.com/ec2/instance-types/m7i/
 * m7i.xlarge 4/16, m7i.2xlarge 8/32, m7i.4xlarge 16/64, EBS-only (gp3 root volumes).
 * Regional availability was NOT confirmed via CLI (AWS credentials expired); M7i is offered in
 * us-east-1. Re-check with `aws ec2 describe-instance-type-offerings` in Phase 4.3.
 */
const AWS_MACHINES: ReadonlyArray<{ vcpu: number; memoryGiB: number; type: string }> = [
  { vcpu: 4, memoryGiB: 16, type: "m7i.xlarge" },
  { vcpu: 8, memoryGiB: 32, type: "m7i.2xlarge" },
  { vcpu: 16, memoryGiB: 64, type: "m7i.4xlarge" },
];

export const AWS_DEFAULT_ROOT_VOLUME_TYPE = "gp3";

export function awsMachineType(vcpu: number, memoryGiB: number): string {
  const m = AWS_MACHINES.find((x) => x.vcpu === vcpu && x.memoryGiB === memoryGiB);
  if (!m) throw new Error(`no AWS machine type mapped for ${vcpu} vCPU / ${memoryGiB} GiB`);
  return m.type;
}

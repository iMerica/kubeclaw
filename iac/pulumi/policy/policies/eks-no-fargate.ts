import type { ResourceValidationPolicy } from "@pulumi/policy";
import { T, ofType } from "./util.js";

/** Preflight rule 4 (OVERVIEW section 3): privileged pods needed, so no EKS Fargate. */
export const eksNoFargate: ResourceValidationPolicy = {
  name: "eks-no-fargate",
  description: "EKS must not use Fargate profiles. Fargate forbids privileged pods.",
  enforcementLevel: "mandatory",
  validateResource: ofType(T.eksFargate, (_p, args, report) => {
    report(`aws.eks.FargateProfile "${args.name}" is not allowed: use managed node groups.`);
  }),
};

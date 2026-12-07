import type { Policies } from "@pulumi/policy";
import { eksNoFargate } from "./eks-no-fargate.js";
import { gkeStandardOnly } from "./gke-standard-only.js";

export const policies: Policies = [gkeStandardOnly, eksNoFargate];

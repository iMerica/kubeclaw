import type { Policies } from "@pulumi/policy";
import { aksApiAccess, aksPlatform } from "./aks-platform.js";
import {
  azureBlobPrivate,
  gcsBucketPrivate,
  s3BucketAclUnknown,
  s3BucketPrivate,
} from "./bucket-https-private.js";
import { eksEnforcingCni, gkeEnforcingCni } from "./enforcing-cni.js";
import { eksNoFargate } from "./eks-no-fargate.js";
import { gkeStandardOnly } from "./gke-standard-only.js";
import { k8sVersionFloor } from "./k8s-version-floor.js";
import { noKubeclawComponents, noKubeclawComponentsUnknown } from "./no-kubeclaw-components.js";
import { workerPoolTaints } from "./worker-pool-taints.js";
import { workloadIdentity } from "./workload-identity.js";

export const policies: Policies = [
  gkeStandardOnly,
  eksNoFargate,
  k8sVersionFloor,
  gkeEnforcingCni,
  eksEnforcingCni,
  workloadIdentity,
  aksPlatform,
  aksApiAccess,
  workerPoolTaints,
  noKubeclawComponents,
  noKubeclawComponentsUnknown,
  gcsBucketPrivate,
  s3BucketPrivate,
  s3BucketAclUnknown,
  azureBlobPrivate,
];

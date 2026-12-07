import { PolicyPack } from "@pulumi/policy";
import { policies } from "./policies/index.js";

new PolicyPack("kubeclaw-cluster-invariants", {
  policies,
});

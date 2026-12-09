# Cost estimates

All figures are **estimates**, not quotes. On-demand list prices, USD per month, 730 hours per month, no discounts, no committed use.
Regions: GCP `us-central1`, AWS `us-east-1`, Azure `eastus2`. Prepared 2026-12-08 (GCP, AWS) and 2026-12-09 (Azure). Re-check every unit price before relying on a number.

## How to read this

Only the rows marked "fetched" in the unit-price table were read from an official page or API on the date shown (2026-12-08 for GCP and AWS, 2026-12-09 for Azure). Most cloud pricing pages render their
tables with JavaScript, so the automated fetch could not read them. Rows marked "estimate" are from the author's prior knowledge of the
official list price and must be confirmed on the linked page (or the cloud's pricing calculator) before anyone budgets from this file.

## Unit prices

| Item | Value | Source URL | Date | Status |
|---|---|---|---|---|
| EKS control plane (standard support) | $0.10 per cluster-hour | https://aws.amazon.com/eks/pricing/ | 2026-12-08 | fetched |
| GKE Standard cluster management fee | $0.10 per cluster-hour; $74.40/month credit per billing account (covers one zonal cluster) | https://cloud.google.com/kubernetes-engine/pricing | 2026-12-08 | estimate (page not readable) |
| AWS NAT gateway | $0.045 per hour, $0.045 per GB processed | https://aws.amazon.com/vpc/pricing/ | 2026-12-08 | fetched for US East (Ohio); us-east-1 assumed equal |
| Cloud NAT | about $0.0014 per VM-hour (capped per gateway), $0.045 per GiB | https://cloud.google.com/vpc/network-pricing | 2026-12-08 | estimate |
| c3-standard-4 / c3-standard-8 / c3d-standard-16 (us-central1) | $0.2088 / $0.4177 / $0.70 per hour | https://cloud.google.com/compute/vm-instance-pricing | 2026-12-08 | estimate |
| c3d-standard-16 Spot | about $0.245 per hour (assumed 65% discount; Spot prices vary) | https://cloud.google.com/compute/vm-instance-pricing | 2026-12-08 | estimate |
| m7i.xlarge / 2xlarge / 4xlarge (us-east-1, Linux) | $0.2016 / $0.4032 / $0.8064 per hour | https://aws.amazon.com/ec2/pricing/on-demand/ | 2026-12-08 | estimate |
| m7i.4xlarge Spot | about 35% of on-demand (assumed 65% discount; Spot prices vary) | https://aws.amazon.com/ec2/spot/pricing/ | 2026-12-08 | estimate |
| GCP pd-balanced | $0.10 per GiB-month | https://cloud.google.com/compute/disks-image-pricing | 2026-12-08 | estimate |
| AWS EBS gp3 | $0.08 per GB-month | https://aws.amazon.com/ebs/pricing/ | 2026-12-08 | page example rate; us-east-1 assumed |
| GCS Standard (us-central1) | $0.020 per GB-month | https://cloud.google.com/storage/pricing | 2026-12-08 | estimate |
| S3 Standard (us-east-1) | $0.023 per GB-month | https://aws.amazon.com/s3/pricing/ | 2026-12-08 | estimate |
| AKS Standard tier (uptime SLA) | $0.10 per cluster-hour. Free tier: $0 (the IaC default for small) | https://azure.microsoft.com/en-us/pricing/details/kubernetes-service/ (API: https://prices.azure.com/api/retail/prices, service "Azure Kubernetes Service", eastus2) | 2026-12-09 | fetched |
| Azure NAT gateway | $0.045 per hour, $0.045 per GB processed | https://azure.microsoft.com/en-us/pricing/details/azure-nat-gateway/ | 2026-12-09 | estimate (retail API returned no NAT rows) |
| Standard static public IPv4 (NAT egress IP) | $0.005 per hour | https://prices.azure.com/api/retail/prices (service "Virtual Network", eastus2) | 2026-12-09 | fetched |
| Standard_D4s_v5 / D8s_v5 / D16s_v5 (eastus2, Linux) | $0.192 / $0.384 / $0.768 per hour | https://prices.azure.com/api/retail/prices (service "Virtual Machines", eastus2) | 2026-12-09 | fetched |
| Standard_D16s_v5 Spot (eastus2, Linux) | $0.198298 per hour at fetch time (Spot prices vary) | https://prices.azure.com/api/retail/prices (same query, "Spot" SKU) | 2026-12-09 | fetched |
| Premium SSD P10 LRS, 128 GiB (node OS disk) | $17.92 per month; per-mount fee ignored | https://prices.azure.com/api/retail/prices (service "Storage", eastus2) | 2026-12-09 | fetched |
| Standard SSD E20 LRS, 512 GiB (managed-csi Postgres PVC) | $38.40 per month | https://prices.azure.com/api/retail/prices (service "Storage", eastus2) | 2026-12-09 | fetched |
| Blob Hot ZRS (eastus2) | $0.023 per GB-month (first tier) | https://prices.azure.com/api/retail/prices (service "Storage", eastus2) | 2026-12-09 | fetched |
| S3Proxy gateway pod (small: 1, medium and large: 2 replicas) | $0 extra: requests 250m CPU and 512 MiB each, scheduled on existing nodes | iac/pulumi/src/providers/azure/s3proxy.ts | 2026-12-09 | computed from the manifest, no separate bill |

## Assumptions

- Node counts come from `iac/pulumi/src/sizes.ts` (provisional until Phase 5.5). Min = system min + workers min; max = system max + workers max.
- Boot disk 100 GiB per node plus one 500 GiB Postgres PVC from the default StorageClass. Azure: OS disk is 128 GiB (P10) and the PVC is a 512 GiB Standard SSD (managed-csi), the nearest billable sizes.
- NAT: Azure runs 1 regional NAT gateway and 1 public IP for every size (36.50 per month plus 4.50 for 100 GiB). AWS runs 1 gateway for small and 3 (one per AZ) for medium and large. Cloud NAT is billed per VM. Both include 100 GiB per month of processed data (assumption).
- Load balancer: the IaC creates none, so the line is $0. Operators who add one for ingress pay extra.
- Bucket baseline: 100 GiB stored, request and egress charges excluded.
- Azure: the small stack defaults to the AKS Free tier ($0 control plane). Setting `skuTier: Standard` adds $73 per month and gives the uptime SLA; medium and large use Standard by default. The Blob account is ZRS Hot with 100 GiB stored. The S3Proxy pods add no VM cost.
- Excluded: inter-zone and internet egress, logging and monitoring, KMS, support plans, EKS extended support ($0.60 per cluster-hour), taxes.
- The GKE free credit is not subtracted (it applies to one cluster per billing account). It would reduce the GCP control plane line by up to $74.40.

## Monthly estimate per cloud and size

Columns are USD per month at min nodes / max nodes.

| Cloud / size | Control plane | Nodes | NAT | Load balancer | Storage (disks + PVC) | Bucket | Total |
|---|---|---|---|---|---|---|---|
| gcp-small | 73 | 305 / 457 | 7 / 8 | 0 | 70 / 80 | 2 | 456 / 620 |
| gcp-medium | 73 | 1,067 / 2,287 | 10 / 14 | 0 | 100 / 140 | 2 | 1,252 / 2,515 |
| gcp-large | 73 | 2,448 / 11,135 | 11 / 28 | 0 | 110 / 280 | 2 | 2,643 / 11,518 |
| aws-small | 73 | 294 / 442 | 37 / 37 | 0 | 56 / 64 | 2 | 463 / 618 |
| aws-medium | 73 | 1,030 / 2,208 | 103 / 103 | 0 | 80 / 112 | 2 | 1,289 / 2,498 |
| aws-large | 73 | 2,649 / 12,656 | 103 / 103 | 0 | 88 / 224 | 2 | 2,915 / 13,059 |
| azure-small | 0 (Free tier; 73 on Standard) | 280 / 421 | 41 / 41 | 0 | 74 / 92 | 2 | 397 / 556 |
| azure-medium | 73 | 981 / 2,102 | 41 / 41 | 0 | 128 / 200 | 2 | 1,225 / 2,418 |
| azure-large | 73 | 2,523 / 12,054 | 41 / 41 | 0 | 146 / 451 | 2 | 2,785 / 12,621 |

## Spot savings (large only, `workerSpot: true`)

Opt-in and off by default, because preemption can destroy live sessions. Estimate at max scale (20 workers on Spot, system pool stays on-demand).
This replaces the on-demand workers, so the spot pool is not additive here.

| Cloud / size | Max total on-demand | Max total with Spot workers | Savings |
|---|---|---|---|
| gcp-large | 11,518 | about 4,875 | about 6,643 (58%) |
| aws-large | 13,059 | about 5,406 | about 7,653 (59%) |
| azure-large | 12,621 | about 4,303 | about 8,318 (66%) |

Spot discounts are assumed at 65% for the worker shape on GCP and AWS. For Azure the fetched Spot price is used (about 74% below on-demand). All of them move with market conditions. On AKS the spot pool also gets a permanent taint that nothing tolerates yet, so it stays off by default.

# Cost estimates

All figures are **estimates**, not quotes. On-demand list prices, USD per month, 730 hours per month, no discounts, no committed use.
Regions: GCP `us-central1`, AWS `us-east-1`. Prepared 2026-12-08. Re-check every unit price before relying on a number.

## How to read this

Only the rows marked "fetched" in the unit-price table were read from an official page on 2026-12-08. Most cloud pricing pages render their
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

## Assumptions

- Node counts come from `iac/pulumi/src/sizes.ts` (provisional until Phase 5.5). Min = system min + workers min; max = system max + workers max.
- Boot disk 100 GiB per node plus one 500 GiB Postgres PVC from the default StorageClass.
- NAT: AWS runs 1 gateway for small and 3 (one per AZ) for medium and large. Cloud NAT is billed per VM. Both include 100 GiB per month of processed data (assumption).
- Load balancer: the IaC creates none, so the line is $0. Operators who add one for ingress pay extra.
- Bucket baseline: 100 GiB stored, request and egress charges excluded.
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

## Spot savings (large only, `workerSpot: true`)

Opt-in and off by default, because preemption can destroy live sessions. Estimate at max scale (20 workers on Spot, system pool stays on-demand).
This replaces the on-demand workers, so the spot pool is not additive here.

| Cloud / size | Max total on-demand | Max total with Spot workers | Savings |
|---|---|---|---|
| gcp-large | 11,518 | about 4,875 | about 6,643 (58%) |
| aws-large | 13,059 | about 5,406 | about 7,653 (59%) |

Spot discounts are assumed at 65% for the worker shape and move with market conditions.

# Hybrid Cloud Platform POC

**Role:** Senior Cloud Engineer — Initial 3-Month Contract, Outside IR35 (Eutopia Solutions Ltd, Liverpool hybrid)
**Context:** Hybrid cloud architecture across Azure and AWS — CAF/WAF governance, Terraform/Bicep IaC, hybrid networking (ExpressRoute, VPN, private endpoints), and cloud transformation programme delivery

## What It Demonstrates

Four production-grade components for hybrid cloud engineering:

### 1. Hybrid Cloud Compliance Gate
- Azure Landing Zone validation: CAF management group hierarchy — BLOCK on missing required groups
- Region enforcement: BLOCK on unapproved regions (approved: uksouth, ukwest, westeurope, northeurope)
- Tag policy: BLOCK on missing required tags (Environment, Owner, CostCentre, DataClassification)
- DDoS protection: BLOCK when not enabled on virtual network
- Diagnostic settings: BLOCK when not enabled — audit log gap
- Private endpoint enforcement: BLOCK when policy not assigned — public exposure risk
- WAF pillar coverage: WARN when fewer than 4/5 pillars addressed
- Policy assignments: WARN when fewer than 3 assignments (CIS, NIST, custom)

### 2. Multi-Cloud Architecture Evaluator
- IaC tool approval: BLOCK on unapproved tools (approved: Terraform, Bicep, CloudFormation, Pulumi)
- IaC coverage: BLOCK when < 80% of resources are IaC-managed
- Encryption at rest: BLOCK when not enabled
- Encryption in transit: BLOCK when not enforced
- Centralised logging: BLOCK when not configured — audit gap
- Drift detection: WARN when > 5 resources out of IaC sync
- Identity federation: WARN when Azure AD / IAM Identity Center not enabled
- Cross-cloud parity: compares Azure vs AWS coverage gaps

### 3. Hybrid Network Design Validator
- Connectivity enforcement: BLOCK when neither ExpressRoute nor VPN gateway is enabled
- ExpressRoute SKU: BLOCK on invalid SKU (valid: Standard, Premium)
- VPN bandwidth: BLOCK when < 100Mbps
- Private DNS zones: BLOCK on missing required zones (privatelink.blob, privatelink.database)
- Micro-segmentation: BLOCK when NSG/firewall not covering all subnets
- Redundant circuits: WARN when only single ExpressRoute circuit
- BGP: WARN when dynamic routing not enabled
- Private endpoints: WARN when fewer than 2 services have private endpoints

### 4. Cloud Transformation Readiness Gate
- Risk scoring: data sensitivity × dependency × integration × compliance × downtime matrix
- BLOCK threshold (score ≥ 25): requires rollback plan + manual review before migration
- WARN threshold (score ≥ 15): additional validation recommended
- Compliance-scope enforcement: BLOCK when regulated workload has no rollback plan
- Migration wave sequencing: groups workloads into wave 1 / 2 / deferred based on risk score

## Tech Stack

- **Python 3.9+** — pure Python, no external dependencies
- **pytest** — 40 tests, 100% pass rate

## Running Tests

```bash
pip install pytest
cd eutopia-hybrid-cloud-platform-poc
pytest tests/test_hybrid_cloud_platform.py -v
```

## Key Patterns

- Azure Landing Zone CAF/WAF compliance validation with management group hierarchy and security baseline enforcement
- Multi-cloud (Azure/AWS) architectural parity evaluation with IaC coverage, encryption, and drift detection
- Hybrid network design validation covering ExpressRoute, VPN, private endpoints, micro-segmentation, and DNS
- Legacy workload transformation readiness scoring with risk-based migration wave sequencing

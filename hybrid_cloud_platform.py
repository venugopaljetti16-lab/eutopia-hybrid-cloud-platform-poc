"""
eutopia-hybrid-cloud-platform-poc
Hybrid Cloud Platform — Eutopia Solutions Ltd

Four production-grade components demonstrating hybrid cloud architecture,
multi-cloud compliance, hybrid networking, and cloud transformation readiness.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Set


# ---------------------------------------------------------------------------
# Shared enums
# ---------------------------------------------------------------------------

class Status(str, Enum):
    PASS = "PASS"
    WARN = "WARN"
    BLOCK = "BLOCK"


# ===========================================================================
# Component 1: Hybrid Cloud Compliance Gate
# ===========================================================================
# Validates Azure Landing Zone configurations against Cloud Adoption Framework
# (CAF) and Well-Architected Framework (WAF) baselines. Enforces required
# management groups, network topology, tagging policy, and security controls.
# ===========================================================================

REQUIRED_MANAGEMENT_GROUPS = {"Platform", "Landing Zones", "Decommissioned", "Sandboxes"}
REQUIRED_TAGS = {"Environment", "Owner", "CostCentre", "DataClassification"}
APPROVED_REGIONS = {"uksouth", "ukwest", "westeurope", "northeurope"}
WAF_PILLARS = {"reliability", "security", "cost_optimisation", "operational_excellence", "performance"}


@dataclass
class LandingZone:
    name: str
    region: str
    management_groups: Set[str]
    tags: Dict[str, str]
    waf_pillars_addressed: Set[str]
    ddos_protection: bool
    policy_assignments: List[str]
    diagnostic_settings_enabled: bool
    private_endpoints_enforced: bool


@dataclass
class LandingZoneResult:
    name: str
    status: Status
    issues: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)


class HybridCloudComplianceGate:
    """
    Validates Azure Landing Zone against CAF and WAF baselines.
    BLOCK on: unapproved region, missing management groups, missing required tags,
              no DDoS protection, no diagnostic settings, no private endpoint enforcement.
    WARN on:  missing WAF pillars (< 4 addressed), missing policy assignments,
              incomplete data classification tagging.
    """

    def validate(self, lz: LandingZone) -> LandingZoneResult:
        result = LandingZoneResult(name=lz.name, status=Status.PASS)

        # Region enforcement
        if lz.region not in APPROVED_REGIONS:
            result.issues.append(
                f"Region '{lz.region}' not in approved CAF regions: {sorted(APPROVED_REGIONS)}"
            )

        # Management group hierarchy
        missing_mgs = REQUIRED_MANAGEMENT_GROUPS - lz.management_groups
        if missing_mgs:
            result.issues.append(f"Missing required management groups: {sorted(missing_mgs)}")

        # Required tags
        missing_tags = REQUIRED_TAGS - set(lz.tags.keys())
        if missing_tags:
            result.issues.append(f"Missing required tags: {sorted(missing_tags)}")

        # DDoS protection
        if not lz.ddos_protection:
            result.issues.append("DDoS Protection Standard not enabled on virtual network.")

        # Diagnostic settings
        if not lz.diagnostic_settings_enabled:
            result.issues.append("Diagnostic settings not enabled — audit logs not captured.")

        # Private endpoint enforcement
        if not lz.private_endpoints_enforced:
            result.issues.append("private endpoint enforcement policy not assigned — public exposure risk.")

        # WAF pillar coverage
        missing_pillars = WAF_PILLARS - lz.waf_pillars_addressed
        if len(lz.waf_pillars_addressed) < 4:
            result.warnings.append(
                f"Only {len(lz.waf_pillars_addressed)}/5 WAF pillars addressed. Missing: {sorted(missing_pillars)}"
            )

        # Policy assignments
        if len(lz.policy_assignments) < 3:
            result.warnings.append(
                f"Only {len(lz.policy_assignments)} policy assignments — minimum 3 recommended (CIS, NIST, custom)."
            )

        if result.issues:
            result.status = Status.BLOCK
        elif result.warnings:
            result.status = Status.WARN

        return result


# ===========================================================================
# Component 2: Multi-Cloud Architecture Evaluator
# ===========================================================================
# Evaluates architectural parity between Azure and AWS environments. Checks
# IaC coverage, cross-cloud security policy consistency, and alignment with
# hybrid cloud strategy. Detects drift between intended and deployed state.
# ===========================================================================

APPROVED_IAC_TOOLS = {"terraform", "bicep", "cloudformation", "pulumi"}
MIN_IAC_COVERAGE_PCT = 80.0


@dataclass
class CloudEnvironment:
    cloud: str          # azure | aws
    name: str
    iac_tool: str
    total_resources: int
    iac_managed_resources: int
    encryption_at_rest: bool
    encryption_in_transit: bool
    identity_federation_enabled: bool   # Azure AD / AWS IAM Identity Center
    logging_centralised: bool
    backup_policy_applied: bool
    drift_resources: int                # resources out of IaC sync


@dataclass
class MultiCloudEvalResult:
    environment: str
    status: Status
    iac_coverage_pct: float
    issues: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)


class MultiCloudArchitectureEvaluator:
    """
    Evaluates multi-cloud environment compliance and architectural parity.
    BLOCK on: unapproved IaC tool, no encryption (at rest or in transit),
              IaC coverage < 80%, no centralised logging.
    WARN on:  drift > 5 resources, no identity federation, no backup policy.
    """

    def evaluate(self, env: CloudEnvironment) -> MultiCloudEvalResult:
        coverage = (env.iac_managed_resources / env.total_resources * 100) if env.total_resources > 0 else 0.0
        result = MultiCloudEvalResult(
            environment=f"{env.cloud}/{env.name}",
            status=Status.PASS,
            iac_coverage_pct=round(coverage, 1),
        )

        # IaC tool approval
        if env.iac_tool.lower() not in APPROVED_IAC_TOOLS:
            result.issues.append(
                f"IaC tool '{env.iac_tool}' not approved. Approved: {sorted(APPROVED_IAC_TOOLS)}"
            )

        # IaC coverage
        if coverage < MIN_IAC_COVERAGE_PCT:
            result.issues.append(
                f"IaC coverage {coverage:.1f}% below minimum {MIN_IAC_COVERAGE_PCT}%."
            )

        # Encryption
        if not env.encryption_at_rest:
            result.issues.append("Encryption at rest not enabled.")
        if not env.encryption_in_transit:
            result.issues.append("Encryption in transit not enforced.")

        # Centralised logging
        if not env.logging_centralised:
            result.issues.append("Centralised logging not configured — audit gap.")

        # Drift
        if env.drift_resources > 5:
            result.warnings.append(
                f"{env.drift_resources} resources out of IaC sync — drift remediation needed."
            )

        # Identity federation
        if not env.identity_federation_enabled:
            result.warnings.append("Identity federation not enabled — manual account management risk.")

        # Backup policy
        if not env.backup_policy_applied:
            result.warnings.append("Backup policy not applied to this environment.")

        if result.issues:
            result.status = Status.BLOCK
        elif result.warnings:
            result.status = Status.WARN

        return result

    def compare_parity(self, azure: MultiCloudEvalResult, aws: MultiCloudEvalResult) -> List[str]:
        """Returns parity gaps between Azure and AWS environments."""
        gaps = []
        if azure.status == Status.BLOCK and aws.status != Status.BLOCK:
            gaps.append("Azure has blockers that AWS does not — review Azure environment first.")
        if aws.status == Status.BLOCK and azure.status != Status.BLOCK:
            gaps.append("AWS has blockers that Azure does not — review AWS environment first.")
        if abs(azure.iac_coverage_pct - aws.iac_coverage_pct) > 15:
            gaps.append(
                f"IaC coverage gap: Azure {azure.iac_coverage_pct}% vs AWS {aws.iac_coverage_pct}% "
                f"— align coverage across clouds."
            )
        return gaps


# ===========================================================================
# Component 3: Hybrid Network Design Validator
# ===========================================================================
# Validates hybrid network configurations for ExpressRoute, VPN gateways,
# private endpoints, micro-segmentation, and hybrid DNS. Ensures the network
# design meets enterprise connectivity and security requirements.
# ===========================================================================

VALID_EXPRESSROUTE_SKUS = {"Standard", "Premium"}
MIN_VPN_BANDWIDTH_MBPS = 100
REQUIRED_DNS_ZONES = {"privatelink.blob.core.windows.net", "privatelink.database.windows.net"}


@dataclass
class HybridNetworkConfig:
    name: str
    expressroute_enabled: bool
    expressroute_sku: Optional[str]
    expressroute_bandwidth_mbps: int
    vpn_gateway_enabled: bool
    vpn_bandwidth_mbps: int
    private_endpoints: List[str]      # list of service names with private endpoints
    dns_zones: Set[str]               # configured private DNS zones
    microsegmentation_enabled: bool   # NSG/firewall rules on all subnets
    bgp_enabled: bool
    redundant_circuits: bool          # dual ExpressRoute circuits


@dataclass
class NetworkValidationResult:
    name: str
    status: Status
    issues: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)


class HybridNetworkDesignValidator:
    """
    Validates hybrid network design for enterprise connectivity requirements.
    BLOCK on: no connectivity (neither ExpressRoute nor VPN enabled),
              invalid ExpressRoute SKU, insufficient VPN bandwidth,
              missing required DNS zones, no micro-segmentation.
    WARN on:  no BGP, no redundant circuits, missing private endpoints for key services.
    """

    def validate(self, config: HybridNetworkConfig) -> NetworkValidationResult:
        result = NetworkValidationResult(name=config.name, status=Status.PASS)

        # Connectivity check — need at least one hybrid path
        if not config.expressroute_enabled and not config.vpn_gateway_enabled:
            result.issues.append(
                "No hybrid connectivity — neither ExpressRoute nor VPN gateway enabled."
            )

        # ExpressRoute validation
        if config.expressroute_enabled:
            if config.expressroute_sku not in VALID_EXPRESSROUTE_SKUS:
                result.issues.append(
                    f"ExpressRoute SKU '{config.expressroute_sku}' not valid. "
                    f"Valid: {sorted(VALID_EXPRESSROUTE_SKUS)}"
                )
            if not config.redundant_circuits:
                result.warnings.append(
                    "Single ExpressRoute circuit — dual circuits recommended for resilience."
                )

        # VPN validation
        if config.vpn_gateway_enabled:
            if config.vpn_bandwidth_mbps < MIN_VPN_BANDWIDTH_MBPS:
                result.issues.append(
                    f"VPN bandwidth {config.vpn_bandwidth_mbps}Mbps below minimum {MIN_VPN_BANDWIDTH_MBPS}Mbps."
                )

        # DNS zones
        missing_dns = REQUIRED_DNS_ZONES - config.dns_zones
        if missing_dns:
            result.issues.append(f"Missing required private DNS zones: {sorted(missing_dns)}")

        # Micro-segmentation
        if not config.microsegmentation_enabled:
            result.issues.append(
                "Micro-segmentation not enabled — NSG/firewall rules must cover all subnets."
            )

        # BGP
        if not config.bgp_enabled:
            result.warnings.append("BGP not enabled — dynamic routing unavailable for hybrid paths.")

        # Private endpoints for common services
        if len(config.private_endpoints) < 2:
            result.warnings.append(
                f"Only {len(config.private_endpoints)} private endpoints — review service exposure."
            )

        if result.issues:
            result.status = Status.BLOCK
        elif result.warnings:
            result.status = Status.WARN

        return result


# ===========================================================================
# Component 4: Cloud Transformation Readiness Gate
# ===========================================================================
# Scores legacy workloads for cloud migration readiness. Evaluates dependencies,
# data sensitivity, licensing constraints, and operational complexity.
# Produces a risk-scored migration sequence with rollback planning gate.
# ===========================================================================

DATA_SENSITIVITY_SCORES = {"public": 0, "internal": 5, "confidential": 10, "restricted": 20}
MIGRATION_BLOCK_SCORE = 25
MIGRATION_WARN_SCORE = 15


@dataclass
class LegacyWorkload:
    name: str
    dependency_count: int
    data_sensitivity: str       # public | internal | confidential | restricted
    has_licensing_constraint: bool
    has_rollback_plan: bool
    estimated_downtime_hours: float
    compliance_scope: bool      # in regulatory compliance scope
    integration_count: int      # number of integration points to other systems


@dataclass
class TransformationReadinessResult:
    workload: str
    status: Status
    risk_score: int
    recommended_wave: int       # 1=first wave, 2=second wave, 3=deferred
    issues: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)


class CloudTransformationReadinessGate:
    """
    Scores workloads for migration readiness.
    Risk score components:
      - Data sensitivity: public=0, internal=5, confidential=10, restricted=20
      - Dependency count: +2 per dependency (max +20)
      - Integration count: +3 per integration (max +15)
      - Licensing constraint: +5
      - Compliance scope: +5
      - High downtime (>4h): +5

    BLOCK (score >= 25): requires rollback plan + manual review before migration.
    WARN (score >= 15): migration needs additional validation.
    """

    def evaluate(self, workload: LegacyWorkload) -> TransformationReadinessResult:
        score = 0
        result = TransformationReadinessResult(
            workload=workload.name,
            status=Status.PASS,
            risk_score=0,
            recommended_wave=1,
        )

        # Data sensitivity scoring
        sensitivity_score = DATA_SENSITIVITY_SCORES.get(workload.data_sensitivity, 10)
        score += sensitivity_score

        # Dependency scoring (capped)
        dep_score = min(workload.dependency_count * 2, 20)
        score += dep_score

        # Integration scoring (capped)
        int_score = min(workload.integration_count * 3, 15)
        score += int_score

        # Licensing constraint
        if workload.has_licensing_constraint:
            score += 5

        # Compliance scope
        if workload.compliance_scope:
            score += 5

        # High downtime
        if workload.estimated_downtime_hours > 4:
            score += 5

        result.risk_score = score

        # Gate decisions
        if score >= MIGRATION_BLOCK_SCORE:
            if not workload.has_rollback_plan:
                result.issues.append(
                    f"Risk score {score} >= {MIGRATION_BLOCK_SCORE}: rollback plan required before migration."
                )
            else:
                result.warnings.append(
                    f"Risk score {score} >= {MIGRATION_BLOCK_SCORE}: high-risk workload — manual review needed."
                )
            result.recommended_wave = 3
        elif score >= MIGRATION_WARN_SCORE:
            result.warnings.append(
                f"Risk score {score} >= {MIGRATION_WARN_SCORE}: additional validation recommended."
            )
            result.recommended_wave = 2

        # Compliance scope without rollback
        if workload.compliance_scope and not workload.has_rollback_plan:
            result.issues.append(
                "Compliance-scoped workload requires rollback plan — regulatory risk."
            )

        if result.issues:
            result.status = Status.BLOCK
        elif result.warnings:
            result.status = Status.WARN

        return result

    def sequence_migration(self, results: List[TransformationReadinessResult]) -> Dict[int, List[str]]:
        """Returns workloads grouped by recommended migration wave."""
        waves: Dict[int, List[str]] = {1: [], 2: [], 3: []}
        for r in results:
            waves[r.recommended_wave].append(r.workload)
        return waves

"""
Tests for eutopia-hybrid-cloud-platform-poc
Hybrid Cloud Platform — Eutopia Solutions Ltd
"""

import pytest
from hybrid_cloud_platform import (
    # Component 1
    HybridCloudComplianceGate, LandingZone,
    REQUIRED_MANAGEMENT_GROUPS, REQUIRED_TAGS, APPROVED_REGIONS, WAF_PILLARS,
    # Component 2
    MultiCloudArchitectureEvaluator, CloudEnvironment,
    APPROVED_IAC_TOOLS, MIN_IAC_COVERAGE_PCT,
    # Component 3
    HybridNetworkDesignValidator, HybridNetworkConfig,
    VALID_EXPRESSROUTE_SKUS, MIN_VPN_BANDWIDTH_MBPS, REQUIRED_DNS_ZONES,
    # Component 4
    CloudTransformationReadinessGate, LegacyWorkload,
    MIGRATION_BLOCK_SCORE, MIGRATION_WARN_SCORE,
    # Shared
    Status,
)


# ===========================================================================
# Component 1: HybridCloudComplianceGate
# ===========================================================================

class TestHybridCloudComplianceGate:

    def _lz(self, **kwargs):
        defaults = dict(
            name="lz-production",
            region="uksouth",
            management_groups=set(REQUIRED_MANAGEMENT_GROUPS),
            tags={t: "value" for t in REQUIRED_TAGS},
            waf_pillars_addressed=set(WAF_PILLARS),
            ddos_protection=True,
            policy_assignments=["CIS", "NIST", "custom-org"],
            diagnostic_settings_enabled=True,
            private_endpoints_enforced=True,
        )
        defaults.update(kwargs)
        return LandingZone(**defaults)

    def test_pass_compliant_landing_zone(self):
        gate = HybridCloudComplianceGate()
        result = gate.validate(self._lz())
        assert result.status == Status.PASS

    def test_block_unapproved_region(self):
        gate = HybridCloudComplianceGate()
        result = gate.validate(self._lz(region="eastus"))
        assert result.status == Status.BLOCK
        assert any("Region" in i for i in result.issues)

    def test_block_missing_management_groups(self):
        gate = HybridCloudComplianceGate()
        result = gate.validate(self._lz(management_groups={"Platform"}))
        assert result.status == Status.BLOCK
        assert any("management groups" in i for i in result.issues)

    def test_block_missing_tags(self):
        gate = HybridCloudComplianceGate()
        result = gate.validate(self._lz(tags={"Environment": "prod"}))
        assert result.status == Status.BLOCK
        assert any("Missing required tags" in i for i in result.issues)

    def test_block_no_ddos_protection(self):
        gate = HybridCloudComplianceGate()
        result = gate.validate(self._lz(ddos_protection=False))
        assert result.status == Status.BLOCK
        assert any("DDoS" in i for i in result.issues)

    def test_block_no_diagnostic_settings(self):
        gate = HybridCloudComplianceGate()
        result = gate.validate(self._lz(diagnostic_settings_enabled=False))
        assert result.status == Status.BLOCK
        assert any("Diagnostic" in i for i in result.issues)

    def test_block_no_private_endpoint_enforcement(self):
        gate = HybridCloudComplianceGate()
        result = gate.validate(self._lz(private_endpoints_enforced=False))
        assert result.status == Status.BLOCK
        assert any("private endpoint" in i for i in result.issues)

    def test_warn_insufficient_waf_pillars(self):
        gate = HybridCloudComplianceGate()
        result = gate.validate(self._lz(waf_pillars_addressed={"reliability", "security", "cost_optimisation"}))
        assert result.status == Status.WARN
        assert any("WAF pillars" in w for w in result.warnings)

    def test_warn_few_policy_assignments(self):
        gate = HybridCloudComplianceGate()
        result = gate.validate(self._lz(policy_assignments=["CIS"]))
        assert result.status == Status.WARN
        assert any("policy assignments" in w for w in result.warnings)

    def test_pass_ukwest_region(self):
        gate = HybridCloudComplianceGate()
        result = gate.validate(self._lz(region="ukwest"))
        assert result.status == Status.PASS


# ===========================================================================
# Component 2: MultiCloudArchitectureEvaluator
# ===========================================================================

class TestMultiCloudArchitectureEvaluator:

    def _env(self, **kwargs):
        defaults = dict(
            cloud="azure",
            name="prod",
            iac_tool="terraform",
            total_resources=100,
            iac_managed_resources=90,
            encryption_at_rest=True,
            encryption_in_transit=True,
            identity_federation_enabled=True,
            logging_centralised=True,
            backup_policy_applied=True,
            drift_resources=0,
        )
        defaults.update(kwargs)
        return CloudEnvironment(**defaults)

    def test_pass_compliant_environment(self):
        evaluator = MultiCloudArchitectureEvaluator()
        result = evaluator.evaluate(self._env())
        assert result.status == Status.PASS
        assert result.iac_coverage_pct == 90.0

    def test_block_unapproved_iac_tool(self):
        evaluator = MultiCloudArchitectureEvaluator()
        result = evaluator.evaluate(self._env(iac_tool="chef"))
        assert result.status == Status.BLOCK
        assert any("IaC tool" in i for i in result.issues)

    def test_block_low_iac_coverage(self):
        evaluator = MultiCloudArchitectureEvaluator()
        result = evaluator.evaluate(self._env(iac_managed_resources=70))
        assert result.status == Status.BLOCK
        assert any("coverage" in i for i in result.issues)

    def test_block_no_encryption_at_rest(self):
        evaluator = MultiCloudArchitectureEvaluator()
        result = evaluator.evaluate(self._env(encryption_at_rest=False))
        assert result.status == Status.BLOCK
        assert any("at rest" in i for i in result.issues)

    def test_block_no_encryption_in_transit(self):
        evaluator = MultiCloudArchitectureEvaluator()
        result = evaluator.evaluate(self._env(encryption_in_transit=False))
        assert result.status == Status.BLOCK
        assert any("in transit" in i for i in result.issues)

    def test_block_no_centralised_logging(self):
        evaluator = MultiCloudArchitectureEvaluator()
        result = evaluator.evaluate(self._env(logging_centralised=False))
        assert result.status == Status.BLOCK
        assert any("logging" in i for i in result.issues)

    def test_warn_high_drift(self):
        evaluator = MultiCloudArchitectureEvaluator()
        result = evaluator.evaluate(self._env(drift_resources=10))
        assert result.status == Status.WARN
        assert any("drift" in w for w in result.warnings)

    def test_warn_no_identity_federation(self):
        evaluator = MultiCloudArchitectureEvaluator()
        result = evaluator.evaluate(self._env(identity_federation_enabled=False))
        assert result.status == Status.WARN

    def test_compare_parity_iac_gap(self):
        evaluator = MultiCloudArchitectureEvaluator()
        azure_result = evaluator.evaluate(self._env(cloud="azure", iac_managed_resources=95))
        aws_result = evaluator.evaluate(self._env(cloud="aws", iac_managed_resources=70))
        # force low coverage for aws
        aws_result.iac_coverage_pct = 70.0
        azure_result.iac_coverage_pct = 95.0
        gaps = evaluator.compare_parity(azure_result, aws_result)
        assert any("coverage gap" in g for g in gaps)

    def test_pass_bicep_approved(self):
        evaluator = MultiCloudArchitectureEvaluator()
        result = evaluator.evaluate(self._env(iac_tool="bicep"))
        assert result.status == Status.PASS


# ===========================================================================
# Component 3: HybridNetworkDesignValidator
# ===========================================================================

class TestHybridNetworkDesignValidator:

    def _config(self, **kwargs):
        defaults = dict(
            name="hybrid-net-prod",
            expressroute_enabled=True,
            expressroute_sku="Standard",
            expressroute_bandwidth_mbps=1000,
            vpn_gateway_enabled=True,
            vpn_bandwidth_mbps=500,
            private_endpoints=["storage", "sql", "keyvault"],
            dns_zones=set(REQUIRED_DNS_ZONES),
            microsegmentation_enabled=True,
            bgp_enabled=True,
            redundant_circuits=True,
        )
        defaults.update(kwargs)
        return HybridNetworkConfig(**defaults)

    def test_pass_full_hybrid_network(self):
        validator = HybridNetworkDesignValidator()
        result = validator.validate(self._config())
        assert result.status == Status.PASS

    def test_block_no_connectivity(self):
        validator = HybridNetworkDesignValidator()
        result = validator.validate(self._config(
            expressroute_enabled=False, vpn_gateway_enabled=False
        ))
        assert result.status == Status.BLOCK
        assert any("hybrid connectivity" in i for i in result.issues)

    def test_block_invalid_expressroute_sku(self):
        validator = HybridNetworkDesignValidator()
        result = validator.validate(self._config(expressroute_sku="Basic"))
        assert result.status == Status.BLOCK
        assert any("SKU" in i for i in result.issues)

    def test_block_low_vpn_bandwidth(self):
        validator = HybridNetworkDesignValidator()
        result = validator.validate(self._config(vpn_bandwidth_mbps=50))
        assert result.status == Status.BLOCK
        assert any("bandwidth" in i for i in result.issues)

    def test_block_missing_dns_zones(self):
        validator = HybridNetworkDesignValidator()
        result = validator.validate(self._config(dns_zones=set()))
        assert result.status == Status.BLOCK
        assert any("DNS zones" in i for i in result.issues)

    def test_block_no_microsegmentation(self):
        validator = HybridNetworkDesignValidator()
        result = validator.validate(self._config(microsegmentation_enabled=False))
        assert result.status == Status.BLOCK
        assert any("Micro-segmentation" in i for i in result.issues)

    def test_warn_no_redundant_circuits(self):
        validator = HybridNetworkDesignValidator()
        result = validator.validate(self._config(redundant_circuits=False))
        assert result.status == Status.WARN
        assert any("dual circuits" in w for w in result.warnings)

    def test_warn_no_bgp(self):
        validator = HybridNetworkDesignValidator()
        result = validator.validate(self._config(bgp_enabled=False))
        assert result.status == Status.WARN
        assert any("BGP" in w for w in result.warnings)

    def test_warn_few_private_endpoints(self):
        validator = HybridNetworkDesignValidator()
        result = validator.validate(self._config(private_endpoints=["storage"]))
        assert result.status == Status.WARN
        assert any("private endpoints" in w for w in result.warnings)

    def test_pass_vpn_only_no_expressroute(self):
        validator = HybridNetworkDesignValidator()
        result = validator.validate(self._config(expressroute_enabled=False))
        assert result.status == Status.PASS


# ===========================================================================
# Component 4: CloudTransformationReadinessGate
# ===========================================================================

class TestCloudTransformationReadinessGate:

    def _workload(self, **kwargs):
        defaults = dict(
            name="app-crm",
            dependency_count=2,
            data_sensitivity="internal",
            has_licensing_constraint=False,
            has_rollback_plan=True,
            estimated_downtime_hours=2.0,
            compliance_scope=False,
            integration_count=1,
        )
        defaults.update(kwargs)
        return LegacyWorkload(**defaults)

    def test_pass_low_risk_workload(self):
        gate = CloudTransformationReadinessGate()
        result = gate.evaluate(self._workload())
        assert result.status == Status.PASS
        assert result.recommended_wave == 1

    def test_block_high_risk_no_rollback(self):
        gate = CloudTransformationReadinessGate()
        # restricted(20) + deps(8) + integrations(6) + compliance(5) = 39 >= 25
        result = gate.evaluate(self._workload(
            data_sensitivity="restricted",
            dependency_count=4,
            integration_count=2,
            compliance_scope=True,
            has_rollback_plan=False,
        ))
        assert result.status == Status.BLOCK
        assert result.recommended_wave == 3
        assert any("rollback plan" in i for i in result.issues)

    def test_warn_moderate_risk_workload(self):
        gate = CloudTransformationReadinessGate()
        # confidential(10) + deps(6) = 16 >= 15
        result = gate.evaluate(self._workload(
            data_sensitivity="confidential",
            dependency_count=3,
        ))
        assert result.status == Status.WARN
        assert result.recommended_wave == 2

    def test_block_compliance_scope_no_rollback(self):
        gate = CloudTransformationReadinessGate()
        result = gate.evaluate(self._workload(
            compliance_scope=True,
            has_rollback_plan=False,
        ))
        assert result.status == Status.BLOCK
        assert any("Compliance-scoped" in i for i in result.issues)

    def test_warn_high_risk_with_rollback(self):
        gate = CloudTransformationReadinessGate()
        # restricted(20) + deps(10) = 30 >= 25 but has rollback
        result = gate.evaluate(self._workload(
            data_sensitivity="restricted",
            dependency_count=5,
            has_rollback_plan=True,
        ))
        assert result.status == Status.WARN
        assert result.recommended_wave == 3
        assert any("high-risk" in w for w in result.warnings)

    def test_risk_score_public_data(self):
        gate = CloudTransformationReadinessGate()
        result = gate.evaluate(self._workload(data_sensitivity="public", dependency_count=0, integration_count=0))
        assert result.risk_score == 0

    def test_risk_score_downtime_penalty(self):
        gate = CloudTransformationReadinessGate()
        result_low = gate.evaluate(self._workload(estimated_downtime_hours=2.0))
        result_high = gate.evaluate(self._workload(estimated_downtime_hours=6.0))
        assert result_high.risk_score == result_low.risk_score + 5

    def test_sequence_migration_groups_correctly(self):
        gate = CloudTransformationReadinessGate()
        workloads = [
            self._workload(name="w1"),  # wave 1
            self._workload(name="w2", data_sensitivity="confidential", dependency_count=3),  # wave 2
        ]
        results = [gate.evaluate(w) for w in workloads]
        sequence = gate.sequence_migration(results)
        assert "w1" in sequence[1]
        assert "w2" in sequence[2]

    def test_dependency_cap_at_20(self):
        gate = CloudTransformationReadinessGate()
        result = gate.evaluate(self._workload(dependency_count=20, integration_count=0, data_sensitivity="public"))
        assert result.risk_score == 20  # capped at 20 regardless of count

    def test_integration_cap_at_15(self):
        gate = CloudTransformationReadinessGate()
        result = gate.evaluate(self._workload(integration_count=10, dependency_count=0, data_sensitivity="public"))
        assert result.risk_score == 15  # capped at 15

"""
====================================
Reports App - Models
====================================
Phase-5: Enhanced reporting with compliance metrics

Models:
    - Report: Stores report metadata, compliance scores, and risk breakdown
"""

from django.db import models
from django.db.models import Count, Q


# ====================================
# REPORT MODEL
# ====================================

class Report(models.Model):
    """
    Compliance report model.
    
    Stores:
        - Link to scan results
        - Executive summary
        - Compliance score
        - Risk breakdown by entity type
        - Generation timestamp
    """
    project = models.ForeignKey(
        'projects.Project',
        on_delete=models.CASCADE,
        related_name='reports'
    )
    scan = models.ForeignKey(
        'scan.ScanResult',
        on_delete=models.CASCADE,
        related_name='reports'
    )
    
    # Summary data
    total_entities = models.IntegerField(default=0)
    total_roles = models.IntegerField(default=0)
    total_users = models.IntegerField(default=0)
    total_policies = models.IntegerField(default=0)
    total_groups = models.IntegerField(default=0)
    compliance_score = models.FloatField(default=0.0)  # Percentage
    
    # Risk counts (denormalized for quick access)
    critical_count = models.IntegerField(default=0)
    high_count = models.IntegerField(default=0)
    medium_count = models.IntegerField(default=0)
    low_count = models.IntegerField(default=0)
    compliant_count = models.IntegerField(default=0)
    
    # Phase 5: Additional compliance metrics
    users_with_excessive_permissions = models.IntegerField(default=0)
    roles_with_excessive_permissions = models.IntegerField(default=0)
    policies_causing_risk = models.JSONField(default=list)  # List of policy names
    
    # Overall risk level
    risk_level = models.CharField(max_length=20, default='compliant')
    
    # Executive summary (auto-generated)
    executive_summary = models.TextField(blank=True, null=True)
    
    # Timestamps
    generated_at = models.DateTimeField(auto_now_add=True)
    
    class Meta:
        verbose_name = 'Compliance Report'
        verbose_name_plural = 'Compliance Reports'
        ordering = ['-generated_at']
    
    def __str__(self):
        return f"Report {self.id} - {self.project.name} ({self.risk_level})"
    
    @property
    def risky_roles(self):
        """Count of high and critical risk findings."""
        return self.critical_count + self.high_count
    
    @property
    def total_findings(self):
        """Total number of compliance findings."""
        return self.critical_count + self.high_count + self.medium_count + self.low_count
    
    def calculate_compliance_score(self):
        """Calculate compliance percentage (rounded to 2 decimal places)."""
        if self.total_entities == 0:
            return 100.0
        risky = self.critical_count + self.high_count + self.medium_count + self.low_count
        return round(max(0, ((self.total_entities - risky) / self.total_entities) * 100), 2)
    
    def generate_executive_summary(self):
        """Generate a human-readable executive summary."""
        if self.total_entities == 0:
            return "No IAM entities were found in this AWS account."
        
        summary_parts = []
        summary_parts.append(f"Scanned {self.total_entities} IAM entities: "
                           f"{self.total_users} users, {self.total_roles} roles, "
                           f"{self.total_policies} policies, {self.total_groups} groups.")
        
        if self.total_findings == 0:
            summary_parts.append("All entities are compliant with security best practices.")
        else:
            summary_parts.append(f"Found {self.total_findings} compliance issues:")
            if self.critical_count > 0:
                summary_parts.append(f"  - {self.critical_count} critical risk findings")
            if self.high_count > 0:
                summary_parts.append(f"  - {self.high_count} high risk findings")
            if self.medium_count > 0:
                summary_parts.append(f"  - {self.medium_count} medium risk findings")
            if self.low_count > 0:
                summary_parts.append(f"  - {self.low_count} low risk findings")
        
        summary_parts.append(f"Overall compliance score: {round(self.compliance_score, 2)}%")
        
        return "\n".join(summary_parts)
    
    def calculate_entity_breakdown(self):
        """Calculate risk breakdown by entity type from scan findings."""
        findings = self.scan.findings.all()
        
        breakdown = {
            'user': {'total': 0, 'risky': 0},
            'role': {'total': 0, 'risky': 0},
            'policy': {'total': 0, 'risky': 0},
            'group': {'total': 0, 'risky': 0},
        }
        
        # Count unique entities and risky ones
        entity_risks = {}
        for finding in findings:
            key = (finding.entity_type, finding.entity_id)
            if key not in entity_risks:
                entity_risks[key] = finding.risk_level
                breakdown[finding.entity_type]['total'] += 1
            if finding.risk_level in ['critical', 'high', 'medium', 'low']:
                breakdown[finding.entity_type]['risky'] += 1
        
        return breakdown
    
    @classmethod
    def create_from_scan(cls, scan):
        """Create a report from a completed scan."""
        # Extract policy names causing risks
        risky_policies = []
        users_risky = set()
        roles_risky = set()
        
        for finding in scan.findings.all():
            if finding.policy_name and finding.risk_level in ['critical', 'high']:
                if finding.policy_name not in risky_policies:
                    risky_policies.append(finding.policy_name)
            if finding.entity_type == 'user' and finding.risk_level in ['critical', 'high']:
                users_risky.add(finding.entity_id)
            if finding.entity_type == 'role' and finding.risk_level in ['critical', 'high']:
                roles_risky.add(finding.entity_id)
        
        report = cls.objects.create(
            project=scan.project,
            scan=scan,
            total_entities=scan.total_entities,
            total_roles=scan.total_roles,
            total_users=scan.total_users,
            total_policies=scan.total_policies,
            total_groups=scan.total_groups,
            critical_count=scan.critical_count,
            high_count=scan.high_count,
            medium_count=scan.medium_count,
            low_count=scan.low_count,
            compliant_count=scan.compliant_count,
            risk_level=scan.risk_level,
            users_with_excessive_permissions=len(users_risky),
            roles_with_excessive_permissions=len(roles_risky),
            policies_causing_risk=risky_policies[:10],  # Top 10 policies
        )
        report.compliance_score = report.calculate_compliance_score()
        report.executive_summary = report.generate_executive_summary()
        report.save()
        return report

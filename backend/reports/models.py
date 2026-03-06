"""
====================================
Reports App - Models
====================================
Phase-4: Full implementation for compliance reports

Models:
    - Report: Stores report metadata and summary
"""

from django.db import models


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
    compliance_score = models.FloatField(default=0.0)  # Percentage
    
    # Risk counts (denormalized for quick access)
    critical_count = models.IntegerField(default=0)
    high_count = models.IntegerField(default=0)
    medium_count = models.IntegerField(default=0)
    low_count = models.IntegerField(default=0)
    compliant_count = models.IntegerField(default=0)
    
    # Overall risk level
    risk_level = models.CharField(max_length=20, default='compliant')
    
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
    
    def calculate_compliance_score(self):
        """Calculate compliance percentage."""
        if self.total_entities == 0:
            return 100.0
        risky = self.critical_count + self.high_count + self.medium_count + self.low_count
        return max(0, ((self.total_entities - risky) / self.total_entities) * 100)
    
    @classmethod
    def create_from_scan(cls, scan):
        """Create a report from a completed scan."""
        report = cls.objects.create(
            project=scan.project,
            scan=scan,
            total_entities=scan.total_entities,
            total_roles=scan.total_roles,
            critical_count=scan.critical_count,
            high_count=scan.high_count,
            medium_count=scan.medium_count,
            low_count=scan.low_count,
            compliant_count=scan.compliant_count,
            risk_level=scan.risk_level,
        )
        report.compliance_score = report.calculate_compliance_score()
        report.save()
        return report

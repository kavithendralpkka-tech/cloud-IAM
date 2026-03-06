"""
====================================
Scan App - Admin Configuration
====================================
Phase-1: Empty placeholder
Phase-2+: Admin interface for ScanResult and ComplianceFinding
"""

from django.contrib import admin


# ====================================
# PHASE-2+ ADMIN (Placeholder)
# ====================================

# @admin.register(ScanResult)
# class ScanResultAdmin(admin.ModelAdmin):
#     list_display = ['id', 'project', 'status', 'total_entities', 'critical_count', 'started_at']
#     list_filter = ['status', 'project']
#     readonly_fields = ['started_at', 'completed_at']


# @admin.register(ComplianceFinding)
# class ComplianceFindingAdmin(admin.ModelAdmin):
#     list_display = ['id', 'entity_name', 'entity_type', 'risk_level', 'excess_permission']
#     list_filter = ['risk_level', 'entity_type', 'scan']
#     search_fields = ['entity_name', 'description']

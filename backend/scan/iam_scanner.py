"""
====================================
IAM Scanner Service
====================================
Scans AWS IAM users and roles for risky policies.
Fetches policy documents and detects wildcard permissions.
"""

import boto3
import logging
from dataclasses import dataclass, field
from typing import List, Dict, Optional
from botocore.exceptions import ClientError

# Configure logging
logger = logging.getLogger(__name__)


@dataclass
class Finding:
    """Single compliance finding."""
    entity_id: str
    entity_name: str
    entity_type: str
    entity_arn: str
    excess_permission: str
    risk_level: str
    description: str
    recommendation: str
    issue_detected: str = ""
    affected_resources: List[str] = field(default_factory=list)
    policy_name: Optional[str] = None
    policy_document: Optional[Dict] = None


@dataclass
class ScanSummary:
    """Scan result summary."""
    total_entities: int = 0
    total_roles: int = 0
    total_users: int = 0
    total_policies: int = 0
    total_groups: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    compliant_count: int = 0
    findings: List[Finding] = field(default_factory=list)
    error: Optional[str] = None


# High-risk policy names
HIGH_RISK_POLICIES = {
    "AdministratorAccess",
    "PowerUserAccess", 
    "IAMFullAccess",
}


class IAMScanner:
    """AWS IAM Scanner for compliance analysis."""
    
    def __init__(self, access_key: str, secret_key: str, region: str = 'us-east-1'):
        """Initialize scanner with AWS credentials."""
        self.iam = boto3.client(
            "iam",
            aws_access_key_id=access_key,
            aws_secret_access_key=secret_key,
            region_name=region
        )
        self.findings: List[Finding] = []
        self.errors: List[str] = []
    
    def _get_policy_document(self, policy_arn: str) -> Optional[Dict]:
        """
        Fetch policy document using get_policy and get_policy_version.
        Returns the parsed policy document or None on error.
        """
        try:
            # Get policy metadata (includes default version)
            policy_response = self.iam.get_policy(PolicyArn=policy_arn)
            policy = policy_response["Policy"]
            default_version = policy["DefaultVersionId"]
            
            # Get the actual policy document
            version_response = self.iam.get_policy_version(
                PolicyArn=policy_arn,
                VersionId=default_version
            )
            document = version_response["PolicyVersion"]["Document"]
            
            logger.info(f"[SCAN] Fetched policy document for: {policy_arn}")
            return document
            
        except ClientError as e:
            error_msg = f"Failed to fetch policy {policy_arn}: {e.response['Error']['Message']}"
            logger.error(f"[SCAN ERROR] {error_msg}")
            self.errors.append(error_msg)
            return None
        except Exception as e:
            error_msg = f"Unexpected error fetching policy {policy_arn}: {str(e)}"
            logger.error(f"[SCAN ERROR] {error_msg}")
            self.errors.append(error_msg)
            return None
    
    def _analyze_policy_document(self, document: Dict, policy_name: str) -> List[Dict]:
        """
        Parse policy JSON and detect excessive permissions.
        Returns list of issues found: {action, resource, issue}
        """
        issues = []
        
        if not document:
            return issues
        
        statements = document.get("Statement", [])
        if isinstance(statements, dict):
            statements = [statements]
        
        for statement in statements:
            effect = statement.get("Effect", "")
            actions = statement.get("Action", [])
            resources = statement.get("Resource", [])
            
            # Normalize to lists
            if isinstance(actions, str):
                actions = [actions]
            if isinstance(resources, str):
                resources = [resources]
            
            # Only check Allow statements
            if effect != "Allow":
                continue
            
            # Check for wildcard actions
            for action in actions:
                if action == "*" or action == "*:*":
                    issues.append({
                        "action": action,
                        "resource": str(resources),
                        "issue": "Wildcard Action (*) - Full service access"
                    })
                    logger.info(f"[SCAN] RISK FOUND in {policy_name}: Action={action}")
                elif action.endswith(":*"):
                    # Service-level wildcard like "s3:*" or "iam:*"
                    issues.append({
                        "action": action,
                        "resource": str(resources),
                        "issue": f"Service wildcard ({action}) - Full access to service"
                    })
                    logger.info(f"[SCAN] RISK FOUND in {policy_name}: Action={action}")
            
            # Check for wildcard resources with Allow all actions
            for resource in resources:
                if resource == "*" and any(a == "*" or a == "*:*" for a in actions):
                    # Already captured above, skip duplicate
                    pass
                elif resource == "*" and any(a.endswith(":*") for a in actions):
                    # Service wildcard on all resources - captured above
                    pass
        
        return issues
    
    def _check_policy_risk(self, policy_name: str, policy_arn: str) -> tuple:
        """
        Check a policy for risks. Returns (risk_level, issue_detected, document).
        """
        risk_level = "low"
        issue_detected = ""
        document = None
        
        # Check 1: Known high-risk policy names
        if policy_name in HIGH_RISK_POLICIES:
            risk_level = "high"
            issue_detected = f"High-risk policy: {policy_name}"
            logger.info(f"[SCAN] HIGH RISK POLICY NAME: {policy_name}")
            return risk_level, issue_detected, None
        
        # Check 2: Fetch and analyze policy document
        document = self._get_policy_document(policy_arn)
        
        if document is None:
            # Policy fetch failed - this is an error condition
            risk_level = "unknown"
            issue_detected = f"ERROR: Could not fetch policy document for {policy_name}"
            logger.error(f"[SCAN] Policy document is empty/null for: {policy_name}")
            return risk_level, issue_detected, None
        
        # Check 3: Analyze document for wildcards
        issues = self._analyze_policy_document(document, policy_name)
        
        if issues:
            risk_level = "high"
            issue_detected = "; ".join([i["issue"] for i in issues])
            return risk_level, issue_detected, document
        
        return risk_level, issue_detected, document
    
    def _scan_user(self, user: Dict, summary: ScanSummary):
        """Scan a single user's attached policies."""
        user_name = user["UserName"]
        logger.info(f"[SCAN] Scanning user: {user_name}")
        
        try:
            # Get attached managed policies
            attached = self.iam.list_attached_user_policies(
                UserName=user_name
            )["AttachedPolicies"]
            
            logger.info(f"[SCAN]   Found {len(attached)} attached policies")
            
            for policy in attached:
                policy_name = policy["PolicyName"]
                policy_arn = policy["PolicyArn"]
                
                risk_level, issue_detected, document = self._check_policy_risk(
                    policy_name, policy_arn
                )
                
                if risk_level == "high":
                    finding = Finding(
                        entity_id=user["UserId"],
                        entity_name=user_name,
                        entity_type="user",
                        entity_arn=user["Arn"],
                        excess_permission="*:*" if "Wildcard" in issue_detected else policy_name,
                        risk_level="high",
                        description=f"User {user_name} has excessive permissions",
                        recommendation="Apply least privilege principle - remove wildcard permissions",
                        issue_detected=issue_detected,
                        policy_name=policy_name,
                        policy_document=document
                    )
                    self.findings.append(finding)
                    summary.high_count += 1
                    logger.info(f"[SCAN]   HIGH RISK: {issue_detected}")
                    
                elif risk_level == "unknown":
                    # Policy fetch error - still report it
                    finding = Finding(
                        entity_id=user["UserId"],
                        entity_name=user_name,
                        entity_type="user",
                        entity_arn=user["Arn"],
                        excess_permission="ERROR",
                        risk_level="unknown",
                        description=f"Could not analyze policy for user {user_name}",
                        recommendation="Manually review this policy",
                        issue_detected=issue_detected,
                        policy_name=policy_name
                    )
                    self.findings.append(finding)
                    logger.warning(f"[SCAN]   ERROR: {issue_detected}")
                    
        except ClientError as e:
            error_msg = f"Failed to scan user {user_name}: {e.response['Error']['Message']}"
            logger.error(f"[SCAN ERROR] {error_msg}")
            self.errors.append(error_msg)
    
    def _scan_role(self, role: Dict, summary: ScanSummary):
        """Scan a single role's attached policies."""
        role_name = role["RoleName"]
        
        # Skip AWS service-linked roles
        if role["Path"].startswith("/aws-service-role/"):
            logger.info(f"[SCAN] Skipping service-linked role: {role_name}")
            return
        
        logger.info(f"[SCAN] Scanning role: {role_name}")
        
        try:
            # Get attached managed policies
            attached = self.iam.list_attached_role_policies(
                RoleName=role_name
            )["AttachedPolicies"]
            
            logger.info(f"[SCAN]   Found {len(attached)} attached policies")
            
            for policy in attached:
                policy_name = policy["PolicyName"]
                policy_arn = policy["PolicyArn"]
                
                risk_level, issue_detected, document = self._check_policy_risk(
                    policy_name, policy_arn
                )
                
                if risk_level == "high":
                    finding = Finding(
                        entity_id=role["RoleId"],
                        entity_name=role_name,
                        entity_type="role",
                        entity_arn=role["Arn"],
                        excess_permission="*:*" if "Wildcard" in issue_detected else policy_name,
                        risk_level="high",
                        description=f"Role {role_name} has excessive permissions",
                        recommendation="Apply least privilege principle - remove wildcard permissions",
                        issue_detected=issue_detected,
                        policy_name=policy_name,
                        policy_document=document
                    )
                    self.findings.append(finding)
                    summary.high_count += 1
                    logger.info(f"[SCAN]   HIGH RISK: {issue_detected}")
                    
                elif risk_level == "unknown":
                    finding = Finding(
                        entity_id=role["RoleId"],
                        entity_name=role_name,
                        entity_type="role",
                        entity_arn=role["Arn"],
                        excess_permission="ERROR",
                        risk_level="unknown",
                        description=f"Could not analyze policy for role {role_name}",
                        recommendation="Manually review this policy",
                        issue_detected=issue_detected,
                        policy_name=policy_name
                    )
                    self.findings.append(finding)
                    logger.warning(f"[SCAN]   ERROR: {issue_detected}")
                    
        except ClientError as e:
            error_msg = f"Failed to scan role {role_name}: {e.response['Error']['Message']}"
            logger.error(f"[SCAN ERROR] {error_msg}")
            self.errors.append(error_msg)
    
    def scan(self, scan_users=True, scan_roles=True, scan_policies=True, scan_groups=True) -> ScanSummary:
        """Execute IAM scan and return findings."""
        summary = ScanSummary()
        
        logger.info("=" * 50)
        logger.info("[SCAN] STARTING IAM SECURITY SCAN")
        logger.info("=" * 50)
        
        try:
            # ---- Scan Users ----
            if scan_users:
                logger.info("[SCAN] Fetching IAM users...")
                users = self.iam.list_users()["Users"]
                summary.total_users = len(users)
                logger.info(f"[SCAN] Found {len(users)} users")
                
                for user in users:
                    self._scan_user(user, summary)
            
            # ---- Scan Roles ----
            if scan_roles:
                logger.info("[SCAN] Fetching IAM roles...")
                roles = self.iam.list_roles()["Roles"]
                summary.total_roles = len(roles)
                logger.info(f"[SCAN] Found {len(roles)} roles")
                
                for role in roles:
                    self._scan_role(role, summary)
            
            # Calculate totals
            summary.total_entities = summary.total_users + summary.total_roles
            summary.findings = self.findings
            
            # If no findings, mark as compliant
            if not self.findings:
                summary.compliant_count = summary.total_entities
            
            # If there were errors during scan, include them
            if self.errors:
                summary.error = f"Scan completed with {len(self.errors)} errors: " + "; ".join(self.errors[:3])
            
            logger.info("=" * 50)
            logger.info(f"[SCAN] SCAN COMPLETE")
            logger.info(f"[SCAN] Total entities: {summary.total_entities}")
            logger.info(f"[SCAN] High risk findings: {summary.high_count}")
            logger.info(f"[SCAN] Errors: {len(self.errors)}")
            logger.info("=" * 50)
            
            return summary
            
        except ClientError as e:
            error_msg = f"AWS API Error: {e.response['Error']['Message']}"
            logger.error(f"[SCAN FAILED] {error_msg}")
            summary.error = error_msg
            return summary
        except Exception as e:
            error_msg = f"Scan failed: {str(e)}"
            logger.error(f"[SCAN FAILED] {error_msg}")
            summary.error = error_msg
            return summary

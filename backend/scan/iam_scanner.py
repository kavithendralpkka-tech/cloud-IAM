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
from typing import List, Dict, Optional, Tuple
from botocore.exceptions import ClientError, NoCredentialsError, ParamValidationError

# Configure logging
logger = logging.getLogger(__name__)
logging.basicConfig(level=logging.INFO)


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
    warnings: List[str] = field(default_factory=list)
    
    @property
    def is_empty(self) -> bool:
        """Check if scan returned no data."""
        return self.total_entities == 0 and not self.error
    
    @property
    def has_findings(self) -> bool:
        """Check if scan found any issues."""
        return len(self.findings) > 0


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
        self.access_key = access_key
        self.secret_key = secret_key
        self.region = region
        self.iam = None
        self.sts = None
        self.findings: List[Finding] = []
        self.errors: List[str] = []
        self.credentials_valid = False
        self.account_id = None
        
        # Log initialization (mask sensitive data)
        logger.info(f"[SCAN] IAMScanner initialized with region={region}")
        logger.info(f"[SCAN] Access key: {access_key[:8]}...{access_key[-4:] if len(access_key) > 12 else ''}")
        logger.info(f"[SCAN] Secret key length: {len(secret_key)} chars")
        logger.info(f"[SCAN] Secret key preview: {secret_key[:4]}...{secret_key[-4:] if len(secret_key) > 8 else ''}")
        
        # Warn if credentials appear to be masked
        if '*' in secret_key:
            logger.error("[SCAN] WARNING: Secret key contains asterisks - may be masked/invalid!")
    
    def validate_credentials(self) -> Tuple[bool, str]:
        """
        Validate AWS credentials using STS get_caller_identity().
        Returns (is_valid, message).
        """
        try:
            logger.info("[SCAN] Validating AWS credentials with STS...")
            
            self.sts = boto3.client(
                "sts",
                aws_access_key_id=self.access_key,
                aws_secret_access_key=self.secret_key,
                region_name=self.region
            )
            
            # Call get_caller_identity to validate credentials
            identity = self.sts.get_caller_identity()
            self.account_id = identity.get("Account")
            arn = identity.get("Arn")
            
            logger.info(f"[SCAN] Credentials validated. Account: {self.account_id}, ARN: {arn}")
            
            # Now initialize the IAM client
            self.iam = boto3.client(
                "iam",
                aws_access_key_id=self.access_key,
                aws_secret_access_key=self.secret_key,
                region_name=self.region
            )
            
            self.credentials_valid = True
            return True, f"Credentials valid for account {self.account_id}"
            
        except NoCredentialsError as e:
            error_msg = "No AWS credentials provided"
            logger.error(f"[SCAN ERROR] {error_msg}")
            return False, error_msg
            
        except ClientError as e:
            error_code = e.response.get('Error', {}).get('Code', 'Unknown')
            error_msg = e.response.get('Error', {}).get('Message', str(e))
            
            if error_code == 'InvalidClientTokenId':
                error_msg = "Invalid AWS Access Key ID"
            elif error_code == 'SignatureDoesNotMatch':
                error_msg = "Invalid AWS Secret Access Key"
            elif error_code == 'ExpiredToken':
                error_msg = "AWS credentials have expired"
            elif error_code == 'AccessDenied':
                error_msg = "AWS credentials lack permissions for STS"
            
            logger.error(f"[SCAN ERROR] Credential validation failed: {error_msg}")
            return False, error_msg
            
        except Exception as e:
            error_msg = f"Unexpected error validating credentials: {str(e)}"
            logger.error(f"[SCAN ERROR] {error_msg}")
            return False, error_msg
    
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
            
            statement_has_full_wildcard = False
            statement_has_service_wildcard = False

            # Check for wildcard actions
            for action in actions:
                if action == "*" or action == "*:*":
                    statement_has_full_wildcard = True
                    issues.append({
                        "action": action,
                        "resource": str(resources),
                        "issue": "Wildcard Action (*) - Full service access",
                        "severity": "critical",
                    })
                    logger.info(f"[SCAN] RISK FOUND in {policy_name}: Action={action}")
                elif action.endswith(":*"):
                    statement_has_service_wildcard = True
                    # Service-level wildcard like "s3:*" or "iam:*"
                    issues.append({
                        "action": action,
                        "resource": str(resources),
                        "issue": f"Service wildcard ({action}) - Full access to service",
                        "severity": "high",
                    })
                    logger.info(f"[SCAN] RISK FOUND in {policy_name}: Action={action}")

            # Medium risk: multiple specific actions on all resources, with no wildcard actions.
            if (
                len(actions) > 1
                and "*" in resources
                and not statement_has_full_wildcard
                and not statement_has_service_wildcard
            ):
                issues.append({
                    "action": "MULTIPLE_SPECIFIC_ACTIONS",
                    "resource": "*",
                    "issue": "Multiple specific actions on all resources (*)",
                    "severity": "medium",
                })
                logger.info(f"[SCAN] RISK FOUND in {policy_name}: Multiple specific actions with Resource=*")

            # Low risk: single specific action on specific resources only.
            if (
                len(actions) == 1
                and "*" not in resources
                and not statement_has_full_wildcard
                and not statement_has_service_wildcard
            ):
                issues.append({
                    "action": actions[0],
                    "resource": str(resources),
                    "issue": "Single specific action on specific resources",
                    "severity": "low",
                })
                logger.info(f"[SCAN] LOW RISK in {policy_name}: Action={actions[0]}, Resource={resources}")
            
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
            # Severity precedence: critical > high > medium > low.
            has_critical = any(i.get("severity") == "critical" for i in issues)
            has_high = any(i.get("severity") == "high" for i in issues)
            has_medium = any(i.get("severity") == "medium" for i in issues)
            if has_critical:
                risk_level = "critical"
            elif has_high:
                risk_level = "high"
            elif has_medium:
                risk_level = "medium"
            else:
                risk_level = "low"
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
                
                if risk_level in ("low", "medium", "high", "critical"):
                    finding = Finding(
                        entity_id=user["UserId"],
                        entity_name=user_name,
                        entity_type="user",
                        entity_arn=user["Arn"],
                        excess_permission="*:*" if "Wildcard" in issue_detected else policy_name,
                        risk_level=risk_level,
                        description=f"User {user_name} has excessive permissions",
                        recommendation="Apply least privilege principle - remove wildcard permissions",
                        issue_detected=issue_detected,
                        policy_name=policy_name,
                        policy_document=document
                    )
                    self.findings.append(finding)
                    if risk_level == "critical":
                        summary.critical_count += 1
                    elif risk_level == "low":
                        summary.low_count += 1
                    elif risk_level == "medium":
                        summary.medium_count += 1
                    else:
                        summary.high_count += 1
                    logger.info(f"[SCAN]   {risk_level.upper()} RISK: {issue_detected}")
                    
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
                
                if risk_level in ("low", "medium", "high", "critical"):
                    finding = Finding(
                        entity_id=role["RoleId"],
                        entity_name=role_name,
                        entity_type="role",
                        entity_arn=role["Arn"],
                        excess_permission="*:*" if "Wildcard" in issue_detected else policy_name,
                        risk_level=risk_level,
                        description=f"Role {role_name} has excessive permissions",
                        recommendation="Apply least privilege principle - remove wildcard permissions",
                        issue_detected=issue_detected,
                        policy_name=policy_name,
                        policy_document=document
                    )
                    self.findings.append(finding)
                    if risk_level == "critical":
                        summary.critical_count += 1
                    elif risk_level == "low":
                        summary.low_count += 1
                    elif risk_level == "medium":
                        summary.medium_count += 1
                    else:
                        summary.high_count += 1
                    logger.info(f"[SCAN]   {risk_level.upper()} RISK: {issue_detected}")
                    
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
    
    def _scan_policy(self, policy: Dict, summary: ScanSummary):
        """Scan a standalone managed policy for risky permissions."""
        policy_name = policy["PolicyName"]
        policy_arn = policy["Arn"]
        
        logger.info(f"[SCAN] Scanning policy: {policy_name}")
        
        try:
            risk_level, issue_detected, document = self._check_policy_risk(
                policy_name, policy_arn
            )
            
            if risk_level in ("low", "medium", "high", "critical"):
                finding = Finding(
                    entity_id=policy.get("PolicyId", policy_arn),
                    entity_name=policy_name,
                    entity_type="policy",
                    entity_arn=policy_arn,
                    excess_permission="*:*" if "Wildcard" in issue_detected else policy_name,
                    risk_level=risk_level,
                    description=f"Policy {policy_name} has excessive permissions",
                    recommendation="Apply least privilege principle - remove wildcard permissions",
                    issue_detected=issue_detected,
                    policy_name=policy_name,
                    policy_document=document
                )
                self.findings.append(finding)
                if risk_level == "critical":
                    summary.critical_count += 1
                elif risk_level == "low":
                    summary.low_count += 1
                elif risk_level == "medium":
                    summary.medium_count += 1
                else:
                    summary.high_count += 1
                logger.info(f"[SCAN]   {risk_level.upper()} RISK: {issue_detected}")
                
            elif risk_level == "unknown":
                finding = Finding(
                    entity_id=policy.get("PolicyId", policy_arn),
                    entity_name=policy_name,
                    entity_type="policy",
                    entity_arn=policy_arn,
                    excess_permission="ERROR",
                    risk_level="unknown",
                    description=f"Could not analyze policy {policy_name}",
                    recommendation="Manually review this policy",
                    issue_detected=issue_detected,
                    policy_name=policy_name
                )
                self.findings.append(finding)
                logger.warning(f"[SCAN]   ERROR: {issue_detected}")
                
        except Exception as e:
            error_msg = f"Failed to scan policy {policy_name}: {str(e)}"
            logger.error(f"[SCAN ERROR] {error_msg}")
            self.errors.append(error_msg)
    
    def _scan_group(self, group: Dict, summary: ScanSummary):
        """Scan a single group's attached policies."""
        group_name = group["GroupName"]
        
        logger.info(f"[SCAN] Scanning group: {group_name}")
        
        try:
            # Get attached managed policies
            attached = self.iam.list_attached_group_policies(
                GroupName=group_name
            )["AttachedPolicies"]
            
            logger.info(f"[SCAN]   Found {len(attached)} attached policies")
            
            for policy in attached:
                policy_name = policy["PolicyName"]
                policy_arn = policy["PolicyArn"]
                
                risk_level, issue_detected, document = self._check_policy_risk(
                    policy_name, policy_arn
                )
                
                if risk_level in ("low", "medium", "high", "critical"):
                    finding = Finding(
                        entity_id=group["GroupId"],
                        entity_name=group_name,
                        entity_type="group",
                        entity_arn=group["Arn"],
                        excess_permission="*:*" if "Wildcard" in issue_detected else policy_name,
                        risk_level=risk_level,
                        description=f"Group {group_name} has excessive permissions",
                        recommendation="Apply least privilege principle - remove wildcard permissions",
                        issue_detected=issue_detected,
                        policy_name=policy_name,
                        policy_document=document
                    )
                    self.findings.append(finding)
                    if risk_level == "critical":
                        summary.critical_count += 1
                    elif risk_level == "low":
                        summary.low_count += 1
                    elif risk_level == "medium":
                        summary.medium_count += 1
                    else:
                        summary.high_count += 1
                    logger.info(f"[SCAN]   {risk_level.upper()} RISK: {issue_detected}")
                    
                elif risk_level == "unknown":
                    finding = Finding(
                        entity_id=group["GroupId"],
                        entity_name=group_name,
                        entity_type="group",
                        entity_arn=group["Arn"],
                        excess_permission="ERROR",
                        risk_level="unknown",
                        description=f"Could not analyze policy for group {group_name}",
                        recommendation="Manually review this policy",
                        issue_detected=issue_detected,
                        policy_name=policy_name
                    )
                    self.findings.append(finding)
                    logger.warning(f"[SCAN]   ERROR: {issue_detected}")
                    
        except ClientError as e:
            error_msg = f"Failed to scan group {group_name}: {e.response['Error']['Message']}"
            logger.error(f"[SCAN ERROR] {error_msg}")
            self.errors.append(error_msg)
    
    def scan(self, scan_users=True, scan_roles=True, scan_policies=True, scan_groups=True) -> ScanSummary:
        """Execute IAM scan and return findings."""
        summary = ScanSummary()
        
        logger.info("=" * 50)
        logger.info("[SCAN] STARTING IAM SECURITY SCAN")
        logger.info("=" * 50)
        
        # Step 1: Validate credentials first
        is_valid, validation_msg = self.validate_credentials()
        if not is_valid:
            logger.error(f"[SCAN] Credential validation failed: {validation_msg}")
            summary.error = f"AWS credential validation failed: {validation_msg}"
            return summary
        
        logger.info(f"[SCAN] Credentials validated for account: {self.account_id}")
        
        try:
            # ---- Scan Users ----
            if scan_users:
                try:
                    logger.info("[SCAN] Fetching IAM users...")
                    users_response = self.iam.list_users()
                    users = users_response.get("Users", [])
                    summary.total_users = len(users)
                    logger.info(f"[SCAN] Found {len(users)} users")
                    
                    for user in users:
                        self._scan_user(user, summary)
                        
                except ClientError as e:
                    error_msg = f"Failed to list IAM users: {e.response['Error']['Message']}"
                    logger.error(f"[SCAN ERROR] {error_msg}")
                    self.errors.append(error_msg)
                except Exception as e:
                    error_msg = f"Unexpected error listing users: {str(e)}"
                    logger.error(f"[SCAN ERROR] {error_msg}")
                    self.errors.append(error_msg)
            
            # ---- Scan Roles ----
            if scan_roles:
                try:
                    logger.info("[SCAN] Fetching IAM roles...")
                    roles_response = self.iam.list_roles()
                    roles = roles_response.get("Roles", [])
                    summary.total_roles = len(roles)
                    logger.info(f"[SCAN] Found {len(roles)} roles")
                    
                    for role in roles:
                        self._scan_role(role, summary)
                        
                except ClientError as e:
                    error_msg = f"Failed to list IAM roles: {e.response['Error']['Message']}"
                    logger.error(f"[SCAN ERROR] {error_msg}")
                    self.errors.append(error_msg)
                except Exception as e:
                    error_msg = f"Unexpected error listing roles: {str(e)}"
                    logger.error(f"[SCAN ERROR] {error_msg}")
                    self.errors.append(error_msg)
            
            # ---- Standalone Policy Scan (Disabled) ----
            # Keep policy risk analysis for attached entity policies, but do not
            # emit policies as independent findings/entities.
            if scan_policies:
                logger.info("[SCAN] Standalone policy entity scan is disabled; policy risks are reported under users/roles/groups")
            
            # ---- Scan Groups ----
            if scan_groups:
                try:
                    logger.info("[SCAN] Fetching IAM groups...")
                    groups_response = self.iam.list_groups()
                    groups = groups_response.get("Groups", [])
                    summary.total_groups = len(groups)
                    logger.info(f"[SCAN] Found {len(groups)} groups")
                    
                    for group in groups:
                        self._scan_group(group, summary)
                        
                except ClientError as e:
                    error_msg = f"Failed to list IAM groups: {e.response['Error']['Message']}"
                    logger.error(f"[SCAN ERROR] {error_msg}")
                    self.errors.append(error_msg)
                except Exception as e:
                    error_msg = f"Unexpected error listing groups: {str(e)}"
                    logger.error(f"[SCAN ERROR] {error_msg}")
                    self.errors.append(error_msg)
            
            # Calculate totals
            summary.total_entities = summary.total_users + summary.total_roles + summary.total_groups
            summary.findings = self.findings
            
            # If no findings, mark as compliant
            if not self.findings:
                summary.compliant_count = summary.total_entities
            
            # If there were non-critical errors during scan, include them as warning
            if self.errors:
                logger.warning(f"[SCAN] Scan completed with {len(self.errors)} non-critical errors")
                # Don't set summary.error - these are non-fatal errors
            
            logger.info("=" * 50)
            logger.info(f"[SCAN] SCAN COMPLETE")
            logger.info(f"[SCAN] Total entities: {summary.total_entities}")
            logger.info(f"[SCAN] Users: {summary.total_users}, Roles: {summary.total_roles}, Groups: {summary.total_groups}")
            logger.info(f"[SCAN] High risk findings: {summary.high_count}")
            logger.info(f"[SCAN] Non-critical errors: {len(self.errors)}")
            logger.info("=" * 50)
            
            return summary
            
        except NoCredentialsError as e:
            error_msg = "No AWS credentials configured"
            logger.error(f"[SCAN FAILED] {error_msg}")
            summary.error = error_msg
            return summary
        except ClientError as e:
            error_code = e.response.get('Error', {}).get('Code', 'Unknown')
            error_msg = e.response.get('Error', {}).get('Message', str(e))
            logger.error(f"[SCAN FAILED] AWS API Error ({error_code}): {error_msg}")
            summary.error = f"AWS API Error: {error_msg}"
            return summary
        except ParamValidationError as e:
            error_msg = f"Invalid AWS parameters: {str(e)}"
            logger.error(f"[SCAN FAILED] {error_msg}")
            summary.error = error_msg
            return summary
        except Exception as e:
            import traceback
            error_msg = f"Scan failed: {str(e)}"
            logger.error(f"[SCAN FAILED] {error_msg}")
            logger.error(f"[SCAN FAILED] Traceback:\n{traceback.format_exc()}")
            summary.error = error_msg
            return summary

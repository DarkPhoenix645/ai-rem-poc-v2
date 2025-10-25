from pydantic import BaseModel, Field
from typing import List, Optional, Dict
from enum import Enum

class ScanTriggerRequest(BaseModel):
    scan_name: Optional[str] = "Default Scan"
    targets: Optional[List[str]] = Field(default=None, description="Optional list of specific IAM ARNs to scan.")

class ScanStatus(Enum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"

class FindingSeverity(Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFORMATIONAL = "INFORMATIONAL"

class Finding(BaseModel):
    resource_arn: str = Field(description="The ARN of the resource with the finding.")
    title: str = Field(description="A concise title for the finding.")
    description: str = Field(description="A detailed description of the vulnerability or misconfiguration.")
    severity: FindingSeverity = Field(description="The severity level of the finding.")
    remediation_plan: str = Field(description="Step-by-step instructions to remediate the finding.")
    remediation_cli: Optional[str] = Field(default=None, description="An example AWS CLI command to help with remediation.")

class ScanStatusResponse(BaseModel):
    scan_id: str
    status: ScanStatus
    message: str
    findings_count: int = 0

class ScanResultResponse(ScanStatusResponse):
    findings: List[Finding] = []

class PolicyContext(BaseModel):
    resource_arn: str
    resource_type: str
    tags: Dict[str, str] = {}
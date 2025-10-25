import boto3
import logging
from typing import Dict, List, Tuple, Optional

from .config import settings
from .models import PolicyContext

logger = logging.getLogger(__name__)

class AWSAdapter:
    def __init__(self):
        self.iam_client = boto3.client(
            'iam',
            aws_access_key_id=settings.AWS_ACCESS_KEY_ID,
            aws_secret_access_key=settings.AWS_SECRET_ACCESS_KEY,
            region_name=settings.AWS_REGION
        )
        logger.info("AWS Adapter initialized.")

    def get_all_iam_entities(self) -> List[Tuple[Dict, PolicyContext]]:
        """
        Fetches all IAM roles and users and extracts their policies for analysis.
        """
        policies_to_analyze = []
        
        # Fetch Roles
        try:
            paginator = self.iam_client.get_paginator('list_roles')
            for page in paginator.paginate():
                for role in page['Roles']:
                    context = PolicyContext(
                        resource_arn=role['Arn'],
                        resource_type='role',
                        tags={tag['Key']: tag['Value'] for tag in role.get('Tags', [])}
                    )
                    # Get attached policies
                    attached_policies = self.iam_client.list_attached_role_policies(RoleName=role['RoleName'])
                    for policy in attached_policies['AttachedPolicies']:
                        policy_doc = self._get_managed_policy_document(policy['PolicyArn'])
                        if policy_doc:
                            policies_to_analyze.append((policy_doc, context))
                    # Get inline policies
                    inline_policies = self.iam_client.list_role_policies(RoleName=role['RoleName'])
                    for policy_name in inline_policies['PolicyNames']:
                        policy_doc = self.iam_client.get_role_policy(RoleName=role['RoleName'], PolicyName=policy_name)['PolicyDocument']
                        policies_to_analyze.append((policy_doc, context))
        except Exception as e:
            logger.error(f"Failed to fetch IAM roles: {e}")

        # Note: Fetching users and groups would follow a similar pattern
        logger.info(f"Extracted {len(policies_to_analyze)} policies for analysis.")
        return policies_to_analyze

    def _get_managed_policy_document(self, policy_arn: str) -> Optional[Dict]:
        try:
            policy = self.iam_client.get_policy(PolicyArn=policy_arn)['Policy']
            version_id = policy['DefaultVersionId']
            policy_version = self.iam_client.get_policy_version(PolicyArn=policy_arn, VersionId=version_id)
            return policy_version['PolicyVersion']['Document']
        except Exception as e:
            logger.warning(f"Could not retrieve policy document for {policy_arn}: {e}")
            return None
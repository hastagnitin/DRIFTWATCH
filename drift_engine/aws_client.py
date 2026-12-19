import os
import sys
import json
import boto3
from datetime import datetime, timedelta, timezone
from botocore.exceptions import ClientError

def get_boto3_session(profile: str = None, region: str = None) -> boto3.Session:
    actual_profile = profile or os.environ.get("AWS_PROFILE")
    actual_region = region or os.environ.get("AWS_DEFAULT_REGION")
    if actual_profile:
        return boto3.Session(profile_name=actual_profile, region_name=actual_region)
    return boto3.Session(region_name=actual_region)

def get_boto3_client(service_name: str, profile: str = None, region: str = None):
    session = get_boto3_session(profile=profile, region=region)
    return session.client(service_name, region_name=region or session.region_name)

def fetch_live_ec2_instances(region: str, profile: str = None) -> dict:
    ec2 = get_boto3_client("ec2", profile=profile, region=region)
    live = {}
    try:
        paginator = ec2.get_paginator("describe_instances")
        for page in paginator.paginate():
            for reservation in page.get("Reservations", []):
                for instance in reservation.get("Instances", []):
                    if instance.get("State", {}).get("Name") == "terminated":
                        continue

                    tags_list = instance.get("Tags", [])
                    tags_dict = {t["Key"]: t["Value"] for t in tags_list if "Key" in t and "Value" in t}
                    name = tags_dict.get("Name", "Unknown")

                    sg_ids = []
                    for sg in instance.get("SecurityGroups", []):
                        if "GroupId" in sg:
                            sg_ids.append(sg.get("GroupId"))
                    sg_ids.sort()

                    instance_id = instance["InstanceId"]
                    live[instance_id] = {
                        "type": "aws_instance",
                        "name": name,
                        "attributes": {
                            "id": instance_id,
                            "instance_type": instance.get("InstanceType"),
                            "ami": instance.get("ImageId"),
                            "tags": tags_dict,
                            "vpc_security_group_ids": sg_ids
                        },
                    }
    except Exception as e:
        print(f"Failed to fetch aws_instance: {e}", file=sys.stderr)
        return None
    return live

def fetch_live_s3_buckets(region: str, profile: str = None) -> dict:
    s3 = get_boto3_client("s3", profile=profile, region=region)
    live = {}
    try:
        continuation_token = None
        while True:
            kwargs = {}
            if continuation_token:
                kwargs["ContinuationToken"] = continuation_token
            try:
                response = s3.list_buckets(**kwargs)
            except (TypeError, ClientError):
                if kwargs:
                    break
                response = s3.list_buckets()

            for bucket in response.get("Buckets", []):
                bucket_name = bucket["Name"]
                try:
                    tags_response = s3.get_bucket_tagging(Bucket=bucket_name)
                    tags_list = tags_response.get("TagSet", [])
                    tags_dict = {t["Key"]: t["Value"] for t in tags_list if "Key" in t and "Value" in t}
                    name = tags_dict.get("Name", bucket_name)
                except ClientError as ce:
                    error_code = ce.response.get("Error", {}).get("Code", "")
                    if error_code == "NoSuchTagSet":
                                                      
                        tags_dict = {}
                        name = bucket_name
                    else:
                                                                                          
                        print(f"Warning: Could not fetch tags for S3 bucket '{bucket_name}' (code={error_code}): {ce}", file=sys.stderr)
                        tags_dict = {}
                        name = bucket_name
                except Exception:
                    tags_dict = {}
                    name = bucket_name

                live[bucket_name] = {
                    "type": "aws_s3_bucket",
                    "name": name,
                    "attributes": {
                        "id": bucket_name,
                        "bucket": bucket_name,
                        "tags": tags_dict,
                    },
                }

            continuation_token = response.get("ContinuationToken")
            if not continuation_token:
                break
    except Exception as e:
        print(f"Failed to fetch aws_s3_bucket: {e}", file=sys.stderr)
        return None
    return live

def fetch_live_security_groups(region: str, profile: str = None) -> dict:
    ec2 = get_boto3_client("ec2", profile=profile, region=region)
    live = {}
    try:
        paginator = ec2.get_paginator("describe_security_groups")
        for page in paginator.paginate():
            for sg in page.get("SecurityGroups", []):
                sg_id = sg["GroupId"]
                sg_name = sg.get("GroupName", "")

                tags_list = sg.get("Tags", [])
                tags_dict = {t["Key"]: t["Value"] for t in tags_list if "Key" in t and "Value" in t}
                name_tag = tags_dict.get("Name", sg_name)

                ingress_rules = []
                for perm in sg.get("IpPermissions", []):
                    cidrs = [ip.get("CidrIp") for ip in perm.get("IpRanges", []) if ip.get("CidrIp")]
                    ipv6_cidrs = [ip.get("CidrIpv6") for ip in perm.get("Ipv6Ranges", []) if ip.get("CidrIpv6")]
                    prefix_ids = [p.get("PrefixListId") for p in perm.get("PrefixListIds", []) if p.get("PrefixListId")]
                    sg_refs = [g.get("GroupId") for g in perm.get("UserIdGroupPairs", []) if g.get("GroupId")]
                                                            
                    if cidrs or ipv6_cidrs or prefix_ids or sg_refs:
                        ingress_rules.append({
                            "from_port": perm.get("FromPort", 0),
                            "to_port": perm.get("ToPort", 0),
                            "protocol": perm.get("IpProtocol", "-1"),
                            "cidr_blocks": cidrs,
                            "ipv6_cidr_blocks": ipv6_cidrs,
                            "prefix_list_ids": prefix_ids,
                            "security_groups": sg_refs
                        })

                egress_rules = []
                for perm in sg.get("IpPermissionsEgress", []):
                    cidrs = [ip.get("CidrIp") for ip in perm.get("IpRanges", []) if ip.get("CidrIp")]
                    ipv6_cidrs = [ip.get("CidrIpv6") for ip in perm.get("Ipv6Ranges", []) if ip.get("CidrIpv6")]
                    prefix_ids = [p.get("PrefixListId") for p in perm.get("PrefixListIds", []) if p.get("PrefixListId")]
                    sg_refs = [g.get("GroupId") for g in perm.get("UserIdGroupPairs", []) if g.get("GroupId")]
                    if cidrs or ipv6_cidrs or prefix_ids or sg_refs:
                        egress_rules.append({
                            "from_port": perm.get("FromPort", 0),
                            "to_port": perm.get("ToPort", 0),
                            "protocol": perm.get("IpProtocol", "-1"),
                            "cidr_blocks": cidrs,
                            "ipv6_cidr_blocks": ipv6_cidrs,
                            "prefix_list_ids": prefix_ids,
                            "security_groups": sg_refs
                        })

                live[sg_id] = {
                    "type": "aws_security_group",
                    "name": name_tag,
                    "attributes": {
                        "id": sg_id,
                        "name": sg_name,
                        "description": sg.get("Description", ""),
                        "tags": tags_dict,
                        "ingress": ingress_rules,
                        "egress": egress_rules,
                    },
                }
    except Exception as e:
        print(f"Failed to fetch aws_security_group: {e}", file=sys.stderr)
        return None
    return live

def fetch_live_rds_instances(region: str, profile: str = None) -> dict:
    rds = get_boto3_client("rds", profile=profile, region=region)
    live = {}
    try:
        paginator = rds.get_paginator("describe_db_instances")
        for page in paginator.paginate():
            for db in page.get("DBInstances", []):
                db_id = db.get("DBInstanceIdentifier")
                if not db_id:
                    continue
                live[db_id] = {
                    "type": "aws_db_instance",
                    "name": db_id,
                    "attributes": {
                        "id": db_id,
                        "identifier": db_id,
                        "allocated_storage": db.get("AllocatedStorage"),
                        "engine": db.get("Engine"),
                        "engine_version": db.get("EngineVersion"),
                        "instance_class": db.get("DBInstanceClass"),
                        "multi_az": db.get("MultiAZ"),
                    },
                }
    except Exception as e:
        print(f"Failed to fetch aws_db_instance: {e}", file=sys.stderr)
        return None
    return live

def fetch_live_lambda_functions(region: str, profile: str = None) -> dict:
    lambda_client = get_boto3_client("lambda", profile=profile, region=region)
    live = {}
    try:
        paginator = lambda_client.get_paginator("list_functions")
        for page in paginator.paginate():
            for func in page.get("Functions", []):
                func_name = func.get("FunctionName")
                if not func_name:
                    continue
                live[func_name] = {
                    "type": "aws_lambda_function",
                    "name": func_name,
                    "attributes": {
                        "id": func_name,
                        "function_name": func_name,
                        "runtime": func.get("Runtime"),
                        "handler": func.get("Handler"),
                        "memory_size": func.get("MemorySize"),
                        "timeout": func.get("Timeout"),
                        "role": func.get("Role"),
                    },
                }
    except Exception as e:
        print(f"Failed to fetch aws_lambda_function: {e}", file=sys.stderr)
        return None
    return live

def fetch_live_iam_roles(region: str, profile: str = None) -> dict:
    iam = get_boto3_client("iam", profile=profile, region=region)
    live = {}
    try:
        paginator = iam.get_paginator("list_roles")
        for page in paginator.paginate():
            for role in page.get("Roles", []):
                role_name = role.get("RoleName")
                if not role_name:
                    continue
                if role_name.startswith("AWSServiceRoleFor") or role.get("Path", "").startswith("/aws-service-role/"):
                    continue

                                                         
                attached_policies = []
                try:
                    policy_paginator = iam.get_paginator("list_attached_role_policies")
                    for policy_page in policy_paginator.paginate(RoleName=role_name):
                        for p in policy_page.get("AttachedPolicies", []):
                            if "PolicyArn" in p:
                                attached_policies.append(p["PolicyArn"])
                    attached_policies.sort()
                except Exception as e:
                    print(f"Warning: Could not list attached policies for role '{role_name}': {e}", file=sys.stderr)
                    attached_policies = []

                                                                   
                assume_role_policy = {}
                raw_trust = role.get("AssumeRolePolicyDocument")
                if raw_trust:
                    if isinstance(raw_trust, str):
                        try:
                            assume_role_policy = json.loads(raw_trust)
                        except (json.JSONDecodeError, TypeError):
                            assume_role_policy = {"raw": raw_trust}
                    elif isinstance(raw_trust, dict):
                        assume_role_policy = raw_trust

                                           
                inline_policies = {}
                try:
                    inline_paginator = iam.get_paginator("list_role_policies")
                    for inline_page in inline_paginator.paginate(RoleName=role_name):
                        for policy_name in inline_page.get("PolicyNames", []):
                            try:
                                policy_doc = iam.get_role_policy(RoleName=role_name, PolicyName=policy_name)
                                inline_policies[policy_name] = policy_doc.get("PolicyDocument", {})
                            except Exception as e:
                                print(f"Warning: Could not fetch inline policy '{policy_name}' for role '{role_name}': {e}", file=sys.stderr)
                except Exception as e:
                    print(f"Warning: Could not list inline policies for role '{role_name}': {e}", file=sys.stderr)

                live[role_name] = {
                    "type": "aws_iam_role",
                    "name": role_name,
                    "attributes": {
                        "id": role_name,
                        "name": role_name,
                        "path": role.get("Path", "/"),
                        "arn": role.get("Arn", ""),
                        "attached_policies": attached_policies,
                        "assume_role_policy": assume_role_policy,
                        "inline_policies": inline_policies
                    }
                }
    except Exception as e:
        print(f"Failed to fetch aws_iam_role: {e}", file=sys.stderr)
        return None
    return live

_cost_cache = {}
_cost_details_cache = {}
_reported_cost_errors = set()

def clear_cost_cache():
    global _cost_cache, _cost_details_cache
    _cost_cache.clear()
    _cost_details_cache.clear()
    _reported_cost_errors.clear()

def get_resource_cost_details(resource_id: str, profile: str = None) -> dict:
    """Fetch up to 14 days of resource-level unblended cost from AWS Cost Explorer.

    Resource-level Cost Explorer queries are limited to the last 14 days.
    Queries all returned periods, handles pagination,
    and returns structured details distinguishing 'available', 'no_data', and 'unavailable'.
    """
    cache_key = (resource_id, profile)
    if cache_key in _cost_details_cache:
        return _cost_details_cache[cache_key]

    now_utc = datetime.now(timezone.utc).date()
    end_date = now_utc.strftime("%Y-%m-%d")
    start_date = (now_utc - timedelta(days=14)).strftime("%Y-%m-%d")

    params = {
        "TimePeriod": {"Start": start_date, "End": end_date},
        "Granularity": "DAILY",
        "Metrics": ["UnblendedCost"],
        "Filter": {
            "Dimensions": {
                "Key": "RESOURCE_ID",
                "Values": [resource_id]
            }
        }
    }

    try:
        client = get_boto3_client("ce", profile=profile, region="us-east-1")
        total_cost = 0.0
        periods_found = 0
        has_cost_entry = False

        while True:
            response = client.get_cost_and_usage_with_resources(**params)
            results_by_time = response.get("ResultsByTime", [])
            for period in results_by_time:
                periods_found += 1
                unblended = period.get("Total", {}).get("UnblendedCost", {})
                amount_str = unblended.get("Amount")
                if amount_str is not None:
                    total_cost += float(amount_str)
                    has_cost_entry = True

            next_token = response.get("NextPageToken")
            if not next_token:
                break
            params["NextPageToken"] = next_token

        if not has_cost_entry or periods_found == 0:
            details = {
                "cost": None,
                "status": "no_data",
                "start_date": start_date,
                "end_date": end_date,
                "period_days": 14,
                "periods_counted": periods_found,
                "error": None
            }
        else:
            details = {
                "cost": round(total_cost, 2),
                "status": "available",
                "start_date": start_date,
                "end_date": end_date,
                "period_days": 14,
                "periods_counted": periods_found,
                "error": None
            }
        _cost_cache[cache_key] = details["cost"]
        _cost_details_cache[cache_key] = details
        return details
    except Exception as e:
        error_key = (type(e).__name__, str(e))
        if error_key not in _reported_cost_errors:
            print(f"Cost Explorer resource-level lookup unavailable: {e}", file=sys.stderr)
            _reported_cost_errors.add(error_key)
        details = {
            "cost": None,
            "status": "unavailable",
            "start_date": start_date,
            "end_date": end_date,
            "period_days": 14,
            "periods_counted": 0,
            "error": str(e)
        }
        _cost_cache[cache_key] = None
        _cost_details_cache[cache_key] = details
        return details

def get_resource_cost(resource_id: str, profile: str = None) -> float | None:
    cache_key = (resource_id, profile)
    if cache_key in _cost_cache:
        return _cost_cache[cache_key]
    details = get_resource_cost_details(resource_id, profile=profile)
    return details["cost"]

def get_resource_cost_status(resource_id: str, profile: str = None) -> str:
    cache_key = (resource_id, profile)
    if cache_key in _cost_details_cache:
        return _cost_details_cache[cache_key]["status"]
    if cache_key in _cost_cache:
        val = _cost_cache[cache_key]
        if isinstance(val, (int, float)):
            return "available"
        return "unavailable"
    details = get_resource_cost_details(resource_id, profile=profile)
    return details["status"]

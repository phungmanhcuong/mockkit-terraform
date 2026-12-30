"""Shield Advanced: the subscription, what it protects, and the help of its response team. Firewall Manager: its administrator,
policies, resource sets and lists.

moto has a part of Shield and nothing of Firewall Manager, so all of it is answered here.
"""

# from the documentation: everything in this file. No recording of real AWS shows these services

import json
import re
import secrets
from datetime import timedelta

from ..layer import ACCOUNT, Refuse, backend, instead, now
from ..shelves import SHELVES, arn, by_key, deepcopy, page, pick, shelf, since, tagged, uid, untagged

SHIELD, FMS = "shield", "fms"

# --- Shield: the subscription -----------------------------------------------------------------------------------------

YEAR = timedelta(days=365)
MOST = 1000  # protected things of each type
KINDS = {  # (service, first word of the resource) in an ARN: its type
    ("cloudfront", "distribution"): "CLOUDFRONT_DISTRIBUTION",
    ("route53", "hostedzone"): "ROUTE_53_HOSTED_ZONE",
    ("ec2", "eip-allocation"): "ELASTIC_IP_ALLOCATION",
    ("globalaccelerator", "accelerator"): "GLOBAL_ACCELERATOR",
}
BALANCERS = ("CLASSIC_LOAD_BALANCER", "APPLICATION_LOAD_BALANCER")


def things(kind):
    """Shield has no regions: one shelf for all."""
    return SHELVES[SHIELD, "", kind]


def invalid(text):
    raise Refuse("InvalidParameterException", text)


def subscription():
    x = things("subscription").get("own")
    if x is None:
        raise Refuse("ResourceNotFoundException", "The subscription does not exist.")
    return x


@instead(SHIELD, "CreateSubscription")
def subscribe(call):
    if things("subscription"):
        raise Refuse("ResourceAlreadyExistsException", "The subscription already exists.")  # words not checked
    things("subscription")["own"] = {"id": uid(), "start": now(), "renew": "ENABLED", "engaged": None}
    return {}


@instead(SHIELD, "DescribeSubscription")
def describe_subscription(call):
    x = subscription()
    most = [{"Type": t, "Max": MOST} for t in (*KINDS.values(), *BALANCERS)]
    groups = {"MaxProtectionGroups": 100, "PatternTypeLimits": {"ArbitraryPatternLimits": {"MaxMembers": 10000}}}
    out = {
        "StartTime": x["start"],
        "EndTime": x["start"] + YEAR,
        "TimeCommitmentInSeconds": int(YEAR.total_seconds()),
        "AutoRenew": x["renew"],
        "Limits": most,
        "SubscriptionLimits": {
            "ProtectionLimits": {"ProtectedResourceTypeLimits": most},
            "ProtectionGroupLimits": groups,
        },
        "SubscriptionArn": f"arn:aws:shield::{ACCOUNT}:subscription/{x['id']}",
    }
    return {"Subscription": {**out, "ProactiveEngagementStatus": x["engaged"]} if x["engaged"] else out}


@instead(SHIELD, "GetSubscriptionState")
def subscription_state(call):
    return {"SubscriptionState": "ACTIVE" if things("subscription") else "INACTIVE"}


def locked():
    text = "You are trying to update a subscription that has not yet completed the 1-year commitment. "
    text += "You can change the AutoRenew parameter during the last 30 days of your subscription."
    raise Refuse("LockedSubscriptionException", text)  # words not checked


@instead(SHIELD, "UpdateSubscription")
def update_subscription(call):
    x, wanted = subscription(), call.params.get("AutoRenew")
    if wanted and wanted != x["renew"]:
        if x["start"] + YEAR - now() > timedelta(days=30):
            locked()
        x["renew"] = wanted
    return {}


@instead(SHIELD, "DeleteSubscription")
def unsubscribe(call):
    if now() < subscription()["start"] + YEAR:
        locked()
    things("subscription").clear()
    return {}


# --- Shield: protections ----------------------------------------------------------------------------------------------


def exists(resource):
    """Is this thing in the account?"""
    _, _, service, region, _, name = resource.split(":", 5)
    id_ = name.split("/")[-1]
    if service == "ec2":
        return any(a.allocation_id == id_ for a in backend("ec2", region).addresses)
    if service == "elasticloadbalancing":
        if "/app/" in name:
            return resource in backend("elbv2", region).load_balancers
        return id_ in backend("elb", region).load_balancers
    if service == "cloudfront":
        return id_ in backend("cloudfront").distributions
    if service == "route53":
        return id_ in SHELVES["route53", "us-east-1", "zone"]
    return resource in SHELVES["globalaccelerator", "", "accelerator"]


def type_of(resource):
    """The type of a thing that Shield can protect."""
    parts = resource.split(":", 5)
    if len(parts) != 6 or "/" not in parts[5]:
        raise Refuse("InvalidResourceException", "Relative ID must be in the form '<resource>/<id>'.")
    service, words = parts[2], parts[5].split("/")
    kind = KINDS.get((service, words[0]))
    if (service, words[0]) == ("elasticloadbalancing", "loadbalancer"):
        # a Network Load Balancer is protected through its Elastic IP addresses
        kind = {2: BALANCERS[0], 4: BALANCERS[1]}.get(len(words) if words[1] not in ("net", "gwy") else 0)
    if kind is None:
        raise Refuse("InvalidResourceException", f"Unrecognized resource '{words[0]}' of service '{service}'.")
    return kind


def protection(call, id_=None):
    id_, resource = id_ or call.params.get("ProtectionId"), call.params.get("ResourceArn")
    if bool(id_) == bool(resource):
        invalid("You must provide one value, either protectionId or resourceArn, but not both.")  # words not checked
    subscription()
    for x in things("protection").values():
        if id_ in (x["Id"], x["ProtectionArn"]) or resource and x["ResourceArn"] == resource:
            return x
    raise Refuse("ResourceNotFoundException", "The referenced protection does not exist.")


def shown(x):
    return deepcopy({k: v for k, v in x.items() if k[0] != "_" and v is not None})


@instead(SHIELD, "CreateProtection")
def create_protection(call):
    p = call.params
    kind = type_of(p["ResourceArn"])
    subscription()
    if any(x["ResourceArn"] == p["ResourceArn"] for x in things("protection").values()):
        raise Refuse("ResourceAlreadyExistsException", "The referenced protection already exists.")
    if not exists(p["ResourceArn"]):
        text = f"The resource {p['ResourceArn']} does not exist."  # words not checked
        raise Refuse("InvalidResourceException", text)
    id_ = uid()
    things("protection")[id_] = {
        "Id": id_,
        "Name": p["Name"],
        "ResourceArn": p["ResourceArn"],
        "HealthCheckIds": [],
        "ProtectionArn": f"arn:aws:shield::{ACCOUNT}:protection/{id_}",
        "_kind": kind,
        "_tags": deepcopy(p.get("Tags") or []),
    }
    return {"ProtectionId": id_}


@instead(SHIELD, "DescribeProtection")
def describe_protection(call):
    return {"Protection": shown(protection(call))}


@instead(SHIELD, "DeleteProtection")
def delete_protection(call):
    del things("protection")[protection(call)["Id"]]
    return {}


def filtered(call, kind, fields):
    """fields: name of the filter: field of the thing"""
    subscription()
    wanted = call.params.get("InclusionFilters") or {}
    return [
        shown(x)
        for x in things(kind).values()
        if all(x.get(field) in wanted[name] for name, field in fields.items() if wanted.get(name))
    ]


@instead(SHIELD, "ListProtections")
def list_protections(call):
    fields = {"ResourceArns": "ResourceArn", "ProtectionNames": "Name", "ResourceTypes": "_kind"}
    part, more = page(call, filtered(call, "protection", fields), "MaxResults")
    return {"Protections": part, **more}


@instead(SHIELD, "AssociateHealthCheck", "DisassociateHealthCheck")
def health_check(call):
    x = protection(call)
    check = call.params["HealthCheckArn"].rsplit("/", 1)[-1]
    if call.operation == "AssociateHealthCheck":
        if check not in SHELVES["route53", "us-east-1", "check"]:
            raise Refuse("InvalidResourceException", f"The health check {check} does not exist.")  # words not checked
        if check not in x["HealthCheckIds"]:
            x["HealthCheckIds"].append(check)
    elif check in x["HealthCheckIds"]:
        x["HealthCheckIds"].remove(check)
    else:
        text = "The referenced health check is not associated with the protection."  # words not checked
        raise Refuse("ResourceNotFoundException", text)
    return {}


def has_acl(resource):
    """Automatic answers to an attack are rules in the web ACL of the thing."""
    if ":cloudfront:" in resource:
        d = backend("cloudfront").distributions.get(resource.split("/")[-1])
        return bool(d and getattr(d.distribution_config, "WebACLId", None))
    return bool(SHELVES["wafv2", resource.split(":")[3], "protected"].get(resource))


@instead(
    SHIELD,
    "EnableApplicationLayerAutomaticResponse",
    "UpdateApplicationLayerAutomaticResponse",
    "DisableApplicationLayerAutomaticResponse",
)
def automatic_response(call):
    """AWS also puts a rule group of its own into the web ACL. The mock leaves the web ACL as it is."""
    x, field = protection(call), "ApplicationLayerAutomaticResponseConfiguration"
    on = x.get(field, {}).get("Status") == "ENABLED"
    if call.operation.startswith("Enable"):
        if x["_kind"] not in ("CLOUDFRONT_DISTRIBUTION", "APPLICATION_LOAD_BALANCER"):
            text = "Automatic response is only for CloudFront distributions and Application Load Balancers."
            raise Refuse("InvalidOperationException", text)  # words not checked
        if not has_acl(x["ResourceArn"]):
            text = "The resource must be associated with a WAF web ACL."  # words not checked
            raise Refuse("InvalidOperationException", text)
    elif not on:
        text = "Automatic response is not enabled for the resource."  # words not checked
        raise Refuse("InvalidOperationException", text)
    if call.operation.startswith("Disable"):
        x[field]["Status"] = "DISABLED"
        return {}
    action = call.params["Action"]
    if len(action) != 1:
        invalid("You must specify exactly one action, either Block or Count.")  # words not checked
    x[field] = {"Status": "ENABLED", "Action": deepcopy(action)}
    return {}


# --- Shield: groups of protections ------------------------------------------------------------------------------------


def pattern(p):
    """What must be there, and what must not, for each way to choose the members."""
    way, members, type_ = p["Pattern"], p.get("Members") or [], p.get("ResourceType")
    if way == "ARBITRARY" and not members:
        invalid("Invalid parameter. You must specify Members when Pattern is ARBITRARY.")
    if way != "ARBITRARY" and members:
        invalid(f"Invalid parameter. You cannot specify Members when Pattern is {way}.")
    if way == "BY_RESOURCE_TYPE" and not type_:
        invalid("Invalid parameter. You must specify ResourceType when Pattern is BY_RESOURCE_TYPE.")
    if way != "BY_RESOURCE_TYPE" and type_:
        invalid(f"Invalid parameter. You cannot specify ResourceType when Pattern is {way}.")
    lost = set(members) - {x["ResourceArn"] for x in things("protection").values()}
    if lost:
        text = f"There is no protection for {sorted(lost)[0]}."  # words not checked
        raise Refuse("ResourceNotFoundException", text)
    return {"Pattern": way, "Aggregation": p["Aggregation"], "Members": list(members), "ResourceType": type_ or None}


def group(call):
    subscription()
    x = things("group").get(call.params["ProtectionGroupId"])
    if x is None:
        raise Refuse("ResourceNotFoundException", "The referenced protection group does not exist.")
    return x


@instead(SHIELD, "CreateProtectionGroup")
def create_group(call):
    subscription()
    id_ = call.params["ProtectionGroupId"]
    if id_ in things("group"):
        raise Refuse("ResourceAlreadyExistsException", "The referenced protection group already exists.")
    x = {"ProtectionGroupId": id_, "ProtectionGroupArn": f"arn:aws:shield::{ACCOUNT}:protection-group/{id_}"}
    things("group")[id_] = {**x, **pattern(call.params), "_tags": deepcopy(call.params.get("Tags") or [])}
    return {}


@instead(SHIELD, "UpdateProtectionGroup")
def update_group(call):
    group(call).update(pattern(call.params))
    return {}


@instead(SHIELD, "DescribeProtectionGroup")
def describe_group(call):
    return {"ProtectionGroup": shown(group(call))}


@instead(SHIELD, "DeleteProtectionGroup")
def delete_group(call):
    del things("group")[group(call)["ProtectionGroupId"]]
    return {}


@instead(SHIELD, "ListProtectionGroups")
def list_groups(call):
    names = {"ProtectionGroupIds": "ProtectionGroupId", "Patterns": "Pattern", "ResourceTypes": "ResourceType"}
    part, more = page(call, filtered(call, "group", {**names, "Aggregations": "Aggregation"}), "MaxResults")
    return {"ProtectionGroups": part, **more}


@instead(SHIELD, "ListResourcesInProtectionGroup")
def in_group(call):
    x = group(call)
    all_ = [
        y["ResourceArn"]
        for y in things("protection").values()
        if x["Pattern"] == "ALL" or y["ResourceArn"] in x["Members"] or x["ResourceType"] == y["_kind"]
    ]
    part, more = page(call, all_, "MaxResults")
    return {"ResourceArns": part, **more}


def with_tags(call):
    for x in (*things("protection").values(), *things("group").values()):
        if call.params["ResourceARN"] in (x.get("ProtectionArn"), x.get("ProtectionGroupArn")):
            return x
    raise Refuse("ResourceNotFoundException", "The referenced resource does not exist.")  # words not checked


@instead(SHIELD, "ListTagsForResource")
def shield_tags(call):
    return {"Tags": by_key(with_tags(call)["_tags"])}


@instead(SHIELD, "TagResource")
def shield_tag(call):
    x = with_tags(call)
    x["_tags"] = tagged(x["_tags"], call.params["Tags"])
    return {}


@instead(SHIELD, "UntagResource")
def shield_untag(call):
    x = with_tags(call)
    x["_tags"] = untagged(x["_tags"], call.params["TagKeys"])
    return {}


# --- Shield: the response team ----------------------------------------------------------------------------------------

DRT_POLICY = "arn:aws:iam::aws:policy/service-role/AWSShieldDRTAccessPolicy"


def helpers():
    """What the response team may use."""
    subscription()
    return things("drt").setdefault("own", {"role": None, "buckets": []})


@instead(SHIELD, "DescribeDRTAccess")
def drt_access(call):
    x = helpers()
    return {**pick({"RoleArn": x["role"]}, "RoleArn"), "LogBucketList": list(x["buckets"])}


@instead(SHIELD, "AssociateDRTRole")
def drt_role(call):
    x, wanted = helpers(), call.params["RoleArn"]
    role = next((r for r in backend("iam").roles.values() if r.arn == wanted), None)
    if role is None:
        raise Refuse("ResourceNotFoundException", f"The role {wanted} does not exist.")  # words not checked
    if DRT_POLICY not in role.managed_policies:
        invalid("The role does not have a valid DRT managed policy.")
    if "drt.shield.amazonaws.com" not in json.dumps(role.assume_role_policy_document):
        invalid("The role does not trust drt.shield.amazonaws.com.")  # words not checked
    x["role"] = wanted
    return {}


@instead(SHIELD, "DisassociateDRTRole")
def drt_role_off(call):
    helpers()["role"] = None
    return {}


@instead(SHIELD, "AssociateDRTLogBucket")
def drt_bucket(call):
    """AWS also adds a statement to the policy of the bucket. The mock leaves it as it is."""
    x, bucket = helpers(), call.params["LogBucket"]
    if not x["role"]:
        text = "You must associate a role before you associate a log bucket."  # words not checked
        raise Refuse("NoAssociatedRoleException", text)
    if bucket not in backend("s3").buckets:
        raise Refuse("ResourceNotFoundException", f"The bucket {bucket} does not exist.")  # words not checked
    if bucket not in x["buckets"]:
        if len(x["buckets"]) == 10:
            text = "You can associate up to 10 Amazon S3 buckets with your subscription."  # words not checked
            raise Refuse("LimitsExceededException", text)
        x["buckets"].append(bucket)
    return {}


@instead(SHIELD, "DisassociateDRTLogBucket")
def drt_bucket_off(call):
    x, bucket = helpers(), call.params["LogBucket"]
    if bucket not in x["buckets"]:
        raise Refuse("ResourceNotFoundException", f"The bucket {bucket} is not associated.")  # words not checked
    x["buckets"].remove(bucket)
    return {}


def contacts():
    return things("contacts").setdefault("own", [])


def new_contacts(call, need_phone):
    wanted = deepcopy(call.params.get("EmergencyContactList") or [])
    if need_phone and not any(c.get("PhoneNumber") for c in wanted):
        invalid("The contact list must include at least one phone number.")  # words not checked
    contacts()[:] = wanted


@instead(SHIELD, "DescribeEmergencyContactSettings")
def describe_contacts(call):
    subscription()
    return {"EmergencyContactList": contacts()}


@instead(SHIELD, "UpdateEmergencyContactSettings")
def update_contacts(call):
    new_contacts(call, subscription()["engaged"] == "ENABLED")
    return {}


@instead(SHIELD, "AssociateProactiveEngagementDetails")
def engage(call):
    x = subscription()
    if x["engaged"]:
        text = "Proactive engagement details are already associated with the subscription."  # words not checked
        raise Refuse("InvalidOperationException", text)
    new_contacts(call, True)
    x["engaged"] = "ENABLED"
    return {}


@instead(SHIELD, "EnableProactiveEngagement", "DisableProactiveEngagement")
def engagement(call):
    x = subscription()
    if not x["engaged"]:
        text = "Proactive engagement has not been initialized."  # words not checked
        raise Refuse("InvalidOperationException", text)
    if call.operation == "EnableProactiveEngagement" and not any(c.get("PhoneNumber") for c in contacts()):
        invalid("The contact list must include at least one phone number.")  # words not checked
    x["engaged"] = call.operation.removesuffix("ProactiveEngagement").upper() + "D"
    return {}


# --- Shield: attacks. There are none ----------------------------------------------------------------------------------


@instead(SHIELD, "ListAttacks")
def attacks(call):
    return {"AttackSummaries": []}


@instead(SHIELD, "DescribeAttack")
def attack(call):
    text = f"The attack {call.params['AttackId']} does not exist."  # words not checked
    raise Refuse("AccessDeniedException", text)


@instead(SHIELD, "DescribeAttackStatistics")
def attack_statistics(call):
    today = now().replace(hour=0, minute=0, second=0, microsecond=0)
    return {"TimeRange": {"FromInclusive": today - YEAR, "ToExclusive": today}, "DataItems": [{"AttackCount": 0}]}


# --- Firewall Manager: administrators ---------------------------------------------------------------------------------

READY = 1  # seconds until an administrator can work


def admins():
    """account: what it may do. The first one is the default administrator. The same in all regions."""
    return SHELVES[FMS, "", "admin"]


def default_admin():
    return next((x for x in admins().values() if x["default"]), None)


def manager(call):
    """Only an administrator can work with policies."""
    if not admins():
        text = f"No default admin could be found for account {ACCOUNT} in Region {call.region}"
        raise Refuse("AccessDeniedException", text)
    if ACCOUNT not in admins():
        raise Refuse("AccessDeniedException", f"Account {ACCOUNT} is not currently delegated by AWS FM.")


def lost(text):
    raise Refuse("ResourceNotFoundException", text)


def impossible(text):
    raise Refuse("InvalidOperationException", text)


def wrong(text):
    raise Refuse("InvalidInputException", text)


def members():
    """The accounts of the organization. AWS needs one. Here a single account is enough."""
    org = backend("organizations")
    return [a.id for a in org.accounts] if org.org else [ACCOUNT]


def new_admin(call, default):
    account = call.params["AdminAccount"]
    if not re.fullmatch(r"\d{12}", account):
        wrong(f"The account ID {account} is not valid.")  # words not checked
    if backend("organizations").org and account not in members():
        wrong(f"The account {account} is not a member of the organization.")  # words not checked
    if account not in admins():
        admins()[account] = {"account": account, "default": default, "born": now(), "scope": None}
    return admins()[account]


@instead(FMS, "AssociateAdminAccount")
def associate_admin(call):
    if call.region != "us-east-1":
        impossible("This operation must be performed in the us-east-1 Region.")  # words not checked
    x = default_admin()
    if x and x["account"] != call.params["AdminAccount"]:
        impossible(f"The account {x['account']} is already the administrator of the organization.")  # words not checked
    new_admin(call, True)
    return {}


@instead(FMS, "GetAdminAccount")
def get_admin(call):
    x = default_admin()
    if x is None:
        lost(f"No default admin could be found for account {ACCOUNT}")  # words not checked
    return {"AdminAccount": x["account"], "RoleStatus": "READY" if since(x["born"]) > READY else "CREATING"}


@instead(FMS, "DisassociateAdminAccount")
def drop_admin(call):
    """The first to come is the last to go, and the policies go with their administrator."""
    x = default_admin()
    if x is None:
        text = f"No default admin could be found for account {ACCOUNT} in Region {call.region}"
        raise Refuse("AccessDeniedException", text)
    if len(admins()) > 1:
        impossible("Other administrators must be disassociated first.")  # words not checked
    admins().clear()
    for service, _, kind in list(SHELVES):
        if (service, kind) == (FMS, "policy"):
            SHELVES[service, _, kind].clear()
    return {}


ALL = {
    "AccountScope": {"AllAccountsEnabled": True, "ExcludeSpecifiedAccounts": False},
    "OrganizationalUnitScope": {
        "AllOrganizationalUnitsEnabled": True,
        "ExcludeSpecifiedOrganizationalUnits": False,
    },
    "RegionScope": {"AllRegionsEnabled": True},
    "PolicyTypeScope": {"AllPolicyTypesEnabled": True},
}


@instead(FMS, "PutAdminAccount")
def put_admin(call):
    if default_admin() is None:
        impossible("The organization has no default administrator.")  # words not checked
    new_admin(call, False)["scope"] = deepcopy(call.params.get("AdminScope"))
    return {}


@instead(FMS, "GetAdminScope")
def admin_scope(call):
    x = admins().get(call.params["AdminAccount"])
    if x is None:
        lost(f"The account {call.params['AdminAccount']} is not an administrator.")  # words not checked
    return {"AdminScope": x["scope"] or ALL, "Status": "ONBOARDING_COMPLETE"}


@instead(FMS, "ListAdminAccountsForOrganization")
def list_admins(call):
    all_ = [
        {"AdminAccount": x["account"], "DefaultAdmin": x["default"], "Status": "ONBOARDING_COMPLETE"}
        for x in admins().values()
    ]
    part, more = page(call, all_, "MaxResults")
    return {"AdminAccounts": part, **more}


@instead(FMS, "ListAdminsManagingAccount")
def managing(call):
    part, more = page(call, list(admins()), "MaxResults")
    return {"AdminAccounts": part, **more}


@instead(FMS, "ListMemberAccounts")
def list_members(call):
    manager(call)
    part, more = page(call, members(), "MaxResults")
    return {"MemberAccounts": part, **more}


# --- Firewall Manager: policies ---------------------------------------------------------------------------------------


def token():
    return "1:" + secrets.token_urlsafe(16) + "=="


def fresh(old, asked):
    """Whoever changes something must have seen its last version."""
    if asked != old:
        impossible("The update token is not the one of the current version.")  # words not checked


def policy(call):
    manager(call)
    id_ = call.params["PolicyId"]
    return shelf(call, "policy").get(id_) or lost(f"Policy {id_} does not exist.")  # words not checked


def checked_policy(call, p):
    data = p["SecurityServicePolicyData"]
    text = data.get("ManagedServiceData")
    try:
        said = json.loads(text) if text else {}
        same = isinstance(said, dict) and said.get("type", data["Type"]) == data["Type"]
    except ValueError:
        same = False
    if not same:
        wrong(f"The ManagedServiceData is not valid for a policy of the type {data['Type']}.")  # words not checked
    if p["ResourceType"] == "ResourceTypeList" and not p.get("ResourceTypeList") and not p.get("ResourceSetIds"):
        wrong("A policy needs a resource type, a list of them, or a resource set.")  # words not checked
    for id_ in p.get("ResourceSetIds") or []:
        if id_ not in shelf(call, "set"):
            lost(f"Resource set {id_} does not exist.")  # words not checked


@instead(FMS, "PutPolicy")
def put_policy(call):
    manager(call)
    p = {k: v for k, v in deepcopy(call.params["Policy"]).items() if v not in (None, "")}
    checked_policy(call, p)
    old = None
    if p.get("PolicyId"):
        old = shelf(call, "policy").get(p["PolicyId"]) or lost(f"Policy {p['PolicyId']} does not exist.")
        fresh(old["policy"]["PolicyUpdateToken"], p.get("PolicyUpdateToken"))
    id_ = p.setdefault("PolicyId", uid())
    p.update(PolicyUpdateToken=token(), PolicyStatus="ACTIVE", ResourceTags=p.get("ResourceTags") or [])
    p.setdefault("DeleteUnusedFMManagedResources", False)
    if p["ResourceTags"]:
        p.setdefault("ResourceTagLogicalOperator", "AND")
    x = {"arn": arn(call, "policy/" + id_), "policy": p, "tags": deepcopy(call.params.get("TagList") or [])}
    if old:
        x["tags"] = tagged(old["tags"], x["tags"])
    shelf(call, "policy")[id_] = x
    return {"Policy": p, "PolicyArn": x["arn"]}


@instead(FMS, "GetPolicy")
def get_policy(call):
    x = policy(call)
    return {"Policy": x["policy"], "PolicyArn": x["arn"]}


@instead(FMS, "ListPolicies")
def list_policies(call):
    manager(call)
    fields = ("PolicyId", "PolicyName", "ResourceType", "RemediationEnabled", "DeleteUnusedFMManagedResources")
    all_ = [
        {
            **pick(x["policy"], *fields, "PolicyStatus"),
            "PolicyArn": x["arn"],
            "SecurityServiceType": x["policy"]["SecurityServicePolicyData"]["Type"],
        }
        for x in shelf(call, "policy").values()
    ]
    part, more = page(call, all_, "MaxResults")
    return {"PolicyList": part, **more}


@instead(FMS, "DeletePolicy")
def delete_policy(call):
    del shelf(call, "policy")[policy(call)["policy"]["PolicyId"]]
    return {}


@instead(FMS, "ListComplianceStatus")
def compliance(call):
    """Nobody has looked at the resources: the mock does not apply policies."""
    policy(call)
    return {"PolicyComplianceStatusList": []}


@instead(FMS, "GetComplianceDetail")
def compliance_detail(call):
    policy(call)
    lost("There is no compliance detail for this account yet.")  # words not checked


@instead(FMS, "GetViolationDetails")
def violations(call):
    policy(call)
    lost(f"There is no violation of {call.params['ResourceId']}.")  # words not checked


@instead(FMS, "GetProtectionStatus")
def protection_status(call):
    x = policy(call)["policy"]
    type_ = x["SecurityServicePolicyData"]["Type"]
    if type_ != "SHIELD_ADVANCED":
        wrong("The protection status is only for policies of the type SHIELD_ADVANCED.")  # words not checked
    return {"AdminAccountId": default_admin()["account"], "ServiceType": type_, "Data": "{}"}


# --- Firewall Manager: resource sets ----------------------------------------------------------------------------------


def resource_set(call, field="Identifier"):
    manager(call)
    id_ = call.params[field].rsplit("/", 1)[-1]
    return shelf(call, "set").get(id_) or lost(f"Resource set {id_} does not exist.")  # words not checked


@instead(FMS, "PutResourceSet")
def put_set(call):
    manager(call)
    p = {k: v for k, v in deepcopy(call.params["ResourceSet"]).items() if v not in (None, "")}
    old = shelf(call, "set").get(p.get("Id"))
    if p.get("Id"):
        if old is None:
            lost(f"Resource set {p['Id']} does not exist.")  # words not checked
        if p.get("UpdateToken"):
            fresh(old["set"]["UpdateToken"], p["UpdateToken"])
    elif any(x["set"]["Name"] == p["Name"] for x in shelf(call, "set").values()):
        impossible(f"A resource set with the name {p['Name']} already exists.")  # words not checked
    id_ = p.setdefault("Id", secrets.token_hex(16)[:22])
    p.update(UpdateToken=token(), LastUpdateTime=now(), ResourceSetStatus="ACTIVE")
    x = {"arn": arn(call, "resource-set/" + id_), "set": p, "tags": deepcopy(call.params.get("TagList") or [])}
    x["items"] = old["items"] if old else []
    if old:
        x["tags"] = tagged(old["tags"], x["tags"])
    shelf(call, "set")[id_] = x
    return {"ResourceSet": p, "ResourceSetArn": x["arn"]}


@instead(FMS, "GetResourceSet")
def get_set(call):
    x = resource_set(call)
    return {"ResourceSet": x["set"], "ResourceSetArn": x["arn"]}


@instead(FMS, "ListResourceSets")
def list_sets(call):
    manager(call)
    fields = ("Id", "Name", "Description", "LastUpdateTime", "ResourceSetStatus")
    part, more = page(call, [pick(x["set"], *fields) for x in shelf(call, "set").values()], "MaxResults")
    return {"ResourceSets": part, **more}


@instead(FMS, "DeleteResourceSet")
def delete_set(call):
    id_ = resource_set(call)["set"]["Id"]
    if any(id_ in (x["policy"].get("ResourceSetIds") or []) for x in shelf(call, "policy").values()):
        impossible(f"Resource set {id_} is still used by a policy.")  # words not checked
    del shelf(call, "set")[id_]
    return {}


@instead(FMS, "BatchAssociateResource", "BatchDisassociateResource")
def set_items(call):
    x, failed = resource_set(call, "ResourceSetIdentifier"), []
    for uri in call.params["Items"]:
        parts = uri.split(":", 5)
        if len(parts) < 6 or parts[0] != "arn":
            failed.append({"URI": uri, "Reason": "NOT_VALID_ARN"})
        elif parts[3] != call.region:
            failed.append({"URI": uri, "Reason": "NOT_VALID_REGION"})
        elif call.operation == "BatchDisassociateResource":
            x["items"] = [i for i in x["items"] if i != uri]
        elif uri not in x["items"]:
            x["items"].append(uri)
    return {"ResourceSetIdentifier": call.params["ResourceSetIdentifier"], "FailedItems": failed}


@instead(FMS, "ListResourceSetResources")
def list_items(call):
    all_ = [{"URI": uri, "AccountId": uri.split(":")[4]} for uri in resource_set(call)["items"]]
    part, more = page(call, all_, "MaxResults")
    return {"Items": part, **more}


@instead(FMS, "ListDiscoveredResources")
def discovered(call):
    """What a resource set can take: firewalls of Network Firewall."""
    manager(call)
    all_ = []
    if call.params["ResourceType"] == "AWS::NetworkFirewall::Firewall" and ACCOUNT in call.params["MemberAccountIds"]:
        for x in SHELVES["network-firewall", call.region, "firewall"].values():
            all_.append({"URI": x["arn"], "AccountId": ACCOUNT, "Type": call.params["ResourceType"], "Name": x["name"]})
    part, more = page(call, all_, "MaxResults")
    return {"Items": part, **more}


# --- Firewall Manager: lists of applications and of protocols ---------------------------------------------------------


class Lists:
    """Both kinds work in the same way. The lists that AWS itself keeps are not here."""

    def __init__(self, word, path):
        self.word, self.path = word, path  # word: Apps or Protocols
        self.one, self.arn = word + "List", word + "ListArn"

    def answer(self, x):
        return {self.one: {k: v for k, v in x.items() if k[0] != "_"}, self.arn: x["_arn"]}

    def get(self, call):
        manager(call)
        id_ = call.params["ListId"]
        return shelf(call, self.word).get(id_) or lost(f"List {id_} does not exist.")  # words not checked

    def put(self, call):
        manager(call)
        p, things_ = deepcopy(call.params[self.one]), shelf(call, self.word)
        old = things_.get(p["ListId"]) or lost(f"List {p['ListId']} does not exist.") if p.get("ListId") else None
        x = {
            "ListId": old["ListId"] if old else uid(),
            "ListName": p["ListName"],
            "ListUpdateToken": token(),
            "CreateTime": old["CreateTime"] if old else now(),
            "LastUpdateTime": now(),
            self.one: p[self.one],
            "_tags": tagged(old["_tags"] if old else [], call.params.get("TagList") or []),
        }
        if old:
            fresh(old["ListUpdateToken"], p.get("ListUpdateToken"))
            before = {
                **old.get(f"Previous{self.one}", {}),
                str(len(old.get(f"Previous{self.one}", {})) + 1): old[self.one],
            }
            x[f"Previous{self.one}"] = before
        x["_arn"] = arn(call, f"{self.path}/{x['ListId']}")
        things_[x["ListId"]] = x
        return self.answer(x)

    def all(self, call):
        manager(call)
        own = [] if call.params.get("DefaultLists") else shelf(call, self.word).values()
        all_ = [{"ListArn": x["_arn"], **pick(x, "ListId", "ListName", self.one)} for x in own]
        part, more = page(call, all_, "MaxResults")
        return {self.one + "s": part, **more}

    def delete(self, call):
        del shelf(call, self.word)[self.get(call)["ListId"]]
        return {}


for lists in (Lists("Apps", "applications-list"), Lists("Protocols", "protocols-list")):
    instead(FMS, "Put" + lists.one)(lists.put)
    instead(FMS, "Get" + lists.one)(lambda call, lists=lists: lists.answer(lists.get(call)))
    instead(FMS, f"List{lists.one}s")(lists.all)
    instead(FMS, "Delete" + lists.one)(lists.delete)


# --- Firewall Manager: messages, firewalls of others, tags ------------------------------------------------------------


@instead(FMS, "PutNotificationChannel")
def put_channel(call):
    manager(call)
    if call.params["SnsTopicArn"] not in backend("sns", call.region).topics:
        lost(f"The topic {call.params['SnsTopicArn']} does not exist.")  # words not checked
    shelf(call, "channel")["own"] = pick(call.params, "SnsTopicArn", "SnsRoleName")
    return {}


@instead(FMS, "GetNotificationChannel")
def get_channel(call):
    manager(call)
    return shelf(call, "channel").get("own", {})


@instead(FMS, "DeleteNotificationChannel")
def delete_channel(call):
    manager(call)
    shelf(call, "channel").clear()
    return {}


@instead(FMS, "AssociateThirdPartyFirewall")
def third_party(call):
    manager(call)
    shelf(call, "third")[call.params["ThirdPartyFirewall"]] = now()
    return {"ThirdPartyFirewallStatus": "ONBOARDING"}


@instead(FMS, "GetThirdPartyFirewallAssociationStatus")
def third_party_status(call):
    """Without a subscription in the marketplace it stays like this."""
    manager(call)
    there = call.params["ThirdPartyFirewall"] in shelf(call, "third")
    status = "ONBOARDING" if there else "NOT_EXIST"
    return {"ThirdPartyFirewallStatus": status, "MarketplaceOnboardingStatus": "NO_SUBSCRIPTION"}


@instead(FMS, "DisassociateThirdPartyFirewall")
def third_party_off(call):
    manager(call)
    if shelf(call, "third").pop(call.params["ThirdPartyFirewall"], None) is None:
        lost("The third-party firewall is not associated.")  # words not checked
    return {"ThirdPartyFirewallStatus": "OFFBOARDING"}


@instead(FMS, "ListThirdPartyFirewallFirewallPolicies")
def third_party_policies(call):
    manager(call)
    return {"ThirdPartyFirewallFirewallPolicies": []}


def labels(call):
    """(the thing with this ARN, the field of its tags)"""
    wanted = call.params["ResourceArn"]
    for kind in ("policy", "set", "Apps", "Protocols"):
        for x in shelf(call, kind).values():
            if wanted in (x.get("arn"), x.get("_arn")):
                return x, "tags" if "tags" in x else "_tags"
    lost(f"The resource {wanted} does not exist.")  # words not checked


@instead(FMS, "ListTagsForResource")
def fms_tags(call):
    x, field = labels(call)
    return {"TagList": by_key(x[field])}


@instead(FMS, "TagResource")
def fms_tag(call):
    x, field = labels(call)
    x[field] = tagged(x[field], call.params["TagList"])
    return {}


@instead(FMS, "UntagResource")
def fms_untag(call):
    x, field = labels(call)
    x[field] = untagged(x[field], call.params["TagKeys"])
    return {}

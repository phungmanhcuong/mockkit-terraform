"""May the pipeline do this? Checks every request against the policies of the role that will run Terraform.

What each operation needs stands in data/rights.json, as AWS publishes it (tools/rights_table.py). What cannot be known
here, such as the tags of a resource in a condition, is never a refusal: the request passes, and the report says so.
"""

from __future__ import annotations

import base64
import functools
import json
import os
import re
import sys
import traceback
from pathlib import Path
from typing import Any

from .people import ME, decide, fits, listed, role

ADMIN = "admin"  # the access key of whoever prepares things that the pipeline does not make
WORKFLOW = "ak"  # moto's own key for the steps of a workflow: they run with the role of the workflow
OPEN = {("sts", "GetCallerIdentity"), ("sts", "GetSessionToken")}  # AWS allows these to everybody
ONE_PLACE = {
    "cloudfront",
    "globalaccelerator",
    "iam",
    "route53",
}  # services without regions: for AWS their requests go to us-east-1
SETTINGS = "MOCKKIT_TERRAFORM_RUNNER"
YES, MAYBE, NO = 2, 1, 0

# How an ID of EC2 begins, and what it names
IDS = {
    "acl": "network-acl",
    "ami": "image",
    "eipalloc": "elastic-ip",
    "eni": "network-interface",
    "i": "instance",
    "igw": "internet-gateway",
    "lt": "launch-template",
    "nat": "natgateway",
    "rtb": "route-table",
    "sg": "security-group",
    "sgr": "security-group-rule",
    "subnet": "subnet",
    "vol": "volume",
    "vpc": "vpc",
    "vpce": "vpc-endpoint",
    "cgw": "customer-gateway",
    "cvpn-endpoint": "client-vpn-endpoint",
    "dopt": "dhcp-options",
    "eigw": "egress-only-internet-gateway",
    "fl": "vpc-flow-log",
    "ipam": "ipam",
    "ipam-pool": "ipam-pool",
    "ipam-scope": "ipam-scope",
    "ipam-res-disco": "ipam-resource-discovery",
    "nia": "network-insights-analysis",
    "nip": "network-insights-path",
    "pcx": "vpc-peering-connection",
    "pl": "prefix-list",
    "tgw": "transit-gateway",
    "tgw-attach": "transit-gateway-attachment",
    "tgw-rtb": "transit-gateway-route-table",
    "tmf": "traffic-mirror-filter",
    "tmfr": "traffic-mirror-filter-rule",
    "tms": "traffic-mirror-session",
    "tmt": "traffic-mirror-target",
    "vgw": "vpn-gateway",
    "vpce-svc": "vpc-endpoint-service",
    "vpn": "vpn-connection",
}
WORDS = {
    "elastic-ip": "address",
    "transit-gateway-attachment": "attachment",
    "vpc-flow-log": "flowlog",
}  # operations that call a resource by another name
# The name in an ARN: how the requests call it
NAMES = {
    "BucketName": ["Bucket"],
    "ObjectName": ["Key"],
    "LogGroupName": ["logGroupName", "logGroupIdentifier"],
    "ParameterNameWithoutLeadingSlash": ["Name", "Names"],
    "KeyId": ["KeyId", "TargetKeyId"],
    "Alias": ["AliasName"],
    "TopicName": ["Name"],
    "QueueName": ["QueueName", "QueueUrl"],
    "TrailName": ["TrailName", "Name", "TrailNameList"],
    "DistributionId": ["Id"],
    "GroupFriendlyName": ["AutoScalingGroupName"],
    "ClusterName": ["clusterName", "cluster"],
    "ServiceName": ["serviceName", "service"],
    "TaskDefinitionFamilyName": ["family", "taskDefinition"],
    "LoadBalancerName": ["Name"],
    "TargetGroupName": ["Name"],
    "RuleName": ["Rule", "Name"],
    "EventBusName": ["EventBusName", "Name"],
    "StateMachineName": ["name"],
    "ActivityName": ["name"],
    "AlarmName": ["AlarmName", "AlarmNames"],
    "Id": ["Id", "HostedZoneId", "HealthCheckId"],
    "NamespaceId": ["NamespaceId", "Id"],
    "ServiceId": ["ServiceId", "serviceIdentifier", "Id"],
}
# Extra permissions that a request needs only when it asks for something special: header or parameter
ONLY_WITH = {
    "s3:PutObjectAcl": "x-amz-acl",
    "s3:PutBucketAcl": "x-amz-acl",
    "s3:PutObjectTagging": "x-amz-tagging",
    "s3:PutBucketObjectLockConfiguration": "x-amz-bucket-object-lock-enabled",
    "s3:PutBucketVersioning": "x-amz-bucket-object-lock-enabled",
    "s3:PutBucketOwnershipControls": "x-amz-object-ownership",
    "sns:PutDataProtectionPolicy": "DataProtectionPolicy",
}
TAGGING = re.compile(r":(Tag(?!LogGroup)\w+|AddTags\w*|CreateTags|CreateOrUpdateTags)$")


class NotReadable(Exception):
    """A file that holds no policy."""


def document(source: str | Path | dict[str, Any]) -> dict[str, Any]:
    """A policy: the document itself, or what aws iam get-role-policy and get-policy-version print."""
    try:
        text = source if isinstance(source, dict) else json.loads(Path(source).read_text())
    except (OSError, ValueError) as e:
        raise NotReadable(f"{source}: {e}") from None
    inner = text.get("PolicyDocument") or text.get("PolicyVersion", {}).get("Document") or text
    if not isinstance(inner, dict) or not isinstance(inner.get("Statement"), (list, dict)):
        raise NotReadable(f"{source}: no policy in it. A policy has a Statement.")
    for s in listed(inner["Statement"]):
        if s.get("Effect") not in ("Allow", "Deny") or not {"Action", "NotAction"} & set(s):
            raise NotReadable(f"{source}: a statement without Effect or Action")
        if not {"Resource", "NotResource"} & set(s):
            raise NotReadable(f"{source}: a statement without Resource. Is this the trust policy of the role?")
    return inner


def as_own_account(policies: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """A policy from AWS holds the number of the real account. Here the account has the number of the mock."""
    text, own = json.dumps(policies), ME.split(":")[4]
    numbers = set(re.findall(r"(?<=:)\d{12}(?=:)", text))
    if own in numbers or not numbers:
        return policies
    if len(numbers) > 1:
        raise NotReadable(f"the policies name {len(numbers)} accounts. Write {own} for the one of the pipeline.")
    return json.loads(text.replace(f":{numbers.pop()}:", f":{own}:"))


# --- what a policy says -----------------------------------------------------------------------------------------------


def _one(kind: str, wanted: list[str], have: str) -> bool | None:
    """Compares one value. None: this kind of comparison is not known here."""
    if kind in ("StringEquals", "StringNotEquals"):
        return have in wanted
    if kind in ("StringEqualsIgnoreCase", "StringNotEqualsIgnoreCase", "Bool"):
        return have.lower() in [w.lower() for w in wanted]
    if kind in ("StringLike", "StringNotLike", "ArnLike", "ArnEquals", "ArnNotLike", "ArnNotEquals"):
        return fits(wanted, have)
    return None


def condition(statement: dict[str, Any], context: dict[str, Any]) -> int:
    """Do the conditions hold? context: small letters; None is a key that the request surely does not have."""
    result = YES
    for test, keys in statement.get("Condition", {}).items():
        some, _, kind = test.rpartition(":")
        optional = kind.endswith("IfExists")
        kind = kind.removesuffix("IfExists")
        for key, values in keys.items():
            key, wanted = key.lower(), [str(v) for v in listed(values)]
            if key.startswith("aws:requesttag/"):
                known = "aws:tagkeys" in context
            else:
                known = key in context
            if not known or any("${" in w for w in wanted):
                result = min(result, MAYBE)
                continue
            have = context.get(key)
            if kind == "Null":
                good: bool | None = (have is None) == (wanted[0].lower() == "true")
            elif have is None:
                good = optional or "Not" in kind or some == "ForAllValues"
            else:
                each = [_one(kind, wanted, str(h)) for h in listed(have)]
                if None in each:
                    result = min(result, MAYBE)
                    continue
                if "Not" in kind:
                    each = [not e for e in each]
                good = any(each) if some == "ForAnyValue" else all(each)
            if not good:
                return NO
    return result


def covers(statement: dict[str, Any], resource: str | None) -> int:
    """Is the statement about this resource? None: we could not find out which resource it is."""
    word = "Resource" if "Resource" in statement else "NotResource"
    patterns = listed(statement[word])
    if resource is None:
        return (YES if word == "Resource" else NO) if "*" in patterns else MAYBE
    clear = [p for p in patterns if "${" not in p]
    inside = YES if fits(clear, resource) else MAYBE if len(clear) < len(patterns) else NO
    return inside if word == "Resource" else YES - inside


def answer(
    policies: list[dict[str, Any]], action: str, resource: str | None, context: dict[str, Any]
) -> tuple[int, bool]:
    """(YES, MAYBE or NO, was it refused by a Deny?) for all policies of one kind together."""
    allow, deny = NO, NO
    for s in [s for p in policies for s in listed(p["Statement"])]:
        named = fits(s["Action"], action, True) if "Action" in s else not fits(s["NotAction"], action, True)
        if not named:
            continue
        match = min(covers(s, resource), condition(s, context))
        if s["Effect"] == "Deny":
            deny = max(deny, match)
        else:
            allow = max(allow, match)
    return (NO, True) if deny == YES else (min(allow, YES - deny), False)


# --- what a request needs ---------------------------------------------------------------------------------------------


@functools.lru_cache(None)
def table() -> dict[str, Any]:
    return json.loads((Path(__file__).parent / "data/rights.json").read_text())


def pairs(value: Any, name: str = "") -> list[tuple[str, str]]:
    """Every text in the parameters, with the name it stands under."""
    if isinstance(value, dict):
        return [p for k, v in value.items() for p in pairs(v, str(k))]
    if isinstance(value, (list, tuple)):
        return [p for v in value for p in pairs(v, name)]
    return [(name, value)] if isinstance(value, str) else []


def tags(value: Any) -> dict[str, str]:
    """The tags that the request wants to set."""
    found: dict[str, str] = {}
    for k, v in value.items() if isinstance(value, dict) else ():
        if k.lower() in ("tags", "taglist", "tagset", "tag"):
            if isinstance(v, dict) and not {"Key", "key", "TagKey", "Items"} & set(v):
                found.update({str(a): str(b) for a, b in v.items()})
            for t in listed(v):
                name = next((t[n] for n in ("Key", "key", "TagKey") if n in t), None) if isinstance(t, dict) else None
                if name is not None:
                    found[name] = str(next((t[n] for n in ("Value", "value", "TagValue") if n in t), ""))
        elif isinstance(v, (dict, list)):
            for x in listed(v):
                found.update(tags(x))
    return found


def with_path(call: Any, kind: str) -> list[str]:
    """IAM: the ARN holds the path, the request only the name."""
    p, iam = call.params, call.state("iam")
    if kind == "role":
        r = next((r for r in iam.roles.values() if r.name == p.get("RoleName")), None)
    elif kind == "instance-profile":
        r = next((r for r in iam.instance_profiles.values() if r.name == p.get("InstanceProfileName")), None)
    elif kind == "user":
        r = next((r for r in iam.users.values() if r.name == p.get("UserName")), None)
    else:
        r = None
    if r is not None:
        return [r.arn]
    name = p.get(
        {"role": "RoleName", "instance-profile": "InstanceProfileName", "user": "UserName"}.get(kind, "PolicyName")
    )
    return [f"arn:aws:iam::{ME.split(':')[4]}:{kind}{p.get('Path') or '/'}{name}"] if name else []


def short(placeholder: str, value: str) -> str:
    """The name inside of an address, an ARN or a path."""
    if placeholder == "ParameterNameWithoutLeadingSlash":
        return value.lstrip("/")
    if placeholder == "Alias":
        return value.removeprefix("alias/")
    if placeholder == "ObjectName":
        return value
    if value.startswith(("arn:", "http")):
        value = value.rstrip("/").split("/")[-1]
    return value.split(":")[0] if placeholder == "TaskDefinitionFamilyName" else value


def from_state(call: Any, service: str) -> list[str]:
    """ARNs that the request names only in another way: an alias, an ID of a connection, the name of a server group."""
    p, start = call.params, f"arn:aws:{service}:{call.region}:{ME.split(':')[4]}:"
    if service == "kms":
        name = p.get("KeyId") or p.get("TargetKeyId") or ""
        if call.operation in ("Decrypt", "ReEncrypt") and p.get("CiphertextBlob"):
            name = base64.b64decode(p["CiphertextBlob"])[:36].decode(errors="replace")
        name = name.split(":", 5)[-1].removeprefix("key/")
        keys = call.state().keys.values()
        found = [k.id for k in keys if name in (k.id, *k.aliases)]
        alias = [start + p["AliasName"]] if p.get("AliasName") else []
        return [start + "key/" + k for k in found] + alias
    if service == "ec2" and p.get("AssociationId"):
        tables = call.state().route_tables.values()
        return [f"{start}route-table/{t.id}" for t in tables if p["AssociationId"] in t.all_associations_ids]
    if service == "autoscaling":
        group = call.state().autoscaling_groups.get(p.get("AutoScalingGroupName"))
        return [group.arn] if group else []
    return []


def by_kind(kind: str) -> list[str]:
    """Many services call the ID of a rule-group RuleGroupId or ruleGroupIdentifier."""
    word = "".join(w[:1].upper() + w[1:] for w in re.split(r"[-/ ]", kind))
    return [word + "Id", word + "Identifier"]


def firewall_group(call: Any) -> list[str]:
    """Network Firewall: what is created has only a name, and its kind stands in the operation."""
    p = call.params
    words = {
        "CreateRuleGroup": ("stateless" if p.get("Type") == "STATELESS" else "stateful") + "-rulegroup",
        "CreateFirewallPolicy": "firewall-policy",
        "CreateFirewall": "firewall",
        "CreateTLSInspectionConfiguration": "tls-configuration",
    }
    name = next((v for k, v in p.items() if k.endswith("Name")), None)
    if call.operation not in words or not name:
        return []
    return [f"arn:aws:network-firewall:{call.region}:{ME.split(':')[4]}:{words[call.operation]}/{name}"]


def resources(call: Any, service: str, action: str) -> tuple[list[str], list[str]]:
    """(the ARNs that the request is about, those of them that it creates)."""
    if service in ("apigateway", "apigatewayv2"):  # the permission is the method, on the path
        path = call.path.partition("?")[0].removeprefix("/v2")
        return [f"arn:aws:apigateway:{call.region}::{path}"], []
    known, texts = table()[service], pairs(call.params)
    kinds = known["actions"].get(action.split(":")[1], [])
    account = ME.split(":")[4]
    if service == "iam":
        given = [v for _, v in texts if re.fullmatch(r"arn:aws:iam::\w+:[\w-]+/.+", v)]
        own = [a for a in given if a.split(":")[5].split("/")[0] in kinds]
        return own or [a for k in kinds for a in with_path(call, k)] or ([ME] if kinds == ["user"] else []), []
    made_here = firewall_group(call) if service == "network-firewall" else []
    found = set(from_state(call, service)) | set(made_here)
    if service == "kms" and "key" in kinds and call.operation != "CreateKey":
        return sorted(found), []
    if service == "sns":  # a subscription belongs to its topic
        texts = [(k, v.rsplit(":", 1)[0] if k == "SubscriptionArn" and v.count(":") == 6 else v) for k, v in texts]
    if service == "ec2":
        for _, v in texts:
            m = re.fullmatch(r"([a-z]+(?:-[a-z]+)*)-[0-9a-f]{8,}", v)
            if m and IDS.get(m[1]) in kinds:
                where = "" if m[1].startswith("ipam") else call.region
                found.add(f"arn:aws:ec2:{where}:{'' if m[1] == 'ami' else account}:{IDS[m[1]]}/{v}")
    new, create = set(), re.match(r"(Create|Allocate|Run|Register|Request|Import|Put)", call.operation)
    region = {"Partition": "aws", "Region": call.region, "Account": account}
    balancer = {"network": "net", "gateway": "gwy"}.get(call.params.get("Type", ""), "app")
    called = lambda kind: WORDS.get(kind) or re.sub(r"\W", "", kind.split("/")[0]).lower().rstrip("s")
    weight = lambda kind: 99 if kind in WORDS else len(called(kind))
    longest = max((weight(k) for k in kinds if called(k) in call.operation.lower()), default=0)
    for kind in kinds:
        if service == "elbv2" and "/" not in kind and kind != "targetgroup":
            continue  # the load balancers of the older kind
        for form in known["resources"].get(kind, []):
            pattern = "".join(x if i % 2 == 0 else "[^:]*" for i, x in enumerate(re.split(r"(\$\{\w+\})", form)))
            same = {v for _, v in texts if v.startswith("arn:") and re.fullmatch(pattern, v)}
            if same or service == "ec2" and found and not create:
                found |= same
                continue
            word = called(kind)
            made = bool(create) and word in call.operation.lower()
            if weight(kind) < longest and kind != "volume":  # a route table of a transit gateway is no route table
                made = False
            if service == "ec2" and not made:
                continue
            if made and service == "elbv2" and "/" in kind and kind.split("/")[1] != balancer:
                continue
            if kind.startswith("rule-on-"):
                bus = call.params.get("EventBusName") or "default"
                if ("custom" in kind) != (bus != "default"):
                    continue
            text, named = form, made
            for hole in re.findall(r"\$\{(\w+)\}", form):
                value = region.get(hole)
                more = by_kind(kind) if hole in ("Id", "ResourceId") or hole.endswith("Id") else []
                for name in [*NAMES.get(hole, []), hole, *more] if value is None else []:
                    value = value or next((short(hole, v) for k, v in texts if k.lower() == name.lower()), None)
                if value is None and not made:
                    named = False
                    break
                named = named or hole not in region
                text = text.replace("${" + hole + "}", value or "*")
            if named:
                found.add(text)
                new |= {text} if made else set()
    if call.operation == "CreateListener" and action.endswith("AddTags"):
        balancers = [v for k, v in texts if k == "LoadBalancerArn"]
        return [], [v.replace(":loadbalancer/", ":listener/") + "/*" for v in balancers]
    if call.operation.startswith("AuthorizeSecurityGroup") and action.endswith("CreateTags"):
        return [], [f"arn:aws:ec2:{call.region}:{account}:security-group-rule/*"]
    if service == "route53" and call.params.get("ResourceType") and call.params.get("ResourceId"):
        return [f"arn:aws:route53:::{call.params['ResourceType']}/{call.params['ResourceId']}"], []
    if made_here and TAGGING.search(action):
        return [], made_here
    if service == "wafv2":  # a scope, and names in small letters
        found = {
            re.sub(r":(REGIONAL|CLOUDFRONT)/", lambda m: f":{'regional' if m[1][0] == 'R' else 'global'}/", a)
            for a in found
        }
        new = {a for a in found if a.endswith("/*")}
    return sorted(found), sorted(new)


def passed(call: Any) -> list[str]:
    """The roles that the request hands over to a service."""
    texts = pairs(call.params)
    if call.protocol == "rest-xml":
        texts += re.findall(r"<(\w*Role\w*)>([^<]+)</", call.body.decode(errors="replace"))
    found = {v for k, v in texts if "role" in k.lower() and re.fullmatch(r"arn:aws:iam::\d{12}:role/.+", v)}
    if call.operation == "AddRoleToInstanceProfile":
        found = set(with_path(call, "role"))
    for k, v in texts if call.service in ("ec2", "autoscaling") else []:  # a server gets the role of its profile
        profile = call.state("iam").instance_profiles.values() if "profile" in k.lower() or k in ("Name", "Arn") else []
        found |= {r.arn for p in profile if v in (p.name, p.arn) for r in p.roles}
    return sorted(found)


def needs(call: Any) -> list[tuple[str, str | None, dict[str, Any]]] | None:
    """[(action, resource or None if unknown, facts for conditions)]. None: nothing is known about the operation."""
    entry = table().get(call.service, {}).get("operations", {}).get(call.operation)
    if not entry:
        return None
    first, others = entry
    if call.service in ("apigateway", "apigatewayv2"):
        first, others = "apigateway:" + call.method, {a: s for a, s in others.items() if a == "iam:PassRole"}
    if not first:
        return None
    account = ME.split(":")[4]
    wanted = tags(call.params)
    context: dict[str, Any] = {
        "aws:requestedregion": "us-east-1" if call.service in ONE_PLACE else call.region,
        "aws:securetransport": "true",
        "aws:principalaccount": account,
        "aws:resourceaccount": account,
    }
    if call.protocol != "rest-xml":  # there the tags stand in the text of the request
        context["aws:tagkeys"] = list(wanted) or None
        context.update({"aws:requesttag/" + k.lower(): v for k, v in wanted.items()})
    if call.service == "iam":
        r = role(next(iter(with_path(call, "role")), ""))
        limit = call.params.get("PermissionsBoundary") or getattr(r, "permissions_boundary_arn", None)
        context["iam:permissionsboundary"] = limit
        context["iam:policyarn"] = call.params.get("PolicyArn")
    tagged = call.protocol == "rest-xml" and b"<Tag>" in call.body  # which tags is not looked up
    about, _ = resources(call, call.service, first)
    has_kinds = bool(table()[call.service]["actions"].get(first.split(":")[1]))
    out: list[tuple[str, str | None, dict[str, Any]]]
    out = [(first, a, context) for a in about or ([None] if has_kinds else ["*"])]
    for action, services in others.items():
        if action == "iam:PassRole":
            to = {"iam:passedtoservice": services[0]} if len(services) == 1 else {}
            out += [(action, arn, {**context, **to}) for arn in passed(call)]
        elif TAGGING.search(action) and (wanted or tagged):
            arns, made = resources(call, call.service, action)
            out += [(action, a, context) for a in made or arns or [None]]
        elif {**call.headers, **call.params}.get(ONLY_WITH.get(action), "private") != "private":
            out += [(action, a, context) for a in about or [None]]
    return out


# --- the decision -----------------------------------------------------------------------------------------------------


def owner_allows(call: Any, action: str, resource: str | None) -> bool:
    """Does the policy of the key, bucket, queue or topic name the login itself? In one account that is enough."""
    if resource is None:
        return False
    name, text = resource.split(":")[-1], None
    if call.service == "kms":
        key = call.state("kms").keys.get(name.removeprefix("key/"))
        text = key and key.policy
    elif call.service == "s3":
        bucket = call.state("s3").buckets.get(name.split("/")[0])
        text = bucket and bucket.policy
    elif call.service == "sqs":
        queue = call.state("sqs").queues.get(name)
        text = queue and queue.policy
    elif call.service == "sns":
        topic = call.state("sns").topics.get(resource)
        text = topic and topic.policy
    try:
        policy = json.loads(text) if text else None
    except (TypeError, ValueError):
        return False
    return bool(policy) and decide(policy, [ME], action, resource, {}) == "Allow"


def refusal(call: Any, action: str, resource: str, reason: str) -> tuple[str, str, int]:
    """(code, words, status) as the service would say it."""
    words = f"User: {ME} is not authorized to perform: {action} on resource: {resource} {reason}"
    if call.service == "ec2":
        return "UnauthorizedOperation", "You are not authorized to perform this operation. " + words, 403
    if call.service == "sns":
        return "AuthorizationError", words, 403
    if call.protocol in ("query", "rest-xml") or call.service == "cloudwatch":
        return "AccessDenied", words, 403
    return "AccessDeniedException", words, 403 if call.protocol == "rest-json" else 400


class Runner:
    """The role of the pipeline: its policies, its limits, and a report of what was asked."""

    def __init__(self, policies: list[dict[str, Any]], boundaries: list[dict[str, Any]], report: str) -> None:
        self.policies, self.boundaries, self.report = policies, boundaries, report

    @classmethod
    def from_environment(cls) -> Runner | None:
        text = os.environ.get(SETTINGS)
        return cls(**json.loads(text)) if text else None

    def note(self, result: str, call: Any, action: str, resource: str | None) -> None:
        if call.operation == "GetUser" and not call.params.get("UserName"):
            return  # the AWS provider asks this at every start, and goes on without an answer
        with open(self.report, "a") as f:
            f.write(json.dumps([result, f"{call.service}:{call.operation}", action, resource]) + "\n")

    def refuses(self, call: Any, key: str) -> tuple[str, str, int] | None:
        """What AWS would say if the pipeline may not do this. key: the access key of whoever asks."""
        if key in (ADMIN, WORKFLOW) or (call.service, call.operation) in OPEN:
            return None
        try:
            wanted = needs(call)
        except Exception:  # a mistake here must not look like an answer of AWS
            traceback.print_exc()
            print("the rights for", (call.service, call.operation), "failed", file=sys.stderr, flush=True)
            wanted = None
        if wanted is None:
            self.note("not checked", call, "", None)
            return None
        for action, resource, context in wanted:
            result, by_deny = answer(self.policies, action, resource, context)
            kind = "identity-based policy"
            if result != YES and not by_deny and owner_allows(call, action, resource):
                result = YES
            for limit in self.boundaries:
                if result == NO:
                    break
                more, by_deny = answer([limit], action, resource, context)
                result, kind = min(result, more), "permissions boundary"
            self.note({YES: "allowed", MAYBE: "not sure", NO: "refused"}[result], call, action, resource)
            if result == NO:
                reason = f"with an explicit deny in {'an' if kind[0] == 'i' else 'a'} {kind}"
                if not by_deny:
                    reason = f"because no {kind} allows the {action} action"
                return refusal(call, action, resource or "*", reason)
        return None


def summary(records: list[list[Any]], deleted: bool = True) -> str:
    """The report in words."""
    seen = {tuple(r) for r in records}
    of = lambda result: sorted({(r[2] or r[1], r[3]) for r in seen if r[0] == result}, key=str)
    good, bad = {r[0] for r in of("allowed")}, of("refused")
    out = [f"Rights of the pipeline: {len(good)} actions allowed, {len({b[0] for b in bad})} refused."]
    out += [f"  refused: {action} on {resource or '*'}" for action, resource in bad]
    out += [
        f"  not sure, please check: {action} on {resource or 'a resource that could not be found out'}"
        for action, resource in of("not sure")
    ]
    out += [f"  not checked, no rule for it: {operation}" for operation, _ in of("not checked")]
    if not deleted:
        out.append("  Nothing was deleted, so the rights to delete were not checked. Leave --fast out to check them.")
    return "\n".join(out)

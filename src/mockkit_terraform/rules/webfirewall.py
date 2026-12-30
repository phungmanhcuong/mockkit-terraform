"""AWS WAF: web ACLs, rule groups, IP sets, regex pattern sets, what they protect and where they write their logs.

moto has a part of it. Here everything is answered by these rules, and the web ACLs are shown to moto, because CloudFront
looks there. Compared with recordings of real AWS, except where a line says "from the documentation".
"""

import base64
import hashlib
import ipaddress
import json
import re
import secrets
from types import SimpleNamespace

from moto.backends import get_backend

from ..layer import ACCOUNT, Refuse, backend, instead, now
from ..shelves import SHELVES, by_key, deepcopy, page, pick, shelf, tagged, uid, untagged

SERVICE = "wafv2"
KINDS = {  # kind: (its word in an ARN, its list)
    "WebACL": ("webacl", "WebACLs"),
    "RuleGroup": ("rulegroup", "RuleGroups"),
    "IPSet": ("ipset", "IPSets"),
    "RegexPatternSet": ("regexpatternset", "RegexPatternSets"),
}
WORDS = {
    "WAFNonexistentItemException": "AWS WAF couldn’t perform the operation because your resource doesn’t exist.",
    "WAFDuplicateItemException": "AWS WAF couldn’t perform the operation because some resource in your request is a"
    " duplicate of an existing one.",
    "WAFAssociatedItemException": "AWS WAF couldn’t perform the operation because your resource is being used by"
    " another resource or it’s associated with another resource.",
    "WAFOptimisticLockException": "AWS WAF couldn’t save your changes because someone changed the resource after you"
    " started to edit it. Reapply your changes.",
    "WAFLimitsExceededException": "AWS WAF couldn’t perform the operation because you exceeded your resource limit.",
}
MOST = 5000  # capacity units of one web ACL


def refuse(code):
    raise Refuse(code, WORDS[code])


def invalid(reason, field, parameter):
    raise Refuse("WAFInvalidParameterException", f"Error reason: {reason}, field: {field}, parameter: {parameter}")


def scope(call):
    """REGIONAL, or CLOUDFRONT, which there is only in us-east-1."""
    s = call.params.get("Scope", "REGIONAL")
    if s == "CLOUDFRONT" and call.region != "us-east-1":
        invalid("The scope is not valid.", "SCOPE_VALUE", s)
    return s


def by_arn(call, arn, *kinds):
    for kind in kinds or KINDS:
        if arn in shelf(call, kind):
            return shelf(call, kind)[arn]
    refuse("WAFNonexistentItemException")


def find(call, kind):
    p = call.params
    if p.get("ARN"):
        return by_arn(call, p["ARN"], kind)
    s = scope(call)
    for x in shelf(call, kind).values():
        if (x["Id"], x["Name"], x["_scope"]) == (p.get("Id"), p.get("Name"), s):
            return x
    refuse("WAFNonexistentItemException")


def current(call, x):
    """Whoever changes something must have seen its last version."""
    if call.params["LockToken"] != x["LockToken"]:
        refuse("WAFOptimisticLockException")


def shown(x):
    return {"Description": "", **{k: v for k, v in x.items() if k[0] != "_"}}


def summary(x):
    return pick(shown(x), "Name", "Id", "Description", "LockToken", "ARN")


def said(source, *names):
    """These fields without the empty ones: AWS does not keep them."""
    return {k: v for k, v in pick(source, *names).items() if v not in ({}, [])}


def create(call, kind, fields):
    p, s, id_ = call.params, scope(call), uid()
    if any(x["Name"] == p["Name"] and x["_scope"] == s for x in shelf(call, kind).values()):
        refuse("WAFDuplicateItemException")
    place = "global" if s == "CLOUDFRONT" else "regional"
    x = {
        "Name": p["Name"],
        "Id": id_,
        "ARN": f"arn:aws:wafv2:{call.region}:{ACCOUNT}:{place}/{KINDS[kind][0]}/{p['Name']}/{id_}",
        **pick(p, "Description"),
        **fields,
        "LockToken": uid(),
        "_scope": s,
        "_kind": kind,
        "_tags": deepcopy(p.get("Tags") or []),
    }
    shelf(call, kind)[x["ARN"]] = x
    return x


def update(call, x, fields, optional=()):
    """An update says everything again. What it does not name is gone."""
    current(call, x)
    for name in ("Description", *optional):
        x.pop(name, None)
    x.update(**pick(call.params, "Description"), **fields, LockToken=uid())
    return {"NextLockToken": x["LockToken"]}


def used(call, arn):
    """Does a rule of a web ACL or of a rule group name this thing?"""
    things = [*shelf(call, "WebACL").values(), *shelf(call, "RuleGroup").values()]
    return any(arn == s.get("ARN") for x in things for r in x["Rules"] for _, s in statements(r["Statement"]))


def delete(call, kind):
    x = find(call, kind)
    current(call, x)
    if used(call, x["ARN"]):
        refuse("WAFAssociatedItemException")
    del shelf(call, kind)[x["ARN"]]
    return {}


def by_name(call, name, items):
    """The marker of a page is the last name on it. Only a page with nothing on it has none."""
    after, most = call.params.get("NextMarker") or "", int(call.params.get("Limit") or 100)
    items = sorted((x for x in items if x["Name"] > after), key=lambda x: x["Name"])[:most]
    return {name: items, **({"NextMarker": items[-1]["Name"]} if items else {})}


def listed(call, name, items, **more):
    items, rest = page(call, items, "Limit", "NextMarker", "NextMarker")
    return {name: items, **more, **rest}


# --- rules ------------------------------------------------------------------------------------------------------------


def statements(statement):
    """(kind, content) of a statement and of all inside it."""
    for kind, s in statement.items():
        if s is None:
            continue
        yield kind, s
        for inner in (*s.get("Statements", []), s.get("Statement"), s.get("ScopeDownStatement")):
            if inner:
                yield from statements(inner)


BASE = {  # units of a statement, from the documentation
    "RegexMatchStatement": 3,
    "RegexPatternSetReferenceStatement": 25,
    "SizeConstraintStatement": 1,
    "XssMatchStatement": 40,
    "GeoMatchStatement": 1,
    "LabelMatchStatement": 1,
    "AsnMatchStatement": 1,
}


def cost(call, kind, s):
    """How much of its capacity a statement needs, without the statements inside it."""
    if kind == "RuleGroupReferenceStatement":
        return by_arn(call, s["ARN"], "RuleGroup")["Capacity"]
    if kind == "ManagedRuleGroupStatement":
        return managed(s["VendorName"], s["Name"], s.get("Version"))["capacity"]
    if kind == "RateBasedStatement":
        return 2 + 30 * len(s.get("CustomKeys") or [])
    if kind == "IPSetReferenceStatement":
        return 5 if (s.get("IPSetForwardedIPConfig") or {}).get("Position") == "ANY" else 1
    if kind == "ByteMatchStatement":
        n = 10 if s["PositionalConstraint"].startswith("CONTAINS") else 2
    elif kind == "SqliMatchStatement":
        n = 30 if s.get("SensitivityLevel") == "HIGH" else 20
    else:
        n = BASE.get(kind, 0)
    where = s.get("FieldToMatch") or {}
    n = n * 2 if "JsonBody" in where else n + 10 if "AllQueryArguments" in where else n
    return n + 10 * sum(t["Type"] != "NONE" for t in s.get("TextTransformations") or [])


def capacity(call, rules):
    return sum(cost(call, kind, s) for r in rules for kind, s in statements(r["Statement"]))


def checked(call, rules):
    """The rules as AWS keeps them. Everything that they name must exist."""
    rules = sorted(deepcopy(rules or []), key=lambda r: r["Priority"])
    seen = set()
    for r in rules:
        for option in ("CaptchaConfig", "ChallengeConfig", "RuleLabels"):
            if not r.get(option):
                r.pop(option, None)
        for field in ("Name", "Priority"):
            if (field, r[field]) in seen:
                # words not checked
                invalid(f"The rules have the same {field.lower()} more than once.", "RULE", r[field])
            seen.add((field, r[field]))
        for kind, s in statements(r["Statement"]):
            if kind in ("IPSetReferenceStatement", "RegexPatternSetReferenceStatement"):
                by_arn(call, s["ARN"], "IPSet" if kind[0] == "I" else "RegexPatternSet")
            elif kind == "RateBasedStatement":
                s.setdefault("EvaluationWindowSec", 300)
            elif kind == "ManagedRuleGroupStatement":  # from the documentation
                for c in s.get("ManagedRuleGroupConfigs") or []:
                    if c.get("AWSManagedRulesBotControlRuleSet"):
                        c["AWSManagedRulesBotControlRuleSet"].setdefault("EnableMachineLearning", True)
            elif kind == "ByteMatchStatement":  # the writer of the answers makes base64 from it again
                s["SearchString"] = base64.b64decode(s["SearchString"])
    return rules, capacity(call, rules)


# from the documentation
@instead(SERVICE, "CheckCapacity")
def check_capacity(call):
    scope(call)
    return {"Capacity": checked(call, call.params["Rules"])[1]}


# --- sets of addresses and of patterns --------------------------------------------------------------------------------


def networks(call, version):
    """Each address needs its mask, and must be of the version of the set."""
    out = []
    for a in call.params["Addresses"]:
        try:
            address = ipaddress.ip_interface(a)
            assert "/" in a and f"IPV{address.version}" == version and address.network.prefixlen
        except (ValueError, AssertionError):
            invalid("The parameter contains formatting that is not valid.", "IP_ADDRESS", a)
        out.append(address.exploded)  # an address of version 6 is written out in full
    return out


@instead(SERVICE, "CreateIPSet")
def create_addresses(call):
    version = call.params["IPAddressVersion"]
    fields = {"IPAddressVersion": version, "Addresses": networks(call, version)}
    return {"Summary": summary(create(call, "IPSet", fields))}


@instead(SERVICE, "GetIPSet")
def get_addresses(call):
    x = find(call, "IPSet")
    return {"IPSet": shown(x), "LockToken": x["LockToken"]}


# from the documentation
@instead(SERVICE, "UpdateIPSet")
def update_addresses(call):
    x = find(call, "IPSet")
    return update(call, x, {"Addresses": networks(call, x["IPAddressVersion"])})


@instead(SERVICE, "DeleteIPSet")
def delete_addresses(call):
    return delete(call, "IPSet")


def patterns(call):
    found = deepcopy(call.params["RegularExpressionList"])
    if len(found) > 10:
        refuse("WAFLimitsExceededException")
    for r in found:
        try:
            re.compile(r["RegexString"])
        except re.error:
            # words not checked
            invalid("The regular expression is not valid.", "REGEX_PATTERN_SET", r["RegexString"])
    return {"RegularExpressionList": found}


@instead(SERVICE, "CreateRegexPatternSet")
def create_patterns(call):
    return {"Summary": summary(create(call, "RegexPatternSet", patterns(call)))}


@instead(SERVICE, "GetRegexPatternSet")
def get_patterns(call):
    x = find(call, "RegexPatternSet")
    return {"RegexPatternSet": shown(x), "LockToken": x["LockToken"]}


# from the documentation
@instead(SERVICE, "UpdateRegexPatternSet")
def update_patterns(call):
    return update(call, find(call, "RegexPatternSet"), patterns(call))


@instead(SERVICE, "DeleteRegexPatternSet")
def delete_patterns(call):
    return delete(call, "RegexPatternSet")


# --- rule groups ------------------------------------------------------------------------------------------------------

GROUP_OPTIONS = ("CustomResponseBodies", "MonetizationConfig")


def group_rules(call, most):
    rules, n = checked(call, call.params.get("Rules"))
    if n > most:
        # words not checked
        invalid(f"The rules need {n} capacity units, and the rule group has {most}.", "RULE_GROUP", n)
    return {"Rules": rules, **pick(call.params, "VisibilityConfig"), **said(call.params, *GROUP_OPTIONS)}


def labels(x):
    """The labels that the rules of a group add to a request, and those that they look for."""
    start = x["LabelNamespace"]
    added = {start + name["Name"] for r in x["Rules"] for name in r.get("RuleLabels") or []}
    wanted = {s["Key"] for r in x["Rules"] for k, s in statements(r["Statement"]) if k == "LabelMatchStatement"}
    out = {}
    if added:
        out["AvailableLabels"] = [{"Name": n} for n in sorted(added)]
    if wanted:
        out["ConsumedLabels"] = [{"Name": k if k.startswith("awswaf:") else start + k} for k in sorted(wanted)]
    return out


@instead(SERVICE, "CreateRuleGroup")
def create_group(call):
    p = call.params
    fields = {"Capacity": p["Capacity"], **group_rules(call, p["Capacity"])}
    fields["LabelNamespace"] = f"awswaf:{ACCOUNT}:rulegroup:{p['Name']}:"
    return {"Summary": summary(create(call, "RuleGroup", fields))}


@instead(SERVICE, "GetRuleGroup")
def get_group(call):
    x = find(call, "RuleGroup")
    return {"RuleGroup": {**shown(x), **labels(x)}, "LockToken": x["LockToken"]}


# from the documentation
@instead(SERVICE, "UpdateRuleGroup")
def update_group(call):
    x = find(call, "RuleGroup")
    return update(call, x, group_rules(call, x["Capacity"]), GROUP_OPTIONS)


@instead(SERVICE, "DeleteRuleGroup")
def delete_group(call):
    x = find(call, "RuleGroup")
    out = delete(call, "RuleGroup")
    shelf(call, "policy").pop(x["ARN"], None)
    return out


# --- web ACLs ---------------------------------------------------------------------------------------------------------

ACL_OPTIONS = (
    "DataProtectionConfig",
    "CustomResponseBodies",
    "CaptchaConfig",
    "ChallengeConfig",
    "TokenDomains",
    "AssociationConfig",
    "OnSourceDDoSProtectionConfig",
    "ApplicationConfig",
    "MonetizationConfig",
    "AnalyticsConfig",
)
CLEVER = {"AWSManagedRulesATPRuleSet", "AWSManagedRulesACFPRuleSet", "AWSManagedRulesBotControlRuleSet"}


def acl_rules(call):
    rules, n = checked(call, call.params.get("Rules"))
    if n > MOST:
        refuse("WAFLimitsExceededException")
    fields = {**pick(call.params, "DefaultAction", "VisibilityConfig"), **said(call.params, *ACL_OPTIONS)}
    fields.setdefault("OnSourceDDoSProtectionConfig", {"ALBLowReputationMode": "ACTIVE_UNDER_DDOS"})
    return {"Rules": rules, "Capacity": n, **fields}


def seen_by_moto(call, x):
    """The place where the rest of moto looks for web ACLs. Those for CloudFront are in a region of their own."""
    if x["_scope"] == "CLOUDFRONT":
        return backend(SERVICE).wacls
    return get_backend(SERVICE)[ACCOUNT][call.region].wacls


def acl(call, x):
    out = {**shown(x), "ManagedByFirewallManager": False, "RetrofittedByFirewallManager": False}
    names = {s.get("Name") for r in x["Rules"] for k, s in statements(r["Statement"]) if k.startswith("Managed")}
    more = {"ApplicationIntegrationURL": sdk(call, "sdk") + mixed(x["ARN"]) + "/"} if names & CLEVER else {}
    return {"WebACL": out, "LockToken": x["LockToken"], **more}


def mixed(text):
    return hashlib.sha256(text.encode()).hexdigest()[:12]


def sdk(call, word):
    """Where a program for the browser would be, the same start for the whole account. Nothing answers there."""
    n = mixed(ACCOUNT + call.region)
    return f"https://{n}.{call.region}.{word}.awswaf.com/{n}/"


@instead(SERVICE, "CreateWebACL")
def create_acl(call):
    fields = {**acl_rules(call), "LabelNamespace": f"awswaf:{ACCOUNT}:webacl:{call.params['Name']}:"}
    x = create(call, "WebACL", fields)
    look = SimpleNamespace(arn=x["ARN"], name=x["Name"], id=x["Id"], associated_resources=[])
    seen_by_moto(call, x)[x["ARN"]] = look
    return {"Summary": summary(x)}


@instead(SERVICE, "GetWebACL")
def get_acl(call):
    return acl(call, find(call, "WebACL"))


@instead(SERVICE, "UpdateWebACL")
def update_acl(call):
    return update(call, find(call, "WebACL"), acl_rules(call), ACL_OPTIONS)


@instead(SERVICE, "DeleteWebACL")
def delete_acl(call):
    x = find(call, "WebACL")
    current(call, x)
    if protected(call, x["ARN"]) or x["_scope"] == "CLOUDFRONT" and in_front(x["ARN"]):
        refuse("WAFAssociatedItemException")
    delete(call, "WebACL")
    for k in [k for k in shelf(call, "logs") if k[0] == x["ARN"]]:
        del shelf(call, "logs")[k]
    seen_by_moto(call, x).pop(x["ARN"], None)
    return {}


@instead(SERVICE, "ListWebACLs", "ListRuleGroups", "ListIPSets", "ListRegexPatternSets")
def list_things(call):
    kind, name = next((k, v[1]) for k, v in KINDS.items() if v[1] == call.operation[4:])
    s = scope(call)
    return by_name(call, name, [summary(x) for x in shelf(call, kind).values() if x["_scope"] == s])


# --- what a web ACL protects ------------------------------------------------------------------------------------------


def stage(call, arn):
    """A stage of a REST API, as api.py keeps it."""
    m = re.fullmatch(r"arn:aws:apigateway:[\w-]+::/restapis/(\w+)/stages/(.+)", arn)
    return SHELVES["apigateway", call.region, "rest"].get(m[1], {}).get("stages", {}).get(m[2]) if m else None


def kind_of(call, arn):
    """The type of a resource, or None if it does not exist."""
    service, name = arn.split(":")[2], arn.split("/", 1)[-1]
    try:
        if service == "elasticloadbalancing":
            lb = backend("elbv2", call.region).load_balancers.get(arn)
            return "APPLICATION_LOAD_BALANCER" if lb and "/app/" in arn else None
        if service == "apigateway":
            return "API_GATEWAY" if stage(call, arn) is not None else None
        if service == "cognito-idp":
            return "COGNITO_USER_POOL" if name in backend("cognito-idp", call.region).user_pools else None
        if service == "appsync":
            return "APPSYNC" if name in backend("appsync", call.region).graphql_apis else None
        # from the documentation
        return {"apprunner": "APP_RUNNER_SERVICE", "ec2": "VERIFIED_ACCESS_INSTANCE", "amplify": "AMPLIFY"}.get(service)
    except Exception:
        return None


def protected(call, acl_arn):
    """{resource: type} of a web ACL. A deleted resource is no longer protected."""
    all_ = shelf(call, "protected")
    mine = {r: kind_of(call, r) for r, a in all_.items() if a == acl_arn}
    for r in [r for r, kind in mine.items() if kind is None]:
        del all_[r]
    return {r: kind for r, kind in mine.items() if kind}


def in_front(acl_arn):
    """Is there a distribution of CloudFront with this web ACL?"""
    all_ = backend("cloudfront").distributions.values()
    return any(getattr(d.distribution_config, "WebACLId", None) == acl_arn for d in all_)


def connect(call, resource, acl_arn):
    shelf(call, "protected")[resource] = acl_arn
    if acl_arn is None:
        del shelf(call, "protected")[resource]
    s = stage(call, resource)  # API Gateway shows it too
    if s is not None:
        s["webAclArn"] = acl_arn
        if acl_arn is None:
            del s["webAclArn"]
    for look in get_backend(SERVICE)[ACCOUNT][call.region].wacls.values():
        look.associated_resources = [r for r, a in shelf(call, "protected").items() if a == look.arn]


@instead(SERVICE, "AssociateWebACL")
def associate(call):
    p = call.params
    x = by_arn(call, p["WebACLArn"], "WebACL")
    if x["_scope"] == "CLOUDFRONT":
        # words not checked
        invalid("The ARN isn't valid for a regional resource.", "RESOURCE_ARN", p["WebACLArn"])
    if kind_of(call, p["ResourceArn"]) is None:
        refuse("WAFNonexistentItemException")
    connect(call, p["ResourceArn"], x["ARN"])
    return {}


@instead(SERVICE, "DisassociateWebACL")
def disassociate(call):
    if call.params["ResourceArn"] in shelf(call, "protected"):
        connect(call, call.params["ResourceArn"], None)
    return {}


@instead(SERVICE, "GetWebACLForResource")
def acl_of(call):
    r = call.params["ResourceArn"]
    if kind_of(call, r) is None:
        refuse("WAFNonexistentItemException")
    arn = shelf(call, "protected").get(r)
    return {"WebACL": acl(call, shelf(call, "WebACL")[arn])["WebACL"]} if arn else {}


# from the documentation
@instead(SERVICE, "ListResourcesForWebACL")
def resources_of(call):
    x = by_arn(call, call.params["WebACLArn"], "WebACL")
    want = call.params.get("ResourceType") or "APPLICATION_LOAD_BALANCER"
    return {"ResourceArns": [r for r, kind in protected(call, x["ARN"]).items() if kind == want]}


# --- logs -------------------------------------------------------------------------------------------------------------


def log_key(p):
    return p["ResourceArn"], p.get("LogScope") or "CUSTOMER"


def destination(call, arn):
    """A log group, a bucket or a delivery stream. Its name must begin with aws-waf-logs-."""
    kind, name = (arn.split(":", 5) + [""] * 6)[2], re.split("[:/]", arn.removesuffix(":*"))[-1]
    if kind == "s3":
        name = arn.split(":::")[-1].split("/")[0]
    if not name.startswith("aws-waf-logs-") or kind not in ("logs", "s3", "firehose"):
        reason = "The ARN isn't valid. A valid ARN begins with arn: and includes other information separated by"
        invalid(reason + " colons or slashes.", "LOG_DESTINATION", arn)
    there = {
        "logs": lambda: backend("logs", call.region).groups,
        "s3": lambda: backend("s3").buckets,
        "firehose": lambda: backend("firehose", call.region).delivery_streams,
    }[kind]()
    if name not in there:
        refuse("WAFNonexistentItemException")  # words not checked
    if kind == "s3":
        open_bucket(call, name)


def open_bucket(call, name):
    """AWS itself lets its log service write into the bucket. VPC Lattice does the same, see lattice.py.
    It makes a folder at once: without force_destroy the bucket cannot be deleted any more, even if no log ever arrives."""
    bucket = backend("s3").buckets[name]
    if f"AWSLogs/{ACCOUNT}/" not in bucket.keys:
        backend("s3").put_object(name, f"AWSLogs/{ACCOUNT}/", b"")
    policy = (
        json.loads(bucket.policy) if bucket.policy else {"Version": "2012-10-17", "Id": "AWSLogDeliveryWrite20150319"}
    )
    if any(str(s.get("Sid", "")).startswith("AWSLogDeliveryWrite") for s in policy.get("Statement", [])):
        return
    mine, source = {"aws:SourceAccount": ACCOUNT}, {"aws:SourceArn": f"arn:aws:logs:{call.region}:{ACCOUNT}:*"}
    same = {"Effect": "Allow", "Principal": {"Service": "delivery.logs.amazonaws.com"}}
    write = {
        "Sid": "AWSLogDeliveryWrite1",
        **same,
        "Action": "s3:PutObject",
        "Resource": f"arn:aws:s3:::{name}/AWSLogs/{ACCOUNT}/*",
        "Condition": {"StringEquals": {"s3:x-amz-acl": "bucket-owner-full-control", **mine}, "ArnLike": source},
    }
    look = {
        "Sid": "AWSLogDeliveryAclCheck1",
        **same,
        "Action": "s3:GetBucketAcl",
        "Resource": f"arn:aws:s3:::{name}",
        "Condition": {"StringEquals": mine, "ArnLike": source},
    }
    policy["Statement"] = [*policy.get("Statement", []), write, look]
    bucket.policy = json.dumps(policy).encode()


@instead(SERVICE, "PutLoggingConfiguration")
def put_logs(call):
    x = deepcopy(call.params["LoggingConfiguration"])
    by_arn(call, x["ResourceArn"], "WebACL")
    for d in x["LogDestinationConfigs"]:
        destination(call, d)
    if not x.get("RedactedFields"):
        x.pop("RedactedFields", None)
    x = {"ManagedByFirewallManager": False, "LogType": "WAF_LOGS", "LogScope": "CUSTOMER", **x}
    shelf(call, "logs")[log_key(x)] = x
    return {"LoggingConfiguration": x}


@instead(SERVICE, "GetLoggingConfiguration")
def get_logs(call):
    x = shelf(call, "logs").get(log_key(call.params))
    return {"LoggingConfiguration": x} if x else refuse("WAFNonexistentItemException")


@instead(SERVICE, "DeleteLoggingConfiguration")
def delete_logs(call):
    if shelf(call, "logs").pop(log_key(call.params), None) is None:
        refuse("WAFNonexistentItemException")
    return {}


# from the documentation
@instead(SERVICE, "ListLoggingConfigurations")
def list_logs(call):
    s, wish = scope(call), call.params.get("LogScope") or "CUSTOMER"
    acls = shelf(call, "WebACL")
    found = [x for (arn, w), x in shelf(call, "logs").items() if w == wish and acls[arn]["_scope"] == s]
    return listed(call, "LoggingConfigurations", found)


# --- tags -------------------------------------------------------------------------------------------------------------


@instead(SERVICE, "ListTagsForResource")
def list_tags(call):
    x = by_arn(call, call.params["ResourceARN"])
    tags, more = page(call, by_key(x["_tags"]), "Limit", "NextMarker", "NextMarker")
    return {"NextMarker": "", "TagInfoForResource": {"ResourceARN": x["ARN"], "TagList": tags}, **more}


# from the documentation
@instead(SERVICE, "TagResource")
def tag(call):
    x = by_arn(call, call.params["ResourceARN"])
    x["_tags"] = tagged(x["_tags"], call.params["Tags"])
    return {}


# from the documentation
@instead(SERVICE, "UntagResource")
def untag(call):
    x = by_arn(call, call.params["ResourceARN"])
    x["_tags"] = untagged(x["_tags"], call.params["TagKeys"])
    return {}


# --- keys for the programs in browsers and phones: from the documentation ---------------------------------------------


@instead(SERVICE, "CreateAPIKey")
def create_key(call):
    s, key = scope(call), base64.b64encode(secrets.token_bytes(511)).decode() + "_0_1"
    x = {"TokenDomains": call.params["TokenDomains"], "APIKey": key, "CreationTimestamp": now(), "Version": 1}
    shelf(call, "key")[s, key] = x
    return {"APIKey": key}


def key(call):
    k = scope(call), call.params["APIKey"]
    return k if k in shelf(call, "key") else refuse("WAFNonexistentItemException")


@instead(SERVICE, "GetDecryptedAPIKey")
def get_key(call):
    return shelf(call, "key")[key(call)]


@instead(SERVICE, "DeleteAPIKey")
def delete_key(call):
    del shelf(call, "key")[key(call)]
    return {}


@instead(SERVICE, "ListAPIKeys")
def list_keys(call):
    s = scope(call)
    found = [x for k, x in shelf(call, "key").items() if k[0] == s]
    return listed(call, "APIKeySummaries", found, ApplicationIntegrationURL=sdk(call, "captcha-sdk"))


# --- sharing a rule group with other accounts: from the documentation -------------------------------------------------


@instead(SERVICE, "PutPermissionPolicy")
def put_policy(call):
    x = by_arn(call, call.params["ResourceArn"], "RuleGroup")
    try:
        assert json.loads(call.params["Policy"])["Statement"]
    except Exception:
        # words not checked
        raise Refuse("WAFInvalidPermissionPolicyException", "The policy is not valid.") from None
    shelf(call, "policy")[x["ARN"]] = call.params["Policy"]
    return {}


@instead(SERVICE, "GetPermissionPolicy")
def get_policy(call):
    text = shelf(call, "policy").get(by_arn(call, call.params["ResourceArn"], "RuleGroup")["ARN"])
    return {"Policy": text} if text else refuse("WAFNonexistentItemException")


@instead(SERVICE, "DeletePermissionPolicy")
def delete_policy(call):
    if shelf(call, "policy").pop(call.params["ResourceArn"], None) is None:
        refuse("WAFNonexistentItemException")
    return {}


# --- rule groups that AWS looks after: from the documentation, only the common one is compared with a recording --------

# name: (capacity, word in its labels, last versions, rules). ~ counts, ? asks for a challenge, ! for a captcha, others block
MANAGED = {
    "AWSManagedRulesCommonRuleSet": (
        700,
        "core-rule-set",
        "1.22 1.23 1.24",
        """~CrossSiteScripting_URIPATH_RC_COUNT ~CrossSiteScripting_BODY_RC_COUNT
        ~CrossSiteScripting_QUERYARGUMENTS_RC_COUNT ~CrossSiteScripting_HEADER_RC_COUNT
        ~CrossSiteScripting_COOKIE_RC_COUNT NoUserAgent_HEADER UserAgent_BadBots_HEADER SizeRestrictions_QUERYSTRING SizeRestrictions_Cookie_HEADER
        SizeRestrictions_BODY SizeRestrictions_URIPATH EC2MetaDataSSRF_BODY EC2MetaDataSSRF_COOKIE EC2MetaDataSSRF_URIPATH
        EC2MetaDataSSRF_QUERYARGUMENTS GenericLFI_QUERYARGUMENTS GenericLFI_URIPATH GenericLFI_BODY
        RestrictedExtensions_URIPATH RestrictedExtensions_QUERYARGUMENTS GenericRFI_QUERYARGUMENTS GenericRFI_BODY
        GenericRFI_URIPATH CrossSiteScripting_COOKIE CrossSiteScripting_QUERYARGUMENTS
        CrossSiteScripting_BODY CrossSiteScripting_URIPATH""",
    ),
    "AWSManagedRulesAdminProtectionRuleSet": (100, "admin-protection", "1.0", "AdminProtection_URIPATH"),
    "AWSManagedRulesKnownBadInputsRuleSet": (
        200,
        "known-bad-inputs",
        "1.28 1.29 1.30",
        """JavaDeserializationRCE_HEADER JavaDeserializationRCE_BODY JavaDeserializationRCE_URIPATH
        JavaDeserializationRCE_QUERYSTRING Host_localhost_HEADER PROPFIND_METHOD ExploitablePaths_URIPATH Log4JRCE_HEADER
        Log4JRCE_QUERYSTRING Log4JRCE_BODY Log4JRCE_URIPATH ReactJSRCE_BODY ~ApacheMod_HTTP2 ~Java4Shell_BODY
        ~Java4Shell_QUERYARGUMENTS ~Java4Shell_HEADER ~Java4Shell_AUTHORIZATION_HEADER ~Ruby2Shell_METHODOVERRIDE_HEADER
        ~Ruby2Shell_MethodOverride_BODY ~Ruby2Shell_MULTIPARTMETHOD""",
    ),
    "AWSManagedRulesSQLiRuleSet": (
        200,
        "sql-database",
        "2.5 2.6 2.7",
        """SQLi_QUERYARGUMENTS SQLiExtendedPatterns_QUERYARGUMENTS SQLi_BODY SQLiExtendedPatterns_BODY
        SQLiExtendedPatterns_HEADER SQLiExtendedPatterns_URIPATH SQLi_COOKIE SQLi_URIPATH
        ~SQLiMultibyteEscapeBypass_URIPATH ~SQLiMultibyteEscapeBypass_QUERYARGUMENTS ~SQLiMultibyteEscapeBypass_BODY
        ~SQLiMultibyteEscapeBypass_HEADER""",
    ),
    "AWSManagedRulesLinuxRuleSet": (200, "linux-os", "2.4 2.5 2.6", "LFI_URIPATH LFI_QUERYSTRING LFI_HEADER"),
    "AWSManagedRulesUnixRuleSet": (
        100,
        "posix-os",
        "3.2 3.3 3.4",
        """UNIXShellCommandsVariables_QUERYSTRING UNIXShellCommandsVariables_BODY UNIXShellCommandsVariables_HEADER""",
    ),
    "AWSManagedRulesWindowsRuleSet": (
        200,
        "windows-os",
        "2.7 2.8 2.9",
        """WindowsShellCommands_HEADER WindowsShellCommands_QUERYARGUMENTS WindowsShellCommands_QUERYSTRING
        WindowsShellCommands_URIPATH WindowsShellCommands_BODY PowerShellCommands_COOKIE PowerShellCommands_QUERYARGUMENTS
        PowerShellCommands_BODY ~ASPNetDynamicCompilationRCE_URIPATH ~ASPNetDynamicCompilationRCE_QUERYSTRING
        ~IISStaleQueryPointerAuthBypass ~IIS2Bleed_URIPATH ~IIS2Bleed_Range_HEADER""",
    ),
    "AWSManagedRulesPHPRuleSet": (
        100,
        "php-app",
        "2.5 2.6 2.7",
        """PHPHighRiskMethodsVariables_HEADER PHPHighRiskMethodsVariables_QUERYSTRING PHPHighRiskMethodsVariables_BODY
        PHPHighRiskMethodsVariables_URIPATH PHP2Shell_BODY PHP2Shell_BODY_Extended ~PHPUploadProgressSerializedObject_BODY
        ~PHPFPMSmuggling_BODY ~PHPShellEscapeMultibyte_QUERYSTRING ~PHPShellEscapeMultibyte_BODY
        ~PHPShellEscapeMultibyte_URIPATH ~PHPShellEscapeMultibyte_HEADER ~PHPSessionIDPathTraversal_COOKIE
        ~PHPLegacyMultibyteShellSyntax_URIPATH ~PHPLegacyMultibyteShellSyntax_QUERYARGUMENTS
        ~PHPLegacyMultibyteShellSyntax_BODY ~PHPLegacyMultibyteShellSyntax_COOKIE""",
    ),
    "AWSManagedRulesWordPressRuleSet": (
        100,
        "wordpress-app",
        "1.2 1.3",
        "WordPressExploitableCommands_QUERYSTRING WordPressExploitablePaths_URIPATH",
    ),
    "AWSManagedRulesAmazonIpReputationList": (
        25,
        "amazon-ip-list",
        "",
        "AWSManagedIPReputationList AWSManagedReconnaissanceList ~AWSManagedIPDDoSList",
    ),
    "AWSManagedRulesAnonymousIpList": (50, "anonymous-ip-list", "", "AnonymousIPList HostingProviderIPList"),
    "AWSManagedRulesACFPRuleSet": (
        50,
        "acfp",
        "1.0 1.1",
        """UnsupportedCognitoIDP ?AllRequests RiskScoreHigh SignalCredentialCompromised
        !SignalClientHumanInteractivityAbsentLow AutomatedBrowser !BrowserInconsistency !VolumetricIpHigh
        VolumetricSessionHigh AttributeUsernameTraversalHigh VolumetricPhoneNumberHigh VolumetricAddressHigh
        !VolumetricAddressLow VolumetricIPSuccessfulResponse VolumetricSessionSuccessfulResponse
        VolumetricSessionTokenReuseIp""",
    ),
    "AWSManagedRulesATPRuleSet": (
        50,
        "atp",
        "1.0 1.1",
        """UnsupportedCognitoIDP VolumetricIpHigh VolumetricSession AttributeCompromisedCredentials
        AttributeUsernameTraversal AttributePasswordTraversal AttributeLongSession TokenRejected SignalMissingCredential
        VolumetricIpFailedLoginResponseHigh VolumetricSessionFailedLoginResponseHigh""",
    ),
    "AWSManagedRulesBotControlRuleSet": (
        50,
        "bot-control",
        "6.1 7.0 8.0",
        """CategoryAdvertising CategoryArchiver CategoryContentFetcher CategoryEmailClient CategoryHttpLibrary
        CategoryLinkChecker CategoryMiscellaneous CategoryMonitoring CategoryPagePreview CategoryScrapingFramework
        CategorySearchEngine CategorySecurity CategorySeo CategorySocialMedia CategoryWebhooks CategoryAI
        SignalAutomatedBrowser SignalKnownBotDataCenter SignalNonBrowserUserAgent ?TGT_VolumetricIpTokenAbsent
        ~TGT_TokenAbsent !TGT_VolumetricSession TGT_VolumetricSessionMaximum !TGT_SignalAutomatedBrowser
        !TGT_SignalBrowserAutomationExtension !TGT_SignalBrowserInconsistency""",
    ),
    "AWSManagedRulesAntiDDoSRuleSet": (
        50,
        "anti-ddos",
        "1.0",
        "?ChallengeAllDuringEvent ?ChallengeDDoSRequests DDoSRequests",
    ),
}
ACTIONS = {"~": "Count", "?": "Challenge", "!": "Captcha"}
IN_LABELS = {  # a rule for HEADER has a label with Header
    "HEADER": "Header",
    "BODY": "Body",
    "COOKIE": "Cookie",
    "URIPATH": "URIPath",
    "QUERYSTRING": "QueryString",
    "QUERYARGUMENTS": "QueryArguments",
    "METHOD": "Method",
    "AUTHORIZATION": "Authorization",
    "METHODOVERRIDE": "MethodOverride",
    "MULTIPARTMETHOD": "MultipartMethod",
    "PROPFIND": "Propfind",
    "localhost": "Localhost",
}
OTHER_LABELS = {  # rules whose label has another name, or None
    "UserAgent_BadBots_HEADER": "BadBots_Header",
    "SQLiExtendedPatterns_URIPATH": "SQLiExtendedPatterns_UriPath",
    "WindowsShellCommands_URIPATH": "WindowsShellCommands_UriPath",
    "IIS2Bleed_URIPATH": "IIS2Bleed_UriPath",
    "WordPressExploitableCommands_QUERYSTRING": "WordPressExploitableCommands_QUERYSTRING",
    "WordPressExploitablePaths_URIPATH": "WordPressExploitablePaths_URIPATH",
    "AllRequests": None,
    "TokenRejected": None,
}


def managed(vendor, name, version=None):
    if vendor != "AWS" or name not in MANAGED:
        refuse("WAFNonexistentItemException")
    if version and not re.fullmatch(r"Version_\d+\.\d+", version):  # old ones exist too, so only the form is checked
        refuse("WAFNonexistentItemException")
    units, word, versions, rules = MANAGED[name]
    return {"capacity": units, "word": word, "versions": versions.split(), "rules": rules.split()}


@instead(SERVICE, "ListAvailableManagedRuleGroups")
def list_managed(call):
    scope(call)
    found = [
        {"VendorName": "AWS", "Name": n, "VersioningSupported": bool(x[2]), "Description": f"Rules for {x[1]}"}
        for n, x in MANAGED.items()
    ]
    return listed(call, "ManagedRuleGroups", found)


@instead(SERVICE, "ListAvailableManagedRuleGroupVersions")
def list_versions(call):
    scope(call)
    versions = managed(call.params["VendorName"], call.params["Name"])["versions"][::-1]
    more = {"CurrentDefaultVersion": f"Version_{versions[0]}"} if versions else {}
    return listed(call, "Versions", [{"Name": f"Version_{v}"} for v in versions], **more)


@instead(SERVICE, "DescribeManagedRuleGroup")
def describe_managed(call):
    p = call.params
    scope(call)
    x = managed(p["VendorName"], p["Name"], p.get("VersionName"))
    start, rules, names = f"awswaf:managed:aws:{x['word']}:", [], []
    for r in x["rules"]:
        name = r.lstrip("~?!")
        rules.append({"Name": name, "Action": {ACTIONS.get(r[0], "Block"): {}}})
        names.append(OTHER_LABELS.get(name, "_".join(IN_LABELS.get(w, w) for w in name.split("_"))))
    return {
        **pick(p, "VersionName"),
        "SnsTopicArn": "arn:aws:sns:us-east-1:248400274283:aws-managed-waf-rule-notifications",
        "Capacity": x["capacity"],
        "Rules": rules,
        "AvailableLabels": [{"Name": start + n} for n in names if n],
    }


@instead(SERVICE, "DescribeAllManagedProducts", "DescribeManagedProductsByVendor")
def products(call):
    scope(call)
    found = [
        {"VendorName": "AWS", "ManagedRuleSetName": n, "IsVersioningSupported": bool(x[2])} for n, x in MANAGED.items()
    ]
    return {"ManagedProducts": found if call.params.get("VendorName", "AWS") == "AWS" else []}


# --- what happened: nothing comes through the mock, so there is nothing to see. From the documentation ----------------


@instead(SERVICE, "GetSampledRequests")
def samples(call):
    by_arn(call, call.params["WebAclArn"], "WebACL")
    return {"SampledRequests": [], "PopulationSize": 0, "TimeWindow": call.params["TimeWindow"]}


@instead(SERVICE, "GetRateBasedStatementManagedKeys")
def blocked_now(call):
    s = scope(call)
    if not any(
        (x["Id"], x["Name"], x["_scope"]) == (call.params["WebACLId"], call.params["WebACLName"], s)
        for x in shelf(call, "WebACL").values()
    ):
        refuse("WAFNonexistentItemException")
    return {f"ManagedKeys{v}": {"IPAddressVersion": v, "Addresses": []} for v in ("IPV4", "IPV6")}


@instead(SERVICE, "ListManagedRuleSets")
def list_own_products(call):
    """Rule groups that this account sells. A mock has none."""
    scope(call)
    return {"ManagedRuleSets": []}

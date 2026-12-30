"""IPAM: one plan for all addresses. Pools hand out networks that never overlap."""

import ipaddress
import secrets

from ..layer import ACCOUNT, Refuse, after, before, instead, now
from ..shelves import deepcopy, page, pick, since
from ..things import Kind, everywhere, matches

STEPS = ("create-in-progress", "create-complete", "delete-in-progress", "delete-complete")
IPAM = Kind("ipam", "IpamId", ("InvalidIpamId.NotFound", "The IPAM ({}) does not exist."), words=STEPS, seen=0)
SCOPE = Kind(
    "ipam-scope",
    "IpamScopeId",
    ("InvalidIpamScopeId.NotFound", "The ipam-scope ID '{}' does not exist"),
    words=STEPS,
    seen=0,
)
POOL = Kind(
    "ipam-pool",
    "IpamPoolId",
    ("InvalidIpamPoolId.NotFound", "The IPAM pool ({}) does not exist."),
    words=STEPS,
    seen=0,
)
FINDER = Kind(
    "ipam-res-disco",
    "IpamResourceDiscoveryId",
    ("InvalidIpamResourceDiscoveryId.NotFound", "The ipam-resource-discovery ID '{}' does not exist"),
    words=STEPS,
    seen=0,
)
PAIR = Kind(
    "ipam-res-disco-assoc",
    "IpamResourceDiscoveryAssociationId",
    ("InvalidIpamResourceDiscoveryAssociationId.NotFound", "The association ID '{}' does not exist"),
    words=("associate-in-progress", "associate-complete", "disassociate-in-progress", "disassociate-complete"),
    seen=0,
)


def place(kind, id_):
    """IPAM belongs to the whole account: there is no region in its ARNs."""
    return f"arn:aws:ec2::{ACCOUNT}:{kind}/{id_}"


def yes(value):
    return str(value or "").lower() == "true"


def regions(call, old=()):
    names = {r["RegionName"]: r for r in old}
    names.update(
        {
            r["RegionName"]: r
            for r in call.params.get("OperatingRegions") or call.params.get("AddOperatingRegions") or []
        }
    )
    for r in call.params.get("RemoveOperatingRegions") or []:
        names.pop(r["RegionName"], None)
    return deepcopy(list(names.values()))


# --- the plan itself --------------------------------------------------------------------------------------------------


@instead("ec2", "CreateIpam")
def create_ipam(call):
    p = call.params
    if any(not x["gone"] for x in IPAM.shelf(call).values()):
        raise Refuse(
            "ResourceLimitExceeded", "You have reached the limit of IPAMs for this region"
        )  # words not checked
    x = IPAM.make(call, "ipam", OwnerId=ACCOUNT, IpamRegion=call.region, Description=p.get("Description"))
    d = x["data"]
    d.update(IpamArn=place("ipam", x["id"]), OperatingRegions=regions(call), Tier=p.get("Tier") or "advanced")
    d.update(EnablePrivateGua=yes(p.get("EnablePrivateGua")), MeteredAccount=p.get("MeteredAccount") or "ipam-owner")
    for word in ("public", "private"):
        s = new_scope(call, x, word, True)
        s["tags"] = []
        d[f"{word.capitalize()}DefaultScopeId"] = s["id"]
    f = finder(call, True)
    d["DefaultResourceDiscoveryId"] = f["id"]
    d["DefaultResourceDiscoveryAssociationId"] = pair(call, x, f)["id"]
    return {"Ipam": ipam(call, x)}


def ipam(call, x):
    out = IPAM.view(x)
    out["ScopeCount"] = sum(s["ipam"] == x["id"] and not s["gone"] for s in SCOPE.shelf(call).values())
    out["ResourceDiscoveryAssociationCount"] = sum(
        a["ipam"] == x["id"] and not a["gone"] for a in PAIR.shelf(call).values()
    )
    return out


@instead("ec2", "DescribeIpams")
def describe_ipams(call):
    return IPAM.answer(call, "Ipams", call.params.get("IpamIds"), lambda x: ipam(call, x))


@instead("ec2", "ModifyIpam")
def modify_ipam(call):
    x = IPAM.get(call, call.params["IpamId"], alive=True)
    x["data"].update(pick(call.params, "Description", "Tier", "MeteredAccount"))
    x["data"]["OperatingRegions"] = regions(call, x["data"]["OperatingRegions"])
    if "EnablePrivateGua" in call.params:
        x["data"]["EnablePrivateGua"] = yes(call.params["EnablePrivateGua"])
    x["ready"] = "modify-complete"
    return {"Ipam": {**ipam(call, x), "State": "modify-in-progress"}}


@instead("ec2", "DeleteIpam")
def delete_ipam(call):
    id_ = call.params["IpamId"]
    IPAM.get(call, id_, alive=True)
    pools = [x for x in POOL.shelf(call).values() if x["ipam"] == id_ and not x["gone"]]
    more = [x for x in SCOPE.shelf(call).values() if x["ipam"] == id_ and not x["gone"] and not x["data"]["IsDefault"]]
    if (pools or more) and not yes(call.params.get("Cascade")):
        raise Refuse("DependencyViolation", f"The ipam '{id_}' has dependencies and cannot be deleted.")
    last = ipam(call, IPAM.get(call, id_))
    last.pop("Tags")
    for kind in (SCOPE, POOL, PAIR):
        for x in kind.shelf(call).values():
            if x.get("ipam") == id_:
                x["gone"] = x["gone"] or now()
    FINDER.shelf(call).pop(IPAM.get(call, id_)["data"]["DefaultResourceDiscoveryId"], None)
    x = IPAM.drop(call, id_)
    return {"Ipam": {**last, "State": IPAM.word(x)}}


# --- scopes -----------------------------------------------------------------------------------------------------------


def new_scope(call, plan, word, default=False):
    x = SCOPE.make(
        call,
        "ipam-scope",
        OwnerId=ACCOUNT,
        IpamArn=plan["data"]["IpamArn"],
        IpamRegion=call.region,
        IpamScopeType=word,
        IsDefault=default,
        Description=None if default else call.params.get("Description"),
    )
    x["ipam"] = plan["id"]
    x["data"]["IpamScopeArn"] = place("ipam-scope", x["id"])
    return x


def scope(call, x):
    return {
        **SCOPE.view(x),
        "PoolCount": sum(p["scope"] == x["id"] and not p["gone"] for p in POOL.shelf(call).values()),
    }


@instead("ec2", "CreateIpamScope")
def create_scope(call):
    plan = IPAM.get(call, call.params["IpamId"], alive=True)
    if plan["data"]["Tier"] == "free":
        raise Refuse("UnsupportedOperation", "The operation is not supported by your IPAM Tier.")  # words not checked
    return {"IpamScope": scope(call, new_scope(call, plan, "private"))}


@instead("ec2", "DescribeIpamScopes")
def describe_scopes(call):
    return SCOPE.answer(call, "IpamScopes", call.params.get("IpamScopeIds"), lambda x: scope(call, x))


@instead("ec2", "ModifyIpamScope")
def modify_scope(call):
    x = SCOPE.get(call, call.params["IpamScopeId"], alive=True)
    x["data"].update(pick(call.params, "Description"))
    x["ready"] = "modify-complete"
    return {"IpamScope": {**scope(call, x), "State": "modify-in-progress"}}


@instead("ec2", "DeleteIpamScope")
def delete_scope(call):
    id_ = call.params["IpamScopeId"]
    if SCOPE.get(call, id_, alive=True)["data"]["IsDefault"] or any(
        p["scope"] == id_ and not p["gone"] for p in POOL.shelf(call).values()
    ):
        raise Refuse("DependencyViolation", f"The ipam-scope '{id_}' has dependencies and cannot be deleted.")
    return {"IpamScope": scope(call, SCOPE.drop(call, id_))}


# --- pools ------------------------------------------------------------------------------------------------------------


@instead("ec2", "CreateIpamPool")
def create_pool(call):
    p = call.params
    s = SCOPE.get(call, p["IpamScopeId"], alive=True)
    if s["data"]["IpamScopeType"] == "private" and IPAM.get(call, s["ipam"])["data"]["Tier"] == "free":
        raise Refuse(
            "UnsupportedOperation",
            "The operation is not supported by your IPAM Tier. You cannot create a pool in a private scope.",
        )
    parent = POOL.get(call, p["SourceIpamPoolId"], alive=True) if p.get("SourceIpamPoolId") else None
    x = POOL.make(
        call,
        "ipam-pool",
        OwnerId=ACCOUNT,
        IpamScopeArn=s["data"]["IpamScopeArn"],
        IpamScopeType=s["data"]["IpamScopeType"],
        IpamArn=s["data"]["IpamArn"],
        IpamRegion=call.region,
        Locale=p.get("Locale") or "None",
        PoolDepth=parent["data"]["PoolDepth"] + 1 if parent else 1,
        SourceIpamPoolId=parent and parent["id"],
        Description=p.get("Description"),
        AutoImport=yes(p.get("AutoImport")),
        AddressFamily=p["AddressFamily"],
        **pick(p, "AwsService", "PublicIpSource", "SourceResource"),
    )
    d = x["data"]
    if "PubliclyAdvertisable" in p:
        d["PubliclyAdvertisable"] = yes(p["PubliclyAdvertisable"])
    lengths(d, p)
    if p.get("AllocationResourceTags"):
        d["AllocationResourceTags"] = deepcopy(p["AllocationResourceTags"])
    x.update(ipam=s["ipam"], scope=s["id"], parent=parent and parent["id"], cidrs={}, given={})
    d["IpamPoolArn"] = place("ipam-pool", x["id"])
    return {"IpamPool": POOL.view(x)}


def lengths(d, p):
    for k in ("AllocationMinNetmaskLength", "AllocationMaxNetmaskLength", "AllocationDefaultNetmaskLength"):
        if p.get(k) is not None:
            d[k] = int(p[k])


@instead("ec2", "DescribeIpamPools")
def describe_pools(call):
    return POOL.answer(call, "IpamPools", call.params.get("IpamPoolIds"))


@instead("ec2", "ModifyIpamPool")
def modify_pool(call):
    p = call.params
    x = POOL.get(call, p["IpamPoolId"], alive=True)
    x["data"].update(pick(p, "Description"))
    lengths(x["data"], p)
    if "AutoImport" in p:
        x["data"]["AutoImport"] = yes(p["AutoImport"])
    if yes(p.get("ClearAllocationDefaultNetmaskLength")):
        x["data"].pop("AllocationDefaultNetmaskLength", None)
    tags = [
        t
        for t in x["data"].get("AllocationResourceTags") or []
        if t not in (p.get("RemoveAllocationResourceTags") or [])
    ]
    tags += p.get("AddAllocationResourceTags") or []
    x["data"]["AllocationResourceTags"] = deepcopy(tags) or None
    x["ready"] = "modify-complete"
    return {"IpamPool": {**POOL.view(x), "State": "modify-in-progress"}}


@instead("ec2", "DeleteIpamPool")
def delete_pool(call):
    x = POOL.get(call, call.params["IpamPoolId"], alive=True)
    left = [c for c in x["cidrs"].values() if not c["gone"]]
    children = [p for p in POOL.shelf(call).values() if p["parent"] == x["id"] and not p["gone"]]
    if (left or children) and not yes(call.params.get("Cascade")):
        raise Refuse("DependencyViolation", f"The ipam-pool '{x['id']}' has dependencies and cannot be deleted.")
    release(call, x["parent"], x["id"])
    return {"IpamPool": POOL.view(POOL.drop(call, x["id"]), tags=False)}


# --- addresses in a pool ----------------------------------------------------------------------------------------------


def nets(x):
    return [ipaddress.ip_network(c["cidr"]) for c in x["cidrs"].values() if not c["gone"]]


def taken(x):
    return [ipaddress.ip_network(g["Cidr"]) for g in x["given"].values()]


def free_net(x, length):
    """The first network of this size that nobody has."""
    for whole in nets(x):
        if whole.prefixlen > length:
            continue
        used = [t for t in taken(x) if t.version == whole.version and t.overlaps(whole)]
        for n in whole.subnets(new_prefix=length):
            if not any(n.overlaps(t) for t in used):
                return n
    raise Refuse(
        "InsufficientCidrBlocks", "The request cannot be fulfilled due to insufficient free cidr blocks in the pool"
    )


def give(call, x, cidr=None, length=None, resource=None, kind="custom", about=None):
    d = x["data"]
    if cidr:
        n = ipaddress.ip_network(cidr, strict=False)
        if not any(n.version == w.version and n.subnet_of(w) for w in nets(x)):
            raise Refuse("InvalidParameterValue", f"The cidr {cidr} is not in the pool")  # words not checked
        if any(n.version == t.version and n.overlaps(t) for t in taken(x)):
            raise Refuse(
                "InvalidIpamPoolAllocation.Conflict", f"The cidr {cidr} is already allocated"
            )  # words not checked
    else:
        length = int(length or d.get("AllocationDefaultNetmaskLength") or 0)
        if not length:
            raise Refuse("MissingParameter", "The request must contain the parameter Cidr or NetmaskLength")
        low, high = d.get("AllocationMinNetmaskLength") or 0, d.get("AllocationMaxNetmaskLength") or 128
        if not low <= length <= high:
            raise Refuse(
                "InvalidParameterValue", f"The netmask length {length} is not allowed by the pool"
            )  # words not checked
        n = free_net(x, length)
    id_ = "ipam-pool-alloc-" + secrets.token_hex(17)[:33]
    x["given"][id_] = {
        "Cidr": str(n),
        "IpamPoolAllocationId": id_,
        **({"ResourceId": resource} if resource else {}),
        "ResourceType": kind,
        **({"ResourceRegion": call.region} if resource else {}),
        "ResourceOwner": ACCOUNT,
        **({"Description": about} if about else {}),
        "Tags": [],
    }
    return x["given"][id_]


def release(call, pool, resource):
    x = everywhere(pool) if pool else None
    if x:
        x["given"] = {k: g for k, g in x["given"].items() if g.get("ResourceId") != resource}


def cidr(c):
    word = "provisioned" if since(c["born"]) > POOL.wait else "pending-provision"
    if c["gone"]:
        word = "pending-deprovision" if since(c["gone"]) <= POOL.wait else "deprovisioned"
    n = ipaddress.ip_network(c["cidr"])
    return {"Cidr": c["cidr"], "State": word, "IpamPoolCidrId": c["id"], "NetmaskLength": n.prefixlen}


@instead("ec2", "ProvisionIpamPoolCidr")
def provision(call):
    p = call.params
    x = POOL.get(call, p["IpamPoolId"], alive=True)
    id_ = "ipam-pool-cidr-" + secrets.token_hex(17)[:33]
    if x["parent"]:
        got = give(call, POOL.get(call, x["parent"]), p.get("Cidr"), p.get("NetmaskLength"), x["id"], "ipam-pool")[
            "Cidr"
        ]
    elif p.get("Cidr"):
        got = str(ipaddress.ip_network(p["Cidr"], strict=False))
        if any(
            ipaddress.ip_network(got).overlaps(n) for n in nets(x) if n.version == ipaddress.ip_network(got).version
        ):
            raise Refuse(
                "InvalidParameterValue", f"The cidr {got} overlaps with another cidr of the pool"
            )  # words not checked
    else:
        length = int(p.get("NetmaskLength") or 56)
        got = str(
            ipaddress.ip_network(
                f"2600:1f28:{secrets.randbelow(0xFFFF):x}:{secrets.randbelow(0xFF):x}00::/{length}", strict=False
            )
        )
    x["cidrs"][id_] = {"id": id_, "cidr": got, "born": now(), "gone": None}
    return {"IpamPoolCidr": cidr(x["cidrs"][id_])}


@instead("ec2", "GetIpamPoolCidrs")
def cidrs(call):
    x = POOL.get(call, call.params["IpamPoolId"])
    found = [cidr(c) for c in x["cidrs"].values() if not c["gone"] or since(c["gone"]) < 60]
    part, more = page(call, [c for c in found if matches(c, call.params.get("Filters"))], "MaxResults")
    return {"IpamPoolCidrs": part, **more}


@instead("ec2", "DeprovisionIpamPoolCidr")
def deprovision(call):
    x = POOL.get(call, call.params["IpamPoolId"])
    for c in x["cidrs"].values():
        if c["cidr"] == call.params.get("Cidr") and not c["gone"]:
            net = ipaddress.ip_network(c["cidr"])
            if any(t.version == net.version and t.subnet_of(net) for t in taken(x)):
                raise Refuse("IncorrectState", f"The cidr {c['cidr']} has allocations.")  # words not checked
            c["gone"] = now()
            release_cidr(call, x["parent"], c["cidr"])
            return {"IpamPoolCidr": cidr(c)}
    raise Refuse(
        "InvalidIpamPoolCidr.NotFound", f"The cidr {call.params.get('Cidr')} is not in the pool"
    )  # words not checked


def release_cidr(call, pool, block):
    x = everywhere(pool) if pool else None
    if x:
        x["given"] = {k: g for k, g in x["given"].items() if g["Cidr"] != block}


@instead("ec2", "AllocateIpamPoolCidr")
def allocate(call):
    p = call.params
    x = POOL.get(call, p["IpamPoolId"], alive=True)
    if yes(p.get("PreviewNextCidr")):
        return {"IpamPoolAllocation": {"Cidr": str(free_net(x, int(p["NetmaskLength"])))}}
    return {"IpamPoolAllocation": give(call, x, p.get("Cidr"), p.get("NetmaskLength"), about=p.get("Description"))}


@instead("ec2", "GetIpamPoolAllocations")
def allocations(call):
    x, id_ = POOL.get(call, call.params["IpamPoolId"]), call.params.get("IpamPoolAllocationId")
    found = [g for g in x["given"].values() if id_ in (None, g["IpamPoolAllocationId"])]
    if id_ and not found:
        raise Refuse("InvalidIpamPoolAllocationId.NotFound", f"The ipam-pool-allocation ID '{id_}' does not exist")
    part, more = page(call, [g for g in found if matches(g, call.params.get("Filters"))], "MaxResults")
    return {"IpamPoolAllocations": part, **more}


@instead("ec2", "ReleaseIpamPoolAllocation")
def release_allocation(call):
    x = POOL.get(call, call.params["IpamPoolId"])
    x["given"].pop(call.params["IpamPoolAllocationId"], None)
    return {"Success": True}


@before("ec2", "CreateVpc", "CreateSubnet")
def from_pool(call):
    """The network gets its addresses from a pool: moto must see them in the request."""
    p = call.params
    pool = p.get("Ipv4IpamPoolId")
    if not pool:
        return
    x = everywhere(pool)
    if x is None:
        raise Refuse(POOL.missing[0], POOL.missing[1].format(pool))
    call.given = give(call, x, p.get("CidrBlock"), p.get("Ipv4NetmaskLength"), "new", "vpc")
    block = call.given["Cidr"].replace("/", "%2F")
    call.body = call.body + f"&CidrBlock={block}".encode() if not p.get("CidrBlock") else call.body


@after("ec2", "CreateVpc", "CreateSubnet")
def pool_knows(call):
    if getattr(call, "given", None):
        made = call.answer.get("Vpc") or call.answer.get("Subnet")
        call.given["ResourceId"] = made.get("SubnetId") or made["VpcId"]
        call.given["ResourceType"] = "subnet" if "SubnetId" in made else "vpc"


@after("ec2", "DeleteVpc", "DeleteSubnet")
def pool_forgets(call):
    id_ = call.params.get("SubnetId") or call.params.get("VpcId")
    for x in POOL.shelf(call).values():
        x["given"] = {k: g for k, g in x["given"].items() if g.get("ResourceId") != id_}


# --- finding what exists: from the documentation ----------------------------------------------------------------------


def finder(call, default=False):
    x = FINDER.make(
        call,
        "ipam-resource-discovery",
        OwnerId=ACCOUNT,
        IpamResourceDiscoveryRegion=call.region,
        Description=None if default else call.params.get("Description"),
        OperatingRegions=regions(call),
        IsDefault=default,
    )
    x["data"]["IpamResourceDiscoveryArn"] = place("ipam-resource-discovery", x["id"])
    return x


def pair(call, plan, x):
    a = PAIR.make(
        call,
        "ipam-resource-discovery-association",
        OwnerId=ACCOUNT,
        IpamResourceDiscoveryId=x["id"],
        IpamId=plan["id"],
        IpamArn=plan["data"]["IpamArn"],
        IpamRegion=call.region,
        IsDefault=x["data"]["IsDefault"],
        ResourceDiscoveryStatus="active",
    )
    a["ipam"] = plan["id"]
    a["data"]["IpamResourceDiscoveryAssociationArn"] = place("ipam-resource-discovery-association", a["id"])
    return a


@instead("ec2", "CreateIpamResourceDiscovery")
def create_finder(call):
    return {"IpamResourceDiscovery": FINDER.view(finder(call))}


@instead("ec2", "DescribeIpamResourceDiscoveries")
def describe_finders(call):
    return FINDER.answer(call, "IpamResourceDiscoveries", call.params.get("IpamResourceDiscoveryIds"))


@instead("ec2", "ModifyIpamResourceDiscovery")
def modify_finder(call):
    x = FINDER.get(call, call.params["IpamResourceDiscoveryId"], alive=True)
    x["data"].update(pick(call.params, "Description"))
    x["data"]["OperatingRegions"] = regions(call, x["data"]["OperatingRegions"])
    x["ready"] = "modify-complete"
    return {"IpamResourceDiscovery": {**FINDER.view(x), "State": "modify-in-progress"}}


@instead("ec2", "DeleteIpamResourceDiscovery")
def delete_finder(call):
    return {"IpamResourceDiscovery": FINDER.view(FINDER.drop(call, call.params["IpamResourceDiscoveryId"]))}


@instead("ec2", "AssociateIpamResourceDiscovery")
def associate_finder(call):
    plan = IPAM.get(call, call.params["IpamId"], alive=True)
    x = FINDER.get(call, call.params["IpamResourceDiscoveryId"], alive=True)
    return {"IpamResourceDiscoveryAssociation": PAIR.view(pair(call, plan, x))}


@instead("ec2", "DescribeIpamResourceDiscoveryAssociations")
def describe_pairs(call):
    ids = call.params.get("IpamResourceDiscoveryAssociationIds")
    return PAIR.answer(call, "IpamResourceDiscoveryAssociations", ids)


@instead("ec2", "DisassociateIpamResourceDiscovery")
def disassociate_finder(call):
    x = PAIR.drop(call, call.params["IpamResourceDiscoveryAssociationId"])
    return {"IpamResourceDiscoveryAssociation": PAIR.view(x)}


@instead("ec2", "EnableIpamOrganizationAdminAccount", "DisableIpamOrganizationAdminAccount")
def admin(call):
    return {"Success": True}


@instead("ec2", "GetIpamResourceCidrs")
def resources(call):
    s, found = SCOPE.get(call, call.params["IpamScopeId"]), []
    for x in POOL.shelf(call).values():
        for g in x["given"].values():
            if x["scope"] == s["id"] and g.get("ResourceId"):
                found.append(
                    {
                        "IpamId": x["ipam"],
                        "IpamScopeId": s["id"],
                        "IpamPoolId": x["id"],
                        "ResourceRegion": call.region,
                        "ResourceOwnerId": ACCOUNT,
                        "ResourceId": g["ResourceId"],
                        "ResourceCidr": g["Cidr"],
                        "ResourceType": g["ResourceType"],
                        "ResourceTags": [],
                        "ComplianceStatus": "compliant",
                        "ManagementState": "managed",
                        "OverlapStatus": "nonoverlapping",
                    }
                )
    return {"IpamResourceCidrs": [f for f in found if matches(f, call.params.get("Filters"))]}

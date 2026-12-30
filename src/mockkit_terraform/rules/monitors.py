"""Three monitors of CloudWatch: Network Synthetic Monitor (probes from a subnet to an address), Internet Monitor (how the
world reaches an application) and Network Flow Monitor (what flows between networks).

moto has none of them. The mock keeps their settings. It measures nothing: queries end at once and find nothing.
"""

# from the documentation: everything in this file. No recording of real AWS shows these services

import ipaddress

from ..layer import ACCOUNT, Refuse, backend, instead, now
from ..shelves import arn, deepcopy, shelf, short_id, since, tidy, uid
from .profiles import asked, listed, shown

PROBES, INTERNET, FLOWS = "networkmonitor", "internetmonitor", "networkflowmonitor"
TAKES = 0.05  # seconds until something is ready. On AWS a few minutes. The provider asks only every 10 seconds


def alive(call, kind="monitor"):
    return tidy(shelf(call, kind), "_deleted", TAKES)


def find(call, name, kind="monitor", said="Monitor"):
    x = alive(call, kind).get(name)
    if x is None:
        raise Refuse("ResourceNotFoundException", f"{said} {name} does not exist.")  # words not checked
    return x


def bad(text):
    raise Refuse("ValidationException", text)


def conflict(text):
    raise Refuse("ConflictException", text)


def free(call, name, kind="monitor"):
    if name in alive(call, kind):
        conflict(f"A monitor with the name {name} already exists.")  # words not checked


def busy(x):
    return since(x["_changed"]) < TAKES


def small(call, items, name):
    """A page of a list, for the two services that write their names with a small first letter."""
    return listed(call, items, name, "maxResults", "nextToken")


# --- tags -------------------------------------------------------------------------------------------------------------


def with_tags(call, field):
    wanted = asked(call)[field]
    for kind in ("monitor", "probe", "scope", "performance"):
        for x in alive(call, kind).values():
            if x["_arn"] == wanted:
                return x
    code = "NotFoundException" if call.service == INTERNET else "ResourceNotFoundException"
    raise Refuse(code, f"The resource {wanted} does not exist.")  # words not checked


def tagging(service, first):
    """first: the first letter of the names of this service"""
    arn_, tags, keys = first + "esourceArn", {"R": "Tags", "r": "tags"}[first], {"R": "TagKeys", "r": "tagKeys"}[first]

    def tags_of(call):
        return {tags: dict(sorted(with_tags(call, arn_)["_tags"].items()))}

    def tag(call):
        with_tags(call, arn_)["_tags"].update(asked(call)[tags])
        return {}

    def untag(call):
        x = with_tags(call, arn_)
        for k in asked(call)[keys]:
            x["_tags"].pop(k, None)
        return {}

    instead(service, "ListTagsForResource")(tags_of)
    instead(service, "TagResource")(tag)
    instead(service, "UntagResource")(untag)


for service, letter in ((PROBES, "r"), (INTERNET, "R"), (FLOWS, "r")):
    tagging(service, letter)


# --- Network Synthetic Monitor ----------------------------------------------------------------------------------------


def probes(call, name):
    return [x for x in alive(call, "probe").values() if x["_monitor"] == name]


def probe_state(x):
    if x.get("_deleted"):
        return "DELETING"
    return "PENDING" if busy(x) else x["_state"]


def probe(x):
    return {**shown(x), "state": probe_state(x), "tags": x["_tags"]}


def synthetic(call, x):
    """A monitor without probes does nothing."""
    states = {probe_state(p) for p in probes(call, x["monitorName"])}
    state = next((s for s in ("PENDING", "ACTIVE") if s in states), "INACTIVE")
    if x["_changed"] and busy(x) and states:
        state = "PENDING"
    return {**shown(x), "state": "DELETING" if x.get("_deleted") else state, "tags": x["_tags"]}


def period(p):
    if p.get("aggregationPeriod", 60) not in (30, 60):
        bad("aggregationPeriod must be 30 or 60.")  # words not checked
    return p.get("aggregationPeriod", 60)


def settings(p):
    """What a probe does. The same rules for a new one and for a change."""
    try:
        family = f"IPV{ipaddress.ip_address(p['destination']).version}"
    except ValueError:
        bad(f"{p['destination']} is not a valid IPv4 or IPv6 address.")  # words not checked
    port, size = p.get("destinationPort"), p.get("packetSize") or 56
    if p["protocol"] == "TCP" and not port:
        bad("destinationPort is required if the protocol is TCP.")  # words not checked
    if port and not 1 <= port <= 65536:
        bad("destinationPort must be between 1 and 65536.")  # words not checked
    if not 56 <= size <= 8500:
        bad("packetSize must be between 56 and 8500.")  # words not checked
    fields = {"destination": p["destination"], "protocol": p["protocol"], "packetSize": size, "addressFamily": family}
    return {**fields, "destinationPort": port}


def new_probe(call, name, p, tags):
    id_ = p["sourceArn"].rsplit("/", 1)[-1]
    subnet = next((s[id_] for s in backend("ec2", call.region).subnets.values() if id_ in s), None)
    if subnet is None:
        bad(f"The subnet {p['sourceArn']} does not exist.")  # words not checked
    x = {"probeId": "probe-" + short_id(21), "sourceArn": p["sourceArn"], **settings(p), "vpcId": subnet.vpc_id}
    x["probeArn"] = x["_arn"] = arn(call, "probe/" + x["probeId"])
    x.update(createdAt=now(), modifiedAt=now(), _changed=now(), _monitor=name, _state="ACTIVE", _tags=dict(tags or {}))
    return x


@instead(PROBES, "CreateMonitor")
def create_synthetic(call):
    p = asked(call)
    name = p["monitorName"]
    free(call, name)
    x = {"monitorArn": arn(call, "monitor/" + name), "monitorName": name, "aggregationPeriod": period(p)}
    x.update(createdAt=now(), modifiedAt=now(), _changed=now(), _arn=x["monitorArn"], _tags=dict(p.get("tags") or {}))
    first = [new_probe(call, name, y, y.get("probeTags")) for y in p.get("probes") or []]
    shelf(call, "monitor")[name] = x
    shelf(call, "probe").update({y["probeId"]: y for y in first})
    return synthetic(call, x)


@instead(PROBES, "GetMonitor")
def get_synthetic(call):
    x = find(call, call.uri["monitorName"])
    return {**synthetic(call, x), "probes": [probe(y) for y in probes(call, x["monitorName"])]}


@instead(PROBES, "ListMonitors")
def list_synthetic(call):
    wanted = asked(call).get("state")
    all_ = [synthetic(call, x) for x in alive(call).values()]
    return small(call, [x for x in all_ if wanted in (None, x["state"])], "monitors")


@instead(PROBES, "UpdateMonitor")
def update_synthetic(call):
    p = asked(call)
    x = find(call, p["monitorName"])
    x.update(aggregationPeriod=period(p), modifiedAt=now(), _changed=now())
    return synthetic(call, x)


@instead(PROBES, "DeleteMonitor")
def delete_synthetic(call):
    """The probes go with their monitor."""
    x = find(call, call.uri["monitorName"])
    for y in (x, *probes(call, x["monitorName"])):
        y["_deleted"] = y.get("_deleted") or now()
    return {}


@instead(PROBES, "CreateProbe")
def create_probe(call):
    p = asked(call)
    x = find(call, p["monitorName"])
    y = new_probe(call, x["monitorName"], p["probe"], {**(p["probe"].get("tags") or {}), **(p.get("tags") or {})})
    shelf(call, "probe")[y["probeId"]] = y
    return probe(y)


def one_probe(call):
    find(call, call.uri["monitorName"])
    x = find(call, call.uri["probeId"], "probe", "Probe")
    if x["_monitor"] != call.uri["monitorName"]:
        text = f"Probe {x['probeId']} does not exist."  # words not checked
        raise Refuse("ResourceNotFoundException", text)
    return x


@instead(PROBES, "GetProbe")
def get_probe(call):
    return probe(one_probe(call))


@instead(PROBES, "UpdateProbe")
def update_probe(call):
    x, p = one_probe(call), asked(call)
    x.update(settings({**x, **p}), modifiedAt=now(), _changed=now())
    if p.get("state"):
        if p["state"] not in ("ACTIVE", "INACTIVE"):
            bad("The state must be ACTIVE or INACTIVE.")  # words not checked
        x["_state"] = p["state"]
    return probe(x)


@instead(PROBES, "DeleteProbe")
def delete_probe(call):
    x = one_probe(call)
    x["_deleted"] = x.get("_deleted") or now()
    return {}


# --- Internet Monitor -------------------------------------------------------------------------------------------------

OPTIONS = ("MaxCityNetworksToMonitor", "TrafficPercentageToMonitor", "InternetMeasurementsLogDelivery")
LIMITS = {"AvailabilityScoreThreshold": 95.0, "PerformanceScoreThreshold": 95.0}  # if you set only one of them


def resource_there(call, a):
    """Internet Monitor takes networks, Network Load Balancers, distributions and WorkSpaces directories."""
    parts = a.split(":", 5)
    if len(parts) < 6:
        return False
    service, region, id_ = parts[2], parts[3], a.rsplit("/", 1)[-1]
    if service == "ec2" and parts[5].startswith("vpc/"):
        return id_ in backend("ec2", region).vpcs
    if service == "elasticloadbalancing":
        return "/net/" in a and a in backend("elbv2", region).load_balancers
    if service == "cloudfront":
        return id_ in backend("cloudfront").distributions
    return service == "workspaces"


def internet_options(call, x, p):
    delivery = (p.get("InternetMeasurementsLogDelivery") or {}).get("S3Config") or {}
    if delivery.get("BucketName") and delivery["BucketName"] not in backend("s3").buckets:
        bad(f"The bucket {delivery['BucketName']} does not exist.")  # words not checked
    if not 1 <= p.get("TrafficPercentageToMonitor", 100) <= 100:
        bad("TrafficPercentageToMonitor must be between 1 and 100.")  # words not checked
    wanted = [*p.get("Resources", []), *p.get("ResourcesToAdd", [])]
    for a in wanted:
        if not resource_there(call, a):
            bad(f"The resource {a} cannot be monitored, or does not exist.")  # words not checked
    away = p.get("ResourcesToRemove", [])
    for a in away:
        if a not in x["Resources"]:
            bad(f"The resource {a} is not in the monitor.")  # words not checked
    resources = [a for a in dict.fromkeys([*x["Resources"], *wanted]) if a not in away]
    if len({a.split(":")[2] == "workspaces" for a in resources}) > 1:
        bad("WorkSpaces directories cannot be together with other resources.")  # words not checked
    x["Resources"] = resources
    x.update({k: deepcopy(p[k]) for k in OPTIONS if k in p})
    if p.get("HealthEventsConfig"):
        x["HealthEventsConfig"] = {**LIMITS, **x.get("HealthEventsConfig", {}), **deepcopy(p["HealthEventsConfig"])}


def internet_state(x):
    return "PENDING" if busy(x) else x["_status"]


@instead(INTERNET, "CreateMonitor")
def create_internet(call):
    p = asked(call)
    name = p["MonitorName"]
    free(call, name)
    x = {"MonitorName": name, "MonitorArn": arn(call, "monitor/" + name), "Resources": []}
    x["InternetMeasurementsLogDelivery"] = {}  # the tests of the provider see it also if nobody asked for it
    internet_options(call, x, p)
    x.update(CreatedAt=now(), ModifiedAt=now(), _changed=now(), _status="ACTIVE")
    x.update(_arn=x["MonitorArn"], _tags=dict(p.get("Tags") or {}))
    shelf(call, "monitor")[name] = x
    return {"Arn": x["MonitorArn"], "Status": "PENDING"}


def processing(x):
    return "COLLECTING_DATA" if x["_status"] == "ACTIVE" else "INACTIVE"


@instead(INTERNET, "GetMonitor")
def get_internet(call):
    x = find(call, call.uri["MonitorName"])
    return {**shown(x), "Status": internet_state(x), "ProcessingStatus": processing(x), "Tags": x["_tags"]}


@instead(INTERNET, "ListMonitors")
def list_internet(call):
    wanted = asked(call).get("MonitorStatus")
    all_ = [
        {
            "MonitorName": x["MonitorName"],
            "MonitorArn": x["MonitorArn"],
            "Status": internet_state(x),
            "ProcessingStatus": processing(x),
        }
        for x in alive(call).values()
    ]
    return listed(call, [x for x in all_ if wanted in (None, x["Status"], x["ProcessingStatus"])], "Monitors")


@instead(INTERNET, "UpdateMonitor")
def update_internet(call):
    p = asked(call)
    x = find(call, p["MonitorName"])
    if p.get("Status") in ("PENDING", "ERROR"):
        bad("The status must be ACTIVE or INACTIVE.")  # words not checked
    internet_options(call, x, p)
    x.update(_status=p.get("Status", x["_status"]), ModifiedAt=now(), _changed=now())
    return {"MonitorArn": x["MonitorArn"], "Status": internet_state(x)}


@instead(INTERNET, "DeleteMonitor")
def delete_internet(call):
    x = find(call, call.uri["MonitorName"])
    if x["_status"] != "INACTIVE":
        bad("The monitor must be INACTIVE before it can be deleted.")  # words not checked
    del shelf(call, "monitor")[x["MonitorName"]]
    return {}


# there is no traffic, so nothing happens in the internet of the mock


@instead(INTERNET, "ListHealthEvents")
def health_events(call):
    find(call, call.uri["MonitorName"])
    return {"HealthEvents": []}


@instead(INTERNET, "ListInternetEvents")
def internet_events(call):
    return {"InternetEvents": []}


@instead(INTERNET, "GetHealthEvent", "GetInternetEvent")
def no_event(call):
    text = f"The event {call.uri['EventId']} does not exist."  # words not checked
    raise Refuse("ResourceNotFoundException", text)


# --- Network Flow Monitor ---------------------------------------------------------------------------------------------


def scope_view(x, targets=False):
    status = "DEACTIVATING" if x.get("_deleted") else "IN_PROGRESS" if busy(x) else "SUCCEEDED"
    out = {"scopeId": x["scopeId"], "scopeArn": x["_arn"], "status": status, "tags": x["_tags"]}
    return {**out, "targets": x["targets"]} if targets else out


def targets(wanted):
    """A scope has at least one pair of a region and an account."""
    wanted = [t for i, t in enumerate(wanted) if t not in wanted[:i]]
    if not wanted:
        bad("A scope needs at least one target.")  # words not checked
    return deepcopy(wanted)


@instead(FLOWS, "CreateScope")
def create_scope(call):
    p, id_ = asked(call), uid()
    x = {"scopeId": id_, "targets": targets(p["targets"]), "_arn": arn(call, "scope/" + id_), "_changed": now()}
    shelf(call, "scope")[id_] = {**x, "_tags": dict(p.get("tags") or {})}
    return scope_view(shelf(call, "scope")[id_])


@instead(FLOWS, "GetScope")
def get_scope(call):
    return scope_view(find(call, call.uri["scopeId"], "scope", "Scope"), True)


@instead(FLOWS, "ListScopes")
def list_scopes(call):
    return small(call, [scope_view(x) for x in alive(call, "scope").values()], "scopes")


@instead(FLOWS, "UpdateScope")
def update_scope(call):
    p = asked(call)
    x = find(call, p["scopeId"], "scope", "Scope")
    away = p.get("resourcesToDelete", [])
    left = [t for t in x["targets"] if t not in away]
    x.update(targets=targets([*left, *p.get("resourcesToAdd", [])]), _changed=now())
    return scope_view(x)


@instead(FLOWS, "DeleteScope")
def delete_scope(call):
    x = find(call, call.uri["scopeId"], "scope", "Scope")
    for kind in ("monitor", "performance"):
        for m in alive(call, kind).values():
            if m["_scope"] == x["_arn"] and not m.get("_deleted"):
                conflict(f"The scope is still used by the monitor {m['monitorName']}.")  # words not checked
    x["_deleted"] = x.get("_deleted") or now()
    return {}


def flow_there(call, r):
    """Networks and subnets of this account must exist. The other kinds are only names."""
    type_, a = r["type"], r["identifier"]
    parts = a.split(":")
    if type_ not in ("AWS::EC2::VPC", "AWS::EC2::Subnet") or len(parts) == 6 and parts[4] != ACCOUNT:
        return True
    ec2, id_ = backend("ec2", parts[3] if len(parts) == 6 else call.region), a.rsplit("/", 1)[-1]
    return id_ in ec2.vpcs if type_ == "AWS::EC2::VPC" else any(id_ in s for s in ec2.subnets.values())


def merged(call, old, more, less):
    for r in more or []:
        if not flow_there(call, r):
            bad(f"The resource {r['identifier']} does not exist.")  # words not checked
    left = [r for r in old if r not in (less or [])]
    return left + [deepcopy(r) for i, r in enumerate(more or []) if r not in left and r not in more[:i]]


def flow_view(x):
    status = "DELETING" if x.get("_deleted") else "ACTIVE"
    return {**shown(x), "monitorStatus": status, "tags": x["_tags"]}


def new_flow(call, kind, path, **fields):
    p = asked(call)
    name = p["monitorName"]
    free(call, name, kind)
    scopes = [x["_arn"] for x in alive(call, "scope").values() if not x.get("_deleted")]
    if p.get("scopeArn") and p["scopeArn"] not in scopes:
        bad(f"The scope {p['scopeArn']} does not exist.")  # words not checked
    a = arn(call, f"{path}/{name}")
    x = {"monitorArn": a, "monitorName": name, **fields, "createdAt": now(), "modifiedAt": now(), "_arn": a}
    x.update(_scope=p.get("scopeArn"), _tags=dict(p.get("tags") or {}))
    shelf(call, kind)[name] = x
    return flow_view(x)


@instead(FLOWS, "CreateMonitor")
def create_flow(call):
    p = asked(call)
    local = merged(call, [], p["localResources"], [])
    if not local:
        bad("A monitor needs at least one local resource.")  # words not checked
    remote = merged(call, [], p.get("remoteResources"), [])
    return new_flow(call, "monitor", "monitor", localResources=local, remoteResources=remote)


@instead(FLOWS, "UpdateMonitor")
def update_flow(call):
    p = asked(call)
    x = find(call, p["monitorName"])
    new = {
        f"{w}Resources": merged(call, x[w + "Resources"], p.get(w + "ResourcesToAdd"), p.get(w + "ResourcesToRemove"))
        for w in ("local", "remote")
    }
    if not new["localResources"]:
        bad("A monitor needs at least one local resource.")  # words not checked
    x.update(new, modifiedAt=now())
    return flow_view(x)


@instead(FLOWS, "CreatePerformanceMonitor")
def create_performance(call):
    found = merged(call, [], asked(call)["targets"], [])
    return new_flow(call, "performance", "performancemonitor", monitorType="VPC", targets=found)


@instead(FLOWS, "UpdatePerformanceMonitor")
def update_performance(call):
    p = asked(call)
    x = find(call, p["monitorName"], "performance")
    x["targets"] = merged(call, x["targets"], p.get("targetsToAdd"), p.get("targetsToRemove"))
    x["modifiedAt"] = now()
    return flow_view(x)


def flows(kind, word):
    """Get, list and delete are the same for both kinds."""

    def get(call):
        return flow_view(find(call, call.uri["monitorName"], kind))

    def list_(call):
        wanted = asked(call).get("monitorStatus")
        all_ = [flow_view(x) for x in alive(call, kind).values()]
        return small(call, [x for x in all_ if wanted in (None, x["monitorStatus"])], "monitors")

    def delete(call):
        x = find(call, call.uri["monitorName"], kind)
        x["_deleted"] = x.get("_deleted") or now()
        return {}

    instead(FLOWS, "Get" + word)(get)
    instead(FLOWS, f"List{word}s")(list_)
    instead(FLOWS, "Delete" + word)(delete)


flows("monitor", "Monitor")
flows("performance", "PerformanceMonitor")


@instead(FLOWS, "GetMonitorScopeSuggestions")
def suggestions(call):
    wanted = asked(call)["monitorArn"]
    if not any(x["_arn"] == wanted for x in alive(call).values()):
        raise Refuse("ResourceNotFoundException", f"{wanted} does not exist.")  # words not checked
    return {"status": "COMPLETE", "accountsToAdd": []}


# --- queries of Internet Monitor and Network Flow Monitor -------------------------------------------------------------


def queries(service, about, kind, names, empty):
    """about: the field with the thing that is asked about. names: start, status, results, stop. empty: the result"""
    id_field = "QueryId" if service == INTERNET else "queryId"

    def start(call):
        p = asked(call)
        find(call, p[about], kind, "Scope" if kind == "scope" else "Monitor")
        ends = (p.get("StartTime") or p["startTime"], p.get("EndTime") or p["endTime"])
        if ends[0] >= ends[1]:
            bad("The start time must be before the end time.")  # words not checked
        id_ = uid()
        shelf(call, "query")[id_] = p[about], names[0]
        return {id_field: id_}

    def known(call):
        id_ = call.uri[id_field]
        if shelf(call, "query").get(id_) != (call.uri[about], names[0]):
            bad(f"The query {id_} does not exist.")  # words not checked

    def status(call):
        known(call)
        return {"Status" if service == INTERNET else "status": "SUCCEEDED"}

    def results(call):
        known(call)
        return deepcopy(empty)

    def stop(call):
        known(call)
        return {}

    for name, f in zip(names, (start, status, results, stop), strict=True):
        instead(service, name)(f)


def four(word):
    return [f"StartQuery{word}", f"GetQueryStatus{word}", f"GetQueryResults{word}", f"StopQuery{word}"]


TOP, INSIGHTS = {"topContributors": []}, "WorkloadInsightsTopContributors"
queries(INTERNET, "MonitorName", "monitor", four(""), {"Fields": [], "Data": []})
queries(FLOWS, "monitorName", "monitor", four("MonitorTopContributors"), TOP)
queries(FLOWS, "monitorName", "performance", four("PerformanceMonitor"), {"fields": [], "data": []})
queries(FLOWS, "scopeId", "scope", four(INSIGHTS), TOP)
queries(FLOWS, "scopeId", "scope", four(INSIGHTS + "Data"), {"unit": "None", "datapoints": []})

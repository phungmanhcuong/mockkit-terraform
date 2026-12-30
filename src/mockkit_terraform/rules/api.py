"""API Gateway: REST APIs (apigateway), and HTTP and WebSocket APIs (apigatewayv2). Custom domain names belong to both.

moto has a part of both. Here they are complete, because most of what Terraform needs hangs together: a deployment looks at
all methods, a stage at the deployment, a usage plan at the stage. Compared with recordings of real AWS, except where a
line says "from the documentation". "words not checked": AWS refuses this too, but maybe in other words.
"""

import io
import json
import re
import secrets
import string
import zipfile
from datetime import timedelta
from functools import partial
from urllib.parse import parse_qs, parse_qsl

import yaml

from ..layer import ACCOUNT, Refuse, backend, instead, now
from ..shelves import SHELVES, deepcopy, since

REST, HTTP = "apigateway", "apigatewayv2"
WAIT = 2  # seconds until a link or a cache is ready. On AWS minutes
ANY = "x-amazon-apigateway-any-method"
VERBS = {"get", "put", "post", "delete", "options", "head", "patch", "trace", ANY}
ZONES = {  # the hosted zones of API Gateway for an alias record, from the documentation
    "us-east-1": "Z1UJRXOUMOOFQ8",
    "us-east-2": "ZOJJZC49E0EPZ",
    "us-west-1": "Z2MUQ32089INYE",
    "us-west-2": "Z2OJLYMUO9EFXC",
    "af-south-1": "Z2DHW2332DAMTN",
    "ap-east-1": "Z3FD1VL90ND7K5",
    "ap-south-1": "Z3VO1THU9YC4UR",
    "ap-northeast-1": "Z1YSHQZHG15GKL",
    "ap-northeast-2": "Z20JF4UZKIW1U8",
    "ap-northeast-3": "Z22ILHG95FLSZ2",
    "ap-southeast-1": "ZL327KTPIQFUL",
    "ap-southeast-2": "Z2RPCDW04V8134",
    "ca-central-1": "Z19DQILCV0OWEC",
    "eu-central-1": "Z1U9ULNL0V5AJ3",
    "eu-west-1": "ZLY8HYME6SFDD",
    "eu-west-2": "ZJ5UAJN8Y3Z2Q",
    "eu-west-3": "Z3KY65QIEKYHQQ",
    "eu-south-1": "Z3BT4WSQ9TDYZV",
    "eu-north-1": "Z3UWIKFBOOGXPP",
    "me-south-1": "Z20ZBPC0SS8806",
    "sa-east-1": "ZCMLWB8V5SYIT",
}
CLOUDFRONT_ZONE = "Z2FDTNDATAQYW2"


# --- what both kinds need ---------------------------------------------------------------------------------------------


def bad(message):
    return Refuse("BadRequestException", message, 400)


def missing(message):
    return Refuse("NotFoundException", message, 404)


def conflict(message):
    return Refuse("ConflictException", message, 409)


def things(call, kind):
    """One shelf for both kinds of API, because they share the custom domain names."""
    return SHELVES[REST, call.region, kind]


def made_up(n):
    return "".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(n))


def moment():
    return now().replace(microsecond=0)


def read(shape, value):
    """A value with the names and types of the SDK: the request has other names, and a patch has only text."""
    kind = shape.type_name
    if value is None:
        return None
    if kind == "structure":
        names = {m.serialization.get("name", n): (n, m) for n, m in shape.members.items()}
        return {names[k][0]: read(names[k][1], v) for k, v in value.items() if k in names and v is not None}
    if kind == "map":
        return {k: read(shape.value, v) for k, v in value.items()}
    if kind == "list":
        return [read(shape.member, v) for v in value]
    if kind == "boolean":
        return value if isinstance(value, bool) else str(value).lower() == "true"
    if kind in ("integer", "long"):
        return int(float(value))
    if kind in ("float", "double"):
        return float(value)
    return value


def asked(call):
    """The request with the names of the SDK."""
    shape = call.model.operation_model(call.operation).input_shape
    query = call.path.partition("?")[2]
    single, several = dict(parse_qsl(query, keep_blank_values=True)), parse_qs(query, keep_blank_values=True)
    body = {} if shape.serialization.get("payload") else json.loads(call.body or b"{}")
    out, used = {}, set()
    for name, m in shape.members.items():
        place, wire = m.serialization.get("location"), m.serialization.get("name", name)
        if name == shape.serialization.get("payload"):
            out[name] = call.body
        elif place == "uri":
            out[name] = call.uri[wire.replace("-", "_")]
        elif place == "header":
            out[name] = call.headers.get(wire.lower())
        elif place == "querystring" and m.type_name == "list":
            out[name] = several.get(wire)
        elif place == "querystring" and m.type_name != "map":
            out[name], used = read(m, single.get(wire) or None), used | {wire}
        elif not place:
            out[name] = read(m, body.get(wire))
    for name, m in shape.members.items():
        if m.serialization.get("location") == "querystring" and m.type_name == "map":
            out[name] = {k: v for k, v in single.items() if k not in used}
    return {k: v for k, v in out.items() if v is not None}


def said(facts, *always):
    """AWS does not mention what is empty, apart from a few fields."""
    return {k: deepcopy(v) for k, v in facts.items() if k in always or not (v is None or v in ("", [], {}))}


def some(source, *names):
    return {n: source[n] for n in names if n in source}


def listed(call, items, first=25):
    """One page of a list."""
    p, old = asked(call), call.service == REST
    at, size = (
        int(p.get("position" if old else "NextToken") or 0),
        int(p.get("limit" if old else "MaxResults") or first),
    )
    out = {"items" if old else "Items": items[at : at + size]}
    if len(items) > at + size:
        out["position" if old else "NextToken"] = str(at + size)
    return out


def ready(x, field="created"):
    return since(x[field]) >= WAIT


# --- changes of REST APIs come as a list of small steps ---------------------------------------------------------------

OTHER_NAMES = {"integrationHttpMethod": "httpMethod", "restapiId": "restApiId", "stages": "stageKeys"}


def steps(path):
    return [s.replace("~1", "/").replace("~0", "~") for s in path.split("/")[1:]]


def no_path(step):
    return bad(f"Invalid patch path '{step['path']}' specified for op '{step['op']}'.")  # words not checked


def change(x, shape, way, step):
    first, rest = OTHER_NAMES.get(way[0], way[0]), way[1:]
    sub = shape.value if shape.type_name == "map" else shape.members.get(first)
    if sub is None:
        raise no_path(step)
    value, remove = step.get("value"), step["op"] == "remove"
    if sub.type_name == "list":
        items = x.setdefault(first, [])
        if step["op"] == "replace" and rest:  # /endpointConfiguration/types/0
            at = int(rest[0]) if rest[0].isdigit() else items.index(rest[0]) if rest[0] in items else len(items)
            items[at : at + 1] = [value]
        elif step["op"] == "replace":
            x[first] = [v for v in (value or "").split(",") if v]
        else:
            one = rest[0] if rest else value
            if one is None and remove:
                x.pop(first)
            elif one in items and remove:
                items.remove(one)
            elif one not in items and not remove:
                items.append(one)
    elif rest:
        if x.get(first) is None:
            x[first] = {}
        change(x[first], sub, rest, step)
    elif remove:
        x.pop(first, None)
    elif sub.type_name in ("structure", "map"):
        raise no_path(step)
    else:
        x[first] = None if value in (None, "") and shape.type_name != "map" else read(sub, value)


def patch(call, facts, fixed=(), special=None):
    """Changes the facts like the request says. special(way, step) may take a step, then it returns True."""
    shape, fresh = call.model.operation_model(call.operation).output_shape, deepcopy(facts)
    for step in asked(call).get("patchOperations", []):
        way = steps(step["path"])
        if way[0] in fixed:
            raise no_path(step)
        if not (special and special(fresh, way, step)):
            change(fresh, shape, way, step)
    return fresh


# --- REST APIs --------------------------------------------------------------------------------------------------------

PARTS = ("resources", "models", "validators", "authorizers", "deployments", "stages", "answers", "docs", "versions")
FIRST_MODELS = {  # every new API has them, from the documentation
    "Empty": '{\n  "$schema": "http://json-schema.org/draft-04/schema#",\n  "title" : "Empty Schema",\n  "type" : "object"\n}',
    "Error": '{\n  "$schema" : "http://json-schema.org/draft-04/schema#",\n  "title" : "Error Schema",\n  "type" : "object",\n'
    '  "properties" : {\n    "message" : { "type" : "string" }\n  }\n}',
}


def rest(call, id_=None):
    id_ = id_ or call.uri["restapi_id"]
    if id_ not in things(call, "rest"):
        raise missing(f"Invalid API identifier specified {ACCOUNT}:{id_}")
    return things(call, "rest")[id_]


def endpoint(asked_):
    out = {"types": ["EDGE"], **(asked_ or {})}
    out.setdefault("ipAddressType", "dualstack" if out["types"] == ["PRIVATE"] else "ipv4")
    return out


def show_rest(x):
    out = said(x["facts"])
    if "policy" in out:  # a text inside a text, with its quotes and slashes marked
        id_, place = x["facts"]["id"], x["region"]
        text = out["policy"].replace('"execute-api:/', f'"arn:aws:execute-api:{place}:{ACCOUNT}:{id_}/')
        out["policy"] = json.dumps(json.dumps(json.loads(text), separators=(",", ":")))[1:-1].replace("/", "\\/")
    return out


def good_policy(text):
    try:
        if text and not isinstance(json.loads(text), dict):
            raise ValueError
    except ValueError:
        raise bad(
            "Invalid policy document. Please check the policy syntax and ensure that Principals are valid."
        ) from None


def new_rest(call, p):
    root = made_up(10)
    good_policy(p.get("policy"))
    x = {part: {} for part in PARTS}
    x["region"] = call.region
    x["facts"] = {
        "id": made_up(10),
        "createdDate": moment(),
        "apiKeySource": "HEADER",
        "disableExecuteApiEndpoint": False,
        "rootResourceId": root,
        "securityPolicy": "TLS_1_0",
        "apiStatus": "AVAILABLE",
        **{k: v for k, v in p.items() if k != "cloneFrom"},
        "endpointConfiguration": endpoint(p.get("endpointConfiguration")),
    }
    x["resources"][root] = {"id": root, "path": "/", "methods": {}}
    for name, schema in FIRST_MODELS.items():
        about = "This is a default empty schema model" if name == "Empty" else "This is a default error schema model"
        put_model(x, {"name": name, "schema": schema, "contentType": "application/json", "description": about})
    return x


@instead(REST, "CreateRestApi")
def create_rest_api(call):
    p = asked(call)
    x = new_rest(call, p)
    if p.get("cloneFrom"):  # from the documentation
        source = rest(call, p["cloneFrom"])
        x.update({k: deepcopy(source[k]) for k in PARTS if k not in ("deployments", "stages")})
        x["facts"]["rootResourceId"] = source["facts"]["rootResourceId"]
    things(call, "rest")[x["facts"]["id"]] = x
    return show_rest(x)


@instead(REST, "GetRestApi")
def get_rest_api(call):
    return show_rest(rest(call))


@instead(REST, "GetRestApis")
def get_rest_apis(call):
    return listed(call, [show_rest(x) for x in things(call, "rest").values()])


@instead(REST, "UpdateRestApi")
def update_rest_api(call):
    x = rest(call)
    fresh = patch(call, x["facts"], ("id", "rootResourceId", "createdDate", "tags"))
    good_policy(fresh.get("policy"))
    fresh["endpointConfiguration"]["ipAddressType"] = (
        "dualstack"
        if fresh["endpointConfiguration"]["types"] == ["PRIVATE"]
        else fresh["endpointConfiguration"].get("ipAddressType") or "ipv4"
    )
    x["facts"] = fresh
    return show_rest(x)


def mapped(call, api_id):
    return [m for d in things(call, "domains").values() for m in d["mappings"].values() if m["ApiId"] == api_id]


@instead(REST, "DeleteRestApi")
def delete_rest_api(call):
    id_ = rest(call)["facts"]["id"]
    if mapped(call, id_):  # words not checked
        raise bad("Please remove all base path mappings related to the API in your account before deleting the API.")
    for plan in things(call, "plans").values():
        plan["apiStages"] = [s for s in plan["apiStages"] if s["apiId"] != id_]
    del things(call, "rest")[id_]
    return {}


# --- resources, methods and what is behind them -----------------------------------------------------------------------


def resource(call):
    found = rest(call)["resources"].get(call.uri.get("resource_id") or call.uri["parent_id"])
    if found is None:
        raise missing("Invalid Resource identifier specified")
    return found


def method(call):
    found = resource(call)["methods"].get(call.uri["http_method"])
    if found is None:
        raise missing("Invalid Method identifier specified")
    return found


def integration(call):
    found = method(call)["integration"]
    if found is None:
        raise missing("Invalid Integration identifier specified")
    return found


def answer_of(call, thing):
    found = thing["answers"].get(call.uri["status_code"])
    if found is None:
        raise missing("Invalid Response status code specified")
    return found


def show_integration(i):
    out = said(i["facts"], "cacheKeyParameters")
    if out.get("connectionType") == "INTERNET":
        del out["connectionType"]
    return {**out, **said({"integrationResponses": {k: said(v) for k, v in i["answers"].items()}})}


def show_method(m):
    out = {**said(m["facts"]), **said({"methodResponses": {k: said(v) for k, v in m["answers"].items()}})}
    return {**out, "methodIntegration": show_integration(m["integration"])} if m["integration"] else out


def show_resource(call, r):
    full = "methods" in asked(call).get("embed", []) if call.operation.startswith("Get") else False
    methods = {v: show_method(m) if full else {} for v, m in r["methods"].items()}
    return {**said({k: v for k, v in r.items() if k != "methods"}), **said({"resourceMethods": methods})}


def place(x, r, parent, part):
    """Puts a resource under another one, if there is room for its name."""
    if not re.fullmatch(r"\{[\w.-]+\+?\}|[\w.:~$,'()!*+@=%-]+", part):
        raise bad(
            "Resource's path part only allow a-zA-Z0-9._-: or a valid greedy path variable and curly braces at the beginning "
            "and the end."
        )
    if parent["path"].endswith("+}"):  # words not checked
        raise bad(f"Cannot create a child of a resource with a greedy path variable: {parent['path']}")
    for other in x["resources"].values():
        if other.get("parentId") != parent["id"] or other is r:
            continue
        if other["pathPart"] == part:
            raise conflict(f"Another resource with the same parent already has this name: {part}")
        if other["pathPart"][0] == "{" == part[0]:
            raise bad(
                f"A sibling ({other['pathPart']}) of this resource already has a variable path part -- only one unique variable "
                "path part is allowed"
            )
    r.update(parentId=parent["id"], pathPart=part)
    paths(x, r)


def paths(x, r):
    r["path"] = x["resources"][r["parentId"]]["path"].rstrip("/") + "/" + r["pathPart"]
    for child in x["resources"].values():
        if child.get("parentId") == r["id"]:
            paths(x, child)


@instead(REST, "CreateResource")
def create_resource(call):
    x, parent = rest(call), resource(call)
    r = {"id": made_up(6), "methods": {}}
    place(x, r, parent, asked(call)["pathPart"])
    x["resources"][r["id"]] = r
    return show_resource(call, r)


@instead(REST, "GetResource")
def get_resource(call):
    return show_resource(call, resource(call))


@instead(REST, "GetResources")
def get_resources(call):
    return listed(call, [show_resource(call, r) for r in rest(call)["resources"].values()])


# from the documentation
@instead(REST, "UpdateResource")
def update_resource(call):
    x, r = rest(call), resource(call)
    fresh = patch(call, {k: v for k, v in r.items() if k != "methods"}, ("id", "path"))
    if "parentId" not in r:
        raise bad("Root resource cannot be changed")  # words not checked
    if fresh["parentId"] not in x["resources"]:
        raise missing("Invalid Resource identifier specified")
    place(x, r, x["resources"][fresh["parentId"]], fresh["pathPart"])
    return show_resource(call, r)


@instead(REST, "DeleteResource")
def delete_resource(call):
    x, r = rest(call), resource(call)
    if "parentId" not in r:
        raise bad("Root resource cannot be deleted")  # words not checked
    remove_resource(x, r["id"])
    return {}


def remove_resource(x, id_):
    for child in [c["id"] for c in x["resources"].values() if c.get("parentId") == id_]:
        remove_resource(x, child)
    del x["resources"][id_]


def check_method(x, m):
    """What a method names must exist."""
    if m["authorizationType"] in ("CUSTOM", "COGNITO_USER_POOLS") and m.get("authorizerId") not in x["authorizers"]:
        raise bad(
            "Invalid authorizer ID specified. Setting the authorization type to CUSTOM or COGNITO_USER_POOLS requires a "
            "valid authorizer."
        )
    if m["authorizationType"] not in ("NONE", "AWS_IAM", "CUSTOM", "COGNITO_USER_POOLS"):  # words not checked
        raise bad("Invalid authorization type specified. Must be one of [NONE, AWS_IAM, CUSTOM, COGNITO_USER_POOLS]")
    if m.get("requestValidatorId") and m["requestValidatorId"] not in x["validators"]:
        raise bad("Invalid Request Validator identifier specified")  # words not checked
    check_models(x, m.get("requestModels"))
    for name in m.get("requestParameters") or {}:
        if not re.fullmatch(
            r"method\.request\.(querystring|path|header|multivaluequerystring|multivalueheader)\..+", name
        ):
            raise bad(f"Invalid mapping expression specified: Validation Result: warnings : [], errors : [{name}]")


def check_models(x, names):
    for name in (names or {}).values():
        if name and name not in x["models"]:
            raise bad(f"Invalid model identifier specified: {name}")


@instead(REST, "PutMethod")
def put_method(call):
    x, r, p = rest(call), resource(call), asked(call)
    verb = p["httpMethod"]
    if verb not in ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "ANY"):  # words not checked
        raise bad("Invalid HttpMethod specified. Valid options are GET,PUT,POST,DELETE,PATCH,OPTIONS,HEAD,ANY")
    if verb in r["methods"]:
        raise conflict("Method already exists for this resource")
    facts = {"apiKeyRequired": False, **{k: v for k, v in p.items() if k not in ("restApiId", "resourceId")}}
    check_method(x, facts)
    r["methods"][verb] = {"facts": facts, "answers": {}, "integration": None}
    return show_method(r["methods"][verb])


@instead(REST, "GetMethod")
def get_method(call):
    return show_method(method(call))


# from the documentation
@instead(REST, "UpdateMethod")
def update_method(call):
    x, m = rest(call), method(call)
    fresh = patch(call, m["facts"], ("httpMethod",))
    fresh["apiKeyRequired"] = bool(fresh.get("apiKeyRequired"))
    check_method(x, fresh)
    m["facts"] = fresh
    return show_method(m)


@instead(REST, "DeleteMethod")
def delete_method(call):
    method(call)
    del resource(call)["methods"][call.uri["http_method"]]
    return {}


@instead(REST, "PutMethodResponse")
def put_method_response(call):
    m, p = method(call), asked(call)
    if p["statusCode"] in m["answers"]:
        raise conflict("Response already exists for this resource")
    check_models(rest(call), p.get("responseModels"))
    m["answers"][p["statusCode"]] = some(p, "statusCode", "responseParameters", "responseModels")
    return said(m["answers"][p["statusCode"]])


@instead(REST, "GetMethodResponse")
def get_method_response(call):
    return said(answer_of(call, method(call)))


# from the documentation
@instead(REST, "UpdateMethodResponse")
def update_method_response(call):
    m = method(call)
    fresh = patch(call, answer_of(call, m), ("statusCode",))
    check_models(rest(call), fresh.get("responseModels"))
    m["answers"][call.uri["status_code"]] = fresh
    return said(fresh)


@instead(REST, "DeleteMethodResponse")
def delete_method_response(call):
    answer_of(call, method(call))
    del method(call)["answers"][call.uri["status_code"]]
    return {}


def check_integration(call, i):
    kind, uri = i["type"], i.get("uri") or ""
    if kind == "MOCK":
        return
    if kind not in ("HTTP", "HTTP_PROXY", "AWS", "AWS_PROXY"):
        raise bad("Enumeration value for IntegrationType must be one of HTTP, AWS, MOCK, HTTP_PROXY, AWS_PROXY")
    if not i.get("httpMethod"):
        raise bad("Enumeration value for HttpMethod must be non-empty")
    if kind.startswith("HTTP") and not re.match(r"https?://.", uri) and "${stageVariables." not in uri:
        raise bad("Invalid HTTP endpoint specified for URI")
    if kind.startswith("AWS"):
        if not uri.startswith("arn:"):
            raise bad("Invalid ARN specified in the request")
        if ":path/" not in uri and ":action/" not in uri:
            raise bad("AWS ARN for integration must contain path or action")
        if kind == "AWS_PROXY" and ":lambda:" not in uri and ":firehose:" not in uri:
            raise bad(
                "Integrations of type 'AWS_PROXY' currently only supports Lambda function and Firehose stream invocations."
            )
    if i.get("connectionType") == "VPC_LINK":
        link = i.get("connectionId") or ""
        known = link in things(call, "links") or link in things(call, "links2")
        if not known and "${stageVariables." not in link:  # words not checked
            raise bad(f"Invalid VpcLink identifier specified: {link}")


@instead(REST, "PutIntegration")
def put_integration(call):
    m, p = method(call), asked(call)
    facts = {
        "passthroughBehavior": "WHEN_NO_MATCH",
        "timeoutInMillis": 29000,
        "cacheNamespace": p["resourceId"],
        "cacheKeyParameters": [],
        "responseTransferMode": "BUFFERED",
        **{k: v for k, v in p.items() if k not in ("restApiId", "resourceId", "httpMethod", "integrationHttpMethod")},
        "httpMethod": p.get("integrationHttpMethod"),
    }
    check_integration(call, facts)
    m["integration"] = {"facts": facts, "answers": {}}
    return show_integration(m["integration"])


@instead(REST, "GetIntegration")
def get_integration(call):
    return show_integration(integration(call))


# from the documentation
@instead(REST, "UpdateIntegration")
def update_integration(call):
    i = integration(call)
    fresh = patch(call, i["facts"], ("type",))
    for name, first in (("passthroughBehavior", "WHEN_NO_MATCH"), ("timeoutInMillis", 29000)):
        fresh[name] = fresh.get(name) or first
    fresh["cacheNamespace"] = fresh.get("cacheNamespace") or call.uri["resource_id"]
    fresh.setdefault("cacheKeyParameters", [])
    check_integration(call, fresh)
    i["facts"] = fresh
    return show_integration(i)


@instead(REST, "DeleteIntegration")
def delete_integration(call):
    integration(call)
    method(call)["integration"] = None
    return {}


@instead(REST, "PutIntegrationResponse")
def put_integration_response(call):
    i, p = integration(call), asked(call)
    answer_of(call, method(call))  # the method must know this answer first
    wanted = ("statusCode", "selectionPattern", "responseParameters", "responseTemplates", "contentHandling")
    i["answers"][p["statusCode"]] = some(p, *wanted)
    return said(i["answers"][p["statusCode"]])


@instead(REST, "GetIntegrationResponse")
def get_integration_response(call):
    return said(answer_of(call, integration(call)))


# from the documentation
@instead(REST, "UpdateIntegrationResponse")
def update_integration_response(call):
    i = integration(call)
    fresh = patch(call, answer_of(call, i), ("statusCode",))
    i["answers"][call.uri["status_code"]] = fresh
    return said(fresh)


@instead(REST, "DeleteIntegrationResponse")
def delete_integration_response(call):
    answer_of(call, integration(call))
    del integration(call)["answers"][call.uri["status_code"]]
    return {}


# --- models, validators, authorizers and documentation ----------------------------------------------------------------


def methods(x):
    return [(r, verb, m) for r in x["resources"].values() for verb, m in r["methods"].items()]


def put_model(x, p):
    try:
        json.loads(p.get("schema") or "{}")
    except ValueError:
        raise bad("Invalid model schema specified") from None
    x["models"][p["name"]] = {"id": made_up(6), **p}


def uses_model(x, m):
    for r, verb, y in methods(x):
        for about, holder in (("request", y["facts"].get("requestModels")), *answer_models(y)):
            if m["name"] in (holder or {}).values():
                raise conflict(
                    f"Cannot delete model '{m['name']}', is referenced in method {about}: {r['path']}/{verb}"
                )  # words not checked


def answer_models(m):
    return [("response", a.get("responseModels")) for a in m["answers"].values()]


def uses(field, word):
    def check(x, thing):
        for r, verb, m in methods(x):
            if m["facts"].get(field) == thing["id"]:  # words not checked
                raise conflict(f"Cannot delete {word} '{thing['name']}', is referenced in method: {r['path']}/{verb}")

    return check


def new_model(call, x, p):
    if p["name"] in x["models"]:
        raise conflict("Model name already exists for this REST API")
    put_model(x, p)
    return x["models"][p["name"]]


def new_validator(call, x, p):
    v = {"id": made_up(6), "validateRequestBody": False, "validateRequestParameters": False, **p}
    x["validators"][v["id"]] = v
    return v


def new_authorizer(call, x, p):
    if any(a["name"] == p["name"] for a in x["authorizers"].values()):
        raise bad(f"Authorizer name must be unique. Authorizer {p['name']} already exists in this RestApi.")
    if p["type"] in ("TOKEN", "REQUEST") and not p.get("authorizerUri"):
        raise bad("Authorizer URI is required for TOKEN and REQUEST authorizers")  # words not checked
    if p["type"] == "COGNITO_USER_POOLS" and not p.get("providerARNs"):
        raise bad("Provider ARNs are required for COGNITO_USER_POOLS authorizers")  # words not checked
    a = {"id": made_up(6), **p}
    a.setdefault("authType", "cognito_user_pools" if p["type"] == "COGNITO_USER_POOLS" else "custom")
    if p["type"] != "COGNITO_USER_POOLS":
        a.setdefault("authorizerResultTtlInSeconds", 300)
    x["authorizers"][a["id"]] = a
    return a


def new_doc(call, x, p):
    try:
        if not isinstance(json.loads(p["properties"]), dict):
            raise ValueError
    except ValueError:
        raise bad("Invalid Documentation Part: properties must be a JSON object") from None  # words not checked
    where = {k: v for k, v in p["location"].items() if v}
    if any(d["location"] == where for d in x["docs"].values()):  # words not checked
        raise conflict(f"Documentation part already exists for the specified location: {json.dumps(where)}")
    d = {"id": made_up(6), "location": where, "properties": p["properties"]}
    x["docs"][d["id"]] = d
    return d


def new_version(call, x, p):
    if p["documentationVersion"] in x["versions"]:
        raise conflict("Documentation version already exists for this REST API")  # words not checked
    stage = p.get("stageName") and stage_of(x, p["stageName"])
    v = {"version": p["documentationVersion"], "createdDate": moment(), **some(p, "description")}
    x["versions"][v["version"]] = v
    if stage:
        stage["documentationVersion"] = v["version"]
    return v


def uses_version(x, v):
    if any(s.get("documentationVersion") == v["version"] for s in x["stages"].values()):  # words not checked
        raise bad("Active stages with documentation versions pointing to this version must be moved or deleted")


FAMILIES = {  # word: (shelf, name in the path, how to make one, may it be deleted?, what AWS says when there is none)
    "Model": ("models", "model_name", new_model, uses_model, "Invalid model identifier specified: {}"),
    "RequestValidator": (
        "validators",
        "requestvalidator_id",
        new_validator,
        uses("requestValidatorId", "request validator"),
        "Invalid Request Validator identifier specified",
    ),
    "Authorizer": (
        "authorizers",
        "authorizer_id",
        new_authorizer,
        uses("authorizerId", "authorizer"),
        "Invalid Authorizer identifier specified",
    ),
    # these two from the documentation
    "DocumentationPart": ("docs", "part_id", new_doc, None, "Invalid Documentation part identifier specified"),
    "DocumentationVersion": (
        "versions",
        "doc_version",
        new_version,
        uses_version,
        "Invalid Documentation version specified",
    ),
}


def family(word, shelf, key, make, used, words):
    """The five operations of a kind of thing that belongs to one REST API."""

    def one(call):
        found = rest(call)[shelf].get(call.uri[key])
        if found is None:
            raise missing(words.format(call.uri[key]))
        return found

    @instead(REST, "Create" + word)
    def create(call):
        return said(make(call, rest(call), {k: v for k, v in asked(call).items() if k != "restApiId"}))

    @instead(REST, "Get" + word)
    def get(call):
        return said(one(call))

    @instead(REST, f"Get{word}s")
    def all_(call):
        p, found = asked(call), list(rest(call)[shelf].values())
        for name, where in (("type", "type"), ("path", "path"), ("nameQuery", "name")):
            if shelf == "docs" and p.get(name):
                found = [d for d in found if d["location"].get(where) == p[name]]
        return listed(call, [said(x) for x in found])

    # from the documentation
    @instead(REST, "Update" + word)
    def update(call):
        old = one(call)
        fresh = patch(call, old, ("id", "version", "location"))
        if shelf == "models" and fresh["name"] != old["name"]:
            raise no_path(asked(call)["patchOperations"][0])
        old.clear()
        old.update(fresh)
        return said(old)

    @instead(REST, "Delete" + word)
    def delete(call):
        found = one(call)
        if used:
            used(rest(call), found)
        del rest(call)[shelf][call.uri[key]]
        return {}


for word_, facts_ in FAMILIES.items():
    family(word_, *facts_)


# from the documentation
@instead(REST, "GetModelTemplate")
def get_model_template(call):
    name = call.uri["model_name"]
    if name not in rest(call)["models"]:
        raise missing(f"Invalid model identifier specified: {name}")
    return {"value": "#set($inputRoot = $input.path('$'))\n{ }"}


# from the documentation
@instead(REST, "ImportDocumentationParts")
def import_docs(call):
    x = rest(call)
    if asked(call).get("mode") == "overwrite":
        x["docs"].clear()
    return {"ids": import_parts(x, readable(call.body)), "warnings": []}


def import_parts(x, doc):
    ids = []
    for d in (doc.get("x-amazon-apigateway-documentation") or doc).get("documentationParts") or []:
        where, text = d["location"], json.dumps(d.get("properties") or {})
        same = next((o for o in x["docs"].values() if o["location"] == where), None)
        if same:
            same["properties"] = text
        else:
            same = new_doc(None, x, {"location": where, "properties": text})
        ids.append(same["id"])
    return ids


# --- gateway responses ------------------------------------------------------------------------------------------------

# from the documentation: the answers of the gateway itself, and their status
GATEWAY = {
    "ACCESS_DENIED": "403",
    "API_CONFIGURATION_ERROR": "500",
    "AUTHORIZER_CONFIGURATION_ERROR": "500",
    "AUTHORIZER_FAILURE": "500",
    "BAD_REQUEST_BODY": "400",
    "BAD_REQUEST_PARAMETERS": "400",
    "DEFAULT_4XX": None,
    "DEFAULT_5XX": None,
    "EXPIRED_TOKEN": "403",
    "INTEGRATION_FAILURE": "504",
    "INTEGRATION_TIMEOUT": "504",
    "INVALID_API_KEY": "403",
    "INVALID_SIGNATURE": "403",
    "MISSING_AUTHENTICATION_TOKEN": "403",
    "QUOTA_EXCEEDED": "429",
    "REQUEST_TOO_LARGE": "413",
    "RESOURCE_NOT_FOUND": "404",
    "THROTTLED": "429",
    "UNAUTHORIZED": "401",
    "UNSUPPORTED_MEDIA_TYPE": "415",
    "WAF_FILTERED": "403",
}


def gateway_response(x, kind):
    if kind not in GATEWAY:
        raise bad(f"Invalid gateway response type specified: {kind}")  # words not checked
    first = {
        "responseType": kind,
        "statusCode": GATEWAY[kind],
        "responseParameters": {},
        "responseTemplates": {"application/json": '{"message":$context.error.messageString}'},
        "defaultResponse": True,
    }
    return x["answers"].get(kind, first)


def show_gateway(facts):
    return said(facts, "responseParameters", "responseTemplates")


def new_gateway(x, kind, p):
    gateway_response(x, kind)
    facts = {"responseType": kind, "statusCode": GATEWAY[kind], "responseParameters": {}, "responseTemplates": {}}
    if not p.get("responseTemplates"):
        facts["responseTemplates"] = {"application/json": '{"message":$context.error.messageString}'}
    x["answers"][kind] = {**facts, **said(p), "defaultResponse": False}
    return x["answers"][kind]


@instead(REST, "PutGatewayResponse")
def put_gateway_response(call):
    p = some(asked(call), "statusCode", "responseParameters", "responseTemplates")
    return show_gateway(new_gateway(rest(call), call.uri["response_type"], p))


@instead(REST, "GetGatewayResponse")
def get_gateway_response(call):
    return show_gateway(gateway_response(rest(call), call.uri["response_type"]))


@instead(REST, "GetGatewayResponses")
def get_gateway_responses(call):
    x = rest(call)
    return listed(call, [show_gateway(gateway_response(x, kind)) for kind in GATEWAY])


@instead(REST, "UpdateGatewayResponse")
def update_gateway_response(call):
    x, kind = rest(call), call.uri["response_type"]
    fresh = patch(call, gateway_response(x, kind), ("responseType", "defaultResponse"))
    x["answers"][kind] = {**fresh, "defaultResponse": False}
    return show_gateway(x["answers"][kind])


@instead(REST, "DeleteGatewayResponse")
def delete_gateway_response(call):
    x, kind = rest(call), call.uri["response_type"]
    gateway_response(x, kind)
    if x["answers"].pop(kind, None) is None:
        raise missing("Gateway response type not defined on api")  # words not checked
    return {}


# --- deployments and stages -------------------------------------------------------------------------------------------

SETTINGS = {  # in the path of a change: in the answer
    "metrics/enabled": "metricsEnabled",
    "logging/loglevel": "loggingLevel",
    "logging/dataTrace": "dataTraceEnabled",
    "throttling/burstLimit": "throttlingBurstLimit",
    "throttling/rateLimit": "throttlingRateLimit",
    "caching/enabled": "cachingEnabled",
    "caching/ttlInSeconds": "cacheTtlInSeconds",
    "caching/dataEncrypted": "cacheDataEncrypted",
    "caching/requireAuthorizationForCacheControl": "requireAuthorizationForCacheControl",
    "caching/unauthorizedCacheControlHeaderStrategy": "unauthorizedCacheControlHeaderStrategy",
}
FIRST_SETTINGS = {
    "metricsEnabled": False,
    "dataTraceEnabled": False,
    "throttlingBurstLimit": 5000,
    "throttlingRateLimit": 10000.0,
    "cachingEnabled": False,
    "cacheTtlInSeconds": 300,
    "cacheDataEncrypted": False,
    "requireAuthorizationForCacheControl": True,
    "unauthorizedCacheControlHeaderStrategy": "SUCCEED_WITH_RESPONSE_HEADER",
}


def deployment(call):
    found = rest(call)["deployments"].get(call.uri["deployment_id"])
    if found is None:
        raise missing("Invalid Deployment identifier specified")
    return found


@instead(REST, "CreateDeployment")
def create_deployment(call):
    x, p = rest(call), asked(call)
    if not methods(x):
        raise bad("The REST API doesn't contain any methods")
    if any(m["integration"] is None for _, _, m in methods(x)):
        raise bad("No integration defined for method")
    if x["facts"]["endpointConfiguration"]["types"] == ["PRIVATE"] and not x["facts"].get("policy"):
        raise bad("Private REST API doesn't have a resource policy attached to it")
    seen = {}
    for r, verb, m in methods(x):
        seen.setdefault(r["path"], {})[verb] = some(m["facts"], "authorizationType", "apiKeyRequired")
    d = {"id": made_up(6), "createdDate": moment(), "description": p.get("description"), "apiSummary": seen}
    x["deployments"][d["id"]] = d
    if p.get("stageName"):  # from the documentation
        if p["stageName"] in x["stages"]:
            x["stages"][p["stageName"]].update(deploymentId=d["id"], lastUpdatedDate=moment())
        else:
            more = some(p, "cacheClusterEnabled", "cacheClusterSize", "variables", "tracingEnabled")
            about = {"stageName": p["stageName"], "deploymentId": d["id"], "description": p.get("stageDescription")}
            new_stage(call, x, {**more, **about})
    return show_deployment(d, [])


def show_deployment(d, embed):
    return said({k: v for k, v in d.items() if k != "apiSummary" or "apisummary" in embed})


@instead(REST, "GetDeployment")
def get_deployment(call):
    return show_deployment(deployment(call), asked(call).get("embed", []))


@instead(REST, "GetDeployments")
def get_deployments(call):
    return listed(call, [show_deployment(d, []) for d in rest(call)["deployments"].values()])


# from the documentation
@instead(REST, "UpdateDeployment")
def update_deployment(call):
    d = deployment(call)
    d.update(patch(call, d, ("id", "createdDate", "apiSummary")))
    return show_deployment(d, [])


@instead(REST, "DeleteDeployment")
def delete_deployment(call):
    x, id_ = rest(call), deployment(call)["id"]
    canary = lambda s: (s.get("canarySettings") or {}).get("deploymentId")
    if any(id_ in (s["deploymentId"], canary(s)) for s in x["stages"].values()):
        raise bad("Active stages pointing to this deployment must be moved or deleted")
    del x["deployments"][id_]
    return {}


def stage_of(x, name):
    if name not in x["stages"]:
        raise missing("Invalid stage identifier specified")
    return x["stages"][name]


def check_stage(call, x, s):
    if s["deploymentId"] not in x["deployments"]:
        raise bad("Deployment id does not exist")
    if s.get("documentationVersion") and s["documentationVersion"] not in x["versions"]:
        raise bad("Invalid Documentation version specified")  # words not checked
    if s.get("clientCertificateId") and s["clientCertificateId"] not in things(call, "certificates"):
        raise bad("Invalid Client Certificate identifier specified")  # words not checked
    canary = (s.get("canarySettings") or {}).get("deploymentId")
    if canary and canary not in x["deployments"]:
        raise bad("Deployment id does not exist")
    logs = any(m.get("loggingLevel") not in (None, "OFF") for m in s["methodSettings"].values())
    if logs or (s.get("accessLogSettings") or {}).get("destinationArn"):
        may_log(call)


def may_log(call):
    if not account(call).get("cloudwatchRoleArn"):
        raise bad("CloudWatch Logs role ARN must be set in account settings to enable logging")


def show_stage(s):
    out = said({k: v for k, v in s.items() if k not in ("cache_since", "arn")}, "methodSettings")
    wait = not ready(s, "cache_since")
    on = s["cacheClusterEnabled"]
    out["cacheClusterStatus"] = (
        ("CREATE_IN_PROGRESS" if wait else "AVAILABLE") if on else "DELETE_IN_PROGRESS" if wait else "NOT_AVAILABLE"
    )
    if on:
        out["cacheClusterSize"] = s.get("cacheClusterSize") or "0.5"
    else:
        out.pop("cacheClusterSize", None)
    return out


def new_stage(call, x, p):
    if p["stageName"] in x["stages"]:
        raise conflict("Stage already exists")
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", p["stageName"]):
        raise bad("Stage name only allows a-zA-Z0-9_-")
    s = {"cacheClusterEnabled": False, "methodSettings": {}, "tracingEnabled": False, **p}
    s.update(createdDate=moment(), lastUpdatedDate=moment())
    s["cache_since"] = now() if s["cacheClusterEnabled"] else now() - timedelta(days=1)
    check_stage(call, x, s)
    x["stages"][s["stageName"]] = s
    return s


@instead(REST, "CreateStage")
def create_stage(call):
    return show_stage(new_stage(call, rest(call), {k: v for k, v in asked(call).items() if k != "restApiId"}))


@instead(REST, "GetStage")
def get_stage(call):
    return show_stage(stage_of(rest(call), call.uri["stage_name"]))


@instead(REST, "GetStages")
def get_stages(call):
    wanted = asked(call).get("deploymentId")
    return {
        "item": [show_stage(s) for s in rest(call)["stages"].values() if wanted in (None, s["deploymentId"])],
    }


@instead(REST, "UpdateStage")
def update_stage(call):
    x = rest(call)
    old = stage_of(x, call.uri["stage_name"])
    known = call.model.operation_model("UpdateStage").output_shape.members

    def special(s, way, step):
        """/{path of the resource}/{method}/metrics/enabled, and a canary that becomes the stage."""
        raw = step["path"].split("/")[1:]
        if step["op"] == "copy":  # from the documentation
            source = s
            for name in steps(step["from"]):
                source = (source or {}).get(name)
            s[way[0]] = deepcopy(source)
            return True
        if way[0] in known:
            return False
        which = "/".join(raw[-2:])
        if step["op"] == "remove" and which not in SETTINGS:
            s["methodSettings"].pop("/".join(raw), None)
            return True
        if which not in SETTINGS or len(raw) < 4:
            raise no_path(step)
        shape = known["methodSettings"].value.members[SETTINGS[which]]
        all_ = s["methodSettings"].setdefault("/".join(raw[:-2]), dict(FIRST_SETTINGS))
        first = FIRST_SETTINGS.get(SETTINGS[which])
        all_[SETTINGS[which]] = first if step["op"] == "remove" else read(shape, step.get("value"))
        return True

    fresh = patch(call, old, ("stageName", "createdDate", "tags", "webAclArn"), special)
    logs = fresh.get("accessLogSettings")
    if logs and not logs.get("destinationArn"):
        fresh["accessLogSettings"] = None
    if fresh.get("canarySettings") and not fresh["canarySettings"].get("deploymentId"):
        fresh["canarySettings"]["deploymentId"] = fresh["deploymentId"]
    check_stage(call, x, fresh)
    cache = ("cacheClusterEnabled", "cacheClusterSize")
    if any(fresh.get(k) != old.get(k) for k in cache) and (fresh["cacheClusterEnabled"] or old["cacheClusterEnabled"]):
        fresh["cache_since"] = now()
    fresh["lastUpdatedDate"] = moment()
    x["stages"][old["stageName"]] = fresh
    return show_stage(fresh)


@instead(REST, "DeleteStage")
def delete_stage(call):
    x = rest(call)
    stage_of(x, call.uri["stage_name"])
    about = (x["facts"]["id"], call.uri["stage_name"])
    for plan in things(call, "plans").values():
        plan["apiStages"] = [s for s in plan["apiStages"] if (s["apiId"], s["stage"]) != about]
    del x["stages"][call.uri["stage_name"]]
    return {}


# from the documentation
@instead(REST, "FlushStageCache", "FlushStageAuthorizersCache")
def flush(call):
    stage_of(rest(call), call.uri["stage_name"])
    return {}


# --- the account, keys and usage plans --------------------------------------------------------------------------------


def account(call):
    facts = things(call, "account")
    if not facts:
        facts.update(
            throttleSettings={"burstLimit": 5000, "rateLimit": 10000.0}, features=["UsagePlans"], apiKeyVersion="4"
        )
    return facts


# from the documentation
@instead(REST, "GetAccount")
def get_account(call):
    return said(account(call))


# from the documentation
@instead(REST, "UpdateAccount")
def update_account(call):
    fresh = patch(call, account(call), ("throttleSettings", "apiKeyVersion"))
    role = fresh.get("cloudwatchRoleArn")
    if role and role not in {r.arn for r in backend("iam").roles.values()}:
        raise bad(
            "The role ARN does not have required permissions configured. Please grant trust permission for API Gateway"
        )
    account(call).clear()
    things(call, "account").update(fresh)
    return said(fresh)


def key_of(call, id_=None):
    found = things(call, "keys").get(id_ or call.uri["api_Key"])
    if found is None:
        raise missing("Invalid API Key identifier specified")
    return found


def show_key(k, value=True):
    return said({n: v for n, v in k.items() if n != "value" or value}, "stageKeys")


def new_key(call, p):
    value = p.get("value") or "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(40))
    if len(value) < 20:
        raise bad("API Key value should be at least 20 characters")
    if any(k["value"] == value for k in things(call, "keys").values()):
        raise conflict("API Key already exists")
    k = {"id": made_up(10), "enabled": False, "createdDate": moment(), "lastUpdatedDate": moment(), **p, "value": value}
    k.pop("generateDistinctId", None)
    k["stageKeys"] = [f"{s['restApiId']}/{s['stageName']}" for s in p.get("stageKeys") or []]
    things(call, "keys")[k["id"]] = k
    return k


@instead(REST, "CreateApiKey")
def create_api_key(call):
    return show_key(new_key(call, asked(call)))


@instead(REST, "GetApiKey")
def get_api_key(call):
    return show_key(key_of(call), asked(call).get("includeValue"))


@instead(REST, "GetApiKeys")
def get_api_keys(call):
    p = asked(call)
    found = [
        show_key(k, p.get("includeValues"))
        for k in things(call, "keys").values()
        if (k.get("name") or "").startswith(p.get("nameQuery", ""))
        and p.get("customerId") in (None, k.get("customerId"))
    ]
    return listed(call, found)


# from the documentation
@instead(REST, "UpdateApiKey")
def update_api_key(call):
    k = key_of(call)
    k.update(patch(call, k, ("id", "value", "tags")), lastUpdatedDate=moment())
    return show_key(k, False)


@instead(REST, "DeleteApiKey")
def delete_api_key(call):
    k = key_of(call)
    for plan in things(call, "plans").values():
        plan["keys"].pop(k["id"], None)
    del things(call, "keys")[k["id"]]
    return {}


# from the documentation
@instead(REST, "ImportApiKeys")
def import_api_keys(call):
    lines = [x.split(",") for x in call.body.decode().splitlines() if x.strip()]
    names = [n.strip().lower() for n in lines[0]]
    ids = []
    for line in lines[1:]:
        row = dict(zip(names, (v.strip() for v in line), strict=False))
        on = row.get("enabled", "true").lower() == "true"
        k = new_key(
            call, {"name": row["name"], "value": row.get("key"), "description": row.get("description"), "enabled": on}
        )
        ids.append(k["id"])
        for plan in filter(None, row.get("usageplanids", "").strip('"').split(";")):
            plan_of(call, plan)["keys"][k["id"]] = "API_KEY"
    return {"ids": ids, "warnings": []}


def plan_of(call, id_=None):
    found = things(call, "plans").get(id_ or call.uri["usageplanId"])
    if found is None:
        raise missing("Invalid Usage Plan ID specified")
    return found


def show_plan(plan):
    return said({k: v for k, v in plan.items() if k != "keys"}, "apiStages")


def api_stage(call, api_id, stage):
    if stage not in things(call, "rest").get(api_id, {"stages": {}})["stages"]:
        raise missing(f"API Stage not found: {api_id}:{stage}")
    return {"apiId": api_id, "stage": stage}


@instead(REST, "CreateUsagePlan")
def create_usage_plan(call):
    p = asked(call)
    stages = [{**s, **api_stage(call, s["apiId"], s["stage"])} for s in p.get("apiStages") or []]
    plan = {"id": made_up(6), **p, "apiStages": stages, "keys": {}}
    if plan.get("quota"):
        plan["quota"].setdefault("offset", 0)
    things(call, "plans")[plan["id"]] = plan
    return show_plan(plan)


@instead(REST, "GetUsagePlan")
def get_usage_plan(call):
    return show_plan(plan_of(call))


@instead(REST, "GetUsagePlans")
def get_usage_plans(call):
    key = asked(call).get("keyId")
    return listed(call, [show_plan(x) for x in things(call, "plans").values() if key is None or key in x["keys"]])


@instead(REST, "UpdateUsagePlan")
def update_usage_plan(call):
    plan = plan_of(call)
    limit = call.model.shape_for("ThrottleSettings")

    def special(x, way, step):
        """/apiStages with "api:stage", and /apiStages/api:stage/throttle/{path}/{method}/rateLimit"""
        if way[0] != "apiStages":
            return False
        api, _, stage = (way[1] if len(way) > 1 else step.get("value") or "").partition(":")
        found = next((s for s in x["apiStages"] if (s["apiId"], s["stage"]) == (api, stage)), None)
        if len(way) == 1 and step["op"] == "add":
            if found is None:
                x["apiStages"].append(api_stage(call, api, stage))
        elif found is None:
            raise missing(f"API Stage not found: {api}:{stage}")
        elif len(way) == 1:
            x["apiStages"].remove(found)
        elif len(way) == 2 or way[2] != "throttle":
            raise no_path(step)
        elif way[-1] in limit.members:
            one = found.setdefault("throttle", {}).setdefault("/".join(way[3:-1]), {"burstLimit": 0, "rateLimit": 0.0})
            one[way[-1]] = read(limit.members[way[-1]], step.get("value") or 0)
        elif step["op"] == "remove" and way[3:]:
            found.get("throttle", {}).pop("/".join(way[3:]), None)
        elif step["op"] == "remove":
            found.pop("throttle", None)
        else:  # the limits of all methods at once, as JSON
            found["throttle"] = read(call.model.shape_for("MapOfApiStageThrottleSettings"), json.loads(step["value"]))
        return True

    fresh = patch(call, plan, ("id", "tags"), special)
    if fresh.get("quota"):
        fresh["quota"].setdefault("offset", 0)
    plan.clear()
    plan.update(fresh)
    return show_plan(plan)


@instead(REST, "DeleteUsagePlan")
def delete_usage_plan(call):
    plan = plan_of(call)
    if plan["apiStages"]:
        raise bad("Cannot delete usage plan because it is associated with API stages")  # words not checked
    del things(call, "plans")[plan["id"]]
    return {}


def show_plan_key(call, id_, kind, value=True):
    k = key_of(call, id_)
    return said({"id": id_, "type": kind, "value": k["value"] if value else None, "name": k.get("name")})


def plan_key(call):
    plan, id_ = plan_of(call), call.uri["keyId"]
    if id_ not in plan["keys"]:
        raise missing("Invalid API Key identifier specified")
    return plan, id_


@instead(REST, "CreateUsagePlanKey")
def create_usage_plan_key(call):
    plan, p = plan_of(call), asked(call)
    if p["keyType"] != "API_KEY":
        raise bad("Invalid key type specified. Must be API_KEY")  # words not checked
    key_of(call, p["keyId"])
    if p["keyId"] in plan["keys"]:  # words not checked
        raise conflict(f"Usage Plan already contains the API Key {p['keyId']}")
    plan["keys"][p["keyId"]] = p["keyType"]
    return show_plan_key(call, p["keyId"], p["keyType"])


@instead(REST, "GetUsagePlanKey")
def get_usage_plan_key(call):
    plan, id_ = plan_key(call)
    return show_plan_key(call, id_, plan["keys"][id_])


@instead(REST, "GetUsagePlanKeys")
def get_usage_plan_keys(call):
    start, found = asked(call).get("nameQuery", ""), plan_of(call)["keys"].items()
    all_ = [show_plan_key(call, id_, kind) for id_, kind in found]
    return listed(call, [k for k in all_ if k.get("name", "").startswith(start)])


@instead(REST, "DeleteUsagePlanKey")
def delete_usage_plan_key(call):
    plan, id_ = plan_key(call)
    del plan["keys"][id_]
    return {}


# from the documentation
@instead(REST, "GetUsage", "UpdateUsage")
def usage(call):
    plan, p = plan_of(call), asked(call)
    today = f"{now():%Y-%m-%d}"
    start, end = p.get("startDate", today), p.get("endDate", today)
    return {"usagePlanId": plan["id"], "startDate": start, "endDate": end, "items": {}}


# --- certificates of clients, and links into a private network --------------------------------------------------------


def certificate_of(call):
    found = things(call, "certificates").get(call.uri["clientcertificate_id"])
    if found is None:
        raise missing("Invalid Client Certificate identifier specified")
    return found


# from the documentation
@instead(REST, "GenerateClientCertificate")
def generate_client_certificate(call):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    start, key = moment(), rsa.generate_private_key(65537, 2048)
    names = ((x509.NameOID.COUNTRY_NAME, "US"), (x509.NameOID.COMMON_NAME, "ApiGateway"))
    who = x509.Name([x509.NameAttribute(kind, value) for kind, value in names])
    end = start + timedelta(days=365)
    made = x509.CertificateBuilder().subject_name(who).issuer_name(who).public_key(key.public_key())
    made = made.serial_number(x509.random_serial_number()).not_valid_before(start).not_valid_after(end)
    pem = made.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode()
    c = {"clientCertificateId": made_up(6), "pemEncodedCertificate": pem, "createdDate": start, "expirationDate": end}
    c.update(asked(call))
    things(call, "certificates")[c["clientCertificateId"]] = c
    return said(c)


# from the documentation
@instead(REST, "GetClientCertificate")
def get_client_certificate(call):
    return said(certificate_of(call))


# from the documentation
@instead(REST, "GetClientCertificates")
def get_client_certificates(call):
    return listed(call, [said(c) for c in things(call, "certificates").values()])


# from the documentation
@instead(REST, "UpdateClientCertificate")
def update_client_certificate(call):
    c = certificate_of(call)
    c.update(patch(call, c, ("clientCertificateId", "pemEncodedCertificate", "createdDate", "expirationDate", "tags")))
    return said(c)


# from the documentation
@instead(REST, "DeleteClientCertificate")
def delete_client_certificate(call):
    id_ = certificate_of(call)["clientCertificateId"]
    for x in things(call, "rest").values():
        if any(s.get("clientCertificateId") == id_ for s in x["stages"].values()):  # words not checked
            raise bad(f"Client certificate {id_} is still in use by a stage")
    del things(call, "certificates")[id_]
    return {}


def link_of(call):
    found = things(call, "links").get(call.uri["vpclink_id"])
    if found is None:
        raise missing("Invalid Vpc Link identifier specified")
    return found


def show_link(link):
    out = {k: v for k, v in link.items() if k != "created"}
    if link["status"] == "PENDING" and ready(link):
        out.update(status="AVAILABLE", statusMessage="Your vpc link is ready for use")
    return said(out)


# from the documentation
@instead(REST, "CreateVpcLink")
def create_vpc_link(call):
    p, link = asked(call), {"id": made_up(6), "status": "PENDING", "statusMessage": "Your vpc link is being created"}
    link.update(p, created=now())
    have = getattr(backend("elbv2", call.region), "load_balancers", {})
    if any(a not in have for a in p["targetArns"]):  # AWS finds out later, words not checked
        link.update(status="FAILED", statusMessage="NLB is not found: " + ", ".join(p["targetArns"]))
    things(call, "links")[link["id"]] = link
    return show_link(link)


# from the documentation
@instead(REST, "GetVpcLink")
def get_vpc_link(call):
    return show_link(link_of(call))


# from the documentation
@instead(REST, "GetVpcLinks")
def get_vpc_links(call):
    return listed(call, [show_link(x) for x in things(call, "links").values()])


# from the documentation
@instead(REST, "UpdateVpcLink")
def update_vpc_link(call):
    link = link_of(call)
    link.update(patch(call, link, ("id", "targetArns", "status", "statusMessage", "tags")))
    return show_link(link)


def rest_links(call, id_):
    """Methods that use a link, in the words of AWS: [Method:Resource:Stage]."""
    return [
        f"{verb}:{r['id']}:{x['facts']['id']}"
        for x in things(call, "rest").values()
        for r, verb, m in methods(x)
        if m["integration"] and m["integration"]["facts"].get("connectionId") == id_
    ]


# from the documentation
@instead(REST, "DeleteVpcLink")
def delete_vpc_link(call):
    id_ = link_of(call)["id"]
    if rest_links(call, id_):
        raise bad(
            f"Cannot delete vpc link. Vpc link '{id_}', is referenced in [{', '.join(rest_links(call, id_))}] in format of "
            "[Method:Resource:Stage]."
        )
    del things(call, "links")[id_]
    return {}


# --- custom domain names, for both kinds. All from the documentation --------------------------------------------------


def domain(call, name=None, id_=None):
    p = asked(call)
    name, id_ = name or p["domainName" if call.service == REST else "DomainName"], id_ or p.get("domainNameId")
    found = things(call, "domains").get(f"{name}+{id_}" if id_ else name)
    if found is None:
        if call.service == HTTP:
            raise missing("The domain name resource specified in the request was not found.")
        raise missing("Invalid domain name identifier specified")
    return found


def known_certificate(call, arn, region=None):
    """A certificate of this account must exist, for a domain name in the whole world in us-east-1."""
    if not arn or f":{ACCOUNT}:certificate/" not in arn:
        return
    if arn.split(":")[3] != region or arn not in backend("acm", region)._certificates:  # words not checked
        raise bad(f"Invalid certificate ARN: {arn}. Certificate must be in '{region}'.")


def check_domain(call, d):
    private = d["endpointConfiguration"]["types"] == ["PRIVATE"]
    known_certificate(call, d.get("certificateArn"), call.region if private else "us-east-1")
    known_certificate(call, d.get("regionalCertificateArn"), call.region)
    known_certificate(call, d.get("ownershipVerificationCertificateArn"), call.region)
    given = ("certificateArn", "regionalCertificateArn", "certificateUploadDate", "regionalCertificateName")
    if not any(d.get(k) for k in given):
        raise bad("A certificate is required for a custom domain name")  # words not checked


def addresses(call, d):
    """The names that a DNS record points to."""
    types = d["endpointConfiguration"]["types"]
    if "REGIONAL" in types:
        d.setdefault("regionalDomainName", f"d-{made_up(10)}.execute-api.{call.region}.amazonaws.com")
        d.setdefault("regionalHostedZoneId", ZONES.get(call.region, ZONES["us-east-1"]))
    if "EDGE" in types:
        d.setdefault("distributionDomainName", f"d{made_up(13)}.cloudfront.net")
        d.setdefault("distributionHostedZoneId", CLOUDFRONT_ZONE)


def new_domain(call, d):
    types, name = d["endpointConfiguration"]["types"], d["domainName"]
    if types == ["PRIVATE"]:
        d["domainNameId"] = made_up(10)
        d["domainNameArn"] = f"arn:aws:apigateway:{call.region}:{ACCOUNT}:/domainnames/{name}+{d['domainNameId']}"
        name = f"{name}+{d['domainNameId']}"
    else:
        d["domainNameArn"] = f"arn:aws:apigateway:{call.region}::/domainnames/{name}"
    if name in things(call, "domains"):
        if call.service == HTTP:
            raise conflict("The domain name resource already exists.")
        raise bad("The domain name you provided already exists.")
    d = {"domainNameStatus": "AVAILABLE", "securityPolicy": "TLS_1_2", "routingMode": "API_MAPPING_ONLY", **d}
    check_domain(call, d)
    addresses(call, d)
    d.update(mappings={}, rules={})
    things(call, "domains")[name] = d
    return d


def show_domain(d):
    return said({k: v for k, v in d.items() if k not in ("mappings", "rules")})


@instead(REST, "CreateDomainName")
def create_domain_name(call):
    p = asked(call)
    d = {k: v for k, v in p.items() if k not in ("certificateBody", "certificatePrivateKey", "certificateChain")}
    d["endpointConfiguration"] = endpoint(p.get("endpointConfiguration"))
    if "certificateBody" in p or "certificateArn" in p:
        d["certificateUploadDate"] = moment()
    return show_domain(new_domain(call, d))


@instead(REST, "GetDomainName")
def get_domain_name(call):
    return show_domain(domain(call))


@instead(REST, "GetDomainNames")
def get_domain_names(call):
    return listed(call, [show_domain(d) for d in things(call, "domains").values()])


@instead(REST, "UpdateDomainName")
def update_domain_name(call):
    d = domain(call)
    fresh = patch(call, d, ("domainName", "domainNameId", "domainNameArn", "domainNameStatus", "tags"))
    if fresh.get("certificateArn") != d.get("certificateArn"):
        fresh["certificateUploadDate"] = moment()
    if not (fresh.get("mutualTlsAuthentication") or {}).get("truststoreUri"):
        fresh.pop("mutualTlsAuthentication", None)
    check_domain(call, fresh)
    addresses(call, fresh)
    d.clear()
    d.update(fresh)
    return show_domain(d)


@instead(REST, "DeleteDomainName")
@instead(HTTP, "DeleteDomainName")
def delete_domain_name(call):
    d, all_ = domain(call), things(call, "domains")
    del all_[next(k for k, v in all_.items() if v is d)]
    return {}


def known_stage(call, p):
    """The API of a mapping, of any kind, and its stage."""
    api, stage = p.get("ApiId"), p.get("Stage")
    found = (
        things(call, "rest").get(api) if call.service == REST else apis(call).get(api) or things(call, "rest").get(api)
    )
    if found is None:
        raise (
            bad("Invalid REST API identifier specified")
            if call.service == REST
            else missing(f"Invalid API identifier specified {api}")
        )
    if stage and stage not in found["stages"]:
        raise bad("Invalid stage identifier specified")


def new_mapping(call, d, key, api, stage):
    known_stage(call, {"ApiId": api, "Stage": stage})
    if any(m["ApiMappingKey"] == key for m in d["mappings"].values()):
        if call.service == HTTP:  # words not checked
            raise conflict("The ApiMapping key already exists for this domain name")
        raise conflict("Base path already exists for this domain name")
    m = {"ApiMappingId": made_up(6), "ApiMappingKey": key, "ApiId": api, "Stage": stage}
    d["mappings"][m["ApiMappingId"]] = m
    return m


def base_path(call):
    key = call.uri["base_path"].replace("(none)", "")
    for m in domain(call)["mappings"].values():
        if m["ApiMappingKey"] == key:
            return m
    raise missing("Invalid base path mapping identifier specified")


def show_base_path(m):
    return said({"basePath": m["ApiMappingKey"] or "(none)", "restApiId": m["ApiId"], "stage": m["Stage"]})


def one_step(path):
    if "/" in path:
        raise bad(
            "API Gateway V1 doesn't support the slash character (/) in base path mappings. "
            "To create a multi-level base path mapping, use API Gateway V2."
        )


@instead(REST, "CreateBasePathMapping")
def create_base_path_mapping(call):
    p = asked(call)
    path = p.get("basePath", "").replace("(none)", "")
    one_step(path)
    return show_base_path(new_mapping(call, domain(call), path, p["restApiId"], p.get("stage")))


@instead(REST, "GetBasePathMapping")
def get_base_path_mapping(call):
    return show_base_path(base_path(call))


@instead(REST, "GetBasePathMappings")
def get_base_path_mappings(call):
    return listed(call, [show_base_path(m) for m in domain(call)["mappings"].values()])


@instead(REST, "UpdateBasePathMapping")
def update_base_path_mapping(call):
    m = base_path(call)
    fresh = patch(call, show_base_path(m))
    path = (fresh.get("basePath") or "").replace("(none)", "")
    one_step(path)
    known_stage(call, {"ApiId": fresh["restApiId"], "Stage": fresh.get("stage")})
    if any(o is not m and o["ApiMappingKey"] == path for o in domain(call)["mappings"].values()):
        raise conflict("Base path already exists for this domain name")
    m.update(ApiMappingKey=path, ApiId=fresh["restApiId"], Stage=fresh.get("stage"))
    return show_base_path(m)


@instead(REST, "DeleteBasePathMapping")
def delete_base_path_mapping(call):
    del domain(call)["mappings"][base_path(call)["ApiMappingId"]]
    return {}


@instead(REST, "CreateDomainNameAccessAssociation")
def create_access_association(call):
    p = asked(call)
    if not any(d["domainNameArn"] == p["domainNameArn"] for d in things(call, "domains").values()):
        raise missing("Invalid domain name identifier specified")
    name = p["domainNameArn"].rpartition("/")[2]
    arn = f"arn:aws:apigateway:{call.region}:{ACCOUNT}:/domainnameaccessassociations/domainname/{name}/vpcesource/"
    arn += p["accessAssociationSource"]
    if arn in things(call, "access"):  # words not checked
        raise conflict("A domain name access association already exists for this source")
    things(call, "access")[arn] = {"domainNameAccessAssociationArn": arn, **p}
    return said(things(call, "access")[arn])


@instead(REST, "GetDomainNameAccessAssociations")
def get_access_associations(call):
    return listed(call, [said(a) for a in things(call, "access").values()])


@instead(REST, "DeleteDomainNameAccessAssociation", "RejectDomainNameAccessAssociation")
def delete_access_association(call):
    if things(call, "access").pop(asked(call)["domainNameAccessAssociationArn"], None) is None:
        raise missing("Invalid domain name access association identifier specified")  # words not checked
    return {}


# --- tags -------------------------------------------------------------------------------------------------------------

TAGGED = {  # in the ARN: the shelf
    "restapis": "rest",
    "apis": "apis",
    "apikeys": "keys",
    "usageplans": "plans",
    "clientcertificates": "certificates",
    "domainnames": "domains",
}


def tags_of(call):
    """The facts of the thing with this ARN, and the name of its field with tags."""
    p = asked(call)
    arn = p.get("resourceArn") or p.get("ResourceArn")
    kind, _, id_ = arn.split(":", 5)[-1].lstrip("/").partition("/")
    id_, _, stage = id_.partition("/stages/")
    field = "Tags" if kind == "apis" or call.service == HTTP and kind == "vpclinks" else "tags"
    if kind == "domainnameaccessassociations":
        found = things(call, "access").get(arn)
    elif kind == "vpclinks":
        found = things(call, "links2" if call.service == HTTP else "links").get(id_)
    else:
        found = things(call, TAGGED.get(kind, "nothing")).get(id_)
    if found and stage:
        found = found["stages"].get(stage)
    elif found and kind in ("restapis", "apis"):
        found = found["facts"]
    if found is None:
        raise missing("Invalid resource identifier specified")
    if not isinstance(found.get(field), dict):
        found[field] = {}
    return found[field], p


# from the documentation
@instead(REST, "TagResource")
@instead(HTTP, "TagResource")
def tag_resource(call):
    tags, p = tags_of(call)
    tags.update(p.get("tags") or p.get("Tags") or {})
    return {}


# from the documentation
@instead(REST, "UntagResource")
@instead(HTTP, "UntagResource")
def untag_resource(call):
    tags, p = tags_of(call)
    for key in p.get("tagKeys") or p.get("TagKeys") or []:
        tags.pop(key, None)
    return {}


# from the documentation
@instead(REST, "GetTags")
@instead(HTTP, "GetTags")
def get_tags(call):
    return {"tags" if call.service == REST else "Tags": dict(tags_of(call)[0])}


# --- OpenAPI, REST APIs. All from the documentation -------------------------------------------------------------------


def readable(text):
    """The document as data, JSON or YAML."""
    try:
        doc = yaml.safe_load(text)
        if not isinstance(doc, dict):
            raise ValueError
        return json.loads(json.dumps(doc, default=str))
    except (ValueError, yaml.YAMLError):
        raise bad("Unable to parse API definition because of a malformed document") from None  # words not checked


def followed(doc, thing):
    """What a $ref stands for."""
    if isinstance(thing, dict) and "$ref" in thing:
        for name in steps(thing["$ref"].lstrip("#")):
            doc = doc.get(name) or {}
        return doc
    return thing or {}


def last(ref):
    return (ref or {}).get("$ref", "").rpartition("/")[2]


def schemes(doc):
    return doc.get("securityDefinitions") or (doc.get("components") or {}).get("securitySchemes") or {}


def operations(doc):
    for path, item in (doc.get("paths") or {}).items():
        for verb, op in item.items():
            if verb.lower() in VERBS:
                yield path, "ANY" if verb == ANY else verb.upper(), op, item.get("parameters") or []


def import_rest(call, x, doc, clear):
    if not str(doc.get("swagger") or doc.get("openapi") or "").startswith(("2", "3")):  # words not checked
        raise bad("Invalid OpenAPI input: the version must be swagger 2.0 or openapi 3.0")
    facts = x["facts"]
    if clear:
        root = x["resources"][facts["rootResourceId"]]
        root["methods"] = {}
        x.update(resources={root["id"]: root}, models={}, validators={}, authorizers={}, answers={}, docs={})
    info, end = doc.get("info") or {}, doc.get("x-amazon-apigateway-endpoint-configuration") or {}
    for server in doc.get("servers") or []:
        end = {**end, **(server.get("x-amazon-apigateway-endpoint-configuration") or {})}
    for name, value in {
        "name": info.get("title"),
        "description": info.get("description"),
        "version": str(info["version"]) if info.get("version") else None,
        "apiKeySource": doc.get("x-amazon-apigateway-api-key-source"),
        "binaryMediaTypes": doc.get("x-amazon-apigateway-binary-media-types"),
        "minimumCompressionSize": doc.get("x-amazon-apigateway-minimum-compression-size"),
        "securityPolicy": doc.get("x-amazon-apigateway-security-policy"),
        "policy": json.dumps(doc["x-amazon-apigateway-policy"]) if doc.get("x-amazon-apigateway-policy") else None,
        "disableExecuteApiEndpoint": end.get("disableExecuteApiEndpoint"),
    }.items():
        if value is not None:
            facts[name] = value
    if end.get("vpcEndpointIds"):
        facts["endpointConfiguration"]["vpcEndpointIds"] = end["vpcEndpointIds"]
    for tag in doc.get("tags") or []:
        if "x-amazon-apigateway-tag-value" in tag:
            facts.setdefault("tags", {})[tag["name"]] = tag["x-amazon-apigateway-tag-value"]
    for name, schema in (doc.get("definitions") or (doc.get("components") or {}).get("schemas") or {}).items():
        put_model(x, {"name": name, "schema": json.dumps(schema), "contentType": "application/json"})
    names = {}
    for name, v in (doc.get("x-amazon-apigateway-request-validators") or {}).items():
        names[name] = new_validator(call, x, {"name": name, **v})["id"]
    guards = {name: import_guard(call, x, name, s) for name, s in schemes(doc).items()}
    for kind, answer in (doc.get("x-amazon-apigateway-gateway-responses") or {}).items():
        p = {**answer, "statusCode": str(answer["statusCode"])} if answer.get("statusCode") else answer
        new_gateway(x, kind, some(p, "statusCode", "responseParameters", "responseTemplates"))
    if doc.get("x-amazon-apigateway-documentation"):
        import_parts(x, doc)
    for path, verb, op, shared in operations(doc):
        import_method(call, x, doc, resource_at(x, path), verb, op, shared, names, guards)


def import_guard(call, x, name, scheme):
    """(type, id of the authorizer) of a way to sign in."""
    auth = scheme.get("x-amazon-apigateway-authorizer")
    if not auth:
        return ("AWS_IAM" if scheme.get("x-amazon-apigateway-authtype") == "awsSigv4" else "KEY"), None
    p = {k: v for k, v in auth.items() if k in call.model.shape_for("Authorizer").members and k != "id"}
    p.update(name=name, type=auth["type"].upper())
    if scheme.get("name") and p["type"] != "REQUEST":
        p.setdefault("identitySource", "method.request.header." + scheme["name"])
    if "authorizerResultTtlInSeconds" in p:
        p["authorizerResultTtlInSeconds"] = int(p["authorizerResultTtlInSeconds"])
    same = next((a for a in x["authorizers"].values() if a["name"] == name), None)
    if same:
        same.update(p)
    else:
        same = new_authorizer(call, x, p)
    return "COGNITO_USER_POOLS" if p["type"] == "COGNITO_USER_POOLS" else "CUSTOM", same["id"]


def resource_at(x, path):
    at = x["resources"][x["facts"]["rootResourceId"]]
    for part in filter(None, path.split("/")):
        have = (r for r in x["resources"].values() if r.get("parentId") == at["id"] and r["pathPart"] == part)
        r = next(have, None)
        if r is None:
            r = {"id": made_up(6), "methods": {}}
            place(x, r, at, part)
            x["resources"][r["id"]] = r
        at = r
    return at


def import_method(call, x, doc, r, verb, op, shared, names, guards):
    facts = {"httpMethod": verb, "authorizationType": "NONE", "apiKeyRequired": False}
    facts["operationName"] = op.get("operationId")
    for need in op.get("security", doc.get("security")) or []:
        for name, scopes in need.items():
            kind, id_ = guards.get(name, ("NONE", None))
            if kind == "KEY":
                facts["apiKeyRequired"] = True
            else:
                facts.update(authorizationType=kind, authorizerId=id_, authorizationScopes=scopes)
    own = (op.get("x-amazon-apigateway-auth") or {}).get("type")
    if own:
        facts["authorizationType"] = own.upper()
    name = op.get("x-amazon-apigateway-request-validator") or doc.get("x-amazon-apigateway-request-validator")
    facts["requestValidatorId"] = names.get(name)
    where, asked_, wanted = {"query": "querystring", "path": "path", "header": "header"}, {}, {}
    for p in [followed(doc, p) for p in [*shared, *(op.get("parameters") or [])]]:
        if p.get("in") in where:
            asked_[f"method.request.{where[p['in']]}.{p['name']}"] = bool(p.get("required"))
        elif p.get("in") == "body" and last(p.get("schema")):
            for kind in op.get("consumes") or doc.get("consumes") or ["application/json"]:
                wanted[kind] = last(p["schema"])
    for kind, media in (followed(doc, op.get("requestBody")).get("content") or {}).items():
        if last(media.get("schema")):
            wanted[kind] = last(media["schema"])
    facts.update(requestParameters=asked_, requestModels=wanted)
    m = {"facts": facts, "answers": {}, "integration": None}
    for code, a in (op.get("responses") or {}).items():
        if not str(code).isdigit():
            continue
        a = followed(doc, a)
        kinds = {k: v.get("schema") for k, v in (a.get("content") or {}).items()}
        if a.get("schema"):
            kinds = {k: a["schema"] for k in op.get("produces") or doc.get("produces") or ["application/json"]}
        m["answers"][str(code)] = {
            "statusCode": str(code),
            "responseParameters": {"method.response.header." + h: False for h in a.get("headers") or {}},
            "responseModels": {k: last(v) for k, v in kinds.items() if last(v)},
        }
    behind = op.get("x-amazon-apigateway-integration")
    if behind:
        members = call.model.shape_for("Integration").members
        i = {k: v for k, v in behind.items() if k in members and k != "integrationResponses"}
        i.setdefault("cacheNamespace", r["id"])
        i.setdefault("cacheKeyParameters", [])
        i.setdefault("passthroughBehavior", "WHEN_NO_MATCH")
        i.setdefault("responseTransferMode", "BUFFERED")
        i.update(type=behind["type"].upper(), timeoutInMillis=int(behind.get("timeoutInMillis") or 29000))
        i["passthroughBehavior"] = i["passthroughBehavior"].upper()
        check_integration(call, i)
        m["integration"] = {"facts": i, "answers": {}}
        for pattern, a in (behind.get("responses") or {}).items():
            code = str(a["statusCode"])
            more = some(a, "responseParameters", "responseTemplates", "contentHandling")
            chosen = None if pattern == "default" else pattern
            m["integration"]["answers"][code] = {"statusCode": code, "selectionPattern": chosen, **more}
    check_method(x, facts)
    r["methods"][verb] = m


@instead(REST, "ImportRestApi")
def import_rest_api(call):
    x = new_rest(call, {"name": "import"})
    p = asked(call)
    kinds = (p.get("parameters") or {}).get("endpointConfigurationTypes")
    if kinds:
        x["facts"]["endpointConfiguration"] = endpoint({"types": kinds.split(",")})
    import_rest(call, x, readable(call.body), False)
    things(call, "rest")[x["facts"]["id"]] = x
    return show_rest(x)


@instead(REST, "PutRestApi")
def put_rest_api(call):
    old, doc = rest(call), readable(call.body)
    x = deepcopy(old)  # a mistake in the document changes nothing
    import_rest(call, x, doc, asked(call).get("mode") != "merge")
    old.update(x)
    return show_rest(old)


def written(doc, kind):
    """The document as text, and what kind of text it is."""
    if "yaml" in (kind or "").lower():
        return yaml.safe_dump(doc, sort_keys=False).encode(), "application/yaml"
    return json.dumps(doc, indent=2).encode(), "application/json"


@instead(REST, "GetExport")
def get_export(call):
    x, p = rest(call), asked(call)
    stage, new = stage_of(x, p["stageName"]), p["exportType"] == "oas30"
    if p["exportType"] not in ("oas30", "swagger"):
        raise bad("Invalid export type specified. Must be one of [oas30, swagger]")  # words not checked
    host = f"{x['facts']['id']}.execute-api.{call.region}.amazonaws.com"
    info = {
        "title": x["facts"]["name"],
        "version": x["facts"].get("version") or f"{stage['createdDate']:%Y-%m-%dT%H:%M:%SZ}",
    }
    if x["facts"].get("description"):
        info["description"] = x["facts"]["description"]
    more = "integrations" in (p.get("parameters") or {}).get("extensions", "")
    way = {}
    for r, verb, m in methods(x):
        op = {"responses": {c: {"description": f"{c} response"} for c in m["answers"]}}
        if new and not m["answers"]:
            op["responses"] = {"default": {"description": "Default response"}}
        for name, need in (m["facts"].get("requestParameters") or {}).items():
            _, _, kind, name = name.split(".", 3)
            param = {"name": name, "in": "query" if kind == "querystring" else kind, "required": need}
            op.setdefault("parameters", []).append(
                {**param, **({"schema": {"type": "string"}} if new else {"type": "string"})}
            )
        if m["facts"]["apiKeyRequired"]:
            op["security"] = [{"api_key": []}]
        if more and m["integration"]:
            behind = show_integration(m["integration"])
            answers = behind.pop("integrationResponses", {}).values()
            behind["responses"] = {a.get("selectionPattern") or "default": some(a, "statusCode") for a in answers}
            op["x-amazon-apigateway-integration"] = {k: v for k, v in behind.items() if v != []}
        way.setdefault(r["path"], {})[ANY if verb == "ANY" else verb.lower()] = op
    schemas = {name: json.loads(m.get("schema") or "{}") for name, m in x["models"].items()}
    key = {"api_key": {"type": "apiKey", "name": "x-api-key", "in": "header"}}
    if new:
        base = {"url": f"https://{host}/{{basePath}}", "variables": {"basePath": {"default": p["stageName"]}}}
        doc = {"openapi": "3.0.1", "info": info, "servers": [base], "paths": way}
        doc["components"] = {"schemas": schemas, "securitySchemes": key}
    else:
        doc = {"swagger": "2.0", "info": info, "host": host, "basePath": "/" + p["stageName"], "schemes": ["https"]}
        doc.update(paths=way, securityDefinitions=key, definitions=schemas)
    text, kind = written(doc, p.get("accepts"))
    file = f"{p['exportType']}_{now():%Y-%m-%dT%H:%M:%S}Z.{kind.rpartition('/')[2]}"
    return {"body": text, "contentType": kind, "contentDisposition": f'attachment; filename="{file}"'}


SDKS = {  # id: (name, what must be told)
    "android": ("Android", ["groupId", "artifactId", "artifactVersion", "invokerPackage"]),
    "java": ("Java SDK", ["serviceName", "javaPackageName"]),
    "javascript": ("JavaScript", []),
    "objectivec": ("iOS (Objective-C)", ["classPrefix"]),
    "ruby": ("Ruby", ["serviceName"]),
    "swift": ("iOS (Swift)", ["classPrefix"]),
}


def show_sdk(id_):
    name, needs = SDKS[id_]
    about = [{"name": n, "friendlyName": n, "description": n, "required": True} for n in needs]
    return {"id": id_, "friendlyName": name, "configurationProperties": about}


@instead(REST, "GetSdkTypes")
def get_sdk_types(call):
    return listed(call, [show_sdk(id_) for id_ in SDKS])


@instead(REST, "GetSdkType")
def get_sdk_type(call):
    if call.uri["sdktype_id"] not in SDKS:
        raise missing("Invalid SDK type specified")  # words not checked
    return show_sdk(call.uri["sdktype_id"])


@instead(REST, "GetSdk")
def get_sdk(call):
    """A real zip file, but without a real program in it."""
    kind = call.uri["sdk_type"]
    stage_of(rest(call), call.uri["stage_name"])
    if kind not in SDKS:
        raise bad("Invalid SDK type specified")  # words not checked
    gone = [n for n in SDKS[kind][1] if n not in (asked(call).get("parameters") or {})]
    if gone:
        raise bad(f"Missing required SDK parameter: {gone[0]}")  # words not checked
    with zipfile.ZipFile(data := io.BytesIO(), "w") as z:
        z.writestr("README.md", f"# SDK of the API {call.uri['restapi_id']}\n")
    file = f"{kind}_{now():%Y-%m-%dT%H-%M-%S}Z.zip"
    disposition = f'attachment; filename="{file}"'
    return {"body": data.getvalue(), "contentType": "application/octet-stream", "contentDisposition": disposition}


# --- HTTP and WebSocket APIs ------------------------------------------------------------------------------------------

KINDS = {  # word: (its id, how long the id is)
    "Authorizer": ("AuthorizerId", 6),
    "Integration": ("IntegrationId", 7),
    "Route": ("RouteId", 7),
    "Model": ("ModelId", 6),
    "Deployment": ("DeploymentId", 6),
}
MERGED = {"RequestParameters", "ResponseParameters", "RouteSettings", "StageVariables"}  # a change names only some keys
DEPLOY = 2  # seconds until a stage with auto-deploy has the change


def apis(call):
    return things(call, "apis")


def api_of(call):
    id_ = call.uri["apiId"]
    if id_ not in apis(call):
        raise missing(f"Invalid API identifier specified {id_}")
    return apis(call)[id_]


def tidied(facts):
    """AWS leaves out empty lists, also inside of other fields."""
    cors = facts.get("CorsConfiguration")
    return {**facts, "CorsConfiguration": said(cors)} if cors else facts


def show_api(x):
    return said(tidied(x["facts"]))


def new_api(call, p):
    socket, id_ = p["ProtocolType"] == "WEBSOCKET", made_up(10)
    if p["ProtocolType"] not in ("HTTP", "WEBSOCKET"):
        raise bad("Invalid protocol specified. Must be one of [HTTP, WEBSOCKET]")
    if socket and not p.get("RouteSelectionExpression"):
        raise bad("RouteSelectionExpression is a required field for WEBSOCKET protocol")  # words not checked
    if socket and (p.get("CorsConfiguration") or p.get("Target")):  # words not checked
        raise bad("CORS and quick create are only supported for HTTP protocol APIs")
    facts = {
        "ApiId": id_,
        "IpAddressType": "ipv4",
        "RouteSelectionExpression": "$request.method $request.path",
        "ApiKeySelectionExpression": "$request.header.x-api-key",
        "ApiEndpoint": f"{'wss' if socket else 'https'}://{id_}.execute-api.{call.region}.amazonaws.com",
        "CreatedDate": moment(),
        "DisableExecuteApiEndpoint": False,
        **{k: v for k, v in p.items() if k not in ("Target", "RouteKey", "CredentialsArn")},
    }
    return {"facts": facts, "stages": {}, **{word: {} for word in KINDS}}


@instead(HTTP, "CreateApi")
def create_api(call):
    p = asked(call)
    x = new_api(call, p)
    if p.get("Target"):  # everything in one step, from the documentation
        lambda_ = p["Target"].startswith("arn:")
        i = {"IntegrationType": "AWS_PROXY" if lambda_ else "HTTP_PROXY", "IntegrationUri": p["Target"]}
        i.update(PayloadFormatVersion="2.0" if lambda_ else "1.0", CredentialsArn=p.get("CredentialsArn"))
        if not lambda_:
            i["IntegrationMethod"] = "ANY"
        i = put(call, x, "Integration", {**i, "ApiGatewayManaged": True})
        target = "integrations/" + i["IntegrationId"]
        put(
            call, x, "Route", {"RouteKey": p.get("RouteKey") or "$default", "Target": target, "ApiGatewayManaged": True}
        )
        x["stages"]["$default"] = new_http_stage(
            {"StageName": "$default", "AutoDeploy": True, "ApiGatewayManaged": True}
        )
    apis(call)[x["facts"]["ApiId"]] = x
    return show_api(x)


@instead(HTTP, "GetApi")
def get_api(call):
    return show_api(api_of(call))


@instead(HTTP, "GetApis")
def get_apis(call):
    return listed(call, [show_api(x) for x in apis(call).values()])


def merged(old, new, whole=()):
    """A change of a part: what is not named stays, and an empty text takes a value away."""
    out = deepcopy(old)
    for k, v in new.items():
        if k in MERGED and k not in whole:
            both = {**(out.get(k) or {}), **v}
            out[k] = {n: x for n, x in both.items() if x not in ("", {}, None)}
        else:
            out[k] = v
    return {k: v for k, v in out.items() if v not in ("", None, {}, []) or k in ("RouteSettings", "StageVariables")}


@instead(HTTP, "UpdateApi")
def update_api(call):
    x, p = api_of(call), asked(call)
    x["facts"] = merged(x["facts"], {k: v for k, v in p.items() if k not in ("Target", "RouteKey", "CredentialsArn")})
    for word, change_ in (  # from the documentation: an API that was made in one step
        ("Integration", {"IntegrationUri": p.get("Target"), "CredentialsArn": p.get("CredentialsArn")}),
        ("Route", {"RouteKey": p.get("RouteKey")}),
    ):
        for own in x[word].values():
            if own["facts"].get("ApiGatewayManaged"):
                own["facts"].update({k: v for k, v in change_.items() if v})
    touched(x)
    call.written = partial(call.written, status=201)  # the model says 200, but AWS answers 201
    return show_api(x)


@instead(HTTP, "DeleteApi")
def delete_api(call):
    id_ = api_of(call)["facts"]["ApiId"]
    if mapped(call, id_):  # words not checked
        raise bad("Please remove all API mappings related to the API in your account before deleting the API.")
    del apis(call)[id_]
    return {}


# from the documentation
@instead(HTTP, "DeleteCorsConfiguration")
def delete_cors(call):
    api_of(call)["facts"].pop("CorsConfiguration", None)
    return {}


# --- what belongs to an API -------------------------------------------------------------------------------------------


def is_socket(x):
    return x["facts"]["ProtocolType"] == "WEBSOCKET"


def first_facts(x, word, p):
    """What AWS fills in."""
    if word == "Route":
        return {"ApiKeyRequired": False, "AuthorizationType": "NONE", **p}
    if word == "Integration":
        out = {"ConnectionType": "INTERNET", "TimeoutInMillis": 29000 if is_socket(x) else 30000, **p}
        if p["IntegrationType"] == "AWS_PROXY" and not p.get("IntegrationSubtype") or p["IntegrationType"] == "AWS":
            out.setdefault("IntegrationMethod", "POST")
        if is_socket(x):  # from the documentation
            out.setdefault("PassthroughBehavior", "WHEN_NO_MATCH")
            if p["IntegrationType"] in ("AWS", "HTTP", "MOCK"):
                lambda_ = ":lambda:" in (p.get("IntegrationUri") or "")
                about = "body.errorMessage" if lambda_ else "statuscode"
                out["IntegrationResponseSelectionExpression"] = "${integration.response." + about + "}"
        elif not p.get("IntegrationSubtype"):
            out.setdefault("PayloadFormatVersion", "1.0")
        return out
    if word == "Deployment":
        return {"AutoDeployed": False, "CreatedDate": moment(), "DeploymentStatus": "DEPLOYED", **p}
    if word == "Model":
        return {"ContentType": "application/json", **p}
    return p


def check(call, x, word, f, id_=None):
    """What AWS refuses."""
    others = [o["facts"] for i, o in x[word].items() if i != id_]
    if word == "Authorizer":
        if any(o["Name"] == f["Name"] for o in others):  # words not checked
            raise bad(f"Authorizer name must be unique. Authorizer {f['Name']} already exists in this API.")
        if f["AuthorizerType"] == "JWT" and is_socket(x):  # words not checked
            raise bad("JWT authorizers are only supported for HTTP protocol APIs")
        if f["AuthorizerType"] == "REQUEST" and not f.get("AuthorizerUri"):
            raise bad("AuthorizerUri is a required field for REQUEST authorizers")  # words not checked
    if word == "Model":
        if any(o["Name"] == f["Name"] for o in others):  # words not checked
            raise conflict(f"Model with name {f['Name']} already exists for this API")
        try:
            json.loads(f["Schema"])
        except ValueError:
            raise bad("Invalid model schema specified") from None  # words not checked
    if word == "Integration":
        if not is_socket(x) and f["IntegrationType"] not in ("AWS_PROXY", "HTTP_PROXY"):  # words not checked
            raise bad("Only AWS_PROXY and HTTP_PROXY integration types are supported for HTTP protocol APIs")
        if f.get("ConnectionType") == "VPC_LINK":
            link = f.get("ConnectionId")
            if link not in things(call, "links") and link not in things(call, "links2"):
                raise missing(f"Invalid VpcLink identifier specified {link}")  # words not checked
    if word == "Route":
        if any(o["RouteKey"] == f["RouteKey"] for o in others):
            raise conflict(f"Route with key {f['RouteKey']} already exists for this API")
        if not is_socket(x) and not re.fullmatch(
            r"\$default|(ANY|GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) /.*", f["RouteKey"]
        ):
            raise bad(
                "The provided route key is not formatted properly for HTTP protocol. "
                'Format should be "<METHOD> /<PATH>" or "$default"'
            )
        target = (f.get("Target") or "").removeprefix("integrations/")
        if target and target not in x["Integration"]:
            raise missing(f"Invalid Integration identifier specified {target}")  # words not checked
        if f["AuthorizationType"] in ("JWT", "CUSTOM") and f.get("AuthorizerId") not in x["Authorizer"]:
            raise missing(f"Invalid Authorizer identifier specified {f.get('AuthorizerId')}")  # words not checked


def in_use(x, word, id_):
    """What AWS does not delete, because something else needs it. words not checked"""
    for r in (r["facts"] for r in x["Route"].values()):
        if word == "Integration" and r.get("Target") == "integrations/" + id_:
            raise conflict(f"Cannot delete Integration '{id_}' as it is the target of Route '{r['RouteKey']}'")
        if word == "Authorizer" and r.get("AuthorizerId") == id_:
            raise conflict(f"Cannot delete Authorizer '{id_}' as it is referenced by Route '{r['RouteKey']}'")
    if word == "Deployment" and any(s.get("DeploymentId") == id_ for s in x["stages"].values()):
        raise bad("Active stages pointing to this deployment must be moved or deleted")


def put(call, x, word, p):
    name, size = KINDS[word]
    facts = {name: made_up(size), **first_facts(x, word, p)}
    check(call, x, word, facts)
    x[word][facts[name]] = {"facts": facts, "answers": {}}
    touched(x)
    return facts


def part_of(call, word):
    x = api_of(call)
    settle(x)
    id_ = call.uri[KINDS[word][0][0].lower() + KINDS[word][0][1:]]
    if id_ not in x[word]:
        raise missing(f"Invalid {word} identifier specified {id_}")
    return x, id_, x[word][id_]


def http_family(word):
    """The five operations of a kind of thing that belongs to one HTTP or WebSocket API."""

    @instead(HTTP, "Create" + word)
    def create(call):
        x, p = api_of(call), {k: v for k, v in asked(call).items() if k != "ApiId"}
        stage = p.pop("StageName", None)
        if word == "Deployment" and not x["Route"]:
            raise bad("Unable to deploy API because no routes exist in this API")
        if stage and stage not in x["stages"]:
            raise missing("Invalid stage identifier specified")
        facts = put(call, x, word, p)
        if stage:
            x["stages"][stage].update(DeploymentId=facts["DeploymentId"], LastUpdatedDate=moment())
        return said(facts)

    @instead(HTTP, "Get" + word)
    def get(call):
        return said(part_of(call, word)[2]["facts"])

    @instead(HTTP, f"Get{word}s")
    def all_(call):
        settle(api_of(call))
        return listed(call, [said(o["facts"]) for o in api_of(call)[word].values()])

    # from the documentation
    @instead(HTTP, "Update" + word)
    def update(call):
        x, id_, one = part_of(call, word)
        fresh = merged(one["facts"], {k: v for k, v in asked(call).items() if k not in ("ApiId", KINDS[word][0])})
        if word == "Route":
            fresh = {**fresh, "ApiKeyRequired": fresh.get("ApiKeyRequired", False)}
            fresh.setdefault("AuthorizationType", "NONE")
        check(call, x, word, fresh, id_)
        one["facts"] = fresh
        if word != "Deployment":
            touched(x)
        return said(fresh)

    @instead(HTTP, "Delete" + word)
    def delete(call):
        x, id_, _ = part_of(call, word)
        in_use(x, word, id_)
        del x[word][id_]
        if word != "Deployment":
            touched(x)
        return {}


for word_ in KINDS:
    http_family(word_)


# from the documentation
@instead(HTTP, "GetModelTemplate")
def get_http_model_template(call):
    part_of(call, "Model")
    return {"Value": "#set($inputRoot = $input.path('$'))\n{ }"}


# from the documentation
@instead(HTTP, "DeleteRouteRequestParameter")
def delete_route_parameter(call):
    x, _, one = part_of(call, "Route")
    if (one["facts"].get("RequestParameters") or {}).pop(call.uri["requestParameterKey"], None) is None:
        raise missing("Invalid request parameter key specified")  # words not checked
    touched(x)
    return {}


def answers_family(word, name):
    """The answers of a route or an integration, for WebSocket APIs. From the documentation."""
    key, wire = name + "Id", name[0].lower() + name[1:] + "Id"

    def one(call):
        _, _, owner = part_of(call, word)
        if call.uri[wire] not in owner["answers"]:
            raise missing(f"Invalid {name} identifier specified {call.uri[wire]}")
        return owner["answers"], owner["answers"][call.uri[wire]]

    def unique(all_, facts):
        for o in all_.values():
            if o[name + "Key"] == facts[name + "Key"] and o[key] != facts[key]:  # words not checked
                raise conflict(f"{name} with key {facts[name + 'Key']} already exists")

    @instead(HTTP, "Create" + name)
    def create(call):
        x, _, owner = part_of(call, word)
        if not is_socket(x):  # words not checked
            raise bad(f"{name}s are only supported for WEBSOCKET protocol APIs")
        facts = {key: made_up(6), **{k: v for k, v in asked(call).items() if k not in ("ApiId", word + "Id")}}
        unique(owner["answers"], facts)
        owner["answers"][facts[key]] = facts
        return said(facts)

    @instead(HTTP, "Get" + name)
    def get(call):
        return said(one(call)[1])

    @instead(HTTP, f"Get{name}s")
    def all_(call):
        return listed(call, [said(a) for a in part_of(call, word)[2]["answers"].values()])

    @instead(HTTP, "Update" + name)
    def update(call):
        answers, old = one(call)
        fresh = merged(old, {k: v for k, v in asked(call).items() if k not in ("ApiId", word + "Id", key)})
        unique(answers, fresh)
        answers[old[key]] = fresh
        return said(fresh)

    @instead(HTTP, "Delete" + name)
    def delete(call):
        answers, old = one(call)
        del answers[old[key]]
        return {}


answers_family("Route", "RouteResponse")
answers_family("Integration", "IntegrationResponse")


# --- stages, which may deploy every change on their own ---------------------------------------------------------------


def touched(x):
    for s in x["stages"].values():
        if s.get("AutoDeploy"):
            s["due"] = now()


def settle(x):
    """Does the deployments that were due in the meantime."""
    for s in x["stages"].values():
        if not s.get("due") or since(s["due"]) < DEPLOY:
            continue
        when = (s.pop("due") + timedelta(seconds=DEPLOY)).replace(microsecond=0)
        if not x["Route"]:  # words not checked
            why = "Unable to deploy API because no routes exist in this API"
            s["LastDeploymentStatusMessage"] = f"Deployment attempt failed: {why}"
            continue
        id_ = made_up(6)
        about = {"DeploymentId": id_, "AutoDeployed": True, "CreatedDate": when, "DeploymentStatus": "DEPLOYED"}
        about["Description"] = "Automatic deployment triggered by changes to the Api configuration"
        x["Deployment"][id_] = {"facts": about, "answers": {}}
        message = f"Successfully deployed stage with deployment ID '{id_}'"
        s.update(DeploymentId=id_, LastDeploymentStatusMessage=message, LastUpdatedDate=when)


def http_stage(call):
    x = api_of(call)
    settle(x)
    if call.uri["stageName"] not in x["stages"]:
        raise missing("Invalid stage identifier specified")
    return x, x["stages"][call.uri["stageName"]]


def show_http_stage(s):
    return said({k: v for k, v in s.items() if k != "due"}, "RouteSettings", "StageVariables")


def new_http_stage(p):
    s = {
        "DefaultRouteSettings": {"DetailedMetricsEnabled": False},
        "RouteSettings": {},
        "StageVariables": {},
        "AutoDeploy": False,
        "CreatedDate": moment(),
        "LastUpdatedDate": moment(),
        **p,
    }
    return {**s, "due": now()} if s["AutoDeploy"] else s


def check_http_stage(call, x, s):
    if s.get("DeploymentId") and s["DeploymentId"] not in x["Deployment"]:
        raise bad("Deployment id does not exist")  # words not checked
    if s.get("AutoDeploy") and call.params.get("deploymentId"):  # words not checked
        raise bad("DeploymentId cannot be set for a stage with AutoDeploy")
    routes = {r["facts"]["RouteKey"] for r in x["Route"].values()}
    for key in s.get("RouteSettings") or {}:
        if key not in routes:
            raise missing(f"Unable to find Route by key {key} within the provided RouteSettings")
    levels = [s.get("DefaultRouteSettings") or {}, *(s.get("RouteSettings") or {}).values()]
    logs = any(v.get("LoggingLevel") not in (None, "OFF") for v in levels) or s.get("AccessLogSettings")
    if is_socket(x) and logs:
        may_log(call)


@instead(HTTP, "CreateStage")
def create_http_stage(call):
    x, p = api_of(call), {k: v for k, v in asked(call).items() if k != "ApiId"}
    if p["StageName"] in x["stages"]:
        raise conflict("Stage already exists")
    if not re.fullmatch(r"\$default|[A-Za-z0-9_-]{1,128}", p["StageName"]) or is_socket(x) and p["StageName"][0] == "$":
        raise bad("Stage name only allows a-zA-Z0-9_-")  # words not checked
    s = new_http_stage(p)
    check_http_stage(call, x, s)
    x["stages"][p["StageName"]] = s
    return show_http_stage(s)


@instead(HTTP, "GetStage")
def get_http_stage(call):
    return show_http_stage(http_stage(call)[1])


@instead(HTTP, "GetStages")
def get_http_stages(call):
    settle(api_of(call))
    return listed(call, [show_http_stage(s) for s in api_of(call)["stages"].values()])


# from the documentation
@instead(HTTP, "UpdateStage")
def update_http_stage(call):
    x, old = http_stage(call)
    fresh = merged(old, {k: v for k, v in asked(call).items() if k not in ("ApiId", "StageName")})
    check_http_stage(call, x, fresh)
    fresh["LastUpdatedDate"] = moment()
    if fresh.get("AutoDeploy") and not old.get("AutoDeploy"):
        fresh["due"] = now()
    x["stages"][old["StageName"]] = fresh
    return show_http_stage(fresh)


@instead(HTTP, "DeleteStage")
def delete_http_stage(call):
    x, s = http_stage(call)
    if any(m["Stage"] == s["StageName"] for m in mapped(call, x["facts"]["ApiId"])):  # words not checked
        raise bad("Please remove all API mappings related to the stage before deleting it.")
    del x["stages"][s["StageName"]]
    return {}


# from the documentation
@instead(HTTP, "DeleteAccessLogSettings")
def delete_access_logs(call):
    http_stage(call)[1].pop("AccessLogSettings", None)
    return {}


# from the documentation
@instead(HTTP, "DeleteRouteSettings")
def delete_route_settings(call):
    if http_stage(call)[1]["RouteSettings"].pop(call.uri["routeKey"], None) is None:
        raise missing(f"Unable to find Route by key {call.uri['routeKey']} within the provided RouteSettings")
    return {}


# from the documentation
@instead(HTTP, "ResetAuthorizersCache")
def reset_authorizers(call):
    http_stage(call)
    return {}


# --- links into a private network, the second kind. From the documentation --------------------------------------------


def http_link(call):
    id_, all_ = call.uri["vpcLinkId"], things(call, "links2")
    if all_.get(id_, {}).get("deleted") and since(all_[id_]["deleted"]) > WAIT:
        del all_[id_]
    if id_ not in all_:
        raise missing(f"Invalid VpcLink identifier specified {id_}")
    return all_[id_]


def show_http_link(link):
    out = {k: v for k, v in link.items() if k not in ("created", "deleted")}
    out.update(VpcLinkStatus="AVAILABLE", VpcLinkStatusMessage="VPC link is ready to route traffic")
    if link.get("deleted"):
        out.update(VpcLinkStatus="DELETING", VpcLinkStatusMessage="VPC link is being deleted")
    elif not ready(link):
        out.update(VpcLinkStatus="PENDING", VpcLinkStatusMessage="VPC link is provisioning ENIs")
    return said(out, "SecurityGroupIds", "SubnetIds")


@instead(HTTP, "CreateVpcLink")
def create_http_link(call):
    p, ec2 = asked(call), backend("ec2", call.region)
    subnets = {id_ for zone in ec2.subnets.values() for id_ in zone}
    for id_ in p["SubnetIds"]:
        if id_ not in subnets:
            raise bad(f"The subnet ID '{id_}' does not exist")  # words not checked
    for id_ in p.get("SecurityGroupIds") or []:
        if ec2.get_security_group_from_id(id_) is None:
            raise bad(f"The security group '{id_}' does not exist")  # words not checked
    link = {"VpcLinkId": made_up(6), "CreatedDate": moment(), "VpcLinkVersion": "V2", "SecurityGroupIds": [], **p}
    things(call, "links2")[link["VpcLinkId"]] = {**link, "created": now()}
    return show_http_link(things(call, "links2")[link["VpcLinkId"]])


@instead(HTTP, "GetVpcLink")
def get_http_link(call):
    return show_http_link(http_link(call))


@instead(HTTP, "GetVpcLinks")
def get_http_links(call):
    return listed(call, [show_http_link(x) for x in things(call, "links2").values()])


@instead(HTTP, "UpdateVpcLink")
def update_http_link(call):
    link = http_link(call)
    link.update(some(asked(call), "Name"))
    return show_http_link(link)


@instead(HTTP, "DeleteVpcLink")
def delete_http_link(call):
    link = http_link(call)
    id_ = link["VpcLinkId"]
    users = [
        f"{x['facts']['ApiId']}/{i['facts']['IntegrationId']}"
        for x in apis(call).values()
        for i in x["Integration"].values()
        if i["facts"].get("ConnectionId") == id_
    ]
    if users or rest_links(call, id_):  # words not checked
        raise conflict(f"VpcLink '{id_}' is still in use by integrations: {', '.join(users or rest_links(call, id_))}")
    link["deleted"] = now()
    return {}


# --- custom domain names in the form of HTTP APIs. From the documentation ---------------------------------------------


def show_http_domain(d):
    regional = "REGIONAL" in d["endpointConfiguration"]["types"]
    config = {
        "ApiGatewayDomainName": d.get("regionalDomainName" if regional else "distributionDomainName"),
        "CertificateArn": d.get("regionalCertificateArn" if regional else "certificateArn"),
        "CertificateName": d.get("regionalCertificateName" if regional else "certificateName"),
        "CertificateUploadDate": d.get("certificateUploadDate"),
        "DomainNameStatus": d["domainNameStatus"],
        "EndpointType": "REGIONAL" if regional else "EDGE",
        "HostedZoneId": d.get("regionalHostedZoneId" if regional else "distributionHostedZoneId"),
        "IpAddressType": d["endpointConfiguration"]["ipAddressType"],
        "SecurityPolicy": d["securityPolicy"],
        "OwnershipVerificationCertificateArn": d.get("ownershipVerificationCertificateArn"),
    }
    trust = {k[0].upper() + k[1:]: v for k, v in (d.get("mutualTlsAuthentication") or {}).items()}
    out = {
        "ApiMappingSelectionExpression": "$request.basepath",
        "DomainName": d["domainName"],
        "DomainNameArn": d["domainNameArn"],
        "DomainNameConfigurations": [said(config)],
        "MutualTlsAuthentication": trust,
        "RoutingMode": d["routingMode"],
        "Tags": d.get("tags"),
    }
    return said(out)


def http_domain_facts(p):
    """The facts of a domain name in the form of REST APIs."""
    out = {}
    if p.get("DomainNameConfigurations"):
        c = p["DomainNameConfigurations"][0]
        kind = c.get("EndpointType") or "REGIONAL"
        out["endpointConfiguration"] = endpoint({"types": [kind], **said({"ipAddressType": c.get("IpAddressType")})})
        out["regionalCertificateArn" if kind == "REGIONAL" else "certificateArn"] = c.get("CertificateArn")
        out["securityPolicy"] = c.get("SecurityPolicy") or "TLS_1_2"
        out["ownershipVerificationCertificateArn"] = c.get("OwnershipVerificationCertificateArn")
    if p.get("MutualTlsAuthentication") is not None:
        trust = p["MutualTlsAuthentication"]
        both = {"truststoreUri": trust.get("TruststoreUri"), "truststoreVersion": trust.get("TruststoreVersion")}
        out["mutualTlsAuthentication"] = said(both) if trust.get("TruststoreUri") else None
    if p.get("RoutingMode"):
        out["routingMode"] = p["RoutingMode"]
    return out


@instead(HTTP, "CreateDomainName")
def create_http_domain(call):
    p = asked(call)
    first = {"endpointConfiguration": endpoint({"types": ["REGIONAL"]}), "tags": p.get("Tags")}
    return show_http_domain(new_domain(call, {**first, "domainName": p["DomainName"], **http_domain_facts(p)}))


@instead(HTTP, "GetDomainName")
def get_http_domain(call):
    return show_http_domain(domain(call))


@instead(HTTP, "GetDomainNames")
def get_http_domains(call):
    public = [d for d in things(call, "domains").values() if d["endpointConfiguration"]["types"] != ["PRIVATE"]]
    return listed(call, [show_http_domain(d) for d in public])


@instead(HTTP, "UpdateDomainName")
def update_http_domain(call):
    d = domain(call)
    fresh = {**d, **http_domain_facts(asked(call))}
    check_domain(call, fresh)
    addresses(call, fresh)
    d.update(fresh)
    return show_http_domain(d)


def show_mapping(m):
    return {k: m[k] or "" for k in ("ApiId", "ApiMappingId", "ApiMappingKey", "Stage")}


def mapping(call):
    found = domain(call)["mappings"].get(call.uri["apiMappingId"])
    if found is None:
        raise missing("The api mapping resource specified in the request was not found.")
    return found


@instead(HTTP, "CreateApiMapping")
def create_api_mapping(call):
    p = asked(call)
    return show_mapping(new_mapping(call, domain(call), p.get("ApiMappingKey", ""), p["ApiId"], p["Stage"]))


@instead(HTTP, "GetApiMapping")
def get_api_mapping(call):
    return show_mapping(mapping(call))


@instead(HTTP, "GetApiMappings")
def get_api_mappings(call):
    return listed(call, [show_mapping(m) for m in domain(call)["mappings"].values()])


@instead(HTTP, "UpdateApiMapping")
def update_api_mapping(call):
    m = mapping(call)
    fresh = {**m, **some(asked(call), "ApiId", "ApiMappingKey", "Stage")}
    known_stage(call, fresh)
    if any(o is not m and o["ApiMappingKey"] == fresh["ApiMappingKey"] for o in domain(call)["mappings"].values()):
        raise conflict("The ApiMapping key already exists for this domain name")  # words not checked
    m.update(fresh)
    return show_mapping(m)


@instead(HTTP, "DeleteApiMapping")
def delete_api_mapping(call):
    del domain(call)["mappings"][mapping(call)["ApiMappingId"]]
    return {}


def rule_of(call):
    found = domain(call)["rules"].get(call.uri["routingRuleId"])
    if found is None:
        raise missing("The routing rule resource specified in the request was not found.")  # words not checked
    return found


def check_rule(call, d, p, id_=None):
    if any(r["Priority"] == p["Priority"] and r["RoutingRuleId"] != id_ for r in d["rules"].values()):
        raise conflict(f"A routing rule with priority {p['Priority']} already exists")  # words not checked
    for a in p["Actions"]:
        known_stage(call, a["InvokeApi"])
    return some(p, "Actions", "Conditions", "Priority")


@instead(HTTP, "CreateRoutingRule")
def create_routing_rule(call):
    d, p, id_ = domain(call), asked(call), made_up(6)
    name = d["domainNameArn"].rpartition("/")[2]
    arn = f"arn:aws:apigateway:{call.region}:{ACCOUNT}:/domainnames/{name}/routingrules/{id_}"
    d["rules"][id_] = {"RoutingRuleId": id_, "RoutingRuleArn": arn, **check_rule(call, d, p)}
    return d["rules"][id_]


@instead(HTTP, "GetRoutingRule")
def get_routing_rule(call):
    return rule_of(call)


@instead(HTTP, "ListRoutingRules")
def list_routing_rules(call):
    out = listed(call, sorted(domain(call)["rules"].values(), key=lambda r: r["Priority"]))
    return {"RoutingRules": out.pop("Items"), **out}


@instead(HTTP, "PutRoutingRule")
def put_routing_rule(call):
    r = rule_of(call)
    r.update(check_rule(call, domain(call), asked(call), r["RoutingRuleId"]))
    return r


@instead(HTTP, "DeleteRoutingRule")
def delete_routing_rule(call):
    del domain(call)["rules"][rule_of(call)["RoutingRuleId"]]
    return {}


# --- OpenAPI, HTTP APIs. All from the documentation -------------------------------------------------------------------


def import_http(call, x, doc):
    if not str(doc.get("openapi") or "").startswith("3"):
        raise bad("Only OpenAPI 3.x.x are currently supported")
    shape, info, facts = call.model.shape_for, doc.get("info") or {}, x["facts"]
    for word in ("Integration", "Route", "Authorizer", "Model"):
        x[word].clear()
    facts["Name"] = info.get("title") or facts["Name"]
    facts.update(
        some({"Description": info.get("description"), "Version": info.get("version")}, "Description", "Version")
    )
    if facts.get("Version") is not None:
        facts["Version"] = str(facts["Version"])
    cors = doc.get("x-amazon-apigateway-cors")
    facts["CorsConfiguration"] = read(shape("Cors"), cors) if cors else None
    for tag in doc.get("tags") or []:
        if "x-amazon-apigateway-tag-value" in tag:
            facts.setdefault("Tags", {})[tag["name"]] = tag["x-amazon-apigateway-tag-value"]
    guards = {}
    for name, s in schemes(doc).items():
        auth = s.get("x-amazon-apigateway-authorizer")
        if not auth:
            continue
        source = auth.get("identitySource") or "$request.header.Authorization"
        p = {
            "Name": name,
            "AuthorizerType": auth["type"].upper(),
            "IdentitySource": [i.strip() for i in source.split(",")] if isinstance(source, str) else source,
            "AuthorizerUri": auth.get("authorizerUri"),
            "AuthorizerCredentialsArn": auth.get("authorizerCredentials"),
            "AuthorizerPayloadFormatVersion": auth.get("authorizerPayloadFormatVersion"),
            "AuthorizerResultTtlInSeconds": auth.get("authorizerResultTtlInSeconds"),
            "EnableSimpleResponses": auth.get("enableSimpleResponses"),
            "JwtConfiguration": read(shape("JWTConfiguration"), auth.get("jwtConfiguration")),
        }
        guards[name] = put(call, x, "Authorizer", said(p))
    seen = {}
    for path, verb, op, _ in operations(doc):
        behind = followed(doc, op.get("x-amazon-apigateway-integration"))
        route = {
            "RouteKey": "$default" if path == "/$default" else f"{verb} {path}",
            "OperationName": op.get("operationId"),
        }
        if behind:
            key = json.dumps(behind, sort_keys=True)
            if key not in seen:
                seen[key] = put(call, x, "Integration", http_integration(behind))["IntegrationId"]
            route["Target"] = "integrations/" + seen[key]
        for need in op.get("security", doc.get("security")) or []:
            for name, scopes in need.items():
                if name in guards:
                    kind = "JWT" if guards[name]["AuthorizerType"] == "JWT" else "CUSTOM"
                    route.update(AuthorizationType=kind, AuthorizerId=guards[name]["AuthorizerId"])
                    route["AuthorizationScopes"] = scopes
        put(call, x, "Route", said(route))


def http_integration(behind):
    names = {
        "type": "IntegrationType",
        "uri": "IntegrationUri",
        "httpMethod": "IntegrationMethod",
        "credentials": "CredentialsArn",
        "connectionId": "ConnectionId",
        "connectionType": "ConnectionType",
        "description": "Description",
        "payloadFormatVersion": "PayloadFormatVersion",
        "requestParameters": "RequestParameters",
        "responseParameters": "ResponseParameters",
        "timeoutInMillis": "TimeoutInMillis",
        "integrationSubtype": "IntegrationSubtype",
    }
    out = {names[k]: v for k, v in behind.items() if k in names}
    out["IntegrationType"] = out["IntegrationType"].upper()
    if "PayloadFormatVersion" in out:
        out["PayloadFormatVersion"] = str(out["PayloadFormatVersion"])
    if "tlsConfig" in behind:
        out["TlsConfig"] = {"ServerNameToVerify": behind["tlsConfig"].get("serverNameToVerify")}
    return out


@instead(HTTP, "ImportApi")
def import_api(call):
    x = new_api(call, {"Name": "import", "ProtocolType": "HTTP"})
    import_http(call, x, readable(asked(call)["Body"]))
    apis(call)[x["facts"]["ApiId"]] = x
    return show_api(x)


@instead(HTTP, "ReimportApi")
def reimport_api(call):
    old, doc = api_of(call), readable(asked(call)["Body"])
    if is_socket(old):  # words not checked
        raise bad("Import is only supported for HTTP protocol APIs")
    x = deepcopy(old)  # a mistake in the document changes nothing
    import_http(call, x, doc)
    old.update(x)
    touched(old)
    return show_api(old)


@instead(HTTP, "ExportApi")
def export_api(call):
    x, p = api_of(call), asked(call)
    if p["Specification"] != "OAS30" or p["OutputType"] not in ("JSON", "YAML"):  # words not checked
        raise bad("Specification must be OAS30, and OutputType must be one of [JSON, YAML]")
    if is_socket(x):  # words not checked
        raise bad("Export is only supported for HTTP protocol APIs")
    if p.get("StageName") and p["StageName"] not in x["stages"]:
        raise missing("Invalid stage identifier specified")
    facts, more, way = x["facts"], p.get("IncludeExtensions", True), {}
    for r in (r["facts"] for r in x["Route"].values()):
        verb, _, path = r["RouteKey"].rpartition(" ")
        op = {"responses": {"default": {"description": f"Default response for {r['RouteKey']}"}}}
        if r.get("OperationName"):
            op["operationId"] = r["OperationName"]
        if r.get("AuthorizerId"):
            name = x["Authorizer"][r["AuthorizerId"]]["facts"]["Name"]
            op["security"] = [{name: r.get("AuthorizationScopes") or []}]
        i = x["Integration"].get((r.get("Target") or "").removeprefix("integrations/"))
        if more and i:
            i = i["facts"]
            op["x-amazon-apigateway-integration"] = said(
                {
                    "payloadFormatVersion": i.get("PayloadFormatVersion"),
                    "type": i["IntegrationType"].lower(),
                    "httpMethod": i.get("IntegrationMethod"),
                    "uri": i.get("IntegrationUri"),
                    "connectionType": i["ConnectionType"],
                }
            )
        way.setdefault(path if verb else "/$default", {})[ANY if verb in ("", "ANY") else verb.lower()] = op
    title = {"title": facts["Name"], "version": facts.get("Version") or f"{facts['CreatedDate']:%Y-%m-%d %H:%M:%S}UTC"}
    if facts.get("Description"):
        title["description"] = facts["Description"]
    server = {
        "url": facts["ApiEndpoint"] + "/{basePath}",
        "variables": {"basePath": {"default": p.get("StageName", "")}},
    }
    doc = {"openapi": "3.0.1", "info": title, "servers": [server], "paths": way}
    if more:
        doc["x-amazon-apigateway-importexport-version"] = "1.0"
    return {"body": written(doc, p["OutputType"])[0]}

"""AppSync: the GraphQL API itself. Its schema, resolvers and cache stay with moto.

Compared with recordings of real AWS, except where a line says "from the documentation".
"""

import secrets
import string

import moto.appsync.models as appsync

from ..layer import ACCOUNT, Refuse, before, instead
from ..shelves import SHELVES, deepcopy, page, pick

SERVICE = "appsync"
OPTIONS = (
    "authenticationType",
    "logConfig",
    "userPoolConfig",
    "openIDConnectConfig",
    "lambdaAuthorizerConfig",
    "additionalAuthenticationProviders",
    "xrayEnabled",
    "mergedApiExecutionRoleArn",
    "ownerContact",
    "introspectionConfig",
    "queryDepthLimit",
    "resolverCountLimit",
    "enhancedMetricsConfig",
)
DEFAULTS = {"xrayEnabled": False, "introspectionConfig": "ENABLED", "queryDepthLimit": 0, "resolverCountLimit": 0}


def made_up(n=26):
    return "".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(n))


def missing(id_):
    raise Refuse("NotFoundException", f"GraphQL API {id_} not found.", 404)  # words not checked


def find(call):
    return call.state().graphql_apis.get(call.uri["apiId"]) or missing(call.uri["apiId"])


# from the documentation
@before(
    SERVICE,
    "CreateApiKey",
    "DeleteApiKey",
    "UpdateApiKey",
    "ListApiKeys",
    "StartSchemaCreation",
    "GetSchemaCreationStatus",
    "GetIntrospectionSchema",
    "GetType",
    "CreateApiCache",
    "GetApiCache",
    "UpdateApiCache",
    "DeleteApiCache",
    "FlushApiCache",
)
def api_exists(call):
    """Keys belong to a GraphQL API or to an Event API. moto fails if there is none."""
    id_, state = call.uri["apiId"], call.state()
    if id_ not in state.graphql_apis and id_ not in state.events_apis:
        missing(id_)


def named(p):
    return {**DEFAULTS, **{k: v for k, v in pick(p, *OPTIONS).items() if v not in ({}, [])}}


def keep(api, p):
    """What moto itself looks at, and everything that was said."""
    api.name, api.said = p["name"], named(p)
    api.authentication_type, api.xray_enabled = p["authenticationType"], api.said["xrayEnabled"]


def shown(call, api):
    host = {kind: f"{api.host}.{word}.{call.region}.amazonaws.com" for kind, word in HOSTS.items()}
    wall = SHELVES["wafv2", call.region, "protected"].get(api.arn)
    return {
        "name": api.name,
        "apiId": api.api_id,
        "arn": api.arn,
        "uris": {"REALTIME": f"wss://{host['REALTIME']}/graphql", "GRAPHQL": f"https://{host['GRAPHQL']}/graphql"},
        "dns": host,
        "tags": call.state().list_tags_for_resource(api.arn),
        "visibility": api.visibility,
        "apiType": api.type,
        "owner": ACCOUNT,
        **deepcopy(api.said),
        **({"wafWebAclArn": wall} if wall else {}),
    }


HOSTS = {"REALTIME": "appsync-realtime-api", "GRAPHQL": "appsync-api"}


@instead(SERVICE, "CreateGraphqlApi")
def create_api(call):
    p, state = call.params, call.state()
    api = appsync.GraphqlAPI(
        account_id=ACCOUNT,
        region=call.region,
        name=p["name"],
        authentication_type=p["authenticationType"],
        additional_authentication_providers=p.get("additionalAuthenticationProviders"),
        log_config=p.get("logConfig"),
        xray_enabled=p.get("xrayEnabled"),
        user_pool_config=p.get("userPoolConfig"),
        open_id_connect_config=p.get("openIDConnectConfig"),
        lambda_authorizer_config=p.get("lambdaAuthorizerConfig"),
        visibility=p.get("visibility"),
        backend=state,
    )
    api.api_id, api.host, api.type = made_up(), made_up(), p.get("apiType") or "GRAPHQL"
    api.arn = f"arn:aws:appsync:{call.region}:{ACCOUNT}:apis/{api.api_id}"
    keep(api, p)
    state.graphql_apis[api.api_id] = api
    state.tagger.tag_resource(api.arn, [{"Key": k, "Value": v} for k, v in (p.get("tags") or {}).items()])
    return {"graphqlApi": shown(call, api)}


@instead(SERVICE, "GetGraphqlApi")
def get_api(call):
    return {"graphqlApi": shown(call, find(call))}


# from the documentation
@instead(SERVICE, "UpdateGraphqlApi")
def update_api(call):
    """An update says everything again. What it does not name gets its default back."""
    api = find(call)
    keep(api, call.params)
    return {"graphqlApi": shown(call, api)}


# from the documentation
@instead(SERVICE, "ListGraphqlApis")
def list_apis(call):
    want = call.params.get("apiType")
    apis = [shown(call, a) for a in call.state().graphql_apis.values() if want in (None, a.type)]
    apis, more = page(call, apis, "maxResults", "nextToken", "nextToken")
    return {"graphqlApis": apis, **more}


@instead(SERVICE, "DeleteGraphqlApi")
def delete_api(call):
    api = find(call)
    del call.state().graphql_apis[api.api_id]
    SHELVES["wafv2", call.region, "protected"].pop(api.arn, None)  # its web ACL no longer protects something
    return {}

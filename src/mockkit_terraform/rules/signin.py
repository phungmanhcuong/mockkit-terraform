"""Cognito: user pools with their programs, domains, providers, groups and users, and identity pools.

moto knows users, passwords and tokens. Here are the settings of a pool, as AWS shows them, and what moto does not have.
Compared with recordings of real AWS, except below a line that says "from the documentation".
"""

import base64
import hashlib
import json
import re
import secrets
import string
from datetime import timedelta

import moto.cognitoidp.models as cognito
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from moto.opensearch.models import OpenSearchServiceBackend

from ..layer import ACCOUNT, Refuse, after, backend, before, instead, now
from ..shelves import SHELVES, deepcopy, page, pick, since, uid

SERVICE, IDENTITY = "cognito-idp", "cognito-identity"
BUILD = 2  # seconds until a domain with a certificate works. On AWS up to an hour

moto_id = cognito.generate_id


def random_id(strategy, *of):
    """AWS: 9 letters and digits for a pool, 26 small ones for a program."""
    if strategy:
        return moto_id(strategy, *of)
    program = str(of[0]).count("_")
    letters = string.ascii_lowercase if program else string.ascii_letters
    return "".join(secrets.choice(letters + string.digits) for _ in range(26 if program else 9))


cognito.generate_id = random_id


def bad(message, code="InvalidParameterException"):
    return Refuse(code, message, 400)


def none(message):
    return Refuse("ResourceNotFoundException", message, 400)


def pool_of(call):
    """The pool of this request. What moto has no place for is in .more"""
    id_ = call.params.get("UserPoolId")
    pool = call.state().user_pools.get(id_)
    if pool is None:
        raise none(f"User pool {id_} does not exist.")
    if not hasattr(pool, "more"):
        pool.more = {"ui": {}, "risk": {}, "looks": {}, "logs": [], "mfa": {}}
    return pool


def client_of(call, pool, id_=None):
    id_ = id_ or call.params["ClientId"]
    if id_ not in pool.clients:
        raise none(f"User pool client {id_} does not exist.")
    return pool.clients[id_]


# --- the settings of a pool -------------------------------------------------------------------------------------------

AS_GIVEN = (
    "LambdaConfig",
    "AutoVerifiedAttributes",
    "AliasAttributes",
    "UsernameAttributes",
    "UsernameConfiguration",
    "SmsVerificationMessage",
    "EmailVerificationMessage",
    "EmailVerificationSubject",
    "SmsAuthenticationMessage",
    "DeviceConfiguration",
    "SmsConfiguration",
    "UserPoolAddOns",
    "AccountRecoverySetting",
    "DcrConfiguration",
)
FOREVER = ("AliasAttributes", "UsernameAttributes", "UsernameConfiguration", "KeyConfiguration")
STAYS = (*FOREVER, "UserPoolTags", "UserPoolTier", "UserAttributeUpdateSettings", "IssuerConfiguration")
STAYS = (*STAYS, "AcrConfiguration", "DcrConfiguration")
STRICT = {f"Require{x}": True for x in ("Uppercase", "Lowercase", "Numbers", "Symbols")}
SAME_TEXT = {  # the old field and the new one always say the same
    "SmsVerificationMessage": "SmsMessage",
    "EmailVerificationMessage": "EmailMessage",
    "EmailVerificationSubject": "EmailSubject",
}


def policies(given):
    given = given or {}
    wanted = given.get("PasswordPolicy")
    password = {"MinimumLength": 8, **(STRICT if wanted is None else dict.fromkeys(STRICT, False))}
    password["TemporaryPasswordValidityDays"] = 7
    password.update({k: v for k, v in (wanted or {}).items() if v is not None})
    if not password.get("PasswordHistorySize"):
        password.pop("PasswordHistorySize", None)
    first = given.get("SignInPolicy") or {"AllowedFirstAuthFactors": ["PASSWORD"]}
    return {"PasswordPolicy": password, "SignInPolicy": first}


def triggers(given):
    """from the documentation: a function for tokens is shown in the old way and in the new one."""
    out = dict(given or {})
    old, new = out.get("PreTokenGeneration"), out.get("PreTokenGenerationConfig")
    if old and new and old != new["LambdaArn"]:
        # words not checked
        raise bad("PreTokenGeneration and PreTokenGenerationConfig must have the same Lambda ARN.")
    if old and not new:
        out["PreTokenGenerationConfig"] = {"LambdaVersion": "V1_0", "LambdaArn": old}
    if new and not old:
        out["PreTokenGeneration"] = new["LambdaArn"]
    if (out.get("CustomSMSSender") or out.get("CustomEmailSender")) and not out.get("KMSKeyID"):
        raise bad("KMSKeyID is required for a custom sender.")  # words not checked
    return out


def settings(p):
    """What was asked for, and what AWS adds."""
    out = pick(p, *AS_GIVEN)
    out["LambdaConfig"] = triggers(p.get("LambdaConfig"))
    out["Policies"] = policies(p.get("Policies"))
    if not out.get("AccountRecoverySetting"):
        ways = ("verified_email", "verified_phone_number")
        out["AccountRecoverySetting"] = {
            "RecoveryMechanisms": [{"Name": w, "Priority": i + 1} for i, w in enumerate(ways)]
        }
    template = {"DefaultEmailOption": "CONFIRM_WITH_CODE", **(p.get("VerificationMessageTemplate") or {})}
    for old, new in SAME_TEXT.items():
        text = p.get(old) or template.get(new)
        if text:
            out[old] = template[new] = text
    out["VerificationMessageTemplate"] = template
    days = out["Policies"]["PasswordPolicy"]["TemporaryPasswordValidityDays"]
    people = {"AllowAdminCreateUserOnly": False, "UnusedAccountValidityDays": days}
    invite = p.get("AdminCreateUserConfig") or {}
    out["AdminCreateUserConfig"] = {**people, **pick(invite, "AllowAdminCreateUserOnly", "InviteMessageTemplate")}
    out["EmailConfiguration"] = {"EmailSendingAccount": "COGNITO_DEFAULT", **(p.get("EmailConfiguration") or {})}
    levels = {f"Level{n}": {"AcrValue": f"urn:cognito:loa:{n}"} for n in range(1, 5)}
    for field, usual in {
        "UserAttributeUpdateSettings": {"AttributesRequireVerificationBeforeUpdate": []},
        "DeletionProtection": "INACTIVE",
        "UserPoolTags": {},
        "UserPoolTier": "ESSENTIALS",
        "KeyConfiguration": {"KeyType": "AWS_OWNED_KEY"},
        "IssuerConfiguration": {"Type": "ORIGINAL"},
        "AcrConfiguration": levels,
    }.items():
        out[field] = deepcopy(p[field]) if p.get(field) is not None else usual
    return out


def attributes(given):
    """All standard attributes, and those of this pool."""
    standard, make = cognito.CognitoIdpUserPoolAttribute.STANDARD_SCHEMA, cognito.CognitoIdpUserPoolAttribute
    given = {a["Name"]: a for a in given or []}
    out = [make(n, False, {**usual, **given.get(n, {})}) for n, usual in standard.items()]
    out += [make(n, True, a) for n, a in given.items() if n not in standard]
    return {a.name: a for a in out}


def attribute(a):
    out = {
        "Name": a.name,
        "AttributeDataType": a.data_type,
        "DeveloperOnlyAttribute": a.developer_only,
        "Mutable": a.mutable,
        "Required": a.required,
    }
    if a.data_type == "String":
        out["StringAttributeConstraints"] = a.string_constraints or {}
    if a.data_type == "Number":
        out["NumberAttributeConstraints"] = {
            k: v for k, v in (a.number_constraints or {}).items() if k != "MaxValue" or v
        }
    return out


def shown(pool, new=False):
    schema = [attribute(a) for a in pool.schema_attributes.values()]
    if not new:  # comes a moment later
        about = {"AttributeDataType": "String", "DeveloperOnlyAttribute": False, "Mutable": True, "Required": False}
        schema.append({"Name": "identities", **about, "StringAttributeConstraints": {}})
    out = {
        "Id": pool.id,
        "Name": pool.name,
        "Arn": pool.arn,
        "CreationDate": pool.creation_date,
        "LastModifiedDate": pool.last_modified_date,
        "SchemaAttributes": schema,
        "MfaConfiguration": pool.mfa_config,
        "EstimatedNumberOfUsers": len(pool.users),
        **{k: v for k, v in pool.extended_config.items() if k != "PoolName"},
    }
    for d in pool.backend.user_pool_domains.values():
        if d.user_pool_id == pool.id:
            out["CustomDomain" if d.custom_domain_config else "Domain"] = d.domain
    return out


def texts(role):
    """The policies of a role, as one text."""
    managed = [p.document for p in role.managed_policies.values()] if role.managed_policies else []
    return " ".join(p if isinstance(p, str) else json.dumps(p) for p in [*role.policies.values(), *managed])


def may_send(p):
    """from the documentation: Cognito must be allowed to use the role for text messages."""
    role_arn = (p.get("SmsConfiguration") or {}).get("SnsCallerArn") or ""
    if f"::{ACCOUNT}:role/" not in role_arn:
        return  # nobody can look into another account
    role = next((r for r in backend("iam").roles.values() if r.arn == role_arn), None)
    if role is None or "cognito-idp.amazonaws.com" not in str(role.assume_role_policy_document):
        raise bad(
            "Role does not have a trust relationship allowing Cognito to assume the role",
            "InvalidSmsRoleTrustRelationshipException",
        )
    if not re.search(r"sns:|\"Action\":\s*\[?\s*\"\*\"", texts(role), re.I):
        raise bad("Role does not have permission to publish with SNS", "InvalidSmsRoleAccessPolicyException")


@instead(SERVICE, "CreateUserPool")
def create_pool(call):
    p = call.params
    if p.get("AliasAttributes") and p.get("UsernameAttributes"):
        # words not checked
        raise bad("Only one of the aliasAttributes or usernameAttributes can be set in a user pool.")
    if p.get("MfaConfiguration", "OFF") != "OFF" and not p.get("SmsConfiguration"):
        # words not checked
        raise bad("SMS configuration and Auto verification for phone_number are required when MFA is required/optional")
    may_send(p)
    config = settings(p)
    try:
        schema = attributes(p.get("Schema"))
    except cognito.InvalidParameterException as e:
        raise bad(e.message) from None
    pool = call.state().create_user_pool(p["PoolName"], {"MfaConfiguration": p.get("MfaConfiguration")})
    pool.extended_config, pool.schema_attributes = config, schema
    return {"UserPool": shown(pool, new=True)}


@instead(SERVICE, "DescribeUserPool")
def describe_pool(call):
    return {"UserPool": shown(pool_of(call))}


@instead(SERVICE, "UpdateUserPool")
def update_pool(call):
    """What is not in the request gets its usual value again, except STAYS."""
    p, pool = call.params, pool_of(call)
    may_send(p)
    kept = {k: v for k, v in pool.extended_config.items() if k in FOREVER or k in STAYS and p.get(k) is None}
    pool.extended_config = settings({**p, **kept})
    pool.mfa_config = p.get("MfaConfiguration") or "OFF"
    pool.name, pool.last_modified_date = p.get("PoolName") or pool.name, now()
    return {}


@before(SERVICE, "DeleteUserPool")
def in_use(call):
    pool = pool_of(call)
    if pool.extended_config["DeletionProtection"] == "ACTIVE":
        raise bad(
            "The user pool cannot be deleted because deletion protection is activated. "
            "Deletion protection must be inactivated first."
        )  # words not checked
    if any(d.user_pool_id == pool.id for d in call.state().user_pool_domains.values()):
        # words not checked
        raise bad("User pool cannot be deleted. It has a domain configured that should be deleted first.")


@after(SERVICE, "ListUserPools")
def list_pools(call):
    fields = ("Id", "Name", "LambdaConfig", "LastModifiedDate", "CreationDate")
    call.answer["UserPools"] = [pick(x, *fields) for x in call.answer.get("UserPools", [])]


# --- the second step of signing in ------------------------------------------------------------------------------------

STEPS = ("SmsMfaConfiguration", "SoftwareTokenMfaConfiguration", "EmailMfaConfiguration", "WebAuthnConfiguration")


@instead(SERVICE, "SetUserPoolMfaConfig")
def set_mfa(call):
    p, pool = call.params, pool_of(call)
    wanted, ways = p.get("MfaConfiguration") or pool.mfa_config, pick(p, *STEPS)
    if wanted == "OFF" and any(
        ways.get(w)
        for w in ("SmsMfaConfiguration", "EmailMfaConfiguration", "SoftwareTokenMfaConfiguration")
        if (ways.get(w) or {}).get("Enabled", True)
    ):
        raise bad("Invalid MFA configuration given, can't turn off MFA and configure an MFA together.")
    if wanted != "OFF" and not any((ways.get(w) or {}).get("Enabled", True) for w in STEPS[:3] if ways.get(w)):
        raise bad("At least one way of MFA must be configured when MFA is required or optional.")  # words not checked
    may_send(p.get("SmsMfaConfiguration") or {})
    pool.more["mfa"], pool.mfa_config = ways, wanted
    pool.sms_mfa_config = ways.get("SmsMfaConfiguration")
    pool.token_mfa_config = ways.get("SoftwareTokenMfaConfiguration")
    if pool.sms_mfa_config:
        pool.extended_config.update(pick(pool.sms_mfa_config, "SmsConfiguration", "SmsAuthenticationMessage"))
    return get_mfa(call)


@instead(SERVICE, "GetUserPoolMfaConfig")
def get_mfa(call):
    pool = pool_of(call)
    return {**pool.more["mfa"], "MfaConfiguration": pool.mfa_config}


# --- domains ----------------------------------------------------------------------------------------------------------

PLACES = {
    "us-east-1": "iad",
    "us-east-2": "cmh",
    "us-west-1": "sfo",
    "us-west-2": "pdx",
    "eu-west-1": "dub",
    "eu-west-2": "lhr",
    "eu-west-3": "cdg",
    "eu-central-1": "fra",
    "eu-north-1": "arn",
    "ap-south-1": "bom",
    "ap-southeast-1": "sin",
    "ap-southeast-2": "syd",
    "ap-northeast-1": "nrt",
    "ap-northeast-2": "icn",
    "ca-central-1": "yul",
    "sa-east-1": "gru",
}


def front(seed):
    """The name at CloudFront. All domains of AWS in one region have the same one."""
    n, letters, out = int(hashlib.sha256(seed.encode()).hexdigest(), 16), string.ascii_lowercase + string.digits, "d"
    for _ in range(13):
        n, x = divmod(n, len(letters))
        out += letters[x]
    return out + ".cloudfront.net"


def certificate_works(config):
    """from the documentation: the certificate of an own domain is always in us-east-1."""
    a = config.get("CertificateArn") or ""
    if ":acm:us-east-1:" not in a or f":{ACCOUNT}:" in a and a not in backend("acm", "us-east-1")._certificates:
        raise bad(f"Invalid certificate ARN: {a}")  # words not checked


def parent_is_known(domain):
    """from the documentation: example.com needs an A record before auth.example.com can be used.

    If no zone in the mock has the parent, its DNS is somewhere else, and nothing is refused."""
    parent = domain.partition(".")[2] + "."
    zones = [z for z in SHELVES["route53", "us-east-1", "zone"].values() if ("." + parent).endswith("." + z["name"])]
    zones = [z for z in zones if not z["private"]]
    records = [r for z in zones for r in z["records"] if r["Name"] == parent and r["Type"] in ("A", "AAAA")]
    if zones and not records:
        # words not checked
        raise bad(
            "Custom domain is not a valid subdomain: Was not able to resolve a DNS A record for the parent domain "
            "or domain parent is a top-level domain."
        )


def domain_answer(d):
    out = {"ManagedLoginVersion": d.login}
    return {**out, "CloudFrontDomain": d.front} if d.custom_domain_config else out


@instead(SERVICE, "CreateUserPoolDomain")
def create_domain(call):
    p, pool, there = call.params, pool_of(call), call.state().user_pool_domains
    name, config = p["Domain"], p.get("CustomDomainConfig")
    if name in there:
        raise bad("Domain already associated with another user pool.")  # words not checked
    if any(d.user_pool_id == pool.id and bool(d.custom_domain_config) == bool(config) for d in there.values()):
        raise bad("User pool already has a domain configured.")  # words not checked
    if config:
        certificate_works(config)
        parent_is_known(name)
    for word in ("aws", "amazon", "cognito"):
        if not config and word in name:
            raise bad(f"Domain cannot contain reserved word: {word}")  # words not checked
    d = call.state().create_user_pool_domain(pool.id, name, config)
    d.login, d.born = p.get("ManagedLoginVersion") or 1, now()
    d.changed, d.routing = d.born, p.get("Routing")
    d.front = front(name if config else call.region)
    return domain_answer(d)


@instead(SERVICE, "DescribeUserPoolDomain")
def describe_domain(call):
    d = call.state().user_pool_domains.get(call.params["Domain"])
    if d is None:
        return {"DomainDescription": {}}
    status = "ACTIVE"
    if d.custom_domain_config and since(d.changed) < BUILD:
        status = "CREATING" if d.changed == d.born else "UPDATING"
    out = {
        "UserPoolId": d.user_pool_id,
        "AWSAccountId": ACCOUNT,
        "Domain": d.domain,
        "S3Bucket": f"aws-cognito-prod-{PLACES.get(call.region, call.region.replace('-', ''))}-assets",
        "CloudFrontDistribution": d.front,
        "Version": d.changed.strftime("%Y%m%d%H%M%S"),
        "Status": status,
        "ManagedLoginVersion": d.login,
    }
    if d.custom_domain_config:
        out["CustomDomainConfig"] = d.custom_domain_config
    return {"DomainDescription": {**out, "Routing": d.routing} if d.routing else out}


def domain_of(call):
    pool, d = pool_of(call), call.state().user_pool_domains.get(call.params["Domain"])
    if d is None or d.user_pool_id != pool.id:
        raise bad("No such domain or user pool exists.")
    return d


@instead(SERVICE, "UpdateUserPoolDomain")
def update_domain(call):
    p, d = call.params, domain_of(call)
    if p.get("CustomDomainConfig"):
        if not d.custom_domain_config:
            raise bad("A domain of Amazon Cognito cannot have a certificate.")  # words not checked
        certificate_works(p["CustomDomainConfig"])
        d.custom_domain_config = p["CustomDomainConfig"]
    d.login = p.get("ManagedLoginVersion") or d.login
    d.routing, d.changed = p.get("Routing") or d.routing, now()
    return domain_answer(d)


@instead(SERVICE, "DeleteUserPoolDomain")
def delete_domain(call):
    del call.state().user_pool_domains[domain_of(call).domain]
    return {}


# --- programs ---------------------------------------------------------------------------------------------------------

USUAL = {
    "RefreshTokenValidity": 30,
    "AllowedOAuthFlowsUserPoolClient": False,
    "EnableTokenRevocation": True,
    "EnablePropagateAdditionalUserContextData": False,
    "AuthSessionValidity": 3,
}
SCOPES = {"phone", "email", "openid", "profile", "aws.cognito.signin.user.admin"}
NOT_SHOWN = ("UserPoolId", "ClientId", "GenerateSecret", "ClientSecret", "PublishSecretsInAWSSecretsManager")


def flows_fit(pool, p, secret):
    flows, scopes = p.get("AllowedOAuthFlows") or [], p.get("AllowedOAuthScopes") or []
    if p.get("AllowedOAuthFlowsUserPoolClient") and not (flows and scopes):
        # words not checked
        text = (
            "AllowedOAuthFlows and AllowedOAuthScopes are required if user pool client is allowed to use OAuth flows."
        )
        raise bad(text, "InvalidOAuthFlowException")
    if "client_credentials" in flows and len(flows) > 1:
        # words not checked
        text = "client_credentials flow can not be selected along with code flow or implicit flow."
        raise bad(text, "InvalidOAuthFlowException")
    if "client_credentials" in flows and not secret:
        # words not checked
        text = "client_credentials flow can not be selected if client does not have a client secret."
        raise bad(text, "InvalidOAuthFlowException")
    own = {f"{s.identifier}/{x['ScopeName']}" for s in pool.resource_servers.values() for x in s.scopes or []}
    for s in scopes:
        if s not in SCOPES | own:
            raise bad(f"Invalid scope requested: {s}", "ScopeDoesNotExistException")  # words not checked


def program_fits(pool, p, secret):
    """from the documentation: what a program names must exist."""
    flows_fit(pool, p, secret)
    for name in p.get("SupportedIdentityProviders") or []:
        if name != "COGNITO" and name not in pool.identity_providers:
            raise bad(f"The provider {name} does not exist for User Pool {pool.id}.")  # words not checked
    if p.get("DefaultRedirectURI") and p["DefaultRedirectURI"] not in (p.get("CallbackURLs") or []):
        raise bad("The default redirect URI must be in the callback URLs.")  # words not checked
    for field, word in (("ReadAttributes", "read"), ("WriteAttributes", "write")):
        if set(p.get(field) or []) - set(pool.schema_attributes):
            # words not checked
            raise bad(f"Invalid {word} attributes specified while creating a client")


def program(client):
    out = {
        "UserPoolId": client.user_pool_id,
        "ClientName": client.extended_config["ClientName"],
        "ClientId": client.id,
        "LastModifiedDate": client.changed,
        "CreationDate": client.born,
        "ClientType": "REGULAR",
        **{k: v for k, v in client.extended_config.items() if v is not None and v != [] and k not in NOT_SHOWN},
    }
    return {**out, "ClientSecret": client.secret} if client.generate_secret else out


def new_program(pool, p):
    secret = p.get("ClientSecret") or p.get("GenerateSecret")
    client = cognito.CognitoIdpUserPoolClient(pool.id, bool(secret), {**USUAL, **deepcopy(p)})
    letters = string.ascii_lowercase + string.digits
    client.secret = p.get("ClientSecret") or "".join(secrets.choice(letters) for _ in range(52))
    client.born = client.changed = now()
    pool.clients[client.id] = client
    return client


@instead(SERVICE, "CreateUserPoolClient")
def create_program(call):
    p, pool = call.params, pool_of(call)
    program_fits(pool, p, p.get("GenerateSecret") or p.get("ClientSecret"))
    return {"UserPoolClient": program(new_program(pool, p))}


@instead(SERVICE, "DescribeUserPoolClient")
def describe_program(call):
    return {"UserPoolClient": program(client_of(call, pool_of(call)))}


@instead(SERVICE, "UpdateUserPoolClient")
def update_program(call):
    """What is not in the request gets its usual value again."""
    p, pool = call.params, pool_of(call)
    client = client_of(call, pool)
    program_fits(pool, p, client.generate_secret)
    client.extended_config = {**USUAL, "ClientName": client.extended_config["ClientName"], **deepcopy(p)}
    client.changed = now()
    return {"UserPoolClient": program(client)}


@before(SERVICE, "DeleteUserPoolClient")
def program_is_there(call):
    client_of(call, pool_of(call))


# --- groups and users -------------------------------------------------------------------------------------------------


@before(SERVICE, "GetGroup", "UpdateGroup", "DeleteGroup", "AdminAddUserToGroup", "AdminRemoveUserFromGroup")
@before(SERVICE, "ListUsersInGroup")
def group_is_there(call):
    if call.params["GroupName"] not in pool_of(call).groups:
        raise none("Group not found.")  # words not checked


@after(SERVICE, "CreateGroup", "GetGroup", "UpdateGroup", "ListGroups", "AdminListGroupsForUser")
def no_empty_words(call):
    for g in [call.answer["Group"]] if "Group" in call.answer else call.answer.get("Groups", []):
        if not g.get("Description"):
            g.pop("Description", None)


@after(SERVICE, "AdminCreateUser", "AdminGetUser", "ListUsers", "ListUsersInGroup")
def no_empty_lists(call):
    for u in [call.answer.get("User", call.answer), *call.answer.get("Users", [])]:
        for k in ("MFAOptions", "UserMFASettingList", "PreferredMfaSetting"):
            if not u.get(k):
                u.pop(k, None)


def password_fits(pool, password):
    p = pool.extended_config["Policies"]["PasswordPolicy"]
    for field, there, what in (
        ("MinimumLength", len(password) >= p["MinimumLength"], "Password not long enough"),
        ("RequireUppercase", re.search("[A-Z]", password), "Password must have uppercase characters"),
        ("RequireLowercase", re.search("[a-z]", password), "Password must have lowercase characters"),
        ("RequireNumbers", re.search("[0-9]", password), "Password must have numeric characters"),
        ("RequireSymbols", re.search(r"[^A-Za-z0-9]", password), "Password must have symbol characters"),
    ):
        if p.get(field) and not there:
            # words not checked
            raise bad(f"Password did not conform with policy: {what}", "InvalidPasswordException")


@before(SERVICE, "AdminCreateUser", "AdminUpdateUserAttributes")
def attributes_fit(call):
    p, pool = call.params, pool_of(call)
    given = {a["Name"] for a in p.get("UserAttributes") or []}
    for name in sorted(given - set(pool.schema_attributes)):
        # words not checked
        raise bad(f"Attributes did not conform to the schema: {name}: Attribute does not exist in the schema.\n")
    if call.operation == "AdminUpdateUserAttributes":
        return
    if pool._get_user(p["Username"]) and p.get("MessageAction") != "RESEND":
        raise bad("User account already exists", "UsernameExistsException")  # words not checked
    given |= {"sub", *(pool.extended_config.get("UsernameAttributes") or [])}
    for a in pool.schema_attributes.values():
        if a.required and a.name not in given:
            # words not checked
            raise bad(f"Attributes did not conform to the schema: {a.name}: The attribute is required\n")
    if p.get("TemporaryPassword"):
        password_fits(pool, p["TemporaryPassword"])


@before(SERVICE, "AdminSetUserPassword")
def new_password_fits(call):
    password_fits(pool_of(call), call.params["Password"])


# from the documentation: all below here


# --- other places to sign in ------------------------------------------------------------------------------------------

GOOGLE, FACEBOOK, AMAZON = "googleapis.com", "https://graph.facebook.com/v17.0", "https://api.amazon.com"
KNOWN = {  # what AWS adds to the settings of a well-known provider
    "Google": {
        "attributes_url": f"https://people.{GOOGLE}/v1/people/me?personFields=",
        "attributes_url_add_attributes": "true",
        "authorize_url": "https://accounts.google.com/o/oauth2/v2/auth",
        "oidc_issuer": "https://accounts.google.com",
        "token_request_method": "POST",
        "token_url": f"https://www.{GOOGLE}/oauth2/v4/token",
    },
    "Facebook": {
        "attributes_url": f"{FACEBOOK}/me?fields=",
        "attributes_url_add_attributes": "true",
        "authorize_url": "https://www.facebook.com/v17.0/dialog/oauth",
        "token_request_method": "GET",
        "token_url": f"{FACEBOOK}/oauth/access_token",
    },
    "LoginWithAmazon": {
        "attributes_url": f"{AMAZON}/user/profile",
        "attributes_url_add_attributes": "false",
        "authorize_url": "https://www.amazon.com/ap/oa",
        "token_request_method": "POST",
        "token_url": f"{AMAZON}/auth/o2/token",
    },
    "OIDC": {"attributes_url_add_attributes": "false"},
}
NEEDS = {
    "SAML": (),
    "OIDC": ("client_id", "attributes_request_method", "oidc_issuer", "authorize_scopes"),
    "SignInWithApple": ("client_id", "team_id", "key_id", "private_key", "authorize_scopes"),
}


def provider_of(pool, name):
    if name not in pool.identity_providers:
        raise none(f"Identity provider {name} does not exist.")  # words not checked
    return pool.identity_providers[name]


def provider_fits(type_, details):
    for k in NEEDS.get(type_, ("client_id", "client_secret", "authorize_scopes")):
        if not details.get(k):
            raise bad(f"{k} is required for the provider type {type_}.")  # words not checked
    if type_ == "SAML" and not (details.get("MetadataURL") or details.get("MetadataFile")):
        raise bad("MetadataURL or MetadataFile is required for the provider type SAML.")  # words not checked


def provider(x):
    return {
        "ProviderName": x.name,
        "CreationDate": x.creation_date,
        "LastModifiedDate": x.last_modified_date,
        **{k: v for k, v in x.extended_config.items() if v},
    }


@instead(SERVICE, "CreateIdentityProvider")
def create_provider(call):
    p, pool = call.params, pool_of(call)
    name, type_ = p["ProviderName"], p["ProviderType"]
    if name in pool.identity_providers:
        # words not checked
        raise bad(f"A provider with the name {name} already exists.", "DuplicateProviderException")
    provider_fits(type_, p["ProviderDetails"])
    taken = {i for x in pool.identity_providers.values() for i in x.extended_config.get("IdpIdentifiers") or []}
    if taken & set(p.get("IdpIdentifiers") or []):
        raise bad("An identifier of this provider is in use.", "DuplicateProviderException")  # words not checked
    config = {k: deepcopy(v) for k, v in p.items() if k != "ProviderName"}
    config["ProviderDetails"] = {**KNOWN.get(type_, {}), **p["ProviderDetails"]}
    config["AttributeMapping"] = p.get("AttributeMapping") or ({} if type_ == "SAML" else {"username": "sub"})
    pool.identity_providers[name] = x = cognito.CognitoIdpIdentityProvider(name, config)
    return {"IdentityProvider": provider(x)}


@instead(SERVICE, "DescribeIdentityProvider")
def describe_provider(call):
    return {"IdentityProvider": provider(provider_of(pool_of(call), call.params["ProviderName"]))}


@instead(SERVICE, "GetIdentityProviderByIdentifier")
def provider_by_identifier(call):
    wanted = call.params["IdpIdentifier"]
    for x in pool_of(call).identity_providers.values():
        if wanted in (x.extended_config.get("IdpIdentifiers") or []):
            return {"IdentityProvider": provider(x)}
    raise none(f"Identity provider {wanted} does not exist.")  # words not checked


@instead(SERVICE, "UpdateIdentityProvider")
def update_provider(call):
    p = call.params
    x = provider_of(pool_of(call), p["ProviderName"])
    x.extended_config.update(pick(p, "AttributeMapping", "IdpIdentifiers", "AcrMapping"))
    if p.get("ProviderDetails"):
        type_ = x.extended_config["ProviderType"]
        provider_fits(type_, p["ProviderDetails"])
        x.extended_config["ProviderDetails"] = {**KNOWN.get(type_, {}), **p["ProviderDetails"]}
    x.last_modified_date = now()
    return {"IdentityProvider": provider(x)}


@before(SERVICE, "DeleteIdentityProvider")
def provider_is_there(call):
    provider_of(pool_of(call), call.params["ProviderName"])


# --- resource servers -------------------------------------------------------------------------------------------------


def server_of(call):
    id_, pool = call.params["Identifier"], pool_of(call)
    if id_ not in pool.resource_servers:
        raise none(f"Resource server {id_} does not exist.")  # words not checked
    return pool, pool.resource_servers[id_]


@before(SERVICE, "DescribeResourceServer")
def server_is_there(call):
    server_of(call)


@instead(SERVICE, "UpdateResourceServer")
def update_server(call):
    _, s = server_of(call)
    s.name, s.scopes = call.params["Name"], deepcopy(call.params.get("Scopes") or [])
    return {"ResourceServer": s.to_json()}


@instead(SERVICE, "DeleteResourceServer")
def delete_server(call):
    pool, s = server_of(call)
    del pool.resource_servers[s.identifier]
    return {}


# --- how the pages for signing in look --------------------------------------------------------------------------------


@instead(SERVICE, "SetUICustomization")
def set_ui(call):
    p, pool = call.params, pool_of(call)
    id_, all_ = p.get("ClientId") or "ALL", pool.more["ui"]
    if id_ != "ALL":
        client_of(call, pool)
    if all(d.user_pool_id != pool.id for d in call.state().user_pool_domains.values()):
        # words not checked
        raise bad("There has to be an existing domain associated with this user pool.")
    old = all_.pop(id_, {})
    if not p.get("CSS") and not p.get("ImageFile"):
        return {"UICustomization": {}}
    out = {
        "UserPoolId": pool.id,
        "ClientId": id_,
        **pick(p, "CSS"),
        "CSSVersion": now().strftime("%Y%m%d%H%M%S"),
        "CreationDate": old.get("CreationDate", now()),
        "LastModifiedDate": now(),
    }
    if p.get("ImageFile"):
        out["ImageUrl"] = f"https://{front(call.region)}/{pool.id}/{id_}/{out['CSSVersion']}/assets/images/image.jpg"
    all_[id_] = out
    return {"UICustomization": out}


@instead(SERVICE, "GetUICustomization")
def get_ui(call):
    pool, id_ = pool_of(call), call.params.get("ClientId") or "ALL"
    if id_ != "ALL":
        client_of(call, pool)
    return {"UICustomization": pool.more["ui"].get(id_) or pool.more["ui"].get("ALL") or {}}


PLAIN = {  # some of the many settings that AWS has when nothing was chosen
    "categories": {
        "auth": {
            "authMethodOrder": [
                [{"display": "BUTTON", "type": "FEDERATED"}, {"display": "INPUT", "type": "USERNAME_PASSWORD"}]
            ],
            "federation": {"interfaceStyle": "BUTTON_LIST", "order": []},
        },
        "form": {
            "displayGraphics": True,
            "instructions": {"enabled": False},
            "languageSelector": {"enabled": False},
            "location": {"horizontal": "CENTER", "vertical": "CENTER"},
            "sessionTimerDisplay": "NONE",
        },
        "global": {
            "colorSchemeMode": "LIGHT",
            "pageFooter": {"enabled": False},
            "pageHeader": {"enabled": False},
            "spacingDensity": "REGULAR",
        },
        "signUp": {"acceptanceElements": [{"enforcement": "NONE", "textKey": "en"}]},
    }
}


def merged(a, b):
    if isinstance(a, dict) and isinstance(b, dict):
        return {**a, **{k: merged(a.get(k), v) for k, v in b.items()}}
    return a if b is None else b


def looks(call, x):
    out = {k: v for k, v in x.items() if k not in ("ClientId", "Settings")}
    if call.params.get("ReturnMergedResources") or call.operation[:6] in ("Create", "Update"):
        out["Settings"] = merged(PLAIN, x.get("Settings"))
    elif x.get("Settings"):
        out["Settings"] = x["Settings"]
    return {"ManagedLoginBranding": out}


def look_of(call):
    pool, id_ = pool_of(call), call.params["ManagedLoginBrandingId"]
    if id_ not in pool.more["looks"]:
        raise none(f"Managed login branding {id_} does not exist.")  # words not checked
    return pool, pool.more["looks"][id_]


def look_settings(p):
    own = bool(p.get("Settings") or p.get("Assets"))
    if own and p.get("UseCognitoProvidedValues"):
        # words not checked
        raise bad("Settings and assets cannot be given together with UseCognitoProvidedValues.")
    pictures = [{**a, "Bytes": base64.b64decode(a["Bytes"])} if a.get("Bytes") else a for a in p.get("Assets") or []]
    return {
        "UseCognitoProvidedValues": bool(p.get("UseCognitoProvidedValues")),
        "Settings": p.get("Settings"),
        "Assets": pictures,
        "LastModifiedDate": now(),
    }


@instead(SERVICE, "CreateManagedLoginBranding")
def create_look(call):
    p, pool = call.params, pool_of(call)
    if p.get("ClientId"):
        client_of(call, pool)
        if any(x["ClientId"] == p["ClientId"] for x in pool.more["looks"].values()):
            # words not checked
            text = f"Managed login branding already exists for the client {p['ClientId']}."
            raise bad(text, "ManagedLoginBrandingExistsException")
    x = {"ManagedLoginBrandingId": uid(), "UserPoolId": pool.id, "ClientId": p.get("ClientId"), "CreationDate": now()}
    x.update(look_settings(p), **pick(p, "ManagedLoginBrandingName"))
    pool.more["looks"][x["ManagedLoginBrandingId"]] = x
    return looks(call, x)


@instead(SERVICE, "DescribeManagedLoginBranding")
def describe_look(call):
    return looks(call, look_of(call)[1])


@instead(SERVICE, "DescribeManagedLoginBrandingByClient")
def describe_look_of_client(call):
    pool = pool_of(call)
    client_of(call, pool)
    for x in pool.more["looks"].values():
        if x["ClientId"] == call.params["ClientId"]:
            return looks(call, x)
    raise none(f"Managed login branding for the client {call.params['ClientId']} does not exist.")  # words not checked


@instead(SERVICE, "UpdateManagedLoginBranding")
def update_look(call):
    _, x = look_of(call)
    x.update(look_settings(call.params))
    return looks(call, x)


@instead(SERVICE, "DeleteManagedLoginBranding")
def delete_look(call):
    pool, x = look_of(call)
    del pool.more["looks"][x["ManagedLoginBrandingId"]]
    return {}


@instead(SERVICE, "ListManagedLoginBrandings")
def list_looks(call):
    fields = ("ManagedLoginBrandingId", "ManagedLoginBrandingName", "UserPoolId", "CreationDate", "LastModifiedDate")
    items, more = page(call, [pick(x, *fields) for x in pool_of(call).more["looks"].values()], "MaxResults")
    return {"ManagedLoginBrandings": items, **more}


# --- risks and logs ---------------------------------------------------------------------------------------------------

RISKS = ("CompromisedCredentialsRiskConfiguration", "AccountTakeoverRiskConfiguration", "RiskExceptionConfiguration")


@instead(SERVICE, "SetRiskConfiguration")
def set_risk(call):
    p, pool = call.params, pool_of(call)
    id_ = p.get("ClientId")
    if id_:
        client_of(call, pool)
    x = pick(p, *RISKS)
    if RISKS[0] in x:
        x[RISKS[0]].setdefault("EventFilter", ["SIGN_IN", "PASSWORD_CHANGE", "SIGN_UP"])
    pool.more["risk"][id_] = {**x, "LastModifiedDate": now()} if x else {}
    return get_risk(call)


@instead(SERVICE, "DescribeRiskConfiguration")
def get_risk(call):
    pool, id_ = pool_of(call), call.params.get("ClientId")
    out = {"UserPoolId": pool.id, **(pool.more["risk"].get(id_) or {})}
    return {"RiskConfiguration": {**out, "ClientId": id_} if id_ else out}


def log_place_exists(call, x):
    """from the documentation: the group, the stream or the bucket must be there already."""
    group = (x.get("CloudWatchLogsConfiguration") or {}).get("LogGroupArn")
    stream = (x.get("FirehoseConfiguration") or {}).get("StreamArn")
    bucket = (x.get("S3Configuration") or {}).get("BucketArn")
    there = {
        group: lambda: group.removesuffix(":*").split(":log-group:")[-1] in backend("logs", call.region).groups,
        stream: lambda: stream.split("/")[-1] in backend("firehose", call.region).delivery_streams,
        bucket: lambda: bucket.split(":::")[-1] in backend("s3").buckets,
    }
    for place, found in there.items():
        if place and not found():
            raise bad(f"The log destination does not exist: {place}")  # words not checked


@instead(SERVICE, "SetLogDeliveryConfiguration")
def set_logs(call):
    p, pool = call.params, pool_of(call)
    for x in p["LogConfigurations"]:
        log_place_exists(call, x)
        if x["EventSource"] == "userAuthEvents" and pool.extended_config["UserPoolTier"] != "PLUS":
            # words not checked
            text = "Exporting user authentication events needs the user pool tier PLUS."
            raise bad(text, "FeatureUnavailableInTierException")
    pool.more["logs"] = deepcopy(p["LogConfigurations"])
    return get_logs(call)


@instead(SERVICE, "GetLogDeliveryConfiguration")
def get_logs(call):
    pool = pool_of(call)
    return {"LogDeliveryConfiguration": {"UserPoolId": pool.id, "LogConfigurations": pool.more["logs"]}}


# --- tags and the certificate for SAML --------------------------------------------------------------------------------


def pool_tags(call):
    for pool in call.state().user_pools.values():
        if pool.arn == call.params["ResourceArn"]:
            return pool.extended_config["UserPoolTags"]
    raise none(f"User pool {call.params['ResourceArn'].split('/')[-1]} does not exist.")


@instead(SERVICE, "ListTagsForResource")
def list_tags(call):
    return {"Tags": pool_tags(call)}


@instead(SERVICE, "TagResource")
def tag(call):
    pool_tags(call).update(call.params["Tags"])
    return {}


@instead(SERVICE, "UntagResource")
def untag(call):
    tags = pool_tags(call)
    for k in call.params["TagKeys"]:
        tags.pop(k, None)
    return {}


@instead(SERVICE, "GetSigningCertificate")
def signing(call):
    pool = pool_of(call)
    if "certificate" not in pool.more:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, pool.id)])
        start = now()
        made = x509.CertificateBuilder(name, name, key.public_key(), x509.random_serial_number())
        made = made.not_valid_before(start).not_valid_after(start + timedelta(days=3650)).sign(key, hashes.SHA256())
        pool.more["certificate"] = base64.b64encode(made.public_bytes(serialization.Encoding.DER)).decode()
    return {"Certificate": pool.more["certificate"]}


# --- a program that another service makes -----------------------------------------------------------------------------


moto_domain = OpenSearchServiceBackend.create_domain


def with_program(self, domain_name, *args, **more):
    """OpenSearch makes its own program in the pool. aws_cognito_managed_user_pool_client takes it over."""
    domain, options = moto_domain(self, domain_name, *args, **more), more.get("cognito_options") or {}
    pool = backend(SERVICE, self.region_name).user_pools.get(options.get("UserPoolId"))
    if options.get("Enabled") and pool:
        name = f"AmazonOpenSearchService-{domain_name}-{self.region_name}-{secrets.token_hex(13)}"
        new_program(pool, {"ClientName": name, "GenerateSecret": True})
    return domain


OpenSearchServiceBackend.create_domain = with_program


# --- identity pools: rights on AWS for people who signed in -----------------------------------------------------------

IDENTITY_FIELDS = (
    "AllowUnauthenticatedIdentities",
    "AllowClassicFlow",
    "SupportedLoginProviders",
    "DeveloperProviderName",
    "OpenIdConnectProviderARNs",
    "CognitoIdentityProviders",
    "SamlProviderARNs",
)


def identities(call, id_=None):
    id_ = id_ or call.params["IdentityPoolId"]
    pool = call.state().identity_pools.get(id_)
    if pool is None:
        raise none(f"IdentityPool '{id_}' not found.")  # words not checked
    return pool


def identity_pool(pool):
    filled = {k: v for k, v in pool.given.items() if v is not None and v != [] and v != {} and v != ""}
    out = {"IdentityPoolId": pool.identity_pool_id, "IdentityPoolName": pool.identity_pool_name, **filled}
    return {**out, "IdentityPoolTags": pool.tags}


def remember(call, pool):
    pool.given = pick(call.params, *IDENTITY_FIELDS)
    pool.allow_unauthenticated_identities = call.params["AllowUnauthenticatedIdentities"]
    return identity_pool(pool)


@after(IDENTITY, "CreateIdentityPool")
def create_identities(call):
    pool = identities(call, call.answer["IdentityPoolId"])
    pool.roles, pool.mappings, pool.claims = {}, {}, {}
    call.answer = remember(call, pool)


@instead(IDENTITY, "DescribeIdentityPool")
def describe_identities(call):
    return identity_pool(identities(call))


@instead(IDENTITY, "UpdateIdentityPool")
def update_identities(call):
    pool = identities(call)
    pool.identity_pool_name = call.params["IdentityPoolName"]
    if call.params.get("IdentityPoolTags") is not None:
        pool.tags = call.params["IdentityPoolTags"]
    return remember(call, pool)


@before(IDENTITY, "DeleteIdentityPool")
def identities_there(call):
    identities(call)


@after(IDENTITY, "ListIdentityPools")
def list_identities(call):
    call.answer["IdentityPools"] = [pick(x, "IdentityPoolId", "IdentityPoolName") for x in call.answer["IdentityPools"]]


@instead(IDENTITY, "SetIdentityPoolRoles")
def set_roles(call):
    pool = identities(call)
    pool.roles, pool.mappings = call.params["Roles"], call.params.get("RoleMappings") or {}
    return {}


@instead(IDENTITY, "GetIdentityPoolRoles")
def get_roles(call):
    pool = identities(call)
    out = {"IdentityPoolId": pool.identity_pool_id}
    if pool.roles:
        out["Roles"] = pool.roles
    return {**out, "RoleMappings": pool.mappings} if pool.mappings else out


@instead(IDENTITY, "SetPrincipalTagAttributeMap")
def set_claims(call):
    p, pool = call.params, identities(call)
    pool.claims[p["IdentityProviderName"]] = {
        "UseDefaults": bool(p.get("UseDefaults")),
        "PrincipalTags": p.get("PrincipalTags") or {},
    }
    return get_claims(call)


@instead(IDENTITY, "GetPrincipalTagAttributeMap")
def get_claims(call):
    pool, name = identities(call), call.params["IdentityProviderName"]
    usual = {"UseDefaults": True, "PrincipalTags": {}}
    return {
        "IdentityPoolId": pool.identity_pool_id,
        "IdentityProviderName": name,
        **(pool.claims.get(name) or usual),
    }


def identity_tags(call):
    return identities(call, call.params["ResourceArn"].split("identitypool/")[-1]).tags


@instead(IDENTITY, "ListTagsForResource")
def list_identity_tags(call):
    return {"Tags": identity_tags(call)}


@instead(IDENTITY, "TagResource")
def tag_identities(call):
    identity_tags(call).update(call.params["Tags"])
    return {}


@instead(IDENTITY, "UntagResource")
def untag_identities(call):
    tags = identity_tags(call)
    for k in call.params["TagKeys"]:
        tags.pop(k, None)
    return {}

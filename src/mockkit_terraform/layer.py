"""Stands in front of moto and corrects it where real AWS answers in another way.

@before("iam", "CreateRole")        looks at the request, and may refuse it like AWS: raise Refuse(code, message)
@after("sqs", "GetQueueAttributes") corrects the answer (call.answer) of moto
@instead("events", "TestEventPattern") answers where moto has nothing
"""

import io
import json
import os
import sys
import threading
import time
import traceback
from collections import defaultdict
from contextlib import nullcontext
from datetime import datetime, timezone
from urllib.parse import parse_qsl

import cbor2
from moto.backends import get_backend
from moto.core.exceptions import ServiceException
from moto.core.parse import PROTOCOL_PARSERS
from moto.core.responses import get_service_model
from moto.core.serialize import get_serializer_class
from werkzeug.datastructures import MultiDict

from . import wire

CLOCK = {"start": time.time(), "ahead": 0.0}


def now():
    """The time in the simulated world. A recording that is replayed sets it: X-Simulator-Seconds."""
    return datetime.fromtimestamp(time.time() + CLOCK["ahead"], timezone.utc)


ACCOUNT = os.environ.setdefault("MOTO_ACCOUNT_ID", "111122223333")
GLOBAL = {"iam", "cloudfront", "s3", "sts", "s3control"}
LOCKS = defaultdict(threading.RLock)  # Terraform asks for many things at once: one after the other for each service
BEFORE, AFTER, INSTEAD = defaultdict(list), defaultdict(list), {}


class Refuse(Exception):
    def __init__(self, code, message, status=None):
        self.code, self.message, self.status = code, message, status


class Ready(Exception):
    """Raised by a rule of @before that knows the complete answer already."""

    def __init__(self, answer):
        self.answer = answer


def _rule(table):
    def rule(service, *operations):
        def add(f):
            for o in operations:
                assert o in wire.service_model(service, service == "s3control").operation_names, (service, o)
                if table is INSTEAD:
                    table[service, o] = f
                else:
                    table[service, o].append(f)
            return f

        return add

    return rule


before, after, instead = _rule(BEFORE), _rule(AFTER), _rule(INSTEAD)


def backend(name, region="us-east-1"):
    """The state of moto for one service."""
    group = get_backend(name)[ACCOUNT]
    return group["aws"] if "aws" in group or name in GLOBAL else group[region]


class Call:
    """One request. params: what was asked. answer: what the program will get, or None after an error."""

    def __init__(self, environ, body):
        self.headers = {k[5:].replace("_", "-").lower(): v for k, v in environ.items() if k.startswith("HTTP_")}
        self.headers["content-type"] = environ.get("CONTENT_TYPE", "")
        if "x-simulator-seconds" in self.headers:
            CLOCK["ahead"] = max(
                CLOCK["ahead"], CLOCK["start"] + float(self.headers["x-simulator-seconds"]) - time.time()
            )
        self.method, self.body = environ["REQUEST_METHOD"], body
        self.path = (
            environ.get("RAW_URI")
            or environ.get("REQUEST_URI")
            or environ["PATH_INFO"] + "?" + environ.get("QUERY_STRING", "")
        )
        scope = self.headers["authorization"].split("Credential=")[1].split(",")[0].split("/")
        self.region = scope[-3]
        self.model, self.operation, self.uri = wire.identify(scope[-2], self.method, self.path, self.headers, body)
        self.service = self.model.service_name
        self.protocol = wire.protocol(self.model, self.path, self.headers)
        self.known = self.operation in self.model.operation_names
        self.answer = self.error = None
        self._params = None

    @property
    def params(self):
        if self._params is None:
            url, query = self.path.partition("?")[::2]
            if self.protocol in ("json", "rest-json") and self.body[:1] in (b"{", b"["):
                self._params = {**self.uri, **dict(parse_qsl(query)), **json.loads(self.body)}
            elif self.protocol == "smithy-rpc-v2-cbor":
                self._params = cbor2.loads(self.body) if self.body else {}
            elif self.protocol in ("query", "ec2"):
                op = get_service_model(self.service).operation_model(self.operation)
                self._params = PROTOCOL_PARSERS[self.protocol](op).parse(
                    {
                        "body": self.body,
                        "headers": {},
                        "method": self.method,
                        "url_params": {},
                        "url_path": url,
                        "values": MultiDict(parse_qsl(self.body.decode(), keep_blank_values=True)),
                    }
                )
            else:
                self._params = {**self.uri, **dict(parse_qsl(query, keep_blank_values=True))}
        return self._params

    def state(self, name=None):
        return backend(name or self.service, self.region)

    def written(self, result, status=None):
        """The answer in the format that this program expects."""
        service = get_service_model(self.service)
        out = get_serializer_class(self.service, self.protocol)(
            operation_model=service.operation_model(self.operation)
        ).serialize(result)
        body = out["body"].encode() if isinstance(out["body"], str) else out["body"] or b""
        return status or out["status_code"], dict(out["headers"]), body


def no_such_service(call):
    try:
        get_backend(call.service)
        return False
    except Exception:
        return True


class Layer:
    def __init__(self, app, runner=None):
        self.app, self.runner = app, runner  # runner: whose rights are checked, see rights.py

    def ask_moto(self, environ, body):
        got = {}

        def start(status, headers, exc_info=None):
            got["status"], got["headers"] = int(status.split()[0]), headers

        environ["wsgi.input"], environ["CONTENT_LENGTH"] = io.BytesIO(body), str(len(body))
        parts = self.app(environ, start)
        data = b"".join(parts)
        getattr(parts, "close", lambda: None)()
        return got["status"], dict(got["headers"]), data

    def __call__(self, environ, start_response):
        length = int(environ.get("CONTENT_LENGTH") or 0)
        body = environ["wsgi.input"].read(length) if length else b""
        if "Credential=" not in environ.get("HTTP_AUTHORIZATION", ""):
            status, headers, data = self.ask_moto(environ, body)
        else:
            service = environ["HTTP_AUTHORIZATION"].split("Credential=")[1].split(",")[0].split("/")[-2]
            with LOCKS[service] if service != "states" else nullcontext():  # a workflow waits for its own steps
                status, headers, data = self.corrected(environ, body)
        headers = {
            k: v for k, v in headers.items() if k.lower() not in ("content-length", "transfer-encoding", "connection")
        }
        size = headers.pop("X-Head-Length", None) or str(len(data))
        start_response(f"{status} -", [*((k, str(v)) for k, v in headers.items()), ("Content-Length", size)])
        return [b"" if environ["REQUEST_METHOD"] == "HEAD" else data]

    def ask_moto_or_say(self, environ, call):
        """An operation that moto does not have: say so at once. Terraform would repeat an error of the server for minutes."""
        try:
            status, headers, data = self.ask_moto(environ, call.body)
        except Exception as e:
            if not isinstance(e, (NotImplementedError, ModuleNotFoundError)) and not no_such_service(call):
                raise
            traceback.print_exc()
            status, data = 501, b""
        if (
            status == 501
            or status in (404, 500)
            and (data[:9].lower() == b"<!doctype" or b"Not yet implemented" in data)
        ):
            raise Refuse(
                "NotInMockkitTerraform",
                f"mockkit-terraform does not have {call.service}:{call.operation} yet. AWS does. See docs/limits.md.",
                400,
            )
        return status, headers, data

    def corrected(self, environ, body):
        call = Call(environ, body)
        key = (call.service, call.operation)
        if not call.known:
            return self.ask_moto(environ, body)
        try:
            if self.runner:
                no = self.runner.refuses(call, environ["HTTP_AUTHORIZATION"].split("Credential=")[1].split("/")[0])
                if no:
                    raise Refuse(*no)
            for f in BEFORE[key]:
                f(call)
            if key in INSTEAD:
                call.answer = INSTEAD[key](call)
                return call.written(call.answer)
            status, headers, data = self.ask_moto_or_say(environ, call)
            if not AFTER[key]:
                return status, headers, data
            low = {k.lower(): v for k, v in headers.items()}
            call.answer = wire.parse_answer(call.model, call.operation, call.protocol, status, low, data)
            call.status, call.error = status, call.answer.pop("Error", None)
            if call.error:
                return status, headers, data
            for f in AFTER[key]:
                f(call)
            content = call.answer.pop("Body", None) if call.service == "s3" else None
            fresh, new, text = call.written(call.answer)
            if call.service == "s3" and call.operation in ("GetObject", "HeadObject"):
                have = {k.lower() for k in new}
                kept = {
                    k: v
                    for k, v in headers.items()
                    if (k.lower() in ("content-type", "x-amz-request-id") or k.lower().startswith("x-amz-meta-"))
                    and k.lower() not in have
                }
                new = {**new, **kept}
                fresh, text = status, content if content is not None else b""
                if call.method == "HEAD":
                    new["X-Head-Length"] = low.get("content-length", "0")
            elif call.status in (204, 409):  # moto says 200 where AWS has nothing to say
                fresh = call.status
            return fresh, new, text
        except Ready as e:
            return call.written(e.answer)
        except Refuse as e:
            error = ServiceException(e.code, e.message)
            error.Message = e.message  # some services write it with a capital letter
            status, headers, data = call.written(error)
            return e.status or status, headers, data
        except Exception:
            traceback.print_exc()
            print("the rule for", key, "failed", file=sys.stderr, flush=True)
            # as an error of the request: an error of the server would be repeated for minutes
            text = (
                f"mockkit-terraform made a mistake in {key[0]}:{key[1]}. Please open an issue with the log of the mock."
            )
            return call.written(ServiceException("MistakeInMockkitTerraform", text), 400)

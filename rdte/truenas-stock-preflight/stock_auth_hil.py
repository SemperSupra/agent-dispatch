#!/usr/bin/env python3
"""Synthetic-only stock TrueNAS 25.10.8 middleware authentication qualification.

Runs exclusively inside a fresh, bounded, disposable 32GiB TrueNAS VM started
by stock_first_boot.py. Every credential is generated in RAM at test runtime,
never emitted in logs, artifacts, filenames, command-line arguments or env.
Only QEMU restricted user-mode networking with localhost hostfwd is admitted.
Not an HLIB test or production appliance deployment.
"""
import hashlib
import json
import secrets
import ssl
import time

import websocket


class APIRefusal(Exception):
    """A redacted RPC failure carrying a finite observation category."""
    def __init__(self, category):
        self.category = category
        super().__init__(category)


def rpc_failure_category(error):
    """Classify stock API error envelopes; never retain messages or payloads.

    Codes are from the public release/25.10.8 api_client JSONRPCError and
    ErrnoMixin contracts and the Linux middleware's structured errno.
    """
    if (not isinstance(error, dict) or type(error.get("code")) is not int
            or not isinstance(error.get("message"), str)):
        return "MALFORMED"
    code = error["code"]
    if code == -32001:
        data = error.get("data")
        if (not isinstance(data, dict) or type(data.get("error")) is not int
                or not isinstance(data.get("errname"), str)):
            return "MALFORMED"
        pair = (data["error"], data["errname"])
        return {(13, "EACCES"): "ACCESS_OR_EXPIRY",
                (207, "ENOTAUTHENTICATED"): "NOT_AUTHENTICATED",
                (16, "EBUSY"): "BUSY",
                (22, "EINVAL"): "INVALID_PARAMS",
                (14, "EFAULT"): "INTERNAL_ERROR"}.get(pair, "OTHER_CALL_ERROR")
    return {-32700: "INVALID_JSON", -32600: "INVALID_REQUEST",
            -32601: "METHOD_MISSING", -32602: "INVALID_PARAMS",
            -32603: "INTERNAL_ERROR", -32000: "CONCURRENCY_LIMIT"}.get(
                code, "OTHER_RPC_ERROR")


def login_outcome(reply):
    value = reply.get("response_type") if isinstance(reply, dict) else None
    return value if isinstance(value, str) and value in (
        "SUCCESS", "AUTH_ERR", "EXPIRED", "OTP_REQUIRED", "REDIRECT"
    ) else "UNKNOWN_LOGIN"


class HILBoundary(Exception):
    """Local test contract violation; no raw remote reply is retained."""


class StockRPC:
    def __init__(self, port, pinned_fingerprint):
        self.port = port
        self.sock = websocket.create_connection(
            f"wss://127.0.0.1:{port}/api/current",
            timeout=25, enable_multithread=True,
            origin=f"https://127.0.0.1:{port}",
            sslopt={"cert_reqs": ssl.CERT_NONE, "check_hostname": False},
        )
        # Self-signed stock boot cert: pin the exact certificate observed over
        # same disposable localhost-forward to detect any different endpoint.
        # No credential goes into the socket until this check has passed.
        der = self.sock.sock.getpeercert(binary_form=True)
        fingerprint = hashlib.sha256(der or b"").hexdigest()
        if not pinned_fingerprint or not secrets.compare_digest(fingerprint, pinned_fingerprint):
            self.close()
            raise HILBoundary("bootstrap_certificate_pin_mismatch")
        self.n = 0

    def close(self):
        if getattr(self, "sock", None):
            try:
                self.sock.close()
            finally:
                self.sock = None

    def call(self, method, *params):
        self.n += 1
        ident = self.n
        self.sock.send(json.dumps({"jsonrpc": "2.0", "id": ident,
                                   "method": method, "params": list(params)},
                                  separators=(",", ":")))
        # The websocket may also receive event envelopes. Never capture or
        # print those envelopes or a payload that may contain credentials.
        deadline = time.monotonic() + 28
        while time.monotonic() < deadline:
            msg = self.sock.recv()
            if isinstance(msg, bytes):
                raise HILBoundary("binary_rpc_unexpected")
            if len(msg) > 8_000_000:
                raise HILBoundary("oversize_rpc")
            try:
                data = json.loads(msg)
            except (json.JSONDecodeError, UnicodeError):
                raise HILBoundary("invalid_rpc_json") from None
            if not isinstance(data, dict) or data.get("jsonrpc") != "2.0":
                raise HILBoundary("rpc_envelope_invalid")
            if "id" not in data and isinstance(data.get("method"), str):
                continue  # valid notification; never retain its payload
            if type(data.get("id")) is not int or data["id"] != ident:
                raise HILBoundary("rpc_response_uncorrelated")
            if ("result" in data) == ("error" in data):
                raise HILBoundary("rpc_result_or_error_invalid")
            if "error" in data:
                raise APIRefusal(rpc_failure_category(data["error"]))
            return data["result"]
        raise HILBoundary("rpc_timeout_uncertain")


def empty_native_role_set(value):
    """Strict stock TrueNAS EJSON set encoding; no arbitrary mapping accepted."""
    return (
        (isinstance(value, list) and len(value) == 0)
        or (isinstance(value, dict)
            and len(value) == 1
            and "$set" in value
            and isinstance(value["$set"], list)
            and len(value["$set"]) == 0)
    )


def observed_role_shape(value):
    """Bounded structural-only witness; never serialize role keys or values."""
    result = {"container_type": type(value).__name__, "explicitly_empty": False}
    if isinstance(value, list):
        result["container_count"] = min(len(value), 256)
        result["explicitly_empty"] = len(value) == 0
    elif isinstance(value, dict):
        result["container_count"] = min(len(value), 256)
        result["explicitly_empty"] = len(value) == 0
        # Distinguish an actual map from a nested JSON set envelope without
        # ever publishing string keys, role names or authorization payloads.
        result["inner_types"] = sorted(
            {type(item).__name__ for item in value.values()}
        )[:8]
        result["empty_nested_sequences"] = sum(
            isinstance(item, (list, tuple, set, dict)) and len(item) == 0
            for item in value.values()
        )
        result["nonempty_nested_sequences"] = sum(
            isinstance(item, (list, tuple, set, dict)) and len(item) != 0
            for item in value.values()
        )
        result["known_set_envelope"] = (
            len(value) == 1
            and next(iter(value), None) in ("__set__", "$set", "set", "items")
            and isinstance(next(iter(value.values()), None), (list, tuple))
            and len(next(iter(value.values()), [])) == 0
        )
    return result


def strict_local_uid(info):
    if not isinstance(info, dict) or info.get("local") is not True:
        return None
    uid, privilege = info.get("pw_uid"), info.get("privilege")
    if (type(uid) is not int or not isinstance(privilege, dict)
            or not empty_native_role_set(privilege.get("roles"))
            or privilege.get("allowlist") != []
            or privilege.get("web_shell") is not False
            or privilege.get("webui_access") is not False):
        return None
    return uid


def observe_read_only_method(admin, subject, uid, method, params, result_type):
    """Same method/params positive control and bracketing subject identity."""
    admin_ok = isinstance(admin.call(method, *params), result_type)
    before = uid is not None and strict_local_uid(subject.call("auth.me")) == uid
    try:
        subject.call(method, *params)
    except APIRefusal as exc:
        category = exc.category
    else:
        category = "UNEXPECTED_RESULT"
    after = uid is not None and strict_local_uid(subject.call("auth.me")) == uid
    controlled = admin_ok and before and after
    return {"admin_control": admin_ok, "subject_before": before,
            "subject_after": after, "rpc_category": category,
            "observation": ("TYPED_ACCESS_REFUSAL" if controlled and
                            category == "ACCESS_OR_EXPIRY" else "UNPROVEN")}


def test_stock_host_login(port, pinned_fingerprint):
    """Apply at most once; all mutation confined to throwaway guest."""
    receipt = {
        "schema": "public.truenas25.10.8-synthetic-login/v1",
        "synthetic_only": True, "private_product_tested": False,
        "credentials_generated_in_ram_only": True,
        "trusted_endpoint": "ephemeral_loopback_cert_sha256_pin",
        "management_roles_granted_to_test_user": [],
        "admin_setup": "NOT_RUN", "no_role_login": "NOT_RUN",
        "expected_no_privilege_denial": "NOT_RUN",
        "permission_negative": {}, "permission_controls": {},
        "cleanup": "PENDING",
        "semantic_auth_policy": "NOT_RUN",
        "auth_logout": "NOT_RUN",
        "post_logout_session_reuse": "NOT_RUN",
        "later_gates_not_run": [
            "password_change", "locked_or_expired_account",
            "group_removal", "user_delete_and_recreate",
            "cross_app_sso", "HLIB_product_integration", "token_lifecycle_repeat",
        ],
    }
    admin_password = secrets.token_urlsafe(32)
    user_password = secrets.token_urlsafe(32)
    rpc_admin = None
    group_id = user_id = privilege_id = None
    try:
        bootstrap = StockRPC(port, pinned_fingerprint)
        try:
            initial = bootstrap.call("user.has_local_administrator_set_up")
            receipt["fresh_admin_preflight"] = "FALSE" if initial is False else "UNEXPECTED"
            if initial is not False:
                raise HILBoundary("guest_not_fresh")
            # Exactly one one-way bootstrap action; never retry ambiguous
            # responses, and never use root or a real NAS password.
            bootstrap.call("user.setup_local_administrator", "truenas_admin", admin_password, {})
            receipt["admin_setup"] = "SUCCESS"
        finally:
            bootstrap.close()

        rpc_admin = StockRPC(port, pinned_fingerprint)
        admin_reply = rpc_admin.call("auth.login_ex", {
            "mechanism": "PASSWORD_PLAIN",
            "username": "truenas_admin", "password": admin_password,
            "login_options": {"user_info": False},
        })
        if login_outcome(admin_reply) != "SUCCESS":
            raise HILBoundary("synthetic_admin_login_not_success")
        receipt["admin_session"] = "SUCCESS"

        # A group *without* a middleware privilege record should be
        # PAM-authenticatable but denied an API session by design.
        group_id = rpc_admin.call("group.create", {"name": "hlib_probe_local", "smb": False})
        group = rpc_admin.call("group.query", [["id", "=", group_id]], {"get": True})
        gid = group.get("gid") if isinstance(group, dict) else None
        if not isinstance(gid, int):
            raise HILBoundary("no_synthetic_group_gid")
        u = rpc_admin.call("user.create", {
            "username": "hlib_probe_user",
            "full_name": "HLIB disposable auth qualifier",
            "password": user_password,
            "group": group_id,
            "groups": [],
            "smb": False,
            # Use the stock ordinary local account shell/default; otherwise
            # a no-login shell could confound PAM-auth vs middleware RBAC.
        })
        user_id = u.get("id") if isinstance(u, dict) else None
        if not isinstance(user_id, int):
            raise HILBoundary("no_synthetic_user_id")
        receipt["synthetic_local_user"] = "CREATED"

        for stage in ("before_privilege", "after_privilege"):
            rpc_user = StockRPC(port, pinned_fingerprint)
            try:
                bad = rpc_user.call("auth.login_ex", {
                    "mechanism": "PASSWORD_PLAIN",
                    "username": "hlib_probe_user",
                    "password": user_password + "wrong",
                    "login_options": {"user_info": False},
                })
                receipt[f"{stage}_wrong_password_denied"] = (
                    login_outcome(bad) == "AUTH_ERR"
                )
            finally:
                rpc_user.close()

            rpc_user = StockRPC(port, pinned_fingerprint)
            try:
                auth = rpc_user.call("auth.login_ex", {
                    "mechanism": "PASSWORD_PLAIN",
                    "username": "hlib_probe_user", "password": user_password,
                    "login_options": {"user_info": True},
                })
                outcome = login_outcome(auth)
                if stage == "before_privilege":
                    receipt["expected_no_privilege_denial"] = (
                        "PASS" if outcome == "AUTH_ERR" else
                        "FAIL_PRIVILEGE_BYPASS" if outcome == "SUCCESS" else "UNPROVEN"
                    )
                    if outcome == "SUCCESS":
                        raise HILBoundary("ordinary_no_privilege_api_login_succeeded")
                else:
                    receipt["no_role_login"] = outcome
                    if outcome == "SUCCESS":
                        info = auth.get("user_info") or {}
                        if isinstance(info, dict):
                            receipt["identity_is_local"] = info.get("local") is True
                            receipt["principal_has_native_uid"] = type(info.get("pw_uid")) is int
                            privilege_info = info.get("privilege")
                            # Only expose static schema/type/count, NEVER role
                            # values, account names, native IDs or raw API data.
                            receipt["login_ex_privilege_shape"] = (
                                type(privilege_info).__name__
                            )
                            if isinstance(privilege_info, dict):
                                roles = privilege_info.get("roles")
                                receipt["login_ex_roles_present"] = "roles" in privilege_info
                                receipt["login_ex_roles_type"] = type(roles).__name__
                                receipt["login_ex_roles_count"] = len(roles) if isinstance(roles, (list, tuple, set)) else None
                                receipt["login_ex_role_container"] = observed_role_shape(roles)
                                receipt["session_management_roles_empty"] = (
                                    empty_native_role_set(roles)
                                )
                                receipt["login_ex_allowlist_empty"] = (
                                    isinstance(privilege_info.get("allowlist"), list)
                                    and len(privilege_info["allowlist"]) == 0
                                )
                                receipt["login_ex_web_shell_denied"] = privilege_info.get("web_shell") is False
                                receipt["login_ex_webui_access_denied"] = privilege_info.get("webui_access") is False
                        uid = strict_local_uid(info)
                        if uid is None:
                            raise HILBoundary("strict_local_identity_not_established")
                        for method, params, result_type in (
                            ("user.query", ([],), list),
                            ("privilege.query", ([],), list),
                            ("system.info", (), dict),
                        ):
                            observation = observe_read_only_method(
                                rpc_admin, rpc_user, uid, method, params, result_type)
                            receipt["permission_controls"][method] = observation
                            receipt["permission_negative"][method] = observation["observation"]
                        try:
                            me = rpc_user.call("auth.me")
                            receipt["self_service_auth_me"] = "ALLOWED" if me is not None else "EMPTY"
                            receipt["same_local_uid"] = strict_local_uid(me) == uid
                            if isinstance(me, dict):
                                privilege_me = me.get("privilege")
                                receipt["auth_me_privilege_shape"] = type(privilege_me).__name__
                                if isinstance(privilege_me, dict):
                                    me_roles = privilege_me.get("roles")
                                    receipt["auth_me_roles_present"] = "roles" in privilege_me
                                    receipt["auth_me_roles_type"] = type(me_roles).__name__
                                    receipt["auth_me_roles_count"] = len(me_roles) if isinstance(me_roles, (list, tuple, set)) else None
                                    receipt["auth_me_role_container"] = observed_role_shape(me_roles)
                                    receipt["auth_me_roles_empty"] = (
                                        empty_native_role_set(me_roles)
                                    )
                                    receipt["auth_me_allowlist_empty"] = (
                                        isinstance(privilege_me.get("allowlist"), list)
                                        and len(privilege_me["allowlist"]) == 0
                                    )
                                    receipt["auth_me_web_shell_denied"] = privilege_me.get("web_shell") is False
                                    receipt["auth_me_webui_access_denied"] = privilege_me.get("webui_access") is False
                        except APIRefusal as exc:
                            receipt["self_service_auth_me"] = exc.category
                        try:
                            logged_out = rpc_user.call("auth.logout")
                            receipt["auth_logout"] = "PASS" if logged_out is True else "FAIL"
                            try:
                                rpc_user.call("auth.me")
                                receipt["post_logout_session_reuse"] = "FAIL_ALLOWED"
                            except APIRefusal as exc:
                                receipt["post_logout_rpc_category"] = exc.category
                                receipt["post_logout_session_reuse"] = (
                                    "PASS_NOT_AUTHENTICATED" if exc.category == "NOT_AUTHENTICATED"
                                    else "UNPROVEN")
                        except (APIRefusal, HILBoundary, TimeoutError, OSError, websocket.WebSocketException):
                            receipt["auth_logout"] = "UNKNOWN"
            finally:
                rpc_user.close()

            if stage == "before_privilege":
                # This is not READONLY_ADMIN or a new admin role: it grants
                # no management roles or web shell to the synthetic group.
                privilege = rpc_admin.call("privilege.create", {
                    "name": "HLIB disposable login-only check",
                    "local_groups": [gid], "ds_groups": [],
                    "roles": [], "web_shell": False,
                })
                privilege_id = privilege.get("id") if isinstance(privilege, dict) else None
                receipt["privilege_readback_empty_roles"] = (
                    isinstance(privilege, dict)
                    and privilege.get("roles") == []
                    and privilege.get("web_shell") is False
                )
                if not isinstance(privilege_id, int) or not receipt["privilege_readback_empty_roles"]:
                    raise HILBoundary("zero_role_privilege_contract_not_met")
                receipt["zero_role_privilege"] = "CREATED"
    except (APIRefusal, HILBoundary, TimeoutError, OSError, ValueError, websocket.WebSocketException) as exc:
        # Never emit exception message or response: may embed a credential.
        receipt["failure_class"] = type(exc).__name__
        receipt["state"] = "INCOMPLETE_OR_NEGATIVE"
    else:
        receipt["state"] = "SOURCE_HYPOTHESIS_EXECUTED"
        qualified = (
            receipt["expected_no_privilege_denial"] == "PASS"
            and receipt["no_role_login"] == "SUCCESS"
            and receipt.get("identity_is_local") is True
            and receipt.get("principal_has_native_uid") is True
            and receipt.get("privilege_readback_empty_roles") is True
            and receipt.get("session_management_roles_empty") is True
            and receipt.get("auth_me_roles_empty") is True
            and receipt.get("login_ex_allowlist_empty") is True
            and receipt.get("auth_me_allowlist_empty") is True
            and receipt.get("login_ex_web_shell_denied") is True
            and receipt.get("login_ex_webui_access_denied") is True
            and receipt.get("auth_me_web_shell_denied") is True
            and receipt.get("auth_me_webui_access_denied") is True
            and receipt.get("before_privilege_wrong_password_denied") is True
            and receipt.get("after_privilege_wrong_password_denied") is True
            and len(receipt["permission_negative"]) == 3
            and all(v == "TYPED_ACCESS_REFUSAL" for v in receipt["permission_negative"].values())
            and receipt.get("same_local_uid") is True
            and receipt["auth_logout"] == "PASS"
            and receipt["post_logout_session_reuse"] == "PASS_NOT_AUTHENTICATED"
        )
        receipt["semantic_auth_policy"] = (
            "PENDING_SECURITY_REVIEW" if qualified else "UNSUPPORTED_OR_FAIL"
        )
        if not qualified:
            # The enclosing workcell exits nonzero for this state. A generic
            # observed RPC failure is not a passing negative-control test.
            receipt["state"] = "INCOMPLETE_OR_NEGATIVE"
        if receipt["expected_no_privilege_denial"] != "PASS":
            receipt["candidate"] = "REJECT_NO_PRIVILEGE_BOUNDARY"
        elif receipt["no_role_login"] != "SUCCESS":
            receipt["candidate"] = "REJECT_ZERO_ROLE_LOGIN_UNAVAILABLE"
        elif not receipt.get("identity_is_local") or not receipt.get("principal_has_native_uid"):
            receipt["candidate"] = "REVIEW_INCOMPLETE_NATIVE_PRINCIPAL"
        elif not qualified:
            receipt["candidate"] = "REVIEW_INCOMPLETE_TYPED_CONTROLS"
        else:
            # User-generated auth tokens and auth.me may remain available
            # even with zero management roles. This is never an automatic
            # production admission or a credentialless IdP conclusion.
            receipt["candidate"] = "PENDING_EXPLICIT_SECURITY_ACCEPTANCE"
    finally:
        if rpc_admin:
            cleaned = []
            for method, value in (("privilege.delete", privilege_id),
                                  ("user.delete", user_id),
                                  ("group.delete", group_id)):
                if value is None:
                    continue
                try:
                    if method == "user.delete":
                        rpc_admin.call(method, value, {"delete_group": False})
                    elif method == "group.delete":
                        rpc_admin.call(method, value, {"delete_users": False})
                    else:
                        rpc_admin.call(method, value)
                    cleaned.append(method)
                except Exception:
                    pass
            receipt["deleted_synthetic_objects"] = cleaned
            rpc_admin.close()
        # Even if middleware refuses cleanup, the enclosing fixture always
        # destroys the entire owned qcow2; no state survives a hosted run.
        receipt["cleanup"] = "GUEST_DISK_TEARDOWN_REQUIRED"
        # This static runtime invariant is checked before output, even when
        # the HIL has failed. Never serialize synthetic credentials.
        encoded = json.dumps(receipt, ensure_ascii=False)
        if admin_password in encoded or user_password in encoded:
            receipt = {"schema": receipt["schema"], "state": "FAIL_SECRET_IN_RECEIPT",
                       "semantic_auth_policy": "FAIL", "cleanup": "GUEST_DISK_TEARDOWN_REQUIRED"}
        admin_password = user_password = None
    return receipt

def selftest_role_shape():
    """Pure, fake-data-only contract; no QEMU, API calls or credentials."""
    cases = (
        ([], True),
        ({}, False),
        (["READONLY_ADMIN"], False),
        ({"READONLY_ADMIN": True}, False),
        ({"$set": []}, True),
        ({"$set": ["READONLY_ADMIN"]}, False),
        ({"$set": [], "unexpected": []}, False),
        ({"$set": {}}, False),
        ({"$set": None}, False),
        ({"items": []}, False),
        (None, False),
    )
    for value, expected in cases:
        if empty_native_role_set(value) is not expected:
            raise HILBoundary("role_ejson_decoder_selftest_fail")
    return {"schema": "public.truenas-role-shape-selftest/v1",
            "pure_synthetic_data": True, "case_count": len(cases),
            "result": "PASS"}


def selftest_rpc_categories():
    """Small generic smoke test using fake envelopes; no network or guest."""
    def err(code, number=None, name=None):
        return {"code": code, "message": "synthetic", "data":
                {"error": number, "errname": name}}
    cases = [(err(-32001, 13, "EACCES"), "ACCESS_OR_EXPIRY"),
             (err(-32001, 207, "ENOTAUTHENTICATED"), "NOT_AUTHENTICATED"),
             (err(-32001, 16, "EBUSY"), "BUSY"),
             (err(-32601), "METHOD_MISSING"),
             (err(-32602), "INVALID_PARAMS"),
             (err(-32603), "INTERNAL_ERROR"),
             (err(-32001, 13, "EBUSY"), "OTHER_CALL_ERROR"),
             ({}, "MALFORMED")]
    for payload, expected in cases:
        if rpc_failure_category(payload) != expected:
            raise HILBoundary("rpc_category_selftest_fail")
    for raw, expected in (({"response_type": "AUTH_ERR"}, "AUTH_ERR"),
                          ({"response_type": "OTP_REQUIRED"}, "OTP_REQUIRED"),
                          ({"response_type": "unexpected"}, "UNKNOWN_LOGIN"),
                          ({}, "UNKNOWN_LOGIN")):
        if login_outcome(raw) != expected:
            raise HILBoundary("login_outcome_selftest_fail")
    return {"schema": "public.truenas-rpc-category-smoke/v1",
            "case_count": len(cases) + 4, "result": "PASS"}


def selftest_positive_controls():
    """Exercise the same helper used by the live guest; no transport."""
    identity = {"local": True, "pw_uid": 1, "privilege":
                {"roles": {"$set": []}, "allowlist": [],
                 "web_shell": False, "webui_access": False}}

    class FakeRPC:
        def __init__(self, results):
            self.results = iter(results)

        def call(self, method, *params):
            result = next(self.results)
            if isinstance(result, Exception):
                raise result
            return result

    cases = [
        ([], identity, APIRefusal("ACCESS_OR_EXPIRY"), identity, "TYPED_ACCESS_REFUSAL"),
        ({}, identity, APIRefusal("ACCESS_OR_EXPIRY"), identity, "UNPROVEN"),
        ([], {}, APIRefusal("ACCESS_OR_EXPIRY"), identity, "UNPROVEN"),
        ([], identity, APIRefusal("ACCESS_OR_EXPIRY"), {}, "UNPROVEN"),
        ([], identity, APIRefusal("BUSY"), identity, "UNPROVEN"),
        ([], identity, [], identity, "UNPROVEN"),
    ]
    for admin_result, before, middle, after, expected in cases:
        observed = observe_read_only_method(
            FakeRPC([admin_result]), FakeRPC([before, middle, after]),
            1, "synthetic.query", ([],), list)
        if observed["observation"] != expected:
            raise HILBoundary("positive_control_selftest_fail")
    return {"schema": "public.truenas-positive-control-smoke/v1",
            "case_count": len(cases), "result": "PASS"}


if __name__ == "__main__":
    print(json.dumps(selftest_role_shape(), sort_keys=True))
    print(json.dumps(selftest_rpc_categories(), sort_keys=True))
    print(json.dumps(selftest_positive_controls(), sort_keys=True))

"""The policy decides, not the model.

A Guard reads a fixed policy and answers one question about each action an
agent proposes: allow, deny, human approval required, or invalid request.
It never runs the action and never calls a model.
"""
from __future__ import annotations

import copy
import math
import threading
from dataclasses import dataclass
from decimal import Decimal

ALLOW = "allow"
DENY = "deny"
APPROVAL = "approval_required"
INVALID = "invalid"

_POLICY_KEYS = {"version", "actions"}
_ACTION_KEYS = {"params", "deny_over", "approve_over", "total_limit", "on_untrusted", "always_approve"}
_PARAM_KEYS = {"type", "one_of", "min", "max_length"}
_REQUEST_KEYS = {"action", "params", "untrusted"}


class PolicyError(ValueError):
    """The policy itself is wrong. Raised at load time so a typo cannot loosen a rule."""


@dataclass(frozen=True)
class Decision:
    outcome: str
    reasons: tuple[str, ...]
    policy_version: str
    approved_by: str | None = None

    @property
    def allowed(self) -> bool:
        return self.outcome == ALLOW


def _is_number(value) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return not isinstance(value, float) or math.isfinite(value)


def _dec(value) -> Decimal:
    return Decimal(str(value))


def _only(keys, allowed, where):
    unknown = set(keys) - allowed
    if unknown:
        raise PolicyError(f"{where}: unknown key(s) {sorted(unknown)}")


def _check_policy(policy) -> None:
    if not isinstance(policy, dict):
        raise PolicyError("policy must be an object")
    _only(policy, _POLICY_KEYS, "policy")
    if not isinstance(policy.get("version"), str) or not policy["version"]:
        raise PolicyError("policy: 'version' must be a non-empty string")
    if not isinstance(policy.get("actions"), dict):
        raise PolicyError("policy: 'actions' must be an object")
    for name, rule in policy["actions"].items():
        if not isinstance(rule, dict):
            raise PolicyError(f"{name}: rule must be an object")
        _only(rule, _ACTION_KEYS, name)
        params = rule.get("params", {})
        if not isinstance(params, dict):
            raise PolicyError(f"{name}: 'params' must be an object")
        for key, spec in params.items():
            where = f"{name}.{key}"
            if not isinstance(spec, dict):
                raise PolicyError(f"{where}: must be an object")
            _only(spec, _PARAM_KEYS, where)
            if spec.get("type") not in ("string", "number"):
                raise PolicyError(f"{where}: 'type' must be 'string' or 'number'")
            if "one_of" in spec and not isinstance(spec["one_of"], list):
                raise PolicyError(f"{where}: 'one_of' must be a list")
            if "min" in spec and (spec["type"] != "number" or not _is_number(spec["min"])):
                raise PolicyError(f"{where}: 'min' needs a number parameter and a number")
            if "max_length" in spec and (
                spec["type"] != "string" or type(spec["max_length"]) is not int or spec["max_length"] < 0
            ):
                raise PolicyError(f"{where}: 'max_length' needs a string parameter and a whole number")
        for limit in ("deny_over", "approve_over", "total_limit"):
            if limit not in rule:
                continue
            if not isinstance(rule[limit], dict):
                raise PolicyError(f"{name}.{limit}: must be an object")
            for key, value in rule[limit].items():
                if params.get(key, {}).get("type") != "number":
                    raise PolicyError(f"{name}.{limit}: '{key}' is not a number parameter")
                if not _is_number(value) or value < 0:
                    raise PolicyError(f"{name}.{limit}.{key}: must be a number, zero or more")
                if limit == "total_limit" and params[key].get("min", -1) < 0:
                    raise PolicyError(f"{name}.total_limit: '{key}' needs 'min' of 0 or more, "
                                      "or a negative amount could reset the total")
        if rule.get("on_untrusted", "approve") not in ("allow", "approve", "deny"):
            raise PolicyError(f"{name}: 'on_untrusted' must be allow, approve or deny")
        if not isinstance(rule.get("always_approve", False), bool):
            raise PolicyError(f"{name}: 'always_approve' must be true or false")


class Guard:
    """Checks proposed actions against one policy.

    Running totals live in memory for the life of this object. Use one Guard
    per agent per budget period, and keep your own durable record.
    """

    def __init__(self, policy: dict):
        _check_policy(policy)
        self._policy = copy.deepcopy(policy)
        self._totals: dict[tuple[str, str], Decimal] = {}
        self._lock = threading.Lock()

    def evaluate(self, request) -> Decision:
        """Decide one request. An allowed request counts towards its total limit."""
        with self._lock:
            return self._decide(request, approver=None)

    def approve(self, request, approver: str) -> Decision:
        """Re-check a request after a person approved it. Hard limits still apply."""
        if not isinstance(approver, str) or not approver.strip():
            raise ValueError("approver must name the person who approved")
        with self._lock:
            return self._decide(request, approver=approver.strip())

    def _result(self, outcome, *reasons, approver=None) -> Decision:
        return Decision(outcome, tuple(reasons), self._policy["version"], approver)

    def _decide(self, request, approver) -> Decision:
        problems = self._problems(request)
        if problems:
            return self._result(INVALID, *problems)
        name, params = request["action"], request["params"]
        rule = self._policy["actions"].get(name)
        if rule is None:
            return self._result(DENY, f"'{name}' is not in the policy")
        problems = self._param_problems(rule.get("params", {}), params)
        if problems:
            return self._result(INVALID, *problems)

        denied, ask = [], []
        for key, spec in rule.get("params", {}).items():
            if "one_of" in spec and params[key] not in spec["one_of"]:
                denied.append(f"{key} is not on the approved list")
        for key, limit in rule.get("deny_over", {}).items():
            if _dec(params[key]) > _dec(limit):
                denied.append(f"{key} {params[key]} is over the hard limit of {limit}")
        for key, limit in rule.get("total_limit", {}).items():
            total = self._totals.get((name, key), Decimal(0)) + _dec(params[key])
            if total > _dec(limit):
                denied.append(f"running total of {key} would be {total}, over {limit}")
        if request.get("untrusted", True):
            mode = rule.get("on_untrusted", "approve")
            if mode == "deny":
                denied.append("the request was influenced by untrusted content")
            elif mode == "approve":
                ask.append("the request was influenced by untrusted content")
        if denied:
            return self._result(DENY, *denied)
        if rule.get("always_approve", False):
            ask.append("this action always needs a person")
        for key, limit in rule.get("approve_over", {}).items():
            if _dec(params[key]) > _dec(limit):
                ask.append(f"{key} {params[key]} is over {limit}")
        if ask and approver is None:
            return self._result(APPROVAL, *ask)
        for key in rule.get("total_limit", {}):
            self._totals[(name, key)] = self._totals.get((name, key), Decimal(0)) + _dec(params[key])
        if ask:
            return self._result(ALLOW, *ask, approver=approver)
        return self._result(ALLOW, "within policy")

    @staticmethod
    def _problems(request) -> list[str]:
        if not isinstance(request, dict):
            return ["request must be an object"]
        out = []
        unknown = [k for k in request if k not in _REQUEST_KEYS]
        if unknown:
            out.append(f"unknown field(s) {sorted(map(str, unknown))}")
        if not isinstance(request.get("action"), str) or not request.get("action"):
            out.append("'action' must be a non-empty string")
        if not isinstance(request.get("params"), dict):
            out.append("'params' must be an object")
        if "untrusted" in request and not isinstance(request["untrusted"], bool):
            out.append("'untrusted' must be true or false")
        return out

    @staticmethod
    def _param_problems(specs, params) -> list[str]:
        out = [f"unexpected parameter '{k}'" for k in params if k not in specs]
        for key, spec in specs.items():
            if key not in params:
                out.append(f"missing parameter '{key}'")
                continue
            value = params[key]
            if spec["type"] == "number":
                if not _is_number(value):
                    out.append(f"{key} must be a finite number")
                elif "min" in spec and value < spec["min"]:
                    out.append(f"{key} must be at least {spec['min']}")
            elif not isinstance(value, str):
                out.append(f"{key} must be text")
            elif "max_length" in spec and len(value) > spec["max_length"]:
                out.append(f"{key} is longer than {spec['max_length']} characters")
        return out

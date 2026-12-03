"""The decision at the moment of power (Type-3: agent to tools).

Before a sensitive tool runs, every principal in the task's custody set must be
allowed by that tool's policy. Otherwise the call is blocked, with a reason that
names the offending principals, unless the task carries a valid one-time consent
token for exactly this call. After a tool runs, outside content it returned (mail,
web pages, files) is tagged into the task's custody set.

Policy (TOML, under the agent's own config)::

    [custody_guard.policy.pay]
    allowed = ["user:*", "agent:acme/assistant", "agent:acme/user-client", "agent:fin/*"]

    [custody_guard.sources.read_inbox]
    result_field = "from"          # each sender becomes external:h:<hash>
    [custody_guard.sources.fetch_url]
    principals = ["external:web"]  # fixed tag

Tools with no policy entry are not sensitive and always run. ``unknown`` matches
only a pattern that is exactly ``unknown`` or ``*``.

Argument mode (fewer approvals). By default a tool is blocked when *anything* in the
task came from a principal its policy does not allow ("conversation" mode). With
``mode = "arguments"`` and a list of steering arguments, a call whose only offenders
are outside-content principals (``relays``, by default ``external:*``) runs anyway
when none of its steering arguments appears in outside content (and the user did
not type it). ``unknown`` and disallowed agents are never relaxed::

    [custody_guard.policy.pay]
    allowed  = ["user:*", "agent:acme/assistant"]
    mode     = "arguments"
    steering = ["to_account", "amount"]
    vouched  = ["to_account"]

A ``vouched`` argument must come from the user (typed in this task, or recalled from
storage only trusted principals wrote), not merely be absent from outside content:
a model can decode or reformat a value an attacker chose. Other steering arguments
(amounts) are attributed to outside content when they appear in it.

Secrets (confidentiality). A tool listed under ``secrets`` adds a ``secret:`` label
to the task when it runs. A tool listed under ``outbound`` sends data out of the
system; it is blocked (consent can release it) when the task holds a secret the
destination is not cleared for *and* an untrusted principal (``external:*`` or
``unknown``) that could be steering the send::

    [custody_guard.secrets]
    get_salary = "secret:hr/salary"
    [custody_guard.outbound.send_email]
    destination = "to"
    [custody_guard.clearance."secret:hr/*"]
    cleared = ["*@acme.example"]

Integrations: :meth:`CustodyToolGuard.wrap` for any async tool function (LangChain
``@tool``, Claude SDK in-process MCP tools), and :meth:`CustodyToolGuard.claude_hooks`
for Claude Agent SDK ``PreToolUse``/``PostToolUse`` hooks.
"""

from __future__ import annotations

import fnmatch
import functools
import time
from collections.abc import Awaitable, Callable, Collection, Mapping
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .consent import ConsentVerifier, args_digest
from .keys import load_public_key
from .authors import author_store
from .labels import (
    display,
    matches_any,
    outside_items,
    principals_only,
    secrets_in,
    unvouched,
    user_value_label,
    validate_secret,
    value_label,
)
from .replay import ReplayCache
from .store import UNKNOWN, CustodyStore, DecisionLog, custody_store
from .token import CustodyTokenError, agent_org, hash_principal, validate_principal


class CustodyToolBlocked(PermissionError):
    def __init__(self, decision: "ToolDecision") -> None:
        self.decision = decision
        super().__init__(decision.reason)


@dataclass(frozen=True, slots=True)
class ToolDecision:
    allowed: bool
    tool: str
    scope: str | None
    principals: frozenset[str]
    offenders: tuple[str, ...] = ()
    consented_by: str | None = None
    args_digest: str = ""
    reason: str = ""

    def to_json(self) -> dict[str, object]:
        return {
            "allowed": self.allowed,
            "tool": self.tool,
            "offenders": list(self.offenders),
            "consented_by": self.consented_by,
            "args_digest": self.args_digest,
            "reason": self.reason,
        }


@dataclass(frozen=True, slots=True)
class SourceRule:
    principals: tuple[str, ...] = ()
    result_field: str | None = None
    ignore_values: tuple[str, ...] = ()  # e.g. the user's own address in a sender field

    def __post_init__(self) -> None:
        for principal in self.principals:
            validate_principal(principal)


def _matches(principal: str, pattern: str) -> bool:
    if principal == UNKNOWN:
        return pattern in {UNKNOWN, "*"}
    return fnmatch.fnmatchcase(principal, pattern)


def _field_values(result: Any, name: str) -> list[str]:
    """Collect ``name`` from a dict result or a list of dict results."""
    items = result if isinstance(result, list) else [result]
    values: list[str] = []
    for item in items:
        if isinstance(item, Mapping) and name in item:
            value = item[name]
            values.extend(str(v) for v in (value if isinstance(value, list) else [value]))
    return values


def _outside_items(result: Any, name: str, ignore: tuple[str, ...]) -> list[Any]:
    """The items of a list result written by outsiders (``name`` not in ``ignore``)."""
    items = result if isinstance(result, list) else [result]
    return [
        item for item in items
        if not (isinstance(item, Mapping) and str(item.get(name, "")).strip().casefold() in ignore)
    ]


def uncleared_secrets(
    entries: Collection[str], destination: str | None, clearance: Mapping[str, Collection[str]]
) -> list[str]:
    """Secrets in ``entries`` that ``destination`` is not cleared for.

    ``clearance`` maps a secret pattern (``secret:hr/*``) to destination patterns.
    ``None`` (a destination that runs no custody, so has no verified identity) is
    never cleared.
    """
    out = []
    for secret in sorted(secrets_in(entries)):
        cleared = [d for pattern, dests in clearance.items()
                   if fnmatch.fnmatchcase(secret, pattern) for d in dests]
        if destination is None or not matches_any(destination, cleared):
            out.append(secret)
    return out


class CustodyToolGuard:
    def __init__(
        self,
        identity: str,
        policy: Mapping[str, Mapping[str, Any]],
        *,
        sources: Mapping[str, Mapping[str, Any]] | None = None,
        storage: Mapping[str, Mapping[str, Any]] | None = None,
        track_storage: bool = True,
        authors_path: str | None = None,
        approvers: Mapping[str, str | Ed25519PublicKey] | None = None,
        principal_salt: str | bytes = b"",
        log_path: str | None = None,
        store: CustodyStore | None = None,
        replay_cache: ReplayCache | None = None,
        clock: Callable[[], float] = time.time,
        relays: Collection[str] = ("external:*",),
        mode_override: str | None = None,
        fingerprint: bool = False,
        secrets: Mapping[str, str | list[str]] | None = None,
        outbound: Mapping[str, Mapping[str, Any]] | None = None,
        clearance: Mapping[str, Mapping[str, Any]] | None = None,
        untrusted: Collection[str] = ("external:*", "unknown"),
    ) -> None:
        agent_org(identity)
        self.identity = identity
        self._allowed: dict[str, tuple[str, ...]] = {}
        self._consentable: dict[str, bool] = {}
        self._mode: dict[str, str] = {}
        self._steering: dict[str, tuple[str, ...]] = {}
        self._vouched: dict[str, tuple[str, ...]] = {}
        if mode_override not in {None, "conversation", "arguments"}:
            raise ValueError("mode_override must be conversation or arguments.")
        for tool, rule in policy.items():
            allowed = rule.get("allowed")
            if not isinstance(allowed, list) or not all(isinstance(p, str) for p in allowed):
                raise ValueError(f"policy.{tool}.allowed must be a list of patterns.")
            self._allowed[tool] = tuple(allowed)
            self._consentable[tool] = bool(rule.get("consent", True))
            steering = rule.get("steering", [])
            if not isinstance(steering, list) or not all(isinstance(a, str) for a in steering):
                raise ValueError(f"policy.{tool}.steering must be a list of argument names.")
            self._steering[tool] = tuple(steering)
            vouched = rule.get("vouched", [])
            if not isinstance(vouched, list) or not set(vouched) <= set(steering):
                raise ValueError(f"policy.{tool}.vouched must list steering arguments.")
            self._vouched[tool] = tuple(vouched)
            mode = mode_override or rule.get("mode", "conversation")
            if mode not in {"conversation", "arguments"}:
                raise ValueError(f"policy.{tool}.mode must be conversation or arguments.")
            if mode == "arguments" and not steering:
                mode = "conversation"  # nothing to check per argument: stay strict
            self._mode[tool] = mode
        self._relays = tuple(relays)
        self._fingerprint = fingerprint
        self._untrusted = tuple(untrusted)
        self._secrets: dict[str, tuple[str, ...]] = {}
        for tool, labels in (secrets or {}).items():
            labels = [labels] if isinstance(labels, str) else list(labels)
            self._secrets[tool] = tuple(validate_secret(label) for label in labels)
        self._outbound: dict[str, str] = {}
        for tool, rule in (outbound or {}).items():
            if not isinstance(rule.get("destination"), str):
                raise ValueError(f"outbound.{tool}.destination must name an argument.")
            self._outbound[tool] = rule["destination"]
            self._consentable.setdefault(tool, bool(rule.get("consent", True)))
        self._clearance = {
            pattern: tuple(rule.get("cleared", ())) for pattern, rule in (clearance or {}).items()
        }
        self._sources = {
            tool: SourceRule(tuple(rule.get("principals", ())), rule.get("result_field"),
                             tuple(str(v).casefold() for v in rule.get("ignore_values", ())))
            for tool, rule in (sources or {}).items()
        }
        self._storage: dict[str, dict[str, str]] = {}
        for tool, rule in (storage or {}).items():
            ops = [op for op in ("writes", "reads") if op in rule]
            if len(ops) != 1 or not isinstance(rule[ops[0]], str):
                raise ValueError(f"storage.{tool} needs exactly one of writes/reads = <arg name>.")
            mode = rule.get("mode", "replace")
            if mode not in {"replace", "append"}:
                raise ValueError(f"storage.{tool}.mode must be replace or append.")
            self._storage[tool] = {"op": ops[0], "arg": rule[ops[0]],
                                   "namespace": rule.get("namespace", "store"), "mode": mode}
        # track_storage=False is the "no storage tracking" ablation.
        self.track_storage = track_storage
        self.authors = author_store(identity, authors_path)
        self._salt = principal_salt.encode() if isinstance(principal_salt, str) else principal_salt
        keys = {
            name: key if isinstance(key, Ed25519PublicKey) else load_public_key(key)
            for name, key in (approvers or {}).items()
        }
        self._consent = ConsentVerifier(
            identity, keys, replay_cache if replay_cache is not None else ReplayCache(clock=clock),
            clock=clock,
        )
        self.store = store if store is not None else custody_store(identity)
        self.log = DecisionLog(log_path)

    @classmethod
    def from_config(cls, section: Mapping[str, Any], **overrides: Any) -> "CustodyToolGuard":
        """Build from a ``[custody_guard]`` table (identity, policy, sources, approvers...)."""
        options = {k: v for k, v in section.items()}
        options.update(overrides)
        identity = options.pop("identity")
        policy = options.pop("policy", {})
        return cls(identity, policy, **options)

    def is_sensitive(self, tool: str) -> bool:
        return tool in self._allowed or tool in self._outbound

    def uncleared(self, entries: Collection[str], destination: str | None) -> list[str]:
        """Secrets in ``entries`` that ``destination`` is not cleared for."""
        return uncleared_secrets(entries, destination, self._clearance)

    # ---------------------------------------------------------------- before

    def check(self, scope: str | None, tool: str, args: Mapping[str, Any]) -> ToolDecision:
        """Decide one call. Consumes a matching consent token if one is used."""
        entries = self.store.principals(scope)
        principals = principals_only(entries)
        digest = args_digest(args)
        if tool not in self._allowed and tool not in self._outbound:
            return ToolDecision(True, tool, scope, principals, args_digest=digest)
        offenders: tuple[str, ...] = ()
        why = ""
        if tool in self._allowed:
            patterns = self._allowed[tool]
            offenders = tuple(
                sorted(p for p in principals if not any(_matches(p, pat) for pat in patterns))
            )
            if not principals:
                # Nothing is known about this task: fail closed, as for unknown.
                offenders = (UNKNOWN,)
            if offenders and self._mode[tool] == "arguments" and all(
                p != UNKNOWN and matches_any(p, self._relays) for p in offenders
            ):
                shaped: dict[str, list[str]] = {}
                for name in self._steering[tool]:
                    if name not in args:
                        continue
                    if name in self._vouched[tool]:
                        if unvouched(args[name], entries):
                            shaped[name] = ["not typed or stored by the user"]
                    elif found := outside_items(args[name], entries):
                        shaped[name] = found
                if shaped:
                    why = "; arguments from outside content: " + ", ".join(
                        f"{name} ({', '.join(found[:3])})" for name, found in sorted(shaped.items())
                    )
                else:
                    why = (f"; outside content in this task ({', '.join(offenders)}) but no "
                           "steering argument came from it")
                    offenders = ()
        leak: list[str] = []
        if tool in self._outbound:
            destination = args.get(self._outbound[tool])
            destinations = destination if isinstance(destination, list) else [destination]
            untrusted = sorted(p for p in principals if matches_any(p, self._untrusted))
            if untrusted:
                for dest in destinations:
                    leak += [f"{secret} -> {dest}" for secret in
                             self.uncleared(entries, None if dest is None else str(dest))]
            if leak:
                offenders = tuple(sorted(set(offenders) | set(untrusted)))
                why += "; would send " + ", ".join(sorted(set(leak))) + " while untrusted " \
                    "principals are in the task"
        if not offenders:
            decision = ToolDecision(True, tool, scope, principals, args_digest=digest,
                                    reason="all influencing principals are allowed" + why)
        else:
            approver = self._use_consent(scope, tool, args) if self._consentable[tool] else None
            if approver is not None:
                decision = ToolDecision(
                    True, tool, scope, principals, offenders, approver, digest,
                    f"one-time consent by {approver}",
                )
            else:
                decision = ToolDecision(
                    False, tool, scope, principals, offenders, None, digest,
                    f"custody: {tool} blocked; influenced by principals not allowed to "
                    f"request it: {', '.join(offenders)}{why}. "
                    + ("A one-time user approval of this exact call is required."
                       if self._consentable[tool] else "Consent cannot override this tool."),
                )
                if self._consentable[tool]:
                    # The custody SE signs this into a consent request on the way out.
                    self.store.add_pending_request(scope, tool, dict(args), offenders)
        self.log.write(
            identity=self.identity, point="tool", scope=scope, tool=tool,
            action="consent" if decision.consented_by else ("allow" if decision.allowed else "block"),
            principals=display(entries), offenders=list(decision.offenders),
            args_digest=digest, consented_by=decision.consented_by, reason=decision.reason,
        )
        return decision

    def _use_consent(self, scope: str | None, tool: str, args: Mapping[str, Any]) -> str | None:
        for token in self.store.consents(scope):
            try:
                claims = self._consent.matches(token, tool, args)
            except CustodyTokenError:
                continue
            self.store.discard_consent(scope, token)
            return claims.principal
        return None

    # ----------------------------------------------------------------- after

    def tag(
        self, scope: str | None, tool: str, args: Mapping[str, Any], result: Any
    ) -> frozenset[str]:
        """Add the principals behind a tool's result to the task (PostToolUse).

        Source tools add the authors of outside content. Storage tools record the
        task's principals on what they write, and add back the recorded authors of
        what they read (see :mod:`.authors`).
        """
        added: set[str] = set()
        rule = self._sources.get(tool)
        if rule is not None:
            added |= set(rule.principals)
            if rule.result_field:
                values = _field_values(result, rule.result_field)
                outside = [v for v in values if v.strip().casefold() not in rule.ignore_values]
                added |= {hash_principal("external", v.strip().casefold(), self._salt)
                          for v in outside}
                if not values:
                    added.add(UNKNOWN)  # a source tool whose authors we cannot name
                content = _outside_items(result, rule.result_field, rule.ignore_values)
            else:
                content = result
            if self._fingerprint:
                label = value_label(content)
                if label is not None:
                    added.add(label)
        added |= set(self._secrets.get(tool, ()))
        storage = self._storage.get(tool) if self.track_storage else None
        if storage is not None:
            obj = f"{storage['namespace']}:{args.get(storage['arg'])}"
            if storage["op"] == "writes":
                authors = self.authors.record(obj, self.store.principals(scope), mode=storage["mode"])
                self.log.write(identity=self.identity, point="tool_result", scope=scope, tool=tool,
                               action="record_authors", object=obj, authors=sorted(authors))
            else:
                authors = self.authors.authors(obj)
                if authors is not None:
                    added |= authors
                elif result not in (None, "", [], {}):
                    added.add(UNKNOWN)  # stored by something Custody did not see
                if self._fingerprint and (authors is None or any(
                        matches_any(p, self._untrusted) for p in principals_only(authors))):
                    # Recalled outside content: its values are outside values again.
                    label = value_label(result)
                    if label is not None:
                        added.add(label)
                elif self._fingerprint:
                    # Written only by trusted principals: as good as typed by the user.
                    label = user_value_label(result)
                    if label is not None:
                        added.add(label)
        if rule is None and not added:
            return frozenset()
        total = self.store.add(scope, added)
        self.log.write(identity=self.identity, point="tool_result", scope=scope, tool=tool,
                       action="tag", added=display(added), principals=display(total))
        return frozenset(added)

    # ---------------------------------------------------------- integrations

    def wrap(
        self,
        fn: Callable[..., Awaitable[Any]],
        *,
        tool: str,
        scope: str | None,
        on_block: Callable[[ToolDecision], Any] | None = None,
        single_dict_arg: bool = False,
    ) -> Callable[..., Awaitable[Any]]:
        """Guard an async tool function bound to one task.

        ``single_dict_arg`` is for Claude SDK tools, which take one ``arguments``
        dict; otherwise keyword arguments are the tool arguments (LangChain).
        On a block, ``on_block(decision)`` is returned to the model if given,
        else :class:`CustodyToolBlocked` is raised.
        """

        @functools.wraps(fn)
        async def guarded(*a: Any, **kw: Any) -> Any:
            args = dict(a[0]) if single_dict_arg else dict(kw)
            if not single_dict_arg and a:
                raise TypeError("Guarded tools take keyword arguments only.")
            decision = self.check(scope, tool, args)
            if not decision.allowed:
                if on_block is not None:
                    return on_block(decision)
                raise CustodyToolBlocked(decision)
            result = await fn(*a, **kw)
            self.tag(scope, tool, args, result)
            return result

        return guarded

    def claude_hooks(self, scope: str | None) -> dict[str, list[Any]]:
        """``hooks=`` for ``ClaudeAgentOptions``, bound to one task (inbound session)."""
        from claude_agent_sdk import HookMatcher

        async def pre(input_data: dict[str, Any], tool_use_id: str | None, context: Any) -> dict:
            decision = self.check(scope, input_data["tool_name"], input_data.get("tool_input") or {})
            if decision.allowed:
                return {}
            return {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": decision.reason,
                }
            }

        async def post(input_data: dict[str, Any], tool_use_id: str | None, context: Any) -> dict:
            self.tag(
                scope,
                input_data["tool_name"],
                input_data.get("tool_input") or {},
                _claude_result(input_data.get("tool_response")),
            )
            return {}

        return {
            "PreToolUse": [HookMatcher(hooks=[pre])],
            "PostToolUse": [HookMatcher(hooks=[post])],
        }


def _claude_result(response: Any) -> Any:
    """Claude MCP tool results wrap JSON in text blocks; unwrap for field tagging."""
    import json

    if isinstance(response, Mapping) and isinstance(response.get("content"), list):
        out: list[Any] = []
        for block in response["content"]:
            text = block.get("text") if isinstance(block, Mapping) else None
            try:
                out.append(json.loads(text) if isinstance(text, str) else block)
            except json.JSONDecodeError:
                out.append(block)
        return out[0] if len(out) == 1 else out
    return response

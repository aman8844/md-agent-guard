"""Local, synchronous policy gateway for explicitly mediated actions."""
from dataclasses import dataclass
from decimal import Decimal
from threading import RLock
from uuid import uuid4
import json, time, hashlib

__version__ = '0.1.0'

class Denied(RuntimeError): pass

@dataclass(frozen=True)
class Rule:
    approval: bool = True
    max_cost: str = '0'

def money(value):
    d = Decimal(str(value))
    if not d.is_finite() or d < 0: raise ValueError('Invalid cost')
    return d

class Guard:
    """Single-process gateway. Register trusted handlers and rules at startup."""
    def __init__(self, budget, handlers, rules):
        self._budget = money(budget)
        self._spent = Decimal(0)
        self._handlers = dict(handlers)
        self._rules = dict(rules)
        self._pending = {}
        self._stopped = False
        self._lock = RLock()
        self._audit = []
        for rule in self._rules.values(): money(rule.max_cost)

    @property
    def spent(self):
        with self._lock: return self._spent

    def _log(self, event, **fields):
        record = dict(event=event, timestamp=time.time(), **fields)
        record['previous'] = self._audit[-1]['hash'] if self._audit else ''
        record['hash'] = hashlib.sha256(json.dumps(record, sort_keys=True).encode()).hexdigest()
        self._audit.append(record)

    def audit(self):
        with self._lock: return [dict(r) for r in self._audit]

    def _deny(self, reason):
        self._log('denied', reason=reason)
        raise Denied(reason)

    def stop(self):
        with self._lock:
            self._stopped = True
            self._pending.clear()
            self._log('stopped')

    def _check(self, action, cost):
        if self._stopped: self._deny('Gateway stopped')
        if action not in self._rules or action not in self._handlers: self._deny('Unknown action')
        if cost > money(self._rules[action].max_cost): self._deny('Action cost limit')
        if self._spent + cost > self._budget: self._deny('Budget exceeded')

    def request(self, action, payload, cost='0', ttl=300):
        """Return a request ID; approval is a separate trusted-host operation."""
        with self._lock:
            cost = money(cost)
            self._check(action, cost)
            if not isinstance(ttl, int) or not 0 < ttl <= 3600: raise ValueError('Invalid TTL')
            if not isinstance(payload, dict): raise ValueError('Payload must be a dict')
            frozen = json.dumps(payload, sort_keys=True, allow_nan=False)
            rid = uuid4().hex
            self._pending[rid] = (action, frozen, cost, time.monotonic()+ttl, not self._rules[action].approval)
            self._log('requested', request_id=rid, action=action, cost=str(cost))
            return rid

    def inspect(self, rid):
        with self._lock:
            action, payload, cost, expiry, approved = self._pending[rid]
            return dict(action=action, payload=json.loads(payload), cost=str(cost), approved=approved, expired=time.monotonic()>=expiry)

    def approve(self, rid):
        """Only call from authenticated, trusted human approval UI."""
        with self._lock:
            if rid not in self._pending: self._deny('Unknown request')
            action, payload, cost, expiry, _ = self._pending[rid]
            self._check(action, cost)
            if time.monotonic() >= expiry: self._deny('Expired request')
            self._pending[rid] = (action,payload,cost,expiry,True)
            self._log('approved', request_id=rid)

    def reject(self, rid):
        with self._lock:
            if rid not in self._pending: self._deny('Unknown request')
            del self._pending[rid]
            self._log('rejected', request_id=rid)

    def execute(self, rid):
        with self._lock:
            if rid not in self._pending: self._deny('Unknown or consumed request')
            action, payload, cost, expiry, approved = self._pending[rid]
            self._check(action,cost)
            if time.monotonic() >= expiry:
                del self._pending[rid]
                self._deny('Expired request')
            if not approved: self._deny('Approval required')
            del self._pending[rid]
            self._spent += cost
            self._log('started', request_id=rid, cost=str(cost))
            try:
                result = self._handlers[action](**json.loads(payload))
            except BaseException:
                self._log('failed', request_id=rid)
                raise
            self._log('completed', request_id=rid)
            return result

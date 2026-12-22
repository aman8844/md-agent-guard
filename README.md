# MD Agent Guard

Version 0.1.0 — experimental local Python policy gateway for AI agent tools. No runtime dependencies. Python 3.10+.

## Quick start

```sh
python -m pip install .
python -m unittest discover -s tests -v
python -m examples.demo
```

Register trusted handlers and explicit rules. Unknown actions are denied. Requests snapshot JSON arguments, expire, and are single-use. Sensitive actions require a separate approval call. Budget and action cost caps are checked again at execution; failed calls retain their charge. The stop switch is irreversible for the instance. Audit records omit payloads and link hashes.

## Integration

```python
from md_agent_guard import Guard, Rule

g = Guard('10', {'lookup': lambda query: query}, {'lookup': Rule(False, '0.50')})
r = g.request('lookup', {'query': 'example'}, '0.10')
print(g.execute(r))
```

For OpenAI, Anthropic or Gemini, map model tool requests to registered handlers in trusted host code. The host must calculate conservative costs, validate arguments and authenticate the human approver. Never expose approve(), stop(), raw handlers or credentials to an untrusted agent. No provider SDK adapters or live API calls are included in this release.

## Security boundary

This is not a sandbox or production security boundary. It only mediates calls routed through the gateway. State and audit are in memory; restarting resets budget and approvals. Audit hashes are not signed or externally anchored. Costs are caller-supplied estimates, not provider billing. Execution is synchronous and serialized; stop waits for an active handler and cannot interrupt it. No authentication, persistent storage, network isolation, distributed coordination, rate limits or payload schema enforcement are included. Use a separate trusted service and durable transactional storage before production deployment. Do not use real client records or secrets in examples.

## Contributing

Open an issue describing a reproducible problem or proposed feature. Include tests with changes. Do not include credentials or private data. See SECURITY.md for vulnerability reporting.

MIT licensed; retain the existing repository LICENSE.

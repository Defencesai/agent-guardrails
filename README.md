# agent-guardrails

[![tests](https://github.com/Defencesai/agent-guardrails/actions/workflows/tests.yml/badge.svg)](https://github.com/Defencesai/agent-guardrails/actions/workflows/tests.yml) ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-0c7f7c) ![No dependencies](https://img.shields.io/badge/dependencies-none-0c7f7c) [![Apache 2.0](https://img.shields.io/badge/licence-Apache_2.0-0c7f7c)](LICENSE)

**The policy decides, not the model.**

An AI agent wants to pay an invoice for ₹2,40,000. Your limit is ₹50,000. This library says no, gives the reason, and gives the same answer every time.

It checks each action an agent proposes against rules you wrote, before anything runs. It uses no model, no network and no dependencies.

## Try it

```bash
python -m agent_guardrails examples/policy.json examples/request.json
```

```text
deny
- amount 240000 is over the hard limit of 50000
- running total of amount would be 240000, over 90000
```

## Use it

```python
from agent_guardrails import Guard

guard = Guard(policy)            # a dict, such as examples/policy.json
decision = guard.evaluate({
    "action": "payment.create",
    "params": {"amount": 500, "currency": "INR", "payee": "Acme Supplies"},
    "untrusted": False,
})

if decision.allowed:
    pay()                        # your code; this library never runs actions
elif decision.outcome == "approval_required":
    ask_a_person(decision.reasons)
```

After a person agrees, call `guard.approve(request, "their name")`. It checks everything again. A person can clear an approval step, but not a hard limit.

## The four answers

| Answer | Meaning |
| --- | --- |
| `allow` | Inside the policy |
| `deny` | Not listed, or over a hard limit |
| `approval_required` | A person must decide |
| `invalid` | The request is malformed, so it is never guessed at |

## Rules you can write

| Rule | What it does |
| --- | --- |
| `params` | Names every parameter and its type, with `one_of`, `min` and `max_length` |
| `approve_over` | Above this number, ask a person |
| `deny_over` | Above this number, refuse |
| `total_limit` | Caps the running total, so ten small payments cannot dodge one big limit |
| `on_untrusted` | What to do when outside content influenced the request: `approve` (default), `deny` or `allow` |
| `always_approve` | Always ask a person |

Anything the policy does not name is refused. A misspelt rule raises an error at start-up instead of being ignored.

## What it cannot do

- **It cannot tell whether content was untrusted.** Your code sets `untrusted`. If you leave it out, the guard assumes `true`.
- **It only checks what you send it.** If an agent has another way to act, such as its own API key, this will not stop it.
- **Running totals live in memory.** They reset when your program restarts. Keep your own record for real money.
- **`approve` trusts your code.** Never let an agent call it.
- **It is version 0.1** and has had no outside security review.

Run the tests with `python -m unittest discover -s tests`.

Made by [Defences.ai](https://defences.ai). Licensed under Apache 2.0. Report security problems using [SECURITY.md](SECURITY.md).

---

## Defences.ai Enterprise & Nexus Runtime

This repository is part of the **Defences.ai Open-Core Security Stack** ([github.com/Defencesai](https://github.com/Defencesai)) — 18 zero-dependency, Apache-2.0 security engines, benchmarks, and governance tools for autonomous AI.

- **Free & Open-Core:** Single-node libraries, CLI tools, and public benchmarks live here under Apache-2.0.
- **Defences.ai Enterprise & Nexus Runtime Pro:** Multi-agent fleet policy control, SOC2 / ISO-42001 / EU AI Act compliance packs, 250+ enterprise red-team probe packs, and managed SIEM/SOAR streaming.

**Website:** [https://defences.ai](https://defences.ai) · **Enterprise & Security Lab:** [info@defences.ai](mailto:info@defences.ai)

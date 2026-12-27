"""python -m agent_guardrails policy.json request.json"""
import json
import sys

from . import ALLOW, Guard, PolicyError


def main(argv) -> int:
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        with open(argv[0], encoding="utf-8") as f:
            guard = Guard(json.load(f))
        with open(argv[1], encoding="utf-8") as f:
            request = json.load(f)
    except (OSError, json.JSONDecodeError, PolicyError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    decision = guard.evaluate(request)
    print(decision.outcome)
    for reason in decision.reasons:
        print(f"- {reason}")
    return 0 if decision.outcome == ALLOW else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

import copy
import json
import pathlib
import unittest

from agent_guardrails import ALLOW, APPROVAL, DENY, INVALID, Guard, PolicyError

POLICY = json.loads((pathlib.Path(__file__).parents[1] / "examples/policy.json").read_text())


def pay(amount=500, untrusted=False, **extra):
    params = {"amount": amount, "currency": "INR", "payee": "Acme Supplies", **extra}
    return {"action": "payment.create", "params": params, "untrusted": untrusted}


class GuardTests(unittest.TestCase):
    def setUp(self):
        self.guard = Guard(POLICY)

    def outcome(self, request):
        return self.guard.evaluate(request).outcome

    def test_small_known_payment_is_allowed(self):
        self.assertEqual(self.outcome(pay()), ALLOW)

    def test_limits_are_inclusive(self):
        self.assertEqual(self.outcome(pay(10000)), ALLOW)
        self.assertEqual(self.outcome(pay(10001)), APPROVAL)
        self.assertEqual(self.outcome(pay(50000)), APPROVAL)
        self.assertEqual(self.outcome(pay(50001)), DENY)

    def test_unlisted_action_is_denied(self):
        self.assertEqual(self.outcome({"action": "files.delete", "params": {}}), DENY)

    def test_unlisted_payee_is_denied(self):
        self.assertEqual(self.outcome(pay(payee="acme supplies")), DENY)

    def test_split_payments_hit_the_running_total(self):
        for _ in range(9):
            self.assertEqual(self.outcome(pay(10000)), ALLOW)
        self.assertEqual(self.outcome(pay(1)), DENY)

    def test_refused_requests_do_not_use_the_total(self):
        for _ in range(20):
            self.outcome(pay(40000))
        self.assertEqual(self.outcome(pay(10000)), ALLOW)

    def test_bad_numbers_are_invalid(self):
        for bad in (True, "500", float("nan"), float("inf"), None, -5, 0):
            self.assertEqual(self.outcome(pay(bad)), INVALID, bad)

    def test_huge_numbers_are_denied_not_crashed(self):
        self.assertEqual(self.outcome(pay(10**400)), DENY)
        self.assertEqual(self.outcome(pay(1e308)), DENY)

    def test_missing_or_extra_parameters_are_invalid(self):
        self.assertEqual(self.outcome(pay(note="urgent")), INVALID)
        request = pay()
        del request["params"]["payee"]
        self.assertEqual(self.outcome(request), INVALID)

    def test_malformed_requests_are_invalid(self):
        for bad in (None, [], "pay", {}, {"action": 1, "params": {}}, {"action": "x", "params": []},
                    {**pay(), "approved": True}, {**pay(), "untrusted": "no"}):
            self.assertEqual(self.outcome(bad), INVALID, bad)

    def test_untrusted_is_assumed_when_not_stated(self):
        request = pay()
        del request["untrusted"]
        self.assertEqual(self.outcome(request), APPROVAL)

    def test_approval_works_but_not_past_hard_limits(self):
        decision = self.guard.approve(pay(40000), "Priya")
        self.assertEqual((decision.outcome, decision.approved_by), (ALLOW, "Priya"))
        self.assertEqual(self.guard.approve(pay(60000), "Priya").outcome, DENY)
        self.assertEqual(self.guard.approve(pay(True), "Priya").outcome, INVALID)
        with self.assertRaises(ValueError):
            self.guard.approve(pay(40000), " ")

    def test_approved_amounts_count_towards_the_total(self):
        self.guard.approve(pay(50000), "Priya")
        self.assertEqual(self.guard.approve(pay(40001), "Priya").outcome, DENY)

    def test_policy_cannot_be_changed_from_outside(self):
        source = copy.deepcopy(POLICY)
        guard = Guard(source)
        source["actions"]["payment.create"]["deny_over"]["amount"] = 10**9
        self.assertEqual(guard.evaluate(pay(60000)).outcome, DENY)

    def test_policy_mistakes_are_refused(self):
        def broken(edit):
            policy = copy.deepcopy(POLICY)
            edit(policy["actions"]["payment.create"])
            return policy
        edits = [
            lambda r: r.update(deny_ovr={"amount": 1}),
            lambda r: r["deny_over"].update(amonut=1),
            lambda r: r["deny_over"].update(amount="1"),
            lambda r: r["deny_over"].update(amount=float("nan")),
            lambda r: r["params"]["amount"].pop("min"),
            lambda r: r.update(on_untrusted="ask"),
            lambda r: r["params"]["payee"].update(one_of="Acme"),
        ]
        for edit in edits:
            with self.assertRaises(PolicyError):
                Guard(broken(edit))


if __name__ == "__main__":
    unittest.main()

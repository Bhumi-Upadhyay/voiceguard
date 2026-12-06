import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from voiceguard.models import AGENT, CUSTOMER, Call, Turn  # noqa: E402


def mk(*lines, hour=10, call_id=1):
    """mk(("a","text"), ("c","text"), ...) -> Call"""
    sp = {"a": AGENT, "c": CUSTOMER}
    return Call(call_id, hour, tuple(Turn(sp[s], t) for s, t in lines))


OPEN = ("a", "Hello, this is Asha, an AI assistant from Yubi. This call is recorded.")


def rules_of(call):
    from voiceguard.engine import audit_call
    return {v.rule for v in audit_call(call)}
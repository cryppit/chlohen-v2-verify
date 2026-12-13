"""Strict JSON in and canonical JSON out, as ChloHen-PQ Sign defines it.

Canonical JSON (CHLOHEN-PQ-SIGN.md §3) is UTF-8 JSON with keys sorted, no spaces, every character above
U+007E (and U+007F) escaped as lower-case \\uXXXX, and whole numbers only. That is Python's
json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=True).

On input we are stricter than json.loads, because the v1 Python and browser code disagree on exactly these
cases: duplicate keys, fractions such as 1.0, exponents, NaN/Infinity, negative numbers and integers above
2^53 - 1 (where JavaScript loses precision) are all refused.
"""
import json

MAX_INT = 2**53 - 1


class StrictJSONError(ValueError):
    pass


def _check_value(v):
    if isinstance(v, bool) or v is None or isinstance(v, str):
        return
    if isinstance(v, int):
        if not 0 <= v <= MAX_INT:
            raise StrictJSONError("integers must be 0 to 2^53 - 1")
        return
    if isinstance(v, float):
        raise StrictJSONError("whole numbers only")
    if isinstance(v, list):
        for x in v:
            _check_value(x)
        return
    if isinstance(v, dict):
        for k, x in v.items():
            if not isinstance(k, str):
                raise StrictJSONError("object keys must be strings")
            _check_value(x)
        return
    raise StrictJSONError("not a JSON value: %r" % type(v).__name__)


def canon(v) -> bytes:
    """Canonical bytes of a JSON value. Refuses anything canonical JSON cannot express."""
    _check_value(v)
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise StrictJSONError("duplicate key %r" % k)
        out[k] = v
    return out


def _no_float(s):
    raise StrictJSONError("whole numbers only: %s" % s)


def _no_constant(s):
    raise StrictJSONError("%s is not allowed" % s)


def loads(text):
    """Parse JSON text, refusing duplicate keys, fractions, exponents, NaN/Infinity and out-of-range integers."""
    try:
        v = json.loads(text, object_pairs_hook=_pairs, parse_float=_no_float, parse_constant=_no_constant)
    except StrictJSONError:
        raise
    except ValueError as e:
        raise StrictJSONError(str(e)) from None
    _check_value(v)
    return v

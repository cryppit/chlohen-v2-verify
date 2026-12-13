"""Strict parsing (§2 of the v2 draft, revision 2) and canonical JSON (v1 §3, with the revision-2 DEL fix)."""
import pytest

from chv2.strictjson import ParseRefusal, canon, parse


def code(text):
    with pytest.raises(ParseRefusal) as e:
        parse(text)
    return e.value.code


# --- canonical JSON -------------------------------------------------------------------------------------------

def test_canon_sorts_keys_and_has_no_spaces():
    assert canon({"b": 1, "a": "x"}) == b'{"a":"x","b":1}'


def test_canon_escapes_non_ascii_lowercase():
    assert canon({"l": "é✓"}) == b'{"l":"\\u00e9\\u2713"}'


def test_canon_escapes_astral_as_surrogate_pair():
    assert canon("🚀") == b'"\\ud83d\\ude80"'


def test_canon_escapes_del():
    # Revision 2: U+007F is written \u007f (the v1 browser code left it raw).
    assert canon("a\x7fb") == b'"a\\u007fb"'


def test_canon_short_escapes_and_other_controls():
    assert canon('"\\\b\f\n\r\t\x01\x1f') == b'"\\"\\\\\\b\\f\\n\\r\\t\\u0001\\u001f"'


def test_canon_sorts_keys_by_code_point():
    assert canon({"é": 1, "z": 2, "Z": 3}) == b'{"Z":3,"z":2,"\\u00e9":1}'


def test_canon_refuses_floats():
    with pytest.raises(ValueError):
        canon({"time": 1.0})


# --- strict parsing: valid input ------------------------------------------------------------------------------

def test_parse_reads_plain_objects():
    assert parse('{"a":[1,"x",null,true,false]}') == {"a": [1, "x", None, True, False]}


def test_parse_allows_whitespace_and_escape_choices():
    assert parse(' {\n\t"a" : "\\u00e9\\/" ,\r\n "b":[ ] } ') == {"a": "é/", "b": []}


def test_parse_allows_raw_non_ascii_and_del():
    assert parse('{"l":"é🚀\x7f"}') == {"l": "é🚀\x7f"}


def test_parse_reads_a_valid_surrogate_pair():
    assert parse('{"l":"\\ud83d\\ude80"}') == {"l": "🚀"}


def test_parse_keeps_big_integers_for_field_checks():
    # Range is checked per field (bad-statement / bad-policy), not by the parser.
    assert parse('{"t":9007199254740992}') == {"t": 2**53}


def test_parse_64_levels_is_allowed():
    assert parse('{"a":' + "[" * 63 + "]" * 63 + "}")["a"] is not None


# --- strict parsing: bad-json ---------------------------------------------------------------------------------

@pytest.mark.parametrize("text", [
    '{"a":1',                 # truncated
    '[1,2]',                  # top level not an object
    '"x"',
    '{"t":NaN}',
    '{"t":Infinity}',
    '{"t":-Infinity}',
    '﻿{"a":1}',          # byte-order mark
    '{"l":"a\tb"}',           # raw control character in a string
    '{"t":01}',               # leading zero is not JSON
    '{"t":+1}',
    '{"t":1.}',
    '{"a":1,}',
    '{"a":1} x',
    '',
    '{"a":"\\x"}',            # bad escape
    '{"a":tru}',
    "{'a':1}",
    '{"l":"\ud800"}',         # a raw lone surrogate cannot be UTF-8
])
def test_bad_json(text):
    assert code(text) == "bad-json"


def test_65_levels_is_bad_json():
    assert code('{"a":' + "[" * 64 + "]" * 64 + "}") == "bad-json"


def test_invalid_json_beats_non_canonical_anywhere_in_the_file():
    assert code('{"t":1.0,"a":1,"a":2') == "bad-json"
    assert code('{"a":1,"a":2,"b":NaN}') == "bad-json"


# --- strict parsing: non-canonical ----------------------------------------------------------------------------

@pytest.mark.parametrize("text", [
    '{"a":1,"a":2}',
    '{"x":{"a":1,"a":1}}',
    '{"t":1.0}',
    '{"t":1e3}',
    '{"t":1E3}',
    '{"t":1.7655804e9}',
    '{"t":-0}',
    '{"t":-1}',
    '{"l":"\\ud800"}',
    '{"l":"\\udc00x"}',
    '{"l":"\\ud83d"}',
])
def test_non_canonical(text):
    assert code(text) == "non-canonical"

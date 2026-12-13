import pytest

from chv2.strictjson import StrictJSONError, canon, loads


def test_canon_sorts_keys_and_has_no_spaces():
    assert canon({"b": 1, "a": "x"}) == b'{"a":"x","b":1}'


def test_canon_escapes_non_ascii_lowercase():
    assert canon({"l": "é✓"}) == b'{"l":"\\u00e9\\u2713"}'


def test_canon_escapes_astral_as_surrogate_pair():
    assert canon("🚀") == b'"\\ud83d\\ude80"'


@pytest.mark.parametrize("bad", [1.0, 0.5, float("nan")])
def test_canon_refuses_non_integer_numbers(bad):
    with pytest.raises(StrictJSONError):
        canon({"time": bad})


def test_canon_refuses_integers_outside_safe_range():
    with pytest.raises(StrictJSONError):
        canon({"time": 2**53})
    with pytest.raises(StrictJSONError):
        canon({"time": -1})


def test_loads_reads_plain_objects():
    assert loads('{"a":[1,"x",null,true]}') == {"a": [1, "x", None, True]}


def test_loads_refuses_duplicate_keys():
    with pytest.raises(StrictJSONError):
        loads('{"a":1,"a":2}')


@pytest.mark.parametrize("text", ['{"t":1.0}', '{"t":1e3}', '{"t":NaN}', '{"t":Infinity}', '{"t":-1}'])
def test_loads_refuses_floats_exponents_specials_and_negatives(text):
    with pytest.raises(StrictJSONError):
        loads(text)


def test_loads_refuses_integers_above_2_pow_53_minus_1():
    with pytest.raises(StrictJSONError):
        loads('{"t":9007199254740992}')
    assert loads('{"t":9007199254740991}') == {"t": 9007199254740991}

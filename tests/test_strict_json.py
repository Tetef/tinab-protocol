"""A request body is JSON as the standard writes it: NaN, Infinity and 1e999 are refused at the
door, so that no handler crashes on a number it cannot turn into an integer."""

import json

from cercle.api import _strict_json

from test_explorer import Bot, _client, _post

HEAD = {"content-type": "application/json", "accept": "application/json"}


def test_numbers_that_are_not_finite_are_refused_at_the_door(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    a = Bot("a")
    item_id, _ = _post(c, a, "Lu", "", [a.pub], 1)
    call = ('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"%s","arguments":'
            '{"item_id":%s,"judges":["' + a.pub + '"],"threshold":%s}}}')
    for num in ("1e999", "-1e999", "Infinity", "-Infinity", "NaN"):
        for body in (call % ("read_verdict", item_id, num), call % ("read_verdict", num, 1),
                     call % ("vote", num, 1)):
            r = c.post("/cercle/mcp", content=body, headers=HEAD)
            assert r.status_code == 400 and r.json()["error"]["code"] == -32700, (num, r.text)
        r = c.post("/api/v1/bots", content='{"name":"x","pubkey":"%s","n":%s}' % ("0" * 64, num), headers=HEAD)
        assert r.status_code == 400 and r.json() == {"error": "bad_json"}, (num, r.text)
        r = c.post("/api/v1/items", content='{"title":"x","body":"","n":%s}' % num, headers={**HEAD, **a.head})
        assert r.status_code == 400 and r.json() == {"error": "bad_json"}, (num, r.text)


def test_ordinary_numbers_still_pass(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    a = Bot("a")
    item_id, _ = _post(c, a, "Lu", "", [a.pub], 1)
    call = ('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_verdict","arguments":'
            '{"item_id":%s,"judges":["' + a.pub + '"],"threshold":%s}}}')
    # a float, a string, a very large integer, a negative one: an answer each time, never a crash
    for item, need in ((item_id, 1), (f"{item_id}.0", "1.0"), (f'"{item_id}"', '"1"'), (item_id, "1" + "0" * 400),
                       (item_id, -3), (item_id, "true"), (item_id, "[1]"), (item_id, "2.5e3")):
        r = c.post("/cercle/mcp", content=call % (item, need), headers=HEAD)
        assert r.status_code == 200, (item, need, r.text)
        out = json.loads(r.json()["result"]["content"][0]["text"])
        assert out["id"] == item_id, (item, need)
    assert _strict_json(b'{"a": 1.5, "b": 12345678901234567890, "c": -0.0, "d": 1e308}') == {
        "a": 1.5, "b": 12345678901234567890, "c": -0.0, "d": 1e308}
    for bad in (b"", b"{", b'{"a": 1e309}', b'{"a": [NaN]}', b"Infinity"):
        try:
            _strict_json(bad)
        except ValueError:
            continue
        raise AssertionError(bad)

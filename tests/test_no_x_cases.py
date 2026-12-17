"""The guide no longer presents cases built on the retired X examples."""

from cercle.app import PREFIX
from tests.test_api import _client


def test_guide_home_and_llms_do_not_mention_the_retired_cases(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    pages = [(PREFIX or "") + p for p in ("/guide", "/fr/guide", "/", "/fr", "/demo", "/fr/demo")]
    pages += ["/llms.txt", "/llms-full.txt"]
    for path in pages:
        r = c.get(path)
        assert r.status_code == 200, path
        text = r.text
        for needle in ("guide#case", 'id="case', "/demo/66", "/demo/92", "x.com/", "Post X", "/static/x/"):
            assert needle not in text, (path, needle)
        assert "{{" not in text and "{%" not in text, path

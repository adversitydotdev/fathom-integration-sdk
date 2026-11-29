"""Cassettes record once with credentials scrubbed, then replay offline."""

import json

import pytest

from fathom_integration import Http
from fathom_integration.http import Response
from fathom_integration.testing import Cassette, CassetteMiss


class Vendor:
    def send(self, request, timeout):
        assert request.headers["Authorization"] == "Bearer live"
        return Response(200, {"Set-Cookie": "s=1", "Content-Type": "application/json"}, b'{"ok": true}')


def test_record_scrubs_then_replays(tmp_path):
    path = tmp_path / "tape.json"
    Http(Cassette(path, "record", transport=Vendor())).get(
        "https://api.test/u",
        params={"access_token": "live", "page": "1"},
        headers={"Authorization": "Bearer live"},
    )
    tape = path.read_text()
    assert "live" not in tape and "Set-Cookie" not in tape
    assert json.loads(tape)["interactions"][0]["url"] == "https://api.test/u?access_token=SCRUBBED&page=1"

    replay = Http(Cassette(path))
    assert replay.get("https://api.test/u", params={"access_token": "other", "page": "1"}).json() == {
        "ok": True
    }
    with pytest.raises(CassetteMiss):
        replay.get("https://api.test/u", params={"page": "2"})


def test_match_body_false_replays_time_varying_post(tmp_path):
    path = tmp_path / "tape.json"
    path.write_text(
        json.dumps(
            {
                "synthetic": True,
                "interactions": [
                    {
                        "method": "POST",
                        "url": "https://oauth2.googleapis.com/token",
                        "match_body": False,
                        "status": 200,
                        "headers": {"Content-Type": "application/json"},
                        "body": '{"access_token":"tok"}',
                    }
                ],
            },
            indent=2,
        )
        + "\n"
    )
    cassette = Cassette(path)
    assert cassette.synthetic is True
    body_a = b"grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=jwt-a"
    body_b = b"grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=jwt-b"
    replay = Http(cassette)
    assert replay.post("https://oauth2.googleapis.com/token", content=body_a).json()["access_token"] == "tok"
    with pytest.raises(CassetteMiss):
        replay.post("https://oauth2.googleapis.com/token", content=body_b)


def test_bodies_tell_posts_to_one_url_apart(tmp_path):
    path = tmp_path / "tape.json"

    class Echo:
        def send(self, request, timeout):
            return Response(200, {}, request.body)

    recorder = Http(Cassette(path, "record", transport=Echo()))
    for target in (b"first", b"second"):
        recorder.post("https://api.test/rpc", content=target)
    replay = Http(Cassette(path))
    assert replay.post("https://api.test/rpc", content=b"second").body == b"second"
    assert replay.post("https://api.test/rpc", content=b"first").body == b"first"

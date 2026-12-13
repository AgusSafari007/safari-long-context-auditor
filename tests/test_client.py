import io
import json
import unittest
import urllib.error
from unittest import mock

from safari_auditor.client import SubQClient, SubQError, load_env_file


def _fake_response(payload: dict):
    body = json.dumps(payload).encode("utf-8")
    resp = mock.MagicMock()
    resp.read.return_value = body
    resp.__enter__ = mock.MagicMock(return_value=resp)
    resp.__exit__ = mock.MagicMock(return_value=False)
    return resp


SUCCESS = {
    "model": "subq-savant-1.4",
    "choices": [{"message": {"content": "{\"candidates\": []}"}}],
    "usage": {"prompt_tokens": 123, "completion_tokens": 45},
}


class ClientTests(unittest.TestCase):
    def test_missing_key_raises(self):
        with mock.patch.dict("os.environ", {}, clear=True):
            with self.assertRaises(SubQError):
                SubQClient(api_key="")

    def test_chat_success(self):
        client = SubQClient(api_key="test-key")
        with mock.patch(
            "safari_auditor.client.urllib.request.urlopen",
            return_value=_fake_response(SUCCESS),
        ) as urlopen:
            result = client.chat("hello", stream=False)
        self.assertEqual(result.content, "{\"candidates\": []}")
        self.assertEqual(result.usage["prompt_tokens"], 123)
        request = urlopen.call_args[0][0]
        self.assertEqual(request.headers.get("Authorization"), "Bearer test-key")
        self.assertTrue(request.full_url.endswith("/chat/completions"))

    def test_chat_streaming(self):
        lines = [
            b'data: {"model":"subq-savant-1.4","choices":[{"delta":{"content":"{\\"cand"}}]}\n',
            b'data: {"model":"subq-savant-1.4","choices":[{"delta":{"content":"idates\\":[]}"}}]}\n',
            b'data: {"model":"subq-savant-1.4","choices":[],"usage":{"prompt_tokens":10,"completion_tokens":3}}\n',
            b"data: [DONE]\n",
        ]
        resp = mock.MagicMock()
        resp.__iter__ = mock.MagicMock(return_value=iter(lines))
        resp.__enter__ = mock.MagicMock(return_value=resp)
        resp.__exit__ = mock.MagicMock(return_value=False)
        client = SubQClient(api_key="k")
        with mock.patch(
            "safari_auditor.client.urllib.request.urlopen", return_value=resp
        ):
            result = client.chat("hello")
        self.assertEqual(result.content, "{\"candidates\":[]}")
        self.assertEqual(result.usage["prompt_tokens"], 10)

    def test_http_401_not_retried(self):
        client = SubQClient(api_key="bad", max_retries=3)
        error = urllib.error.HTTPError(
            url="x", code=401, msg="unauthorized", hdrs=None,
            fp=io.BytesIO(b"bad key"),
        )
        with mock.patch(
            "safari_auditor.client.urllib.request.urlopen", side_effect=error
        ) as urlopen:
            with self.assertRaises(SubQError):
                client.chat("hello", stream=False)
        self.assertEqual(urlopen.call_count, 1)

    def test_http_500_retried_then_success(self):
        client = SubQClient(api_key="k", max_retries=3)
        error = urllib.error.HTTPError(
            url="x", code=500, msg="oops", hdrs=None, fp=io.BytesIO(b"err")
        )
        with mock.patch(
            "safari_auditor.client.urllib.request.urlopen",
            side_effect=[error, _fake_response(SUCCESS)],
        ), mock.patch("safari_auditor.client.time.sleep"):
            result = client.chat("hello", stream=False)
        self.assertEqual(result.model, "subq-savant-1.4")

    def test_remote_disconnect_retried(self):
        import http.client

        client = SubQClient(api_key="k", max_retries=2)
        with mock.patch(
            "safari_auditor.client.urllib.request.urlopen",
            side_effect=[
                http.client.RemoteDisconnected("closed"),
                _fake_response(SUCCESS),
            ],
        ), mock.patch("safari_auditor.client.time.sleep"):
            result = client.chat("hello", stream=False)
        self.assertEqual(result.model, "subq-savant-1.4")

    def test_unexpected_shape_raises(self):
        client = SubQClient(api_key="k")
        with mock.patch(
            "safari_auditor.client.urllib.request.urlopen",
            return_value=_fake_response({"nope": True}),
        ):
            with self.assertRaises(SubQError):
                client.chat("hello", stream=False)


class EnvFileTests(unittest.TestCase):
    def test_load_env_file(self):
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "x.env"
            path.write_text("# comment\nSUBQ_API_KEY=abc123\n\nOTHER='v'\n")
            values = load_env_file(path)
        self.assertEqual(values["SUBQ_API_KEY"], "abc123")
        self.assertEqual(values["OTHER"], "v")


if __name__ == "__main__":
    unittest.main()

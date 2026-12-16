import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

PY_DIR = Path(__file__).resolve().parent
if str(PY_DIR) not in sys.path:
    sys.path.insert(0, str(PY_DIR))

from utils import browser_profile
import auth_worker
import image_worker


class Tier1UpgradePythonTests(unittest.TestCase):
    def test_browser_profile_aligns_ua_hints_and_falls_back_for_old_curl_cffi(self):
        modern = browser_profile.resolve_web_identity({"chrome154", "chrome152", "chrome110", "chrome99"})
        self.assertEqual(modern["impersonate"], "chrome154")
        self.assertIn("Chrome/154.0.0.0", modern["user_agent"])
        self.assertIn('v="154"', modern["sec_ch_ua"])

        legacy = browser_profile.resolve_web_identity({"chrome110", "chrome99"})
        self.assertEqual(legacy["impersonate"], "chrome110")
        self.assertIn("Chrome/110.0.0.0", legacy["user_agent"])
        self.assertEqual(
            legacy["sec_ch_ua"],
            '"Chromium";v="110", "Not A(Brand";v="24", "Google Chrome";v="110"',
        )
        self.assertEqual(
            modern["sec_ch_ua"],
            '"Chromium";v="154", "Google Chrome";v="154", "Not A(Brand";v="99"',
        )

        chain = browser_profile.resolve_auth_chain({"chrome110", "chrome99", "chrome151", "chrome154"})
        self.assertEqual([c["impersonate"] for c in chain], ["chrome110", "chrome99", "chrome151"])

    def test_get_totp_safe_waits_across_30s_rollover_boundary(self):
        slept = []
        clock = [58.5]  # 1.5s left before 60.0 rollover

        def fake_now():
            return clock[0]

        def fake_sleep(secs):
            slept.append(secs)
            clock[0] += secs

        code_next = auth_worker.get_totp_safe(
            "JBSWY3DPEHPK3PXP",
            min_remaining_secs=2.5,
            now_fn=fake_now,
            sleep_fn=fake_sleep,
        )
        self.assertEqual(len(slept), 1)
        self.assertAlmostEqual(slept[0], 1.65, places=2)
        self.assertEqual(code_next, auth_worker.get_totp("JBSWY3DPEHPK3PXP", now_ts=60.15))

        # Plenty of remaining time -> no sleep
        slept.clear()
        clock[0] = 40.0
        code_mid = auth_worker.get_totp_safe(
            "JBSWY3DPEHPK3PXP",
            min_remaining_secs=2.5,
            now_fn=fake_now,
            sleep_fn=fake_sleep,
        )
        self.assertEqual(slept, [])
        self.assertEqual(code_mid, auth_worker.get_totp("JBSWY3DPEHPK3PXP", now_ts=40.0))

    def test_auth_worker_extracts_terminal_codes_and_ignores_non_terminal_or_html(self):
        self.assertEqual(
            auth_worker.extract_upstream_error_code('{"error":{"code":"account_deactivated","message":"gone"}}'),
            "account_deactivated",
        )
        marked = auth_worker.mark_terminal({
            "ok": False,
            "error": "password_verify_failed_401",
            "detail": '{"error":{"code":"account_deactivated"}}',
        })
        self.assertEqual(marked.get("error_code"), "account_deactivated")
        self.assertEqual(marked.get("error_kind"), "terminal")

        # Credential mistake is NOT terminal
        wrong_pw = auth_worker.mark_terminal({
            "ok": False,
            "error": "password_verify_failed_401",
            "detail": '{"error":{"code":"wrong_password"}}',
        })
        self.assertEqual(wrong_pw.get("error_code"), "wrong_password")
        self.assertNotIn("error_kind", wrong_pw)

        # Cloudflare HTML challenge never classifies as terminal
        cf_html = auth_worker.mark_terminal({
            "ok": False,
            "error": "authorize_failed_403",
            "detail": "<html><body>Just a moment... account_deactivated</body></html>",
        })
        self.assertNotIn("error_code", cf_html)
        self.assertNotIn("error_kind", cf_html)

    def test_auth_worker_walks_auth_chain_on_authorize_403(self):
        seen_profiles = []

        def fake_login_once(email, password, totp_secret="", proxy="", *, identity=None):
            seen_profiles.append(identity["impersonate"])
            if identity["impersonate"] == "chrome110":
                return {"ok": False, "error": "authorize_failed_403"}
            return {"ok": True, "access_token": "tok-ok", "refresh_token": "rt-ok"}

        fake_chain = (
            browser_profile.build_identity("110", '"Windows"'),
            browser_profile.build_identity("99", '"Windows"'),
            browser_profile.build_identity("151", '"Windows"'),
        )
        with (
            mock.patch.object(auth_worker, "AUTH_CHAIN", fake_chain),
            mock.patch.object(auth_worker, "requests", object()),
            mock.patch.object(auth_worker, "generate_pkce", lambda: ("v", "c")),
            mock.patch.object(auth_worker, "build_sentinel_token", lambda *a, **k: ("s", "")),
            mock.patch.object(auth_worker, "_login_once", side_effect=fake_login_once),
        ):
            res = auth_worker.login_with_password_and_totp("a@example.com", "pw")
        self.assertTrue(res["ok"])
        self.assertEqual(seen_profiles, ["chrome110", "chrome99"])
        self.assertEqual(res["impersonate"], "chrome99")

    def test_prepare_and_conversation_client_prepare_state_match_capture(self):
        posted = []

        class FakeResp:
            def __init__(self, payload):
                self.status_code = 200
                self._payload = payload
                self.text = ""
                self.headers = {}

            def json(self):
                return self._payload

        class FakeSession:
            def post(self, url, **kwargs):
                posted.append((url, kwargs.get("json"), kwargs.get("allow_redirects")))
                if url.endswith("/prepare"):
                    return FakeResp({"conduit_token": "ct-1"})
                return FakeResp({})

        client = image_worker.OpenAIWebImageClient("tok", session=FakeSession())
        req = image_worker.ChatRequirements(token="r-1")
        token = client._prepare_image_conversation("draw cat", req)
        self.assertEqual(token, "ct-1")
        client._start_image_generation("draw cat", req, token, [])

        self.assertEqual(posted[0][1]["client_prepare_state"], "sent")
        self.assertEqual(posted[1][1]["client_prepare_state"], "success")
        self.assertIs(posted[1][2], False)

    def test_submit_image_retries_prepare_receive_error_and_only_tls_on_submit(self):
        class FakeCurlErr(image_worker.CurlError):
            def __init__(self, code):
                super().__init__(f"curl {code}")
                self.code = code

        client = image_worker.OpenAIWebImageClient("tok", session=object())
        prep_calls = [0]
        start_calls = [0]

        client._bootstrap = lambda: None
        client._get_chat_requirements = lambda: image_worker.ChatRequirements(token="t")

        def fake_prepare(prompt, req):
            prep_calls[0] += 1
            if prep_calls[0] == 1:
                raise FakeCurlErr(56)
            return "conduit"

        def fake_start(prompt, req, conduit, refs):
            start_calls[0] += 1
            return "sse-ok"

        client._prepare_image_conversation = fake_prepare
        client._start_image_generation = fake_start
        self.assertEqual(client._submit_image("cat", []), "sse-ok")
        self.assertEqual(prep_calls[0], 2)
        self.assertEqual(start_calls[0], 1)

        # Receive error (56) during /f/conversation must NOT retry (avoid duplicate quota charge)
        start_calls[0] = 0
        client._prepare_image_conversation = lambda p, r: "conduit"

        def fail_receive(prompt, req, conduit, refs):
            start_calls[0] += 1
            raise FakeCurlErr(56)

        client._start_image_generation = fail_receive
        with self.assertRaises(FakeCurlErr):
            client._submit_image("cat", [])
        self.assertEqual(start_calls[0], 1)

        # TLS connect error (35) during /f/conversation retries once
        start_calls[0] = 0

        def fail_tls_once(prompt, req, conduit, refs):
            start_calls[0] += 1
            if start_calls[0] == 1:
                raise FakeCurlErr(35)
            return "sse-after-tls"

        client._start_image_generation = fail_tls_once
        self.assertEqual(client._submit_image("cat", []), "sse-after-tls")
        self.assertEqual(start_calls[0], 2)

    def test_interrupted_sse_with_conversation_id_recovers_via_polling(self):
        class FakeCurlErr(image_worker.CurlError):
            def __init__(self, code):
                super().__init__(f"curl {code}")
                self.code = code

        class DroppingSSEResp:
            def iter_lines(self):
                yield b'data: {"conversation_id": "conv-recover-1"}'
                raise FakeCurlErr(56)

            def close(self):
                pass

        client = image_worker.OpenAIWebImageClient(
            "tok",
            session=object(),
            poll_timeout_secs=30.0,
            initial_wait_secs=0.0,
            settle_secs=0.0,
            cleanup_conversation=False,
        )
        state = client._consume_image_sse(DroppingSSEResp(), 30.0)
        self.assertTrue(state.interrupted)
        self.assertEqual(state.conversation_id, "conv-recover-1")

        # Full generate_image should recover via _poll_image_results
        client._submit_image = lambda p, r: DroppingSSEResp()
        polled = []

        def fake_poll(conv_id, fids, sids, timeout_secs):
            polled.append(conv_id)
            return (["file_00000000112233445566778899aabbcc"], [])

        client._poll_image_results = fake_poll
        client._resolve_image_urls = lambda c, f, s: ["https://chatgpt.com/backend-api/estuary/content?id=1"]
        client._download_image_bytes = lambda urls: [b"\x89PNG\r\n\x1a\nfake"]
        out = client.generate_image(prompt="recover test", model="gpt-image-2")
        self.assertTrue(out["ok"])
        self.assertEqual(polled, ["conv-recover-1"])

    def test_compound_quota_notice_and_reset_time_parsing(self):
        self.assertTrue(image_worker._is_quota_exhausted("你的套餐目前额度不足，暂时无法创建图像。"))
        self.assertTrue(
            image_worker._is_quota_exhausted(
                "Your plan currently doesn't have enough quota to generate images."
            )
        )
        self.assertEqual(
            image_worker._parse_reset_after_seconds("上限将在 2小时30分钟 后恢复"),
            2 * 3600 + 30 * 60,
        )
        self.assertEqual(
            image_worker._parse_reset_after_seconds("Image limit resets in 3 hours and 15 minutes"),
            3 * 3600 + 15 * 60,
        )
        fixed_now = datetime(2026, 12, 17, 10, 0, tzinfo=timezone(timedelta(hours=8)))
        self.assertEqual(
            image_worker._parse_reset_after_seconds("明天 08:30 后可用", now_dt=fixed_now),
            22 * 3600 + 30 * 60,
        )
        self.assertEqual(
            image_worker._parse_reset_after_seconds("上限将在 1天2小时30分钟 后重置"),
            86400 + 2 * 3600 + 30 * 60,
        )
        self.assertEqual(
            image_worker._parse_reset_after_seconds("今天下午 3:45 后可用", now_dt=fixed_now),
            5 * 3600 + 45 * 60,
        )
        self.assertEqual(
            image_worker._parse_reset_after_seconds("After 2 minutes please wait, resets in 20 hours"),
            20 * 3600,
        )
        self.assertEqual(
            image_worker._parse_reset_after_seconds("Resets in 45 seconds"),
            45,
        )

    def test_auth_worker_detects_nested_detail_code_and_deactivated_message(self):
        nested = auth_worker.mark_terminal(
            {"ok": False, "error": "password_verify_failed_401", "detail": '{"detail":{"code":"account_deactivated"}}'},
            http_status=401,
        )
        self.assertEqual(nested.get("error_code"), "account_deactivated")
        self.assertEqual(nested.get("error_kind"), "terminal")

        msg_only = auth_worker.mark_terminal(
            {"ok": False, "error": "password_verify_failed_403", "detail": "This user has been deleted or deactivated."},
            http_status=403,
        )
        self.assertEqual(msg_only.get("error_code"), "account_deactivated")
        self.assertEqual(msg_only.get("error_kind"), "terminal")

    def test_image_worker_fails_fast_on_tool_system_error_without_polling(self):
        class ToolErrorSSEResp:
            def iter_lines(self):
                yield b'data: {"conversation_id":"conv-tool-err","type":"server_ste_metadata","metadata":{"tool_invoked":true,"turn_use_case":"image gen"}}'
                yield b'data: {"message":{"author":{"role":"tool"},"content":{"content_type":"system_error","text":"Temporary image backend error"}}}'
                yield b"data: [DONE]"

            def close(self):
                pass

        client = image_worker.OpenAIWebImageClient(
            "tok", session=object(), poll_timeout_secs=30.0, initial_wait_secs=0.0, settle_secs=0.0, cleanup_conversation=False
        )
        client._submit_image = lambda p, r: ToolErrorSSEResp()
        poll_called = [0]
        client._poll_image_results = lambda *a, **k: (poll_called.__setitem__(0, poll_called[0] + 1) or ([], []))
        with self.assertRaises(image_worker.ImageWorkerError) as ctx:
            client.generate_image(prompt="cat", model="gpt-image-2")
        self.assertEqual(ctx.exception.error_code, "upstream_tool_error")
        self.assertEqual(poll_called[0], 0)

    def test_web_text_worker_client_prepare_state_matches_capture(self):
        import web_text_worker

        posted = []

        class FakeResp:
            def __init__(self, payload=None, lines=None):
                self.status_code = 200
                self._payload = payload or {}
                self._lines = lines or []
                self.text = ""
                self.headers = {}

            def json(self):
                return self._payload

            def iter_lines(self):
                for line in self._lines:
                    yield line

            def close(self):
                pass

        class FakeSession:
            def get(self, url, **kwargs):
                return FakeResp({})

            def post(self, url, **kwargs):
                posted.append((url, kwargs.get("json"), kwargs.get("allow_redirects")))
                if url.endswith("/prepare"):
                    return FakeResp({"conduit_token": "ct-text"})
                return FakeResp(lines=[b"data: [DONE]"])

        client = web_text_worker.OpenAIWebTextClient("tok", session=FakeSession())
        client._bootstrap = lambda: None
        client._get_chat_requirements = lambda: image_worker.ChatRequirements(token="req-1")
        client.stream_text(messages=[{"role": "user", "content": "hi"}], model="gpt-5-3-instant")
        self.assertEqual(posted[0][1]["client_prepare_state"], "sent")
        self.assertEqual(posted[1][1]["client_prepare_state"], "success")
        self.assertIs(posted[1][2], False)


if __name__ == "__main__":
    unittest.main()

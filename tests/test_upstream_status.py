from src.upstream_status import (
    detect_cloudflare_challenge,
    detect_recaptcha_failure,
    is_redirect,
    redirect_location,
)


class TestIsRedirect:
    def test_matches_the_3xx_range(self) -> None:
        assert is_redirect(301)
        assert is_redirect(302)
        assert is_redirect(399)

    def test_ignores_success_and_errors(self) -> None:
        assert not is_redirect(200)
        assert not is_redirect(403)
        assert not is_redirect(0)
        assert not is_redirect(None)


class TestRedirectLocation:
    def test_reads_either_header_case(self) -> None:
        assert redirect_location({"location": "https://arena.ai/x"}) == "https://arena.ai/x"
        assert redirect_location({"Location": "https://arena.ai/x"}) == "https://arena.ai/x"

    def test_missing_header_is_empty(self) -> None:
        assert redirect_location({}) == ""

    def test_odd_header_objects_do_not_raise(self) -> None:
        class Exploding:
            def get(self, *args, **kwargs):
                raise RuntimeError("boom")

        assert redirect_location(Exploding()) == ""


class TestDetectRecaptchaFailure:
    def test_json_error_field(self) -> None:
        assert detect_recaptcha_failure('{"error": "recaptcha validation failed"}')

    def test_html_body_is_matched_by_text(self) -> None:
        assert detect_recaptcha_failure("<html>ReCAPTCHA Validation Failed</html>")

    def test_other_errors_are_not_matched(self) -> None:
        assert not detect_recaptcha_failure('{"error": "invalid api key"}')
        assert not detect_recaptcha_failure("")
        assert not detect_recaptcha_failure(None)

    def test_truncated_json_falls_back_to_text(self) -> None:
        assert detect_recaptcha_failure('{"error": "recaptcha validation failed"')


class TestDetectCloudflareChallenge:
    def test_matches_common_challenge_page_markers(self) -> None:
        assert detect_cloudflare_challenge("<title>Just a moment...</title>")
        assert detect_cloudflare_challenge("/cdn-cgi/challenge-platform/cf-chl/")
        assert detect_cloudflare_challenge("Cloudflare Turnstile")

    def test_does_not_label_unrelated_forbidden_errors_as_challenges(self) -> None:
        assert not detect_cloudflare_challenge('{"error":"invalid session"}')
        assert not detect_cloudflare_challenge("")

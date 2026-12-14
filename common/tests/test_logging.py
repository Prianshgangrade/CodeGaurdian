import io
import json

from common.logging import bind, get_logger, mask_secret, mask_text


def _logger(name):
    buf = io.StringIO()
    return get_logger(name, stream=buf), buf


def test_COM_004_lines_carry_request_id_and_scan_id():
    log, buf = _logger("t-ids")
    with bind(request_id="req-1", scan_id="scan-9"):
        log.info("hello %s", "world", extra={"step": "scan"})
    doc = json.loads(buf.getvalue())
    assert doc["request_id"] == "req-1" and doc["scan_id"] == "scan-9" and doc["step"] == "scan"
    assert doc["service"] == "t-ids" and doc["message"] == "hello world" and doc["ts"].endswith("Z")
    log.info("outside")
    assert json.loads(buf.getvalue().splitlines()[-1])["scan_id"] is None


def test_COM_004_secrets_and_tokens_are_masked():
    log, buf = _logger("t-mask")
    secrets = ["ghp_" + "A1b2C3d4" * 5, "sk-" + "x9y8z7w6" * 3, "Bearer abcdef123456", "supersecretvalue99"]
    log.info(
        "clone with token=%s and %s password=%s",
        secrets[0],
        secrets[1],
        secrets[3],
        extra={"authorization": secrets[2]},
    )
    out = buf.getvalue()
    for s in (secrets[0], secrets[1], secrets[3], "abcdef123456"):
        assert s not in out
    assert "ghp_***" in out


def test_COM_004_mask_helpers():
    assert mask_secret("abcdefgh") == "abcd***" and mask_secret("abc") == "***"
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----"
    assert "MIIabc" not in mask_text(f"key: {pem}")

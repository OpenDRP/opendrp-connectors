import importlib.util

from tools.package import ROOT

spec = importlib.util.spec_from_file_location(
    "offline", ROOT / "catalog" / "github" / "normalization.py"
)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def test_redact_snippet_masks_tokens_passwords_and_aws_keys():
    fake_aws = "AKIA" + "1234567890ABCDEF"
    fake_gh = "ghp_" + ("X" * 36)
    raw = (
        f"HOST=api.acme.com\n"
        f"AWS_ACCESS_KEY_ID={fake_aws}\n"
        f"GITHUB_PAT={fake_gh}\n"
        f"DB_PASSWORD=SuperSecretPass99!\n"
        f'api_key: "my_live_key_987654"\n'
    )
    redacted = mod.redact_snippet(raw)
    assert fake_aws not in redacted
    assert fake_gh not in redacted
    assert "SuperSecretPass99!" not in redacted
    assert "my_live_key_987654" not in redacted
    assert "[REDACTED_AWS_KEY]" in redacted
    assert "[REDACTED_GITHUB_TOKEN]" in redacted
    assert "[REDACTED]" in redacted

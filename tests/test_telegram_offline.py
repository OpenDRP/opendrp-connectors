import importlib.util
from pathlib import Path
from types import SimpleNamespace

from tools.package import ROOT

spec = importlib.util.spec_from_file_location(
    "offline", ROOT / "catalog" / "telegram" / "normalization.py"
)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def test_is_allowed_channel_entity_rejects_users_and_dms():

    class User:
        phone = "+15551234567"

    class Channel:
        broadcast = True
        username = "leaks_feed"

    class Chat:
        title = "SOC Channel"

    assert mod.is_allowed_channel_entity(User()) is False
    assert mod.is_allowed_channel_entity(SimpleNamespace(bot=True)) is False
    assert mod.is_allowed_channel_entity(None) is False
    assert mod.is_allowed_channel_entity(Channel()) is True
    assert mod.is_allowed_channel_entity(Chat()) is True


def test_match_telegram_message_word_boundaries_and_attachment_filename():

    # Document filename match without downloading attachment
    fake_msg = SimpleNamespace(
        document=SimpleNamespace(
            attributes=[SimpleNamespace(file_name="acme.com_combo_2026.txt")]
        )
    )
    fname = mod.extract_document_filename(fake_msg)
    assert fname == "acme.com_combo_2026.txt"

    hit = mod.match_telegram_message(
        channel_label="leak_channel",
        channel_username="leak_channel",
        message_id=4201,
        text="Fresh stealer dump uploaded today.",
        filename=fname,
        domains=["acme.com"],
        emails=[],
        brand_names=["Acme"],
        keywords=[],
    )
    assert hit is not None
    assert hit["matched_asset"] == "acme.com"
    assert hit["repo_full_name"] == "telegram:leak_channel"
    assert hit["file_path"] == "msg/4201"
    assert hit["html_url"] == "https://t.me/leak_channel/4201"
    assert "[attachment: acme.com_combo_2026.txt]" in hit["snippet_redacted"]

    # Word boundary prevents false positive on substring
    no_hit = mod.match_telegram_message(
        channel_label="leak_channel",
        channel_username="leak_channel",
        message_id=4202,
        text="Subacme Corporation quarterly news.",
        filename=None,
        domains=[],
        emails=[],
        brand_names=["Acme"],
        keywords=[],
    )
    assert no_hit is None


def test_checkpoints_and_allowlist_parsing(tmp_path: Path):

    parsed = mod.parse_channel_allowlist("@LeakFeed, -1001234567890, @leakfeed, ")
    assert parsed == ["LeakFeed", -1001234567890]

    cp_file = tmp_path / "cp.json"
    mod.save_checkpoints({"LeakFeed": 999}, cp_file)
    assert mod.load_checkpoints(cp_file) == {"LeakFeed": 999}


def test_new_install_and_revocation_require_fresh_confirmation():
    import pytest

    from catalog.telegram.state import Installation

    first, second = Installation.fresh(), Installation.fresh()
    old = first.installation
    first.confirm(old)
    assert not second.authorization
    with pytest.raises(ValueError):
        second.confirm(old)
    first.revoke()
    with pytest.raises(ValueError):
        first.confirm(old)
    first.confirm(first.installation)
    assert first.authorization is not None


def test_checkpoints_have_no_shared_default():
    from inspect import Parameter, signature

    from catalog.telegram import normalization

    for operation in (normalization.load_checkpoints, normalization.save_checkpoints):
        assert signature(operation).parameters["path"].default is Parameter.empty

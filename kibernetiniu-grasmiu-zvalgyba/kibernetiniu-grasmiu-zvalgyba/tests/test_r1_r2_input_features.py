"""R1 (FR1) įvesties validacija; R2 (FR2) deterministiniai požymiai."""
import pytest

from app.features import (extract_email_features, extract_url_features, link_text_mismatch)
from app.pipeline import InputError, validate_input

MAX = 10_000

VALID = [
    ("url", "https://www.example.com/a"),
    ("email", "Sveiki, tai laiškas."),
]
INVALID = [
    ("url", ""),
    ("url", "   "),
    ("email", ""),
    ("email", "x" * (MAX + 1)),
    ("url", "www.example.com"),            # be http(s)
    ("url", "ftp://example.com/file"),
    ("url", "https://exa mple.com"),       # tarpas
    ("pdf", "kažkas"),                     # nežinomas tipas
]


@pytest.mark.parametrize("kind,content", VALID)
def test_r1_valid_inputs_pass(kind, content):
    assert validate_input(kind, content, MAX)


@pytest.mark.parametrize("kind,content", INVALID)
def test_r1_invalid_inputs_rejected_with_message(kind, content):
    with pytest.raises(InputError) as e:
        validate_input(kind, content, MAX)
    assert str(e.value)  # aiškus pranešimas


def codes(feats):
    return {f.code for f in feats}


# --- R2: IP vietoj domeno (3 pavyzdžiai) ---
@pytest.mark.parametrize("url", ["http://192.0.2.1/a", "https://203.0.113.5/login", "http://10.1.2.3:8080/x"])
def test_r2_ip_host_detected(url):
    assert "ip_host" in codes(extract_url_features(url)[0])


def test_r2_ip_host_not_flagged_for_domain():
    assert "ip_host" not in codes(extract_url_features("https://www.example.com")[0])


# --- R2: trumpintos nuorodos (3 pavyzdžiai) ---
@pytest.mark.parametrize("url", ["https://bit.ly/abc", "https://tinyurl.com/x1", "https://t.co/zzz"])
def test_r2_shortener_detected(url):
    assert "shortener" in codes(extract_url_features(url)[0])


def test_r2_shortener_not_flagged_for_normal():
    assert "shortener" not in codes(extract_url_features("https://example.com/bit.ly")[0])


# --- R2: nuorodos ir teksto neatitikimas (3 pavyzdžiai) ---
MISMATCH = [
    '<a href="http://192.0.2.9/x">www.mano-bankas.lt</a>',
    '<a href="http://evil.example.net/p">https://paypal.com/login</a>',
    '<a href="https://phish.example.org">www.swedbank.lt</a>',
]


@pytest.mark.parametrize("html", MISMATCH)
def test_r2_link_mismatch_detected(html):
    assert link_text_mismatch(html)
    assert "link_mismatch" in codes(extract_email_features(html)[0])


def test_r2_link_match_not_flagged():
    assert not link_text_mismatch('<a href="https://www.example.com/a">www.example.com</a>')
    assert not link_text_mismatch('<a href="https://www.example.com/a">Spauskite čia</a>')


# --- R2: domeno amžius – nenustatomas (dokumentuotas kaip neprieinamas) ---
def test_r2_domain_age_reported_as_unavailable():
    feats, unavailable = extract_url_features("https://www.example.com")
    assert "domeno_amžius" in unavailable

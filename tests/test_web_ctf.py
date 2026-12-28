from fastapi.testclient import TestClient
from test_web import TOKEN, browser, started  # noqa: F401 - fixtures

from s4nt3t.web import app as web


def solve(browser, files=None, **data):  # noqa: F811
    return browser.post("/ctf", data={"form_key": browser.key, **data}, files=files)


def test_ctf_page_solves_text_and_files(browser):  # noqa: F811
    assert "CTF solver" in browser.get("/ctf").text
    page = solve(browser, text="ZmxhZ3toZWxsb30=", keys="-x\nlemon", flag_format="flag{...}")
    assert "flag{hello}" in page.text and "Base64" in page.text and "lemon" in page.text
    page = solve(browser, files={"file": ("a.bin", b"}el1f_a{galf")})
    assert "flag{a_f1le}" in page.text and "Reversed" in page.text


def test_ctf_page_needs_the_token_and_the_form_key(browser):  # noqa: F811
    stranger = TestClient(web.create_app(TOKEN), base_url="http://127.0.0.1")
    assert stranger.get("/ctf", follow_redirects=False).headers["location"] == "/login"
    assert browser.post("/ctf", data={"text": "x"}).status_code == 403


def test_ctf_page_shows_challenge_text_safely(browser):  # noqa: F811
    page = solve(browser, text="flag{<script>alert(1)</script>}</textarea><b>")
    assert "flag{&lt;script&gt;" in page.text and "<script>alert" not in page.text
    assert page.text.count("</textarea>") == 2


def test_ctf_page_explains_problems(browser, monkeypatch):  # noqa: F811
    assert "Add a file or some text" in solve(browser).text
    page = solve(browser, text="keep me", flag_format="a[")
    assert page.status_code == 400 and "flag format" in page.text and "keep me" in page.text
    assert "No flag found" in solve(browser, text="nothing").text
    monkeypatch.setattr(web.ctf, "LARGEST_UPLOAD", 10)
    page = solve(browser, files={"file": ("a", b"x" * 11)})
    assert page.status_code == 413

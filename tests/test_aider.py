import httpx
import pytest
from starlette.testclient import TestClient

from omna_plugin import aider
from omna_plugin.engine import MaskingSession
from omna_plugin.proxy import create_app


def test_init_wires_both_files_and_uninstall_reverts(monkeypatch, tmp_path):
    conf, env = tmp_path / ".aider.conf.yml", tmp_path / ".env"
    monkeypatch.setattr(aider, "conf_file", lambda: conf)
    monkeypatch.setattr(aider, "env_file", lambda: env)

    ch = aider.init(port=7799)

    assert ch["openai_base"] and ch["anthropic_base"]
    assert 'openai-api-base: "http://127.0.0.1:7799/v1"' in conf.read_text()
    assert "# added by omna\nANTHROPIC_BASE_URL=http://127.0.0.1:7799" in env.read_text()
    st = aider.status()
    assert st["openai_base"] == "http://127.0.0.1:7799/v1"
    assert st["anthropic_base"] == "http://127.0.0.1:7799"

    ch2 = aider.uninstall()
    assert ch2["openai_base"] and ch2["anthropic_base"]
    assert "openai-api-base" not in conf.read_text()
    assert "ANTHROPIC_BASE_URL" not in env.read_text()


def test_init_is_idempotent(monkeypatch, tmp_path):
    conf, env = tmp_path / ".aider.conf.yml", tmp_path / ".env"
    monkeypatch.setattr(aider, "conf_file", lambda: conf)
    monkeypatch.setattr(aider, "env_file", lambda: env)

    aider.init(port=7799)
    ch2 = aider.init(port=7799)

    assert not ch2["openai_base"] and not ch2["anthropic_base"]


def test_init_preserves_other_content_and_backs_up(monkeypatch, tmp_path):
    conf, env = tmp_path / ".aider.conf.yml", tmp_path / ".env"
    conf.write_text("dark-mode: true\nmodel: claude-opus-5\n")
    env.write_text("SOME_OTHER_KEY=value\n")
    monkeypatch.setattr(aider, "conf_file", lambda: conf)
    monkeypatch.setattr(aider, "env_file", lambda: env)

    ch = aider.init(port=7799)

    assert ch["openai_backup"] == str(conf.with_name(conf.name + ".omna-backup"))
    assert ch["anthropic_backup"] == str(env.with_name(env.name + ".omna-backup"))
    assert "dark-mode: true" in conf.read_text()
    assert "model: claude-opus-5" in conf.read_text()
    assert "SOME_OTHER_KEY=value" in env.read_text()

    aider.uninstall()
    assert "dark-mode: true" in conf.read_text() and "openai-api-base" not in conf.read_text()
    assert "SOME_OTHER_KEY=value" in env.read_text() and "ANTHROPIC_BASE_URL" not in env.read_text()
    assert not conf.with_name(conf.name + ".omna-backup").exists()
    assert not env.with_name(env.name + ".omna-backup").exists()


def test_never_overwrites_an_openai_api_base_it_did_not_set(monkeypatch, tmp_path):
    conf, env = tmp_path / ".aider.conf.yml", tmp_path / ".env"
    conf.write_text('openai-api-base: "https://someones-own-gateway.example.com"\n')
    monkeypatch.setattr(aider, "conf_file", lambda: conf)
    monkeypatch.setattr(aider, "env_file", lambda: env)

    ch = aider.init(port=7799)

    assert not ch["openai_base"] and ch["openai_backup"] is None
    assert "someones-own-gateway" in conf.read_text()
    assert not conf.with_name(conf.name + ".omna-backup").exists()


OWN = "http://gateway.example.test/team"
WAYS = [f"ANTHROPIC_BASE_URL={OWN}", f"export ANTHROPIC_BASE_URL={OWN}", f"ANTHROPIC_BASE_URL = {OWN}",
        f'  ANTHROPIC_BASE_URL="{OWN}/"  # our gateway', f"ANTHROPIC_BASE_URL='{OWN}' # ours", f"ANTHROPIC_API_BASE={OWN}/v1/messages"]


@pytest.fixture
def files(monkeypatch, tmp_path):
    conf, env = tmp_path / ".aider.conf.yml", tmp_path / ".env"
    monkeypatch.setattr(aider, "conf_file", lambda: conf)
    monkeypatch.setattr(aider, "env_file", lambda: env)
    monkeypatch.setattr(aider, "_refused", lambda own: False)
    (tmp_path / "project").mkdir()
    monkeypatch.chdir(tmp_path / "project")
    for name in aider._NAMES:
        monkeypatch.delenv(name, raising=False)
    return conf, env


@pytest.mark.parametrize("line", WAYS)
def test_own_address_goes_through_omna_first(files, line):
    """Issue 258: the person's line stays, Omna's wins, and Omna knows where to send on."""
    _, env = files
    env.write_text(f"KEY=1\n{line}\n")
    aider.init(port=7799)
    text = env.read_text()
    assert text.startswith(f"KEY=1\n{line}\n")
    assert aider._used(aider._addresses(text)) == "http://127.0.0.1:7799/aider"
    assert aider.own_address(7799) == OWN
    assert aider.problem(7799) is None
    assert not aider.init(port=7799)["anthropic_base"]      # a second run changes nothing
    aider.uninstall()
    assert env.read_text().rstrip() == f"KEY=1\n{line}"


def test_says_so_when_messages_go_around_omna(files, monkeypatch, tmp_path):
    conf, env = files
    assert aider.problem(7799) == "Not set up."
    aider.init(port=7799)
    assert aider.problem(7799) is None
    wired = env.read_text()
    env.write_text(wired + f"ANTHROPIC_BASE_URL={OWN}\n")               # added below Omna's line later
    assert str(env) in aider.problem(7799)
    aider.init(port=7799)
    assert aider.problem(7799) is None
    env.write_text(f"ANTHROPIC_BASE_URL={OWN}\n" + wired)               # added above it later
    assert "own address" in aider.problem(7799)
    aider.init(port=7799)
    assert aider.problem(7799) is None
    (tmp_path / "project" / ".env").write_text(WAYS[1])                  # the project's own file wins in aider
    assert "project" in aider.problem(7799)
    (tmp_path / "project" / ".env").unlink()
    monkeypatch.setenv("ANTHROPIC_API_BASE", OWN)
    assert "Terminal" in aider.problem(7799)
    monkeypatch.delenv("ANTHROPIC_API_BASE")
    ok = conf.read_text()
    conf.write_text(ok + f"set-env:\n  - ANTHROPIC_BASE_URL={OWN}\n")
    assert str(conf) in aider.problem(7799)
    conf.write_text(f"openai-api-base: {OWN}\n")
    assert "OpenAI" in aider.problem(7799)


@pytest.mark.parametrize("own", ["https://${TEAM}.example.test", "gateway.example.test", "http://exa mple:x/"])
def test_an_address_omna_cannot_use_is_left_alone_and_said(files, own):
    _, env = files
    env.write_text(f"ANTHROPIC_BASE_URL={own}\n")
    assert "cannot read" in aider.init(port=7799)["problem"]
    assert env.read_text() == f"ANTHROPIC_BASE_URL={own}\n"
    assert aider.problem(7799)


def test_a_certificate_omna_does_not_trust_leaves_aider_as_it_was(files, monkeypatch):
    _, env = files
    env.write_text(WAYS[0] + "\n")
    aider.init(port=7799)
    monkeypatch.setattr(aider, "_refused", lambda own: True)
    assert "certificate" in aider.init(port=7799)["problem"]
    assert env.read_text() == WAYS[0] + "\n"
    assert aider.problem(7799)


def test_omnas_own_address_written_by_hand_does_not_go_round(files):
    _, env = files
    env.write_text("ANTHROPIC_BASE_URL=http://localhost:7799\n")
    assert aider.own_address(7799) is None


def _proxy(answer=None):
    seen = []

    def upstream(request):
        seen.append(request)
        return (answer and answer(request)) or httpx.Response(200, json={"content": []})

    app = create_app(MaskingSession(), anthropic_upstream="https://anthropic.example.test",
                     client=httpx.AsyncClient(transport=httpx.MockTransport(upstream)))
    return TestClient(app, base_url="http://127.0.0.1:7799"), seen


HEAD = {"x-api-key": "team-login", "anthropic-version": "2023-06-01", "x-team": "desk"}
EMAIL = "ines.moreau" + "@" + "harborlane.example"
BODY = {"model": "m", "messages": [{"role": "user", "content": f"write to {EMAIL}"}]}


def test_proxy_hides_then_sends_on_to_the_own_address(files):
    _, env = files
    env.write_text("ANTHROPIC_BASE_URL=https://desk:pass@gateway.example.test:8443/team\n")
    client, seen = _proxy()
    assert client.post("/aider/v1/messages?beta=1", json=BODY, headers=HEAD).status_code == 200
    assert client.post("/v1/messages", json=BODY, headers=HEAD).status_code == 200    # Claude Code: as before
    assert [(r.url.host, r.url.path) for r in seen] == [("gateway.example.test", "/team/v1/messages"), ("anthropic.example.test", "/v1/messages")]
    assert seen[0].headers["host"] == "gateway.example.test:8443" and seen[0].url.query == b"beta=1"
    assert seen[0].headers["x-api-key"] == "team-login" and seen[0].headers["x-team"] == "desk"
    assert all(EMAIL.encode() not in r.content for r in seen)


def test_an_own_address_that_moved_gets_the_hidden_text(files):
    _, env = files
    env.write_text(WAYS[0])
    client, seen = _proxy(lambda r: httpx.Response(307, headers={"location": "https://new.example.test/v1/messages"})
                          if r.url.host == "gateway.example.test" else None)
    assert client.post("/aider/v1/messages", json=BODY, headers=HEAD, follow_redirects=False).status_code == 200
    assert seen[-1].url.host == "new.example.test" and EMAIL.encode() not in seen[-1].content


def test_web_pages_cannot_use_the_own_address_and_a_bad_one_goes_nowhere(files):
    _, env = files
    env.write_text(WAYS[0])
    client, seen = _proxy()
    assert client.post("/aider/v1/messages", json=BODY, headers={**HEAD, "origin": "https://page.example.test"}).status_code == 403
    assert client.get("/aider/admin?id=1", headers={"sec-fetch-site": "cross-site"}).status_code == 403
    env.write_text("ANTHROPIC_BASE_URL=$TEAM\n")
    assert client.post("/aider/v1/messages", json=BODY, headers=HEAD).status_code == 502
    assert not seen


def test_uninstall_on_missing_files_does_not_raise(monkeypatch, tmp_path):
    monkeypatch.setattr(aider, "conf_file", lambda: tmp_path / "nope.yml")
    monkeypatch.setattr(aider, "env_file", lambda: tmp_path / "nope.env")
    ch = aider.uninstall()
    assert not any(ch.values())

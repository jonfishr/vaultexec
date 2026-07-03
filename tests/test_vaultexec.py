import io
import subprocess
import sys

import pytest

import vaultexec as vx


def fake_backend(store):
    def get(service, account):
        return store.get((service, account))
    return get


CHAIN = [("fake", fake_backend({("example", "api-token"): "TOK123"}))]


def completed(returncode=0, stdout=""):
    return subprocess.CompletedProcess([], returncode=returncode, stdout=stdout, stderr="")


# --- reference resolution ---------------------------------------------------

def test_resolves_whole_value():
    assert vx.resolve("secret://example/api-token", CHAIN, {}) == "TOK123"


def test_keyring_scheme_is_alias():
    assert vx.resolve("keyring://example/api-token", CHAIN, {}) == "TOK123"


def test_resolves_embedded_ref():
    got = vx.resolve("Bearer secret://example/api-token end", CHAIN, {})
    assert got == "Bearer TOK123 end"


def test_non_ref_text_untouched():
    text = "https://api.example.com/v1 and plain words"
    assert vx.resolve(text, CHAIN, {}) == text


def test_unresolvable_ref_raises_with_ref_name():
    with pytest.raises(LookupError) as e:
        vx.resolve("secret://nope/missing", CHAIN, {})
    assert "secret://nope/missing" in str(e.value)
    assert "fake" in str(e.value)


def test_duplicate_refs_resolve_with_one_lookup():
    calls = []

    def counting(service, account):
        calls.append((service, account))
        return "V"

    cache = {}
    vx.resolve("secret://a/b secret://a/b", [("c", counting)], cache)
    vx.resolve("secret://a/b", [("c", counting)], cache)
    assert calls == [("a", "b")]


def test_chain_falls_through_none():
    first = fake_backend({})
    second = fake_backend({("s", "a"): "2nd"})
    assert vx.resolve("secret://s/a", [("f", first), ("s", second)], {}) == "2nd"


# --- backends ----------------------------------------------------------------

def test_keychain_invokes_security(monkeypatch):
    seen = {}

    def run(cmd):
        seen["cmd"] = cmd
        return completed(stdout="tok\n")

    monkeypatch.setattr(vx, "_run", run)
    assert vx.keychain_get("example", "api-token") == "tok"
    assert seen["cmd"] == [
        "security", "find-generic-password", "-s", "example", "-a", "api-token", "-w",
    ]


def test_keychain_missing_item_returns_none(monkeypatch):
    monkeypatch.setattr(vx, "_run", lambda cmd: completed(returncode=44))
    assert vx.keychain_get("example", "api-token") is None


def test_secret_service_requires_cli(monkeypatch):
    monkeypatch.setattr(vx.shutil, "which", lambda name: None)
    monkeypatch.setattr(vx, "_run", lambda cmd: pytest.fail("must not run"))
    assert vx.secretservice_get("s", "a") is None


def test_secret_service_lookup(monkeypatch):
    seen = {}
    monkeypatch.setattr(vx.shutil, "which", lambda name: "/usr/bin/" + name)

    def run(cmd):
        seen["cmd"] = cmd
        return completed(stdout="tok")

    monkeypatch.setattr(vx, "_run", run)
    assert vx.secretservice_get("example", "api-token") == "tok"
    assert seen["cmd"] == [
        "secret-tool", "lookup", "service", "example", "account", "api-token",
    ]


def test_systemd_creds_decrypts_credstore_file(monkeypatch):
    seen = {}
    monkeypatch.setattr(vx.shutil, "which", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(vx.os.path, "exists", lambda p: p.endswith(".cred"))

    def run(cmd):
        seen["cmd"] = cmd
        return completed(stdout="tok\n")

    monkeypatch.setattr(vx, "_run", run)
    assert vx.systemdcreds_get("example", "api-token") == "tok"
    assert seen["cmd"] == [
        "systemd-creds", "decrypt", "/etc/credstore.encrypted/example.api-token.cred", "-",
    ]


def test_systemd_creds_skipped_without_file(monkeypatch):
    monkeypatch.setattr(vx.shutil, "which", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(vx.os.path, "exists", lambda p: False)
    monkeypatch.setattr(vx, "_run", lambda cmd: pytest.fail("must not run"))
    assert vx.systemdcreds_get("s", "a") is None


def test_age_parses_key_value_lines(monkeypatch, tmp_path):
    store = tmp_path / "secrets.age"
    store.write_text("ciphertext")
    ident = tmp_path / "identity.txt"
    ident.write_text("AGE-SECRET-KEY-1")
    monkeypatch.setenv("VAULTEXEC_AGE_FILE", str(store))
    monkeypatch.setenv("VAULTEXEC_AGE_IDENTITY", str(ident))
    monkeypatch.setattr(vx.shutil, "which", lambda name: "/usr/bin/" + name)
    seen = {}

    def run(cmd):
        seen["cmd"] = cmd
        return completed(stdout="# comment\nother/key=1\nexample/api-token=T=with=equals\n")

    monkeypatch.setattr(vx, "_run", run)
    assert vx.age_get("example", "api-token") == "T=with=equals"
    assert vx.age_get("nope", "missing") is None
    assert seen["cmd"] == ["age", "-d", "-i", str(ident), str(store)]


def test_age_skipped_when_store_missing(monkeypatch, tmp_path):
    monkeypatch.setenv("VAULTEXEC_AGE_FILE", str(tmp_path / "absent.age"))
    monkeypatch.setattr(vx.shutil, "which", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(vx, "_run", lambda cmd: pytest.fail("must not run"))
    assert vx.age_get("s", "a") is None


def test_file_reads_credentials_directory(monkeypatch, tmp_path):
    (tmp_path / "example.api-token").write_text("tok\n")
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(tmp_path))
    assert vx.file_get("example", "api-token") == "tok"


def test_file_probes_credentials_dir_then_run_secrets(monkeypatch, tmp_path):
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(tmp_path))
    probed = []

    def isfile(path):
        probed.append(path)
        return False

    monkeypatch.setattr(vx.os.path, "isfile", isfile)
    assert vx.file_get("example", "api-token") is None
    assert probed == [
        str(tmp_path / "example.api-token"),
        "/run/secrets/example.api-token",
    ]


def test_file_returns_none_without_credentials_directory(monkeypatch):
    monkeypatch.delenv("CREDENTIALS_DIRECTORY", raising=False)
    monkeypatch.setattr(vx.os.path, "isfile", lambda p: False)
    assert vx.file_get("s", "a") is None


# --- backend chain selection --------------------------------------------------

def test_darwin_chain(monkeypatch):
    monkeypatch.delenv("VAULTEXEC_BACKEND", raising=False)
    monkeypatch.setattr(vx.sys, "platform", "darwin")
    assert [name for name, _ in vx.backend_chain()] == ["keychain"]


def test_linux_chain(monkeypatch):
    monkeypatch.delenv("VAULTEXEC_BACKEND", raising=False)
    monkeypatch.setattr(vx.sys, "platform", "linux")
    assert [name for name, _ in vx.backend_chain()] == [
        "file", "secret-service", "systemd-creds", "age",
    ]


def test_file_backend_selectable_by_override(monkeypatch):
    monkeypatch.setenv("VAULTEXEC_BACKEND", "file")
    assert vx.backend_chain() == [("file", vx.file_get)]


def test_backend_env_override(monkeypatch):
    monkeypatch.setenv("VAULTEXEC_BACKEND", "age,keychain")
    assert [name for name, _ in vx.backend_chain()] == ["age", "keychain"]


def test_backend_env_override_unknown_name(monkeypatch):
    monkeypatch.setenv("VAULTEXEC_BACKEND", "vault9000")
    with pytest.raises(LookupError):
        vx.backend_chain()


# --- main: exec --------------------------------------------------------------

@pytest.fixture
def execs(monkeypatch):
    seen = {}

    def fake_execvpe(file, args, env):
        seen.update(file=file, args=args, env=env)

    monkeypatch.setattr(vx.os, "execvpe", fake_execvpe)
    monkeypatch.setattr(vx, "backend_chain", lambda: CHAIN)
    return seen


def test_main_execs_with_resolved_env(monkeypatch, execs):
    monkeypatch.setenv("EXAMPLE_API_TOKEN", "secret://example/api-token")
    monkeypatch.setenv("PLAIN", "untouched")
    vx.main(["some-server", "--flag"])
    assert execs["file"] == "some-server"
    assert execs["args"] == ["some-server", "--flag"]
    assert execs["env"]["EXAMPLE_API_TOKEN"] == "TOK123"
    assert execs["env"]["PLAIN"] == "untouched"


def test_main_resolves_refs_in_args(execs):
    vx.main(["curl", "-H", "Authorization: Bearer secret://example/api-token"])
    assert execs["args"] == ["curl", "-H", "Authorization: Bearer TOK123"]


def test_main_strips_leading_double_dash(execs):
    vx.main(["--", "get"])
    assert execs["args"] == ["get"]


def test_main_exit_2_on_unresolvable(monkeypatch, execs, capsys):
    monkeypatch.setenv("BROKEN", "secret://nope/missing")
    with pytest.raises(SystemExit) as e:
        vx.main(["some-server"])
    assert e.value.code == 2
    err = capsys.readouterr().err
    assert "secret://nope/missing" in err
    assert "file" not in execs


def test_main_exit_127_when_command_missing(monkeypatch):
    def raiser(file, args, env):
        raise FileNotFoundError(file)

    monkeypatch.setattr(vx.os, "execvpe", raiser)
    monkeypatch.setattr(vx, "backend_chain", lambda: CHAIN)
    with pytest.raises(SystemExit) as e:
        vx.main(["no-such-command-xyz"])
    assert e.value.code == 127


def test_main_no_args_usage_exit_2(capsys):
    with pytest.raises(SystemExit) as e:
        vx.main([])
    assert e.value.code == 2
    assert "usage" in capsys.readouterr().err.lower()


def test_version(capsys):
    with pytest.raises(SystemExit) as e:
        vx.main(["--version"])
    assert e.value.code == 0
    assert vx.__version__ in capsys.readouterr().out


# --- main: get / set ----------------------------------------------------------

def test_get_prints_resolved_value(monkeypatch, capsys):
    monkeypatch.setattr(vx, "backend_chain", lambda: CHAIN)
    with pytest.raises(SystemExit) as e:
        vx.main(["get", "secret://example/api-token"])
    assert e.value.code == 0
    assert capsys.readouterr().out == "TOK123\n"


def test_get_non_ref_exits_2(monkeypatch, capsys):
    monkeypatch.setattr(vx, "backend_chain", lambda: CHAIN)
    with pytest.raises(SystemExit) as e:
        vx.main(["get", "not-a-ref"])
    assert e.value.code == 2


@pytest.fixture
def run_capture(monkeypatch):
    seen = {}

    def run(cmd, input=None):
        seen["cmd"] = cmd
        seen["input"] = input
        return completed()

    monkeypatch.setattr(vx, "_run", run)
    return seen


def test_set_on_darwin_keeps_secret_off_argv(monkeypatch, run_capture):
    monkeypatch.setattr(vx.sys, "platform", "darwin")
    monkeypatch.setattr(vx.sys, "stdin", io.StringIO("sekrit\n"))
    with pytest.raises(SystemExit) as e:
        vx.main(["set", "example", "api-token"])
    assert e.value.code == 0
    assert run_capture["cmd"] == ["security", "-i"]
    assert "sekrit" not in " ".join(run_capture["cmd"])
    assert run_capture["input"] == (
        'add-generic-password -U -s example -a api-token -w "sekrit"\n')


def test_set_escapes_quotes_and_backslashes(monkeypatch, run_capture):
    monkeypatch.setattr(vx.sys, "platform", "darwin")
    monkeypatch.setattr(vx.sys, "stdin", io.StringIO('pa"ss\\word\n'))
    with pytest.raises(SystemExit):
        vx.main(["set", "s", "a"])
    assert run_capture["input"] == (
        'add-generic-password -U -s s -a a -w "pa\\"ss\\\\word"\n')


def test_set_uses_stdin_for_secret_tool_on_linux(monkeypatch, run_capture):
    monkeypatch.setattr(vx.sys, "platform", "linux")
    monkeypatch.setattr(vx.shutil, "which", lambda n: "/usr/bin/" + n)
    monkeypatch.setattr(vx.sys, "stdin", io.StringIO("sekrit\n"))
    with pytest.raises(SystemExit) as e:
        vx.main(["set", "example", "api-token"])
    assert e.value.code == 0
    assert "sekrit" not in " ".join(run_capture["cmd"])
    assert run_capture["input"] == "sekrit"


def test_set_rejects_bad_service_name(monkeypatch, capsys):
    monkeypatch.setattr(vx.sys, "stdin", io.StringIO("v\n"))
    with pytest.raises(SystemExit) as e:
        vx.main(["set", "bad name", "acct"])
    assert e.value.code == 2


def test_set_rejects_multiline_value(monkeypatch, capsys):
    monkeypatch.setattr(vx.sys, "platform", "darwin")
    monkeypatch.setattr(vx.sys, "stdin", io.StringIO("line1\nline2\n"))
    with pytest.raises(SystemExit) as e:
        vx.main(["set", "s", "a"])
    assert e.value.code == 2

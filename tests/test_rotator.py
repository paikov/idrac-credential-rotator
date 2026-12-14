import json
import os
import ssl
import subprocess
import time
import urllib.error
import urllib.request

import pytest


def wait_until_ready(url):
    context = ssl._create_unverified_context()
    max_attempts = 50

    for _ in range(max_attempts):
        try:
            response = urllib.request.urlopen(url + "/redfish/v1", context=context, timeout=1)
            status_code = response.getcode()
            response.close()
            if status_code == 200:
                return
        except (urllib.error.URLError, TimeoutError, OSError):
            time.sleep(0.2)

    raise RuntimeError("fake-idrac did not start in time")


def run_vault_command(vault_args):
    vault_addr = os.environ["VAULT_ADDR"]
    vault_token = os.environ["VAULT_TOKEN"]

    command = [
        "docker",
        "exec",
        "-e",
        f"VAULT_ADDR={vault_addr}",
        "-e",
        f"VAULT_TOKEN={vault_token}",
        "vault-ci",
        "vault",
    ]
    command.extend(vault_args)

    return subprocess.run(command, capture_output=True, text=True, check=False)


def run_vault_kv_get(secret_path):
    return run_vault_command(["kv", "get", secret_path])


def vault_secret_exists(secret_path):
    return run_vault_kv_get(secret_path).returncode == 0


def read_vault_secret_data(secret_path):
    result = run_vault_command(["kv", "get", "-format=json", secret_path])
    assert result.returncode == 0, result.stdout + result.stderr
    payload = json.loads(result.stdout)
    return payload["data"]["data"]


def write_inventory(tmp_path, port):
    inventory_file = tmp_path / "inventory.ini"
    inventory_content = (
        "[idrac]\n"
        f"idrac-sim-01 ansible_host=127.0.0.1 idrac_port={port} idrac_scheme=https\n"
    )
    inventory_file.write_text(inventory_content, encoding="utf-8")
    return inventory_file


def build_env(overrides=None):
    env = os.environ.copy()
    if overrides:
        for key, value in overrides.items():
            if value is None:
                env.pop(key, None)
            else:
                env[key] = value
    return env


def run_playbook(inventory_file, env):
    return subprocess.run(
        ["ansible-playbook", "-i", str(inventory_file), "rotator.yml"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def run_rotation(
    inventory_file,
    run_prefix,
    *,
    username="root",
    password="calvin",
    admin_username=None,
    monitor_username=None,
    create_monitor="true",
    disable_others="true",
    rotate_after_days="",
):
    overrides = {
        "VAULT_PREFIX": run_prefix,
        "IDRAC_USERNAME": username,
        "IDRAC_PASSWORD": password,
        "IDRAC_CREATE_MONITOR_USER": create_monitor,
        "IDRAC_DISABLE_OTHER_USERS": disable_others,
        "IDRAC_ROTATE_AFTER_DAYS": rotate_after_days,
    }
    if admin_username is not None:
        overrides["IDRAC_ADMIN_USERNAME"] = admin_username
    if monitor_username is not None:
        overrides["IDRAC_MONITOR_USERNAME"] = monitor_username

    env = build_env(overrides)
    return run_playbook(inventory_file, env)


def make_run_prefix(case_slug):
    base_prefix = os.environ["VAULT_PREFIX"].strip("/")
    return f"{base_prefix}/{case_slug}"


def secret_path(run_prefix, account_name):
    mount_path = os.environ["VAULT_MOUNT"].strip("/")
    return f"{mount_path}/{run_prefix}/ABC1234/{account_name}"


@pytest.fixture
def fake_idrac():
    port = 8443
    url = f"https://127.0.0.1:{port}"

    process = subprocess.Popen(
        ["fake-idrac", "--host", "127.0.0.1", "--port", str(port), "--print-users"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )

    wait_until_ready(url)

    try:
        yield {"port": port, "url": url, "process": process}
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def test_rotation_without_monitor_user(tmp_path, fake_idrac):
    inventory_file = write_inventory(tmp_path, fake_idrac["port"])
    run_prefix = make_run_prefix("monitor_off")

    result = run_rotation(
        inventory_file,
        run_prefix,
        create_monitor="false",
        disable_others="true",
    )
    assert result.returncode == 0, result.stdout + result.stderr

    assert vault_secret_exists(secret_path(run_prefix, "admin"))
    assert not vault_secret_exists(secret_path(run_prefix, "monitor"))


def test_initial_rotation_creates_admin_and_monitor_with_random_passwords(tmp_path, fake_idrac):
    inventory_file = write_inventory(tmp_path, fake_idrac["port"])
    run_prefix = make_run_prefix("initial_random_pw")

    result = run_rotation(inventory_file, run_prefix)
    assert result.returncode == 0, result.stdout + result.stderr

    admin_data = read_vault_secret_data(secret_path(run_prefix, "admin"))
    monitor_data = read_vault_secret_data(secret_path(run_prefix, "monitor"))

    assert admin_data["username"] == "admin"
    assert monitor_data["username"] == "monitor"
    assert isinstance(admin_data["password"], str) and len(admin_data["password"]) >= 8
    assert isinstance(monitor_data["password"], str) and len(monitor_data["password"]) >= 8
    assert admin_data["password"] != "calvin"
    assert monitor_data["password"] != "calvin"
    assert admin_data["password"] != monitor_data["password"]


def test_playbook_fails_with_old_root_calvin_after_rotation(tmp_path, fake_idrac):
    inventory_file = write_inventory(tmp_path, fake_idrac["port"])
    run_prefix = make_run_prefix("root_calvin_after_rotation")

    first_run = run_rotation(inventory_file, run_prefix)
    assert first_run.returncode == 0, first_run.stdout + first_run.stderr

    second_run = run_rotation(inventory_file, run_prefix, username="root", password="calvin")
    assert second_run.returncode != 0


def test_playbook_fails_with_monitor_credentials_due_to_insufficient_privileges(tmp_path, fake_idrac):
    inventory_file = write_inventory(tmp_path, fake_idrac["port"])
    run_prefix = make_run_prefix("monitor_cannot_modify_users")

    setup_run = run_rotation(inventory_file, run_prefix)
    assert setup_run.returncode == 0, setup_run.stdout + setup_run.stderr

    monitor_data = read_vault_secret_data(secret_path(run_prefix, "monitor"))

    monitor_run = run_rotation(
        inventory_file,
        run_prefix,
        username=monitor_data["username"],
        password=monitor_data["password"],
    )
    assert monitor_run.returncode != 0


def test_immediate_rotation_updates_admin_and_monitor_passwords(tmp_path, fake_idrac):
    inventory_file = write_inventory(tmp_path, fake_idrac["port"])
    run_prefix = make_run_prefix("immediate_rerotation")

    first_run = run_rotation(inventory_file, run_prefix)
    assert first_run.returncode == 0, first_run.stdout + first_run.stderr

    first_admin = read_vault_secret_data(secret_path(run_prefix, "admin"))
    first_monitor = read_vault_secret_data(secret_path(run_prefix, "monitor"))

    second_run = run_rotation(inventory_file, run_prefix, username="", password="")
    assert second_run.returncode == 0, second_run.stdout + second_run.stderr

    second_admin = read_vault_secret_data(secret_path(run_prefix, "admin"))
    second_monitor = read_vault_secret_data(secret_path(run_prefix, "monitor"))

    assert second_admin["password"] != first_admin["password"]
    assert second_monitor["password"] != first_monitor["password"]


def test_rotation_skipped_when_within_rotate_after_days_180(tmp_path, fake_idrac):
    inventory_file = write_inventory(tmp_path, fake_idrac["port"])
    run_prefix = make_run_prefix("rotate_after_180_days")

    first_run = run_rotation(inventory_file, run_prefix)
    assert first_run.returncode == 0, first_run.stdout + first_run.stderr

    first_admin = read_vault_secret_data(secret_path(run_prefix, "admin"))
    first_monitor = read_vault_secret_data(secret_path(run_prefix, "monitor"))

    second_run = run_rotation(
        inventory_file,
        run_prefix,
        username="",
        password="",
        rotate_after_days="180",
    )
    assert second_run.returncode == 0, second_run.stdout + second_run.stderr

    second_admin = read_vault_secret_data(secret_path(run_prefix, "admin"))
    second_monitor = read_vault_secret_data(secret_path(run_prefix, "monitor"))

    assert second_admin["password"] == first_admin["password"]
    assert second_monitor["password"] == first_monitor["password"]


def test_disable_others_false_keeps_root_calvin_usable(tmp_path, fake_idrac):
    inventory_file = write_inventory(tmp_path, fake_idrac["port"])
    run_prefix = make_run_prefix("disable_others_false")

    first_run = run_rotation(inventory_file, run_prefix, disable_others="false")
    assert first_run.returncode == 0, first_run.stdout + first_run.stderr

    second_run = run_rotation(
        inventory_file,
        run_prefix,
        username="root",
        password="calvin",
        disable_others="false",
    )
    assert second_run.returncode == 0, second_run.stdout + second_run.stderr


def test_custom_admin_and_monitor_usernames(tmp_path, fake_idrac):
    inventory_file = write_inventory(tmp_path, fake_idrac["port"])
    run_prefix = make_run_prefix("custom_usernames")

    result = run_rotation(
        inventory_file,
        run_prefix,
        admin_username="svc_adm",
        monitor_username="svc_mon",
    )
    assert result.returncode == 0, result.stdout + result.stderr

    admin_data = read_vault_secret_data(secret_path(run_prefix, "svc_adm"))
    monitor_data = read_vault_secret_data(secret_path(run_prefix, "svc_mon"))

    assert admin_data["username"] == "svc_adm"
    assert monitor_data["username"] == "svc_mon"


def test_rotate_after_days_zero_rotates_immediately(tmp_path, fake_idrac):
    inventory_file = write_inventory(tmp_path, fake_idrac["port"])
    run_prefix = make_run_prefix("rotate_after_0_days")

    first_run = run_rotation(inventory_file, run_prefix, rotate_after_days="0")
    assert first_run.returncode == 0, first_run.stdout + first_run.stderr

    first_admin = read_vault_secret_data(secret_path(run_prefix, "admin"))
    first_monitor = read_vault_secret_data(secret_path(run_prefix, "monitor"))

    second_run = run_rotation(
        inventory_file,
        run_prefix,
        username="",
        password="",
        rotate_after_days="0",
    )
    assert second_run.returncode == 0, second_run.stdout + second_run.stderr

    second_admin = read_vault_secret_data(secret_path(run_prefix, "admin"))
    second_monitor = read_vault_secret_data(secret_path(run_prefix, "monitor"))

    assert second_admin["password"] != first_admin["password"]
    assert second_monitor["password"] != first_monitor["password"]


def test_fails_fast_on_mismatched_idrac_credentials(tmp_path, fake_idrac):
    inventory_file = write_inventory(tmp_path, fake_idrac["port"])
    run_prefix = make_run_prefix("mismatched_creds")

    result = run_rotation(
        inventory_file,
        run_prefix,
        username="root",
        password="",
    )
    assert result.returncode != 0


def test_fails_fast_when_vault_token_is_invalid(tmp_path, fake_idrac):
    inventory_file = write_inventory(tmp_path, fake_idrac["port"])
    run_prefix = make_run_prefix("invalid_vault_token")

    env = build_env(
        {
            "VAULT_PREFIX": run_prefix,
            "VAULT_TOKEN": "invalid-token",
            "IDRAC_USERNAME": "root",
            "IDRAC_PASSWORD": "calvin",
            "IDRAC_CREATE_MONITOR_USER": "true",
            "IDRAC_DISABLE_OTHER_USERS": "true",
            "IDRAC_ROTATE_AFTER_DAYS": "",
        }
    )
    result = run_playbook(inventory_file, env)
    assert result.returncode != 0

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


def make_run_prefix(case_slug):
    base_prefix = os.environ["VAULT_PREFIX"].strip("/")
    return f"{base_prefix}/{case_slug}"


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


@pytest.mark.parametrize(
    "case_slug, create_monitor, disable_others, expect_monitor",
    [
        ("monitor_on", "true", "true", True),
        ("monitor_off", "false", "true", False),
    ],
)
def test_rotator_e2e(tmp_path, fake_idrac, case_slug, create_monitor, disable_others, expect_monitor):
    inventory_file = write_inventory(tmp_path, fake_idrac["port"])
    run_prefix = make_run_prefix(case_slug)

    env = build_env(
        {
            "VAULT_PREFIX": run_prefix,
            "IDRAC_USERNAME": "root",
            "IDRAC_PASSWORD": "calvin",
            "IDRAC_CREATE_MONITOR_USER": create_monitor,
            "IDRAC_DISABLE_OTHER_USERS": disable_others,
        }
    )

    playbook_result = run_playbook(inventory_file, env)
    assert playbook_result.returncode == 0, playbook_result.stdout + playbook_result.stderr

    mount_path = os.environ["VAULT_MOUNT"].strip("/")

    admin_result = run_vault_kv_get(f"{mount_path}/{run_prefix}/ABC1234/admin")
    assert admin_result.returncode == 0

    monitor_result = run_vault_kv_get(f"{mount_path}/{run_prefix}/ABC1234/monitor")
    if expect_monitor:
        assert monitor_result.returncode == 0
    else:
        assert monitor_result.returncode != 0


def test_initial_rotation_creates_admin_and_monitor_with_random_passwords(tmp_path, fake_idrac):
    inventory_file = write_inventory(tmp_path, fake_idrac["port"])
    run_prefix = make_run_prefix("initial_random_pw")
    mount_path = os.environ["VAULT_MOUNT"].strip("/")

    env = build_env(
        {
            "VAULT_PREFIX": run_prefix,
            "IDRAC_USERNAME": "root",
            "IDRAC_PASSWORD": "calvin",
            "IDRAC_CREATE_MONITOR_USER": "true",
            "IDRAC_DISABLE_OTHER_USERS": "true",
            "IDRAC_ROTATE_AFTER_DAYS": "",
        }
    )

    result = run_playbook(inventory_file, env)
    assert result.returncode == 0, result.stdout + result.stderr

    admin_data = read_vault_secret_data(f"{mount_path}/{run_prefix}/ABC1234/admin")
    monitor_data = read_vault_secret_data(f"{mount_path}/{run_prefix}/ABC1234/monitor")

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

    initial_env = build_env(
        {
            "VAULT_PREFIX": run_prefix,
            "IDRAC_USERNAME": "root",
            "IDRAC_PASSWORD": "calvin",
            "IDRAC_CREATE_MONITOR_USER": "true",
            "IDRAC_DISABLE_OTHER_USERS": "true",
            "IDRAC_ROTATE_AFTER_DAYS": "",
        }
    )
    first_run = run_playbook(inventory_file, initial_env)
    assert first_run.returncode == 0, first_run.stdout + first_run.stderr

    stale_creds_env = build_env(
        {
            "VAULT_PREFIX": run_prefix,
            "IDRAC_USERNAME": "root",
            "IDRAC_PASSWORD": "calvin",
            "IDRAC_CREATE_MONITOR_USER": "true",
            "IDRAC_DISABLE_OTHER_USERS": "true",
            "IDRAC_ROTATE_AFTER_DAYS": "",
        }
    )
    second_run = run_playbook(inventory_file, stale_creds_env)
    assert second_run.returncode != 0


def test_playbook_fails_with_monitor_credentials_due_to_insufficient_privileges(tmp_path, fake_idrac):
    inventory_file = write_inventory(tmp_path, fake_idrac["port"])
    run_prefix = make_run_prefix("monitor_cannot_modify_users")
    mount_path = os.environ["VAULT_MOUNT"].strip("/")

    setup_env = build_env(
        {
            "VAULT_PREFIX": run_prefix,
            "IDRAC_USERNAME": "root",
            "IDRAC_PASSWORD": "calvin",
            "IDRAC_CREATE_MONITOR_USER": "true",
            "IDRAC_DISABLE_OTHER_USERS": "true",
            "IDRAC_ROTATE_AFTER_DAYS": "",
        }
    )
    setup_run = run_playbook(inventory_file, setup_env)
    assert setup_run.returncode == 0, setup_run.stdout + setup_run.stderr

    monitor_data = read_vault_secret_data(f"{mount_path}/{run_prefix}/ABC1234/monitor")

    monitor_env = build_env(
        {
            "VAULT_PREFIX": run_prefix,
            "IDRAC_USERNAME": monitor_data["username"],
            "IDRAC_PASSWORD": monitor_data["password"],
            "IDRAC_CREATE_MONITOR_USER": "true",
            "IDRAC_DISABLE_OTHER_USERS": "true",
            "IDRAC_ROTATE_AFTER_DAYS": "",
        }
    )
    monitor_run = run_playbook(inventory_file, monitor_env)
    assert monitor_run.returncode != 0


def test_immediate_rotation_updates_admin_and_monitor_passwords(tmp_path, fake_idrac):
    inventory_file = write_inventory(tmp_path, fake_idrac["port"])
    run_prefix = make_run_prefix("immediate_rerotation")
    mount_path = os.environ["VAULT_MOUNT"].strip("/")

    first_env = build_env(
        {
            "VAULT_PREFIX": run_prefix,
            "IDRAC_USERNAME": "root",
            "IDRAC_PASSWORD": "calvin",
            "IDRAC_CREATE_MONITOR_USER": "true",
            "IDRAC_DISABLE_OTHER_USERS": "true",
            "IDRAC_ROTATE_AFTER_DAYS": "",
        }
    )
    first_run = run_playbook(inventory_file, first_env)
    assert first_run.returncode == 0, first_run.stdout + first_run.stderr

    first_admin = read_vault_secret_data(f"{mount_path}/{run_prefix}/ABC1234/admin")
    first_monitor = read_vault_secret_data(f"{mount_path}/{run_prefix}/ABC1234/monitor")

    second_env = build_env(
        {
            "VAULT_PREFIX": run_prefix,
            "IDRAC_USERNAME": "",
            "IDRAC_PASSWORD": "",
            "IDRAC_CREATE_MONITOR_USER": "true",
            "IDRAC_DISABLE_OTHER_USERS": "true",
            "IDRAC_ROTATE_AFTER_DAYS": "",
        }
    )
    second_run = run_playbook(inventory_file, second_env)
    assert second_run.returncode == 0, second_run.stdout + second_run.stderr

    second_admin = read_vault_secret_data(f"{mount_path}/{run_prefix}/ABC1234/admin")
    second_monitor = read_vault_secret_data(f"{mount_path}/{run_prefix}/ABC1234/monitor")

    assert second_admin["password"] != first_admin["password"]
    assert second_monitor["password"] != first_monitor["password"]


def test_rotation_skipped_when_within_rotate_after_days_180(tmp_path, fake_idrac):
    inventory_file = write_inventory(tmp_path, fake_idrac["port"])
    run_prefix = make_run_prefix("rotate_after_180_days")
    mount_path = os.environ["VAULT_MOUNT"].strip("/")

    first_env = build_env(
        {
            "VAULT_PREFIX": run_prefix,
            "IDRAC_USERNAME": "root",
            "IDRAC_PASSWORD": "calvin",
            "IDRAC_CREATE_MONITOR_USER": "true",
            "IDRAC_DISABLE_OTHER_USERS": "true",
            "IDRAC_ROTATE_AFTER_DAYS": "",
        }
    )
    first_run = run_playbook(inventory_file, first_env)
    assert first_run.returncode == 0, first_run.stdout + first_run.stderr

    first_admin = read_vault_secret_data(f"{mount_path}/{run_prefix}/ABC1234/admin")
    first_monitor = read_vault_secret_data(f"{mount_path}/{run_prefix}/ABC1234/monitor")

    second_env = build_env(
        {
            "VAULT_PREFIX": run_prefix,
            "IDRAC_USERNAME": "",
            "IDRAC_PASSWORD": "",
            "IDRAC_CREATE_MONITOR_USER": "true",
            "IDRAC_DISABLE_OTHER_USERS": "true",
            "IDRAC_ROTATE_AFTER_DAYS": "180",
        }
    )
    second_run = run_playbook(inventory_file, second_env)
    assert second_run.returncode == 0, second_run.stdout + second_run.stderr

    second_admin = read_vault_secret_data(f"{mount_path}/{run_prefix}/ABC1234/admin")
    second_monitor = read_vault_secret_data(f"{mount_path}/{run_prefix}/ABC1234/monitor")

    assert second_admin["password"] == first_admin["password"]
    assert second_monitor["password"] == first_monitor["password"]

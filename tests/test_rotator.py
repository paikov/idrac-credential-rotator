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

    for attempt in range(max_attempts):
        try:
            response = urllib.request.urlopen(url + "/redfish/v1", context=context, timeout=1)
            status_code = response.getcode()
            response.close()
            if status_code == 200:
                return
        except (urllib.error.URLError, TimeoutError, OSError):
            time.sleep(0.2)

    raise RuntimeError("fake-idrac did not start in time")


def run_vault_kv_get(secret_path):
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
        "kv",
        "get",
        secret_path,
    ]

    result = subprocess.run(command, capture_output=True, text=True, check=False)
    return result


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
    inventory_file = tmp_path / "inventory.ini"
    inventory_content = (
        "[idrac]\n"
        f"idrac-sim-01 ansible_host=127.0.0.1 idrac_port={fake_idrac['port']} idrac_scheme=https\n"
    )
    inventory_file.write_text(inventory_content, encoding="utf-8")

    base_prefix = os.environ["VAULT_PREFIX"].strip("/")
    run_prefix = f"{base_prefix}/{case_slug}"

    env = os.environ.copy()
    env["VAULT_PREFIX"] = run_prefix
    env["IDRAC_USERNAME"] = "root"
    env["IDRAC_PASSWORD"] = "calvin"
    env["IDRAC_CREATE_MONITOR_USER"] = create_monitor
    env["IDRAC_DISABLE_OTHER_USERS"] = disable_others

    playbook_result = subprocess.run(
        ["ansible-playbook", "-i", str(inventory_file), "rotator.yml"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert playbook_result.returncode == 0, playbook_result.stdout + playbook_result.stderr

    mount_path = os.environ["VAULT_MOUNT"].strip("/")

    admin_result = run_vault_kv_get(f"{mount_path}/{run_prefix}/ABC1234/admin")
    assert admin_result.returncode == 0

    monitor_result = run_vault_kv_get(f"{mount_path}/{run_prefix}/ABC1234/monitor")
    if expect_monitor:
        assert monitor_result.returncode == 0
    else:
        assert monitor_result.returncode != 0

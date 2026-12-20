import base64
import json
import os
import random
import socket
import ssl
import subprocess
import urllib.request

TIMEOUT_SECONDS = 300


def make_service_tag():
    # 7 letters or digits, the format the playbook accepts; random, so every test has its own Vault path
    characters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    tag = ""
    for number in range(7):
        tag = tag + random.choice(characters)
    return tag


def find_free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def run_vault_command(vault_args):
    # the vault CLI runs inside the CI container (it must be named vault-ci), so no vault binary is needed on the host
    command = [
        "docker", "exec",
        "-e", "VAULT_ADDR=" + os.environ["VAULT_ADDR"],
        "-e", "VAULT_TOKEN=" + os.environ["VAULT_TOKEN"],
        "vault-ci", "vault",
    ]
    command.extend(vault_args)
    return subprocess.run(command, capture_output=True, text=True, check=False, timeout=60)


def vault_secret_exists(secret_path):
    result = run_vault_command(["kv", "get", "-format=json", secret_path])
    if result.returncode != 0:
        return False
    # a deleted version still has metadata, but its data is empty
    payload = json.loads(result.stdout)
    return payload["data"]["data"] is not None


def read_vault_secret_data(secret_path):
    result = run_vault_command(["kv", "get", "-format=json", secret_path])
    assert result.returncode == 0, result.stdout + result.stderr
    payload = json.loads(result.stdout)
    return payload["data"]["data"]


def make_run_prefix(case_slug):
    base_prefix = os.environ["VAULT_PREFIX"].strip("/")
    return base_prefix + "/" + case_slug


def secret_path(run_prefix, service_tag, account_name):
    mount_path = os.environ["VAULT_MOUNT"].strip("/")
    return mount_path + "/" + run_prefix + "/" + service_tag + "/" + account_name


def read_both(run_prefix, service_tag, admin_name="admin", monitor_name="monitor"):
    admin = read_vault_secret_data(secret_path(run_prefix, service_tag, admin_name))
    monitor = read_vault_secret_data(secret_path(run_prefix, service_tag, monitor_name))
    return admin, monitor


def write_vault_secret(path, service_tag, username, password, role):
    result = run_vault_command([
        "kv", "put", path,
        "username=" + username,
        "password=" + password,
        "role=" + role,
        "service_tag=" + service_tag,
    ])
    assert result.returncode == 0, result.stdout + result.stderr


def write_inventory(tmp_path, port, second_port=None):
    inventory_file = tmp_path / "inventory.ini"
    text = "[idrac]\n"
    text = text + "idrac-sim-01 ansible_host=127.0.0.1 idrac_port=" + str(port) + " idrac_scheme=https\n"
    if second_port is not None:
        text = text + "idrac-sim-02 ansible_host=127.0.0.1 idrac_port=" + str(second_port) + " idrac_scheme=https\n"
    inventory_file.write_text(text, encoding="utf-8")
    return inventory_file


def write_idrac_config(tmp_path, service_tag, users):
    # users is a list of (name, password, role, slot, enabled) tuples; the format is fake-idrac's YAML profile
    config_file = tmp_path / ("idrac-" + service_tag + ".yaml")
    text = "service_tag: " + service_tag + "\nusers:\n"
    for user in users:
        name, password, role, slot, enabled = user
        text = text + "  - username: " + name + "\n"
        text = text + "    password: " + password + "\n"
        text = text + "    role: " + role + "\n"
        text = text + "    slot: " + str(slot) + "\n"
        text = text + "    enabled: " + ("true" if enabled else "false") + "\n"
    config_file.write_text(text, encoding="utf-8")
    return config_file


def get_accounts(port, username, password):
    # asks the fake iDRAC directly (not through the playbook) for its 16 account slots
    url = "https://127.0.0.1:" + str(port) + "/redfish/v1/AccountService/Accounts"
    login = base64.b64encode((username + ":" + password).encode("utf-8")).decode("ascii")
    request = urllib.request.Request(url, headers={"Authorization": "Basic " + login})
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    response = urllib.request.urlopen(request, context=context, timeout=30)
    return json.loads(response.read().decode("utf-8"))["Members"]


def enabled_by_name(accounts):
    result = {}
    for account in accounts:
        if account["UserName"] != "":
            result[account["UserName"]] = account["Enabled"]
    return result


def build_env(overrides):
    # a value of None removes the variable, so the playbook falls back to its default
    env = os.environ.copy()
    for key in overrides:
        value = overrides[key]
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
        timeout=TIMEOUT_SECONDS,
    )


def run_rotator(
    inventory_file,
    run_prefix,
    username="root",
    password="calvin",
    admin_username=None,
    monitor_username=None,
    disable_others="true",
    create_monitor_user=None,
    rotate_after_days="",
    vault_addr=None,
    vault_token=None,
    validate_certs=None,
    ca_bundle=None,
):
    # defaults: log in as the factory root/calvin; pass username="" and password="" to use the admin login from Vault
    overrides = {
        "VAULT_PREFIX": run_prefix,
        "IDRAC_USERNAME": username,
        "IDRAC_PASSWORD": password,
        "IDRAC_ADMIN_USERNAME": admin_username,
        "IDRAC_MONITOR_USERNAME": monitor_username,
        "IDRAC_DISABLE_OTHER_USERS": disable_others,
        "IDRAC_CREATE_MONITOR_USER": create_monitor_user,
        "IDRAC_ROTATE_AFTER_DAYS": rotate_after_days,
    }
    if vault_addr is not None:
        overrides["VAULT_ADDR"] = vault_addr
    if vault_token is not None:
        overrides["VAULT_TOKEN"] = vault_token
    if validate_certs is not None:
        overrides["IDRAC_VALIDATE_CERTS"] = validate_certs
    if ca_bundle is not None:
        overrides["IDRAC_CA_BUNDLE"] = ca_bundle
    return run_playbook(inventory_file, build_env(overrides))


def output_of(result):
    return result.stdout + result.stderr


def assert_ok(result):
    assert result.returncode == 0, output_of(result)


def assert_failed(result, expected_text):
    assert result.returncode != 0, output_of(result)
    assert expected_text in output_of(result), output_of(result)


def assert_good_password(password):
    assert len(password) == 20
    has_upper = False
    has_lower = False
    has_digit = False
    for character in password:
        if character.isupper():
            has_upper = True
        if character.islower():
            has_lower = True
        if character.isdigit():
            has_digit = True
    assert has_upper
    assert has_lower
    assert has_digit

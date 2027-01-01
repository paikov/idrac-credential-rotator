import json

import pytest
from helpers import (
    assert_failed,
    get_accounts,
    make_run_prefix,
    make_service_tag,
    output_of,
    read_vault_secret_data,
    run_rotator,
    run_vault_command,
    secret_path,
    vault_secret_exists,
    write_idrac_config,
    write_inventory,
    write_vault_secret,
)

# Two accounts called "monitor": the iDRAC refuses to rename a slot to a name that another slot already has,
# so the playbook's PATCH for monitor fails with HTTP 400.
DUPLICATE_MONITOR = [
    ("root", "calvin", "Administrator", 2, True),
    ("monitor", "OtherPassw0rd", "ReadOnly", 3, True),
    ("monitor", "ThirdPassw0rd", "ReadOnly", 4, True),
]


@pytest.mark.parametrize("old_record", ["none", "missing_password", "wrong_password"])
def test_failed_patch_keeps_new_secret_when_previous_password_is_unknown(
    need_vault, tmp_path, start_idrac, old_record
):
    service_tag = make_service_tag()
    idrac = start_idrac(write_idrac_config(tmp_path, service_tag, DUPLICATE_MONITOR), service_tag=service_tag)
    inventory_file = write_inventory(tmp_path, idrac["port"])
    run_prefix = make_run_prefix("patch_no_old_record")
    monitor_path = secret_path(run_prefix, service_tag, "monitor")
    if old_record == "missing_password":
        result = run_vault_command(["kv", "put", monitor_path, "username=monitor"])
        assert result.returncode == 0, output_of(result)
    if old_record == "wrong_password":
        write_vault_secret(monitor_path, service_tag, "monitor", "WrongPassw0rd", "ReadOnly")

    result = run_rotator(inventory_file, run_prefix)

    assert_failed(result, "credential state is uncertain")
    assert "HTTP 400" in output_of(result)
    assert vault_secret_exists(monitor_path)
    # the playbook stopped before touching the admin account, and root/calvin still works on the iDRAC
    assert not vault_secret_exists(secret_path(run_prefix, service_tag, "admin"))
    get_accounts(idrac["port"], "root", "calvin")


def test_failed_patch_restores_previous_vault_secret(need_vault, tmp_path, start_idrac):
    service_tag = make_service_tag()
    idrac = start_idrac(write_idrac_config(tmp_path, service_tag, DUPLICATE_MONITOR), service_tag=service_tag)
    inventory_file = write_inventory(tmp_path, idrac["port"])
    run_prefix = make_run_prefix("patch_old_record")
    monitor_path = secret_path(run_prefix, service_tag, "monitor")
    write_vault_secret(monitor_path, service_tag, "monitor", "OtherPassw0rd", "ReadOnly")

    result = run_rotator(inventory_file, run_prefix)

    assert_failed(result, "previous credential works")
    # the new password was replaced by the old record
    monitor = read_vault_secret_data(monitor_path)
    assert monitor["password"] == "OtherPassw0rd"


@pytest.mark.parametrize(
    "check_status, expected_message",
    [(None, "new credential works"), (503, "credential state is uncertain"), (403, "credential state is uncertain")],
)
def test_patch_response_lost_keeps_new_vault_password(
    need_vault, tmp_path, start_idrac, check_status, expected_message
):
    service_tag = make_service_tag()
    users = [
        ("root", "calvin", "Administrator", 2, True),
        ("monitor", "OldPassw0rd", "ReadOnly", 3, True),
    ]
    config = write_idrac_config(tmp_path, service_tag, users)
    idrac = start_idrac(
        config, service_tag=service_tag, drop_account_patch_response=True,
        next_system_get_status=check_status,
    )
    inventory_file = write_inventory(tmp_path, idrac["port"])
    run_prefix = make_run_prefix("lost_patch")
    monitor_path = secret_path(run_prefix, service_tag, "monitor")
    write_vault_secret(monitor_path, service_tag, "monitor", "OldPassw0rd", "ReadOnly")

    result = run_rotator(inventory_file, run_prefix)

    assert_failed(result, expected_message)
    assert "HTTP -1" in output_of(result)
    monitor = read_vault_secret_data(monitor_path)
    assert monitor["password"] != "OldPassw0rd"
    old_version = run_vault_command(["kv", "get", "-version=1", "-format=json", monitor_path])
    assert old_version.returncode == 0, output_of(old_version)
    assert json.loads(old_version.stdout)["data"]["data"]["password"] == "OldPassw0rd"

    # The iDRAC accepted the PATCH despite dropping its response.
    monitor_run = run_rotator(
        write_inventory(tmp_path, idrac["port"]),
        run_prefix,
        username=monitor["username"],
        password=monitor["password"],
    )
    assert_failed(monitor_run, "403")
    assert "Read the account table" in output_of(monitor_run)


def test_no_free_account_slot_stops_the_run(need_vault, tmp_path, start_idrac):
    # root in slot 2 plus fourteen users in slots 3 to 16: every usable slot is taken (slot 1 is never used)
    users = [("root", "calvin", "Administrator", 2, True)]
    for slot in range(3, 17):
        users.append(("user" + str(slot), "UserPassw0rd" + str(slot), "ReadOnly", slot, True))
    idrac = start_idrac(write_idrac_config(tmp_path, "FULL001", users), service_tag="FULL001")
    inventory_file = write_inventory(tmp_path, idrac["port"])
    run_prefix = make_run_prefix("no_free_slot")

    result = run_rotator(inventory_file, run_prefix)

    assert_failed(result, "No free account slot")
    assert not vault_secret_exists(secret_path(run_prefix, "FULL001", "monitor"))
    assert not vault_secret_exists(secret_path(run_prefix, "FULL001", "admin"))


def test_partial_failure_still_rotates_healthy_hosts(need_vault, tmp_path, start_idrac):
    # the first host has a different root password, so the login with root/calvin is refused there
    wrong_root = [("root", "NotCalvin123", "Administrator", 2, True)]
    first = start_idrac(write_idrac_config(tmp_path, "HOSTA01", wrong_root), service_tag="HOSTA01")
    second = start_idrac(service_tag="HOSTB01")
    inventory_file = write_inventory(tmp_path, first["port"], second["port"])
    run_prefix = make_run_prefix("two_hosts")

    result = run_rotator(inventory_file, run_prefix)

    # the run as a whole still fails
    assert_failed(result, "idrac-sim-01 refused the login")
    # nothing was written for the failed host
    assert not vault_secret_exists(secret_path(run_prefix, "HOSTA01", "admin"))
    assert not vault_secret_exists(secret_path(run_prefix, "HOSTA01", "monitor"))
    # the second host was rotated anyway
    assert vault_secret_exists(secret_path(run_prefix, "HOSTB01", "admin"))
    assert vault_secret_exists(secret_path(run_prefix, "HOSTB01", "monitor"))

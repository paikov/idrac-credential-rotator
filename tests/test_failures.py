from helpers import (
    assert_failed,
    get_accounts,
    make_run_prefix,
    output_of,
    read_vault_secret_data,
    run_rotator,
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


def test_failed_patch_removes_new_vault_record_when_there_was_no_old_one(need_vault, tmp_path, start_idrac):
    idrac = start_idrac(write_idrac_config(tmp_path, "PATCH01", DUPLICATE_MONITOR), service_tag="PATCH01")
    inventory_file = write_inventory(tmp_path, idrac["port"])
    run_prefix = make_run_prefix("patch_no_old_record")

    result = run_rotator(inventory_file, run_prefix)

    assert_failed(result, "Could not change monitor")
    assert "HTTP 400" in output_of(result)
    # the password written to Vault before the PATCH was removed again
    assert not vault_secret_exists(secret_path(run_prefix, "PATCH01", "monitor"))
    # the playbook stopped before touching the admin account, and root/calvin still works on the iDRAC
    assert not vault_secret_exists(secret_path(run_prefix, "PATCH01", "admin"))
    get_accounts(idrac["port"], "root", "calvin")


def test_failed_patch_restores_old_vault_record(need_vault, tmp_path, start_idrac):
    idrac = start_idrac(write_idrac_config(tmp_path, "PATCH02", DUPLICATE_MONITOR), service_tag="PATCH02")
    inventory_file = write_inventory(tmp_path, idrac["port"])
    run_prefix = make_run_prefix("patch_old_record")
    monitor_path = secret_path(run_prefix, "PATCH02", "monitor")
    write_vault_secret(monitor_path, "PATCH02", "monitor", "OldPassw0rd", "ReadOnly")

    result = run_rotator(inventory_file, run_prefix)

    assert_failed(result, "Could not change monitor")
    # the new password was replaced by the old record
    monitor = read_vault_secret_data(monitor_path)
    assert monitor["password"] == "OldPassw0rd"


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


def test_other_hosts_are_rotated_when_the_first_one_fails(need_vault, tmp_path, start_idrac):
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

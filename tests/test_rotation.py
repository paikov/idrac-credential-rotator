from helpers import (
    assert_failed,
    assert_good_password,
    assert_ok,
    make_run_prefix,
    output_of,
    read_both,
    read_vault_secret_data,
    run_rotation,
    secret_path,
    vault_secret_exists,
    write_inventory,
    SERVICE_TAG,
)


def test_initial_rotation_creates_admin_and_monitor(need_vault, tmp_path, fake_idrac):
    inventory_file = write_inventory(tmp_path, fake_idrac["port"])
    run_prefix = make_run_prefix("initial")

    assert_ok(run_rotation(inventory_file, run_prefix))

    admin, monitor = read_both(run_prefix)
    assert admin["username"] == "admin"
    assert monitor["username"] == "monitor"
    assert admin["role"] == "Administrator"
    assert monitor["role"] == "ReadOnly"
    assert admin["service_tag"] == SERVICE_TAG
    assert monitor["service_tag"] == SERVICE_TAG
    assert_good_password(admin["password"])
    assert_good_password(monitor["password"])
    assert admin["password"] != monitor["password"]


def test_old_root_calvin_fails_after_rotation(need_vault, tmp_path, fake_idrac):
    inventory_file = write_inventory(tmp_path, fake_idrac["port"])
    run_prefix = make_run_prefix("old_root")

    assert_ok(run_rotation(inventory_file, run_prefix))

    second_run = run_rotation(inventory_file, run_prefix, username="root", password="calvin")
    assert_failed(second_run, "refused the login")


def test_monitor_credentials_cannot_rotate(need_vault, tmp_path, fake_idrac):
    inventory_file = write_inventory(tmp_path, fake_idrac["port"])
    run_prefix = make_run_prefix("monitor_cannot_rotate")

    assert_ok(run_rotation(inventory_file, run_prefix))
    monitor_before = read_vault_secret_data(secret_path(run_prefix, "monitor"))

    # the monitor account is ReadOnly, so the iDRAC refuses the password change
    monitor_run = run_rotation(
        inventory_file,
        run_prefix,
        username=monitor_before["username"],
        password=monitor_before["password"],
    )
    assert_failed(monitor_run, "Could not change monitor")

    # the rollback put the old record back in Vault
    monitor_after = read_vault_secret_data(secret_path(run_prefix, "monitor"))
    assert monitor_after["password"] == monitor_before["password"]


def test_old_vault_password_stops_working_after_rerotation(need_vault, tmp_path, fake_idrac):
    inventory_file = write_inventory(tmp_path, fake_idrac["port"])
    run_prefix = make_run_prefix("old_password_dead")

    assert_ok(run_rotation(inventory_file, run_prefix))
    old_admin = read_vault_secret_data(secret_path(run_prefix, "admin"))

    # empty username and password: the admin login comes from Vault
    assert_ok(run_rotation(inventory_file, run_prefix, username="", password=""))

    result = run_rotation(
        inventory_file,
        run_prefix,
        username=old_admin["username"],
        password=old_admin["password"],
    )
    assert_failed(result, "refused the login")


def test_rotation_skipped_within_rotate_after_days(need_vault, tmp_path, fake_idrac):
    inventory_file = write_inventory(tmp_path, fake_idrac["port"])
    run_prefix = make_run_prefix("skipped")

    assert_ok(run_rotation(inventory_file, run_prefix))
    first_admin, first_monitor = read_both(run_prefix)

    second_run = run_rotation(inventory_file, run_prefix, username="", password="", rotate_after_days="180")
    assert_ok(second_run)
    assert "nothing to do" in second_run.stdout

    second_admin, second_monitor = read_both(run_prefix)
    assert second_admin["password"] == first_admin["password"]
    assert second_monitor["password"] == first_monitor["password"]


def test_rotate_after_days_zero_rotates_immediately(need_vault, tmp_path, fake_idrac):
    inventory_file = write_inventory(tmp_path, fake_idrac["port"])
    run_prefix = make_run_prefix("zero_days")

    assert_ok(run_rotation(inventory_file, run_prefix, rotate_after_days="0"))
    first_admin, first_monitor = read_both(run_prefix)

    assert_ok(run_rotation(inventory_file, run_prefix, username="", password="", rotate_after_days="0"))
    second_admin, second_monitor = read_both(run_prefix)

    assert second_admin["password"] != first_admin["password"]
    assert second_monitor["password"] != first_monitor["password"]


def test_factory_login_rotates_even_when_rotate_after_days_is_large(need_vault, tmp_path, fake_idrac):
    inventory_file = write_inventory(tmp_path, fake_idrac["port"])
    run_prefix = make_run_prefix("factory_login")

    result = run_rotation(inventory_file, run_prefix, rotate_after_days="180")
    assert_ok(result)
    assert "nothing to do" not in result.stdout
    admin = read_vault_secret_data(secret_path(run_prefix, "admin"))
    assert admin["password"] != "calvin"


def test_disable_others_false_keeps_root_calvin_usable(need_vault, tmp_path, fake_idrac):
    # Counterpart of test_old_root_calvin_fails_after_rotation: there root is disabled, here it must stay enabled
    inventory_file = write_inventory(tmp_path, fake_idrac["port"])
    run_prefix = make_run_prefix("keep_others")

    first_run = run_rotation(inventory_file, run_prefix, disable_others="false")
    assert_ok(first_run)
    # the disabling step was never even included
    assert "disable_others.yml" not in first_run.stdout

    second_run = run_rotation(inventory_file, run_prefix, username="root", password="calvin", disable_others="false")
    assert_ok(second_run)


def test_invalid_vault_token_stops_the_run(need_vault, tmp_path, fake_idrac):
    inventory_file = write_inventory(tmp_path, fake_idrac["port"])
    run_prefix = make_run_prefix("bad_token")

    result = run_rotation(inventory_file, run_prefix, vault_token="invalid-token")

    assert_failed(result, "Cannot use Vault")
    # Vault answered and refused the token: this is a permission error, not a connection error
    assert "permission denied" in output_of(result).lower()
    assert "connection refused" not in output_of(result).lower()
    # the playbook stopped at the Vault check, so nothing was written to Vault
    assert not vault_secret_exists(secret_path(run_prefix, "admin"))
    assert not vault_secret_exists(secret_path(run_prefix, "monitor"))

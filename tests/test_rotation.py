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
    write_inventory,
    SERVICE_TAG,
)


def test_initial_rotation_creates_admin_and_monitor(tmp_path, fake_idrac, need_vault):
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


def test_custom_admin_and_monitor_usernames(tmp_path, fake_idrac, need_vault):
    inventory_file = write_inventory(tmp_path, fake_idrac["port"])
    run_prefix = make_run_prefix("custom_names")

    assert_ok(run_rotation(inventory_file, run_prefix, admin_username="svc_adm", monitor_username="svc_mon"))

    admin, monitor = read_both(run_prefix, "svc_adm", "svc_mon")
    assert admin["username"] == "svc_adm"
    assert monitor["username"] == "svc_mon"


def test_old_root_calvin_fails_after_rotation(tmp_path, fake_idrac, need_vault):
    inventory_file = write_inventory(tmp_path, fake_idrac["port"])
    run_prefix = make_run_prefix("old_root")

    assert_ok(run_rotation(inventory_file, run_prefix))

    second_run = run_rotation(inventory_file, run_prefix, username="root", password="calvin")
    assert_failed(second_run, "refused the login")


def test_wrong_password_is_refused(tmp_path, fake_idrac, need_vault):
    inventory_file = write_inventory(tmp_path, fake_idrac["port"])
    run_prefix = make_run_prefix("wrong_password")

    result = run_rotation(inventory_file, run_prefix, username="root", password="not-the-password")
    assert_failed(result, "refused the login")


def test_monitor_credentials_cannot_rotate(tmp_path, fake_idrac, need_vault):
    inventory_file = write_inventory(tmp_path, fake_idrac["port"])
    run_prefix = make_run_prefix("monitor_cannot_rotate")

    assert_ok(run_rotation(inventory_file, run_prefix))
    monitor = read_vault_secret_data(secret_path(run_prefix, "monitor"))

    monitor_run = run_rotation(
        inventory_file,
        run_prefix,
        username=monitor["username"],
        password=monitor["password"],
    )
    assert monitor_run.returncode != 0


def test_rerotation_with_vault_credentials_changes_both_passwords(tmp_path, fake_idrac, need_vault):
    inventory_file = write_inventory(tmp_path, fake_idrac["port"])
    run_prefix = make_run_prefix("rerotation")

    assert_ok(run_rotation(inventory_file, run_prefix))
    first_admin, first_monitor = read_both(run_prefix)

    # empty username and password: the admin login comes from Vault
    assert_ok(run_rotation(inventory_file, run_prefix, username="", password=""))
    second_admin, second_monitor = read_both(run_prefix)

    assert second_admin["password"] != first_admin["password"]
    assert second_monitor["password"] != first_monitor["password"]
    assert_good_password(second_admin["password"])


def test_old_vault_password_stops_working_after_rerotation(tmp_path, fake_idrac, need_vault):
    inventory_file = write_inventory(tmp_path, fake_idrac["port"])
    run_prefix = make_run_prefix("old_password_dead")

    assert_ok(run_rotation(inventory_file, run_prefix))
    old_admin = read_vault_secret_data(secret_path(run_prefix, "admin"))

    assert_ok(run_rotation(inventory_file, run_prefix, username="", password=""))

    result = run_rotation(
        inventory_file,
        run_prefix,
        username=old_admin["username"],
        password=old_admin["password"],
    )
    assert_failed(result, "refused the login")


def test_rotation_skipped_within_rotate_after_days(tmp_path, fake_idrac, need_vault):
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


def test_rotate_after_days_zero_rotates_immediately(tmp_path, fake_idrac, need_vault):
    inventory_file = write_inventory(tmp_path, fake_idrac["port"])
    run_prefix = make_run_prefix("zero_days")

    assert_ok(run_rotation(inventory_file, run_prefix, rotate_after_days="0"))
    first_admin, first_monitor = read_both(run_prefix)

    assert_ok(run_rotation(inventory_file, run_prefix, username="", password="", rotate_after_days="0"))
    second_admin, second_monitor = read_both(run_prefix)

    assert second_admin["password"] != first_admin["password"]
    assert second_monitor["password"] != first_monitor["password"]


def test_factory_login_rotates_even_when_rotate_after_days_is_large(tmp_path, fake_idrac, need_vault):
    inventory_file = write_inventory(tmp_path, fake_idrac["port"])
    run_prefix = make_run_prefix("factory_login")

    result = run_rotation(inventory_file, run_prefix, rotate_after_days="180")
    assert_ok(result)
    assert "nothing to do" not in result.stdout
    admin = read_vault_secret_data(secret_path(run_prefix, "admin"))
    assert admin["password"] != "calvin"


def test_disable_others_false_keeps_root_calvin_usable(tmp_path, fake_idrac, need_vault):
    inventory_file = write_inventory(tmp_path, fake_idrac["port"])
    run_prefix = make_run_prefix("keep_others")

    assert_ok(run_rotation(inventory_file, run_prefix, disable_others="false"))

    second_run = run_rotation(inventory_file, run_prefix, username="root", password="calvin", disable_others="false")
    assert_ok(second_run)


def test_invalid_vault_token_stops_the_run(tmp_path, fake_idrac, need_vault):
    inventory_file = write_inventory(tmp_path, fake_idrac["port"])
    run_prefix = make_run_prefix("bad_token")

    result = run_rotation(inventory_file, run_prefix, vault_token="invalid-token")

    assert_failed(result, "Cannot use Vault")
    # Vault answered and refused the token: this is a permission error, not a connection error
    assert "permission denied" in output_of(result).lower()
    assert "connection refused" not in output_of(result).lower()
    # the playbook stopped before touching the iDRAC
    assert "Log in to iDRAC" not in result.stdout

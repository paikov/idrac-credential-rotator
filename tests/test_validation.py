import pytest

from helpers import assert_failed, output_of, run_rotation, write_inventory

# Validation runs first in the playbook, so no iDRAC or Vault is needed here.
# The inventory fixture gives every test an inventory file with a dummy port.


@pytest.fixture
def inventory(tmp_path):
    return write_inventory(tmp_path, 1)


def test_username_without_password_is_rejected(inventory):
    result = run_rotation(inventory, "x", username="root", password="")
    assert_failed(result, "go together")


def test_admin_and_monitor_names_must_differ(inventory):
    result = run_rotation(inventory, "x", admin_username="same", monitor_username="same")
    assert_failed(result, "must be different")


def test_name_root_is_rejected(inventory):
    result = run_rotation(inventory, "x", admin_username="root")
    assert_failed(result, "must not be")

    result = run_rotation(inventory, "x", monitor_username="root")
    assert_failed(result, "must not be")


def test_name_longer_than_16_characters_is_rejected(inventory):
    result = run_rotation(inventory, "x", admin_username="a" * 17)
    assert_failed(result, "up to 16")


def test_name_with_slash_is_rejected(inventory):
    result = run_rotation(inventory, "x", monitor_username="a/b")
    assert_failed(result, "up to 16")


def test_rotate_after_days_must_be_a_number(inventory):
    result = run_rotation(inventory, "x", rotate_after_days="abc")
    assert_failed(result, "must be a number")


def test_disable_others_must_be_a_boolean(inventory):
    result = run_rotation(inventory, "x", disable_others="maybe")
    assert_failed(result, "true or false")


def test_unreachable_vault_stops_the_run(inventory):
    # the prefix "x" is a dummy, and port 1 has no server, so the connection is refused
    result = run_rotation(inventory, "x", vault_addr="http://127.0.0.1:1")
    assert_failed(result, "Cannot use Vault")
    # nothing answered, so this is a connection error, not a permission error
    assert "permission denied" not in output_of(result).lower()

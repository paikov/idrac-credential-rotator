import os
import socket
import subprocess
import time

import pytest
from helpers import find_free_port, make_service_tag


def wait_until_ready(port, process):
    # try for about 10 seconds (50 x 0.2 s) before giving up
    for attempt in range(50):
        if process.poll() is not None:
            output = process.stdout.read()
            raise RuntimeError("fake-idrac exited early: " + output)
        try:
            connection = socket.create_connection(("127.0.0.1", port), timeout=1)
            connection.close()
            return
        except OSError:
            pass
        time.sleep(0.2)

    raise RuntimeError("fake-idrac did not start in time")


@pytest.fixture
def start_idrac():
    # Returns a function that starts a fake iDRAC. A config file (see write_idrac_config) sets users and service tag.
    # Every iDRAC started this way is stopped at the end of the test.
    processes = []

    def start(
        config_file=None, service_tag=None, tls_cert=None, tls_key=None,
        drop_account_patch_response=False, next_system_get_status=None,
    ):
        if service_tag is None:
            service_tag = make_service_tag()
        port = find_free_port()
        command = ["fake-idrac", "--host", "127.0.0.1", "--port", str(port), "--service-tag", service_tag]
        if config_file is not None:
            command.extend(["--config", str(config_file)])
        if tls_cert is not None:
            command.extend(["--tls-cert", str(tls_cert)])
        if tls_key is not None:
            command.extend(["--tls-key", str(tls_key)])
        if drop_account_patch_response:
            command.append("--drop-account-patch-response")
        if next_system_get_status is not None:
            command.extend(["--next-system-get-status", str(next_system_get_status)])
        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        processes.append(process)
        wait_until_ready(port, process)
        return {"port": port, "service_tag": service_tag}

    yield start

    for process in processes:
        process.kill()
        process.wait()

@pytest.fixture
def fake_idrac(start_idrac):
    # the default iDRAC: only root/calvin
    return start_idrac()


@pytest.fixture
def need_vault():
    # Tests that use Vault take this fixture as an argument; it skips them if Vault is not configured.
    # VAULT_PREFIX is the playbook's base path; the tests add a per-test suffix to it
    for name in ["VAULT_ADDR", "VAULT_TOKEN", "VAULT_MOUNT", "VAULT_PREFIX"]:
        if not os.environ.get(name):
            pytest.skip(name + " is not set")

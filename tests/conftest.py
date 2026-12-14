import os
import socket
import subprocess
import time

import pytest

from helpers import find_free_port


def wait_until_ready(port, process):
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
def fake_idrac():
    port = find_free_port()
    url = "https://127.0.0.1:" + str(port)

    process = subprocess.Popen(
        ["fake-idrac", "--host", "127.0.0.1", "--port", str(port), "--print-users"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )

    try:
        wait_until_ready(port, process)
        yield {"port": port, "url": url}
    finally:
        process.kill()
        process.wait()


@pytest.fixture
def need_vault():
    # Tests that use Vault take this fixture as an argument; it skips them if Vault is not configured.
    for name in ["VAULT_ADDR", "VAULT_TOKEN", "VAULT_MOUNT", "VAULT_PREFIX"]:
        if not os.environ.get(name):
            pytest.skip(name + " is not set")

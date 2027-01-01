import json
import os
import subprocess
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

import pytest
from helpers import make_service_tag


def wait_until_ready(process, log_file, service_tag):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        output = log_file.read_text(encoding="utf-8")
        if process.poll() is not None:
            raise RuntimeError("fake-idrac exited early: " + log_file.read_text(encoding="utf-8"))
        for line in output.splitlines():
            if line.startswith("Fake iDRAC running on "):
                url = urllib.parse.urlsplit(line.removeprefix("Fake iDRAC running on "))
                if url.hostname != "127.0.0.1" or url.scheme not in ("http", "https") or not url.port:
                    raise RuntimeError("Invalid fake-idrac startup URL: " + line)
                try:
                    context = ssl.create_default_context()
                    context.check_hostname = False
                    context.verify_mode = ssl.CERT_NONE
                    with urllib.request.urlopen(url.geturl() + "/redfish/v1/", context=context, timeout=1) as response:
                        root = json.load(response)
                    if root["Oem"]["Dell"]["ServiceTag"] != service_tag:
                        raise RuntimeError("fake-idrac returned the wrong service tag")
                    if process.poll() is not None:
                        raise RuntimeError("fake-idrac exited during startup: " + output)
                    return url.port
                except (OSError, urllib.error.URLError):
                    break
        time.sleep(0.2)

    raise RuntimeError("fake-idrac did not start in time: " + output)


@pytest.fixture
def start_idrac(tmp_path):
    # Returns a function that starts a fake iDRAC. A config file (see write_idrac_config) sets users and service tag.
    # Every iDRAC started this way is stopped at the end of the test.
    processes = []

    def start(
        config_file=None, service_tag=None, tls_cert=None, tls_key=None,
        drop_account_patch_response=False, next_system_get_status=None,
    ):
        if service_tag is None:
            service_tag = make_service_tag()
        command = ["fake-idrac", "--host", "127.0.0.1", "--port", "0", "--service-tag", service_tag]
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
        log_file = tmp_path / ("fake-idrac-" + str(len(processes)) + ".log")
        env = os.environ.copy()
        env["PYTHONUNBUFFERED"] = "1"
        with log_file.open("w", encoding="utf-8") as log:
            process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT, env=env)
        processes.append(process)
        port = wait_until_ready(process, log_file, service_tag)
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

import subprocess

import pytest
from helpers import (
    assert_ok,
    make_run_prefix,
    output_of,
    read_both,
    run_rotator,
    secret_path,
    vault_secret_exists,
    write_inventory,
)


def run_openssl(args):
    # Small wrapper so every openssl call fails loudly with its actual error text.
    command = ["openssl"] + args
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.fixture
def custom_ca(tmp_path):
    # Build a throwaway CA and server cert in pytest's temp folder so we don't touch real system certs.
    pki_dir = tmp_path / "pki"
    pki_dir.mkdir()

    ca_key = pki_dir / "ca.key"
    ca_cert = pki_dir / "ca.pem"
    server_key = pki_dir / "server.key"
    server_csr = pki_dir / "server.csr"
    server_cert = pki_dir / "server.pem"
    server_ext = pki_dir / "server.ext"

    # 1. Create our own root CA.
    run_openssl(["genrsa", "-out", str(ca_key), "2048"])
    run_openssl([
        "req", "-x509", "-new", "-nodes",
        "-key", str(ca_key),
        "-sha256", "-days", "365",
        "-subj", "/CN=Test-iDRAC-CA",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-addext", "subjectKeyIdentifier=hash",
        "-out", str(ca_cert),
    ])

    # 2. Sign a server cert for 127.0.0.1 (SAN is required by modern Python/OpenSSL).
    ext_lines = [
        "basicConstraints = CA:FALSE",
        "keyUsage = digitalSignature,keyEncipherment",
        "extendedKeyUsage = serverAuth",
        "subjectAltName = IP:127.0.0.1,DNS:localhost",
        "subjectKeyIdentifier = hash",
        "authorityKeyIdentifier = keyid,issuer",
    ]
    server_ext.write_text("\n".join(ext_lines) + "\n", encoding="utf-8")

    run_openssl(["genrsa", "-out", str(server_key), "2048"])
    run_openssl([
        "req", "-new",
        "-key", str(server_key),
        "-subj", "/CN=127.0.0.1",
        "-out", str(server_csr),
    ])
    run_openssl([
        "x509", "-req",
        "-in", str(server_csr),
        "-CA", str(ca_cert),
        "-CAkey", str(ca_key),
        "-CAcreateserial",
        "-out", str(server_cert),
        "-days", "30",
        "-sha256",
        "-extfile", str(server_ext),
    ])

    # 3. Create a second, unrelated CA to prove wrong bundles get rejected.
    other_key = pki_dir / "other-ca.key"
    other_cert = pki_dir / "other-ca.pem"
    run_openssl(["genrsa", "-out", str(other_key), "2048"])
    run_openssl([
        "req", "-x509", "-new", "-nodes",
        "-key", str(other_key),
        "-sha256", "-days", "365",
        "-subj", "/CN=Wrong-iDRAC-CA",
        "-out", str(other_cert),
    ])

    return {
        "ca_cert": ca_cert,
        "server_cert": server_cert,
        "server_key": server_key,
        "other_ca_cert": other_cert,
    }


def test_tls_succeeds_with_matching_ca_bundle(need_vault, tmp_path, start_idrac, custom_ca):
    idrac = start_idrac(
        tls_cert=custom_ca["server_cert"],
        tls_key=custom_ca["server_key"],
    )
    inventory_file = write_inventory(tmp_path, idrac["port"])
    run_prefix = make_run_prefix("tls_valid_ca")
    service_tag = idrac["service_tag"]

    result = run_rotator(
        inventory_file,
        run_prefix,
        validate_certs="true",
        ca_bundle=str(custom_ca["ca_cert"]),
    )

    assert_ok(result)
    admin, monitor = read_both(run_prefix, service_tag)
    assert admin["username"] == "admin"
    assert monitor["username"] == "monitor"


def test_tls_fails_with_untrusted_ca_bundle(need_vault, tmp_path, start_idrac, custom_ca):
    idrac = start_idrac(
        tls_cert=custom_ca["server_cert"],
        tls_key=custom_ca["server_key"],
    )
    inventory_file = write_inventory(tmp_path, idrac["port"])
    run_prefix = make_run_prefix("tls_wrong_ca")
    service_tag = idrac["service_tag"]

    result = run_rotator(
        inventory_file,
        run_prefix,
        validate_certs="true",
        ca_bundle=str(custom_ca["other_ca_cert"]),
    )

    combined = output_of(result).lower()
    assert result.returncode != 0, output_of(result)
    # Check for a few common TLS error words instead of hardcoding one exact message.
    has_tls_error = (
        "certificate verify failed" in combined
        or "ssl" in combined
        or "tls" in combined
        or "ca" in combined
    )
    assert has_tls_error, output_of(result)

    # Nothing should have been saved to Vault if the TLS handshake failed.
    assert not vault_secret_exists(secret_path(run_prefix, service_tag, "admin"))
    assert not vault_secret_exists(secret_path(run_prefix, service_tag, "monitor"))


def test_tls_fails_without_ca_bundle_when_validation_enabled(need_vault, tmp_path, start_idrac, custom_ca):
    idrac = start_idrac(
        tls_cert=custom_ca["server_cert"],
        tls_key=custom_ca["server_key"],
    )
    inventory_file = write_inventory(tmp_path, idrac["port"])
    run_prefix = make_run_prefix("tls_missing_ca")
    service_tag = idrac["service_tag"]

    result = run_rotator(
        inventory_file,
        run_prefix,
        validate_certs="true",
        ca_bundle="",
    )

    assert result.returncode != 0, output_of(result)
    assert not vault_secret_exists(secret_path(run_prefix, service_tag, "admin"))
    assert not vault_secret_exists(secret_path(run_prefix, service_tag, "monitor"))


def test_tls_succeeds_when_validation_disabled_with_custom_cert(need_vault, tmp_path, start_idrac, custom_ca):
    idrac = start_idrac(
        tls_cert=custom_ca["server_cert"],
        tls_key=custom_ca["server_key"],
    )
    inventory_file = write_inventory(tmp_path, idrac["port"])
    run_prefix = make_run_prefix("tls_skip_verify")
    service_tag = idrac["service_tag"]

    result = run_rotator(
        inventory_file,
        run_prefix,
        validate_certs="false",
        ca_bundle="",
    )

    assert_ok(result)
    assert vault_secret_exists(secret_path(run_prefix, service_tag, "admin"))


def test_tls_rerotation_with_vault_auth_and_ca_bundle(need_vault, tmp_path, start_idrac, custom_ca):
    idrac = start_idrac(
        tls_cert=custom_ca["server_cert"],
        tls_key=custom_ca["server_key"],
    )
    inventory_file = write_inventory(tmp_path, idrac["port"])
    run_prefix = make_run_prefix("tls_rerotate_vault")
    service_tag = idrac["service_tag"]
    ca_bundle = str(custom_ca["ca_cert"])

    # First run uses the factory root login.
    first_run = run_rotator(
        inventory_file,
        run_prefix,
        validate_certs="true",
        ca_bundle=ca_bundle,
    )
    assert_ok(first_run)
    first_admin, first_monitor = read_both(run_prefix, service_tag)

    # Second run leaves username/password blank so it logs in with the admin secret from Vault.
    second_run = run_rotator(
        inventory_file,
        run_prefix,
        username="",
        password="",
        validate_certs="true",
        ca_bundle=ca_bundle,
    )
    assert_ok(second_run)
    second_admin, second_monitor = read_both(run_prefix, service_tag)

    assert second_admin["password"] != first_admin["password"]
    assert second_monitor["password"] != first_monitor["password"]


def test_tls_succeeds_across_multiple_hosts_with_ca_bundle(need_vault, tmp_path, start_idrac, custom_ca):
    first_idrac = start_idrac(
        service_tag="TLS0001",
        tls_cert=custom_ca["server_cert"],
        tls_key=custom_ca["server_key"],
    )
    second_idrac = start_idrac(
        service_tag="TLS0002",
        tls_cert=custom_ca["server_cert"],
        tls_key=custom_ca["server_key"],
    )
    inventory_file = write_inventory(tmp_path, first_idrac["port"], second_idrac["port"])
    run_prefix = make_run_prefix("tls_multi_host")
    ca_bundle = str(custom_ca["ca_cert"])

    result = run_rotator(
        inventory_file,
        run_prefix,
        validate_certs="true",
        ca_bundle=ca_bundle,
    )
    assert_ok(result)

    first_admin, first_monitor = read_both(run_prefix, "TLS0001")
    second_admin, second_monitor = read_both(run_prefix, "TLS0002")

    assert first_admin["password"] != second_admin["password"]
    assert first_monitor["password"] != second_monitor["password"]

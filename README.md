# idrac-credential-rotator

Ansible playbook to create and rotate Dell iDRAC Redfish credentials and store them in HashiCorp Vault (KV v2). Talks Redfish over HTTPS directly or through an SSH jumphost, with no `racadm` or `idracadm7` needed.

## What It Does

- Authenticates via Vault, `IDRAC_USERNAME`/`IDRAC_PASSWORD`, or factory `root`/`calvin`, and rotates immediately if using `root`/`calvin`, if `IDRAC_ROTATE_AFTER_DAYS` is unset, or if the Vault secret is older than that threshold.
- Manages an `Administrator` account (default `admin`) and an optional `ReadOnly` account (default `monitor`), generating 20-character alphanumeric passwords per account and host and disabling other active users on slots 2–16 by default.
- Writes new credentials to Vault **before** patching the iDRAC, checks that the new password logs in, and rolls back Vault if the iDRAC update fails.
- Reads the service tag from `/redfish/v1/` unless `idrac_service_tag` is set in inventory, storing secrets at `<VAULT_MOUNT>/<VAULT_PREFIX>/<service_tag>/<username>`.
- Can accept self-signed TLS certificates or use a PEM CA bundle (`IDRAC_VALIDATE_CERTS` / `IDRAC_CA_BUNDLE`).
- Uses `no_log` on credential tasks and SSH pipelining when connecting through a jumphost.

## Setup

```bash
ansible-galaxy collection install -r requirements.yml
pip install -r requirements.txt
```

You need a Vault KV v2 mount with permissions to read/list `metadata` and read/write/delete `data` under `<VAULT_MOUNT>/<VAULT_PREFIX>/*`, plus network access to each iDRAC (default `443` over `https`) from the control node or jumphost.

## Running the Playbook

```bash
export VAULT_ADDR=https://vault.example.com
export VAULT_TOKEN=$(cat ~/.vault-token)
export VAULT_MOUNT=secret

# New servers with factory root/calvin
ansible-playbook rotator.yml -i inventory/hosts.yml

# Existing custom admin credentials
IDRAC_USERNAME=admin IDRAC_PASSWORD=mypass ansible-playbook rotator.yml -i inventory/hosts.yml

# Scheduled run: rotate only when the Vault admin secret is at least 90 days old
IDRAC_ROTATE_AFTER_DAYS=90 ansible-playbook rotator.yml -i inventory/hosts.yml
```

## Inventory

See [`inventory/hosts.yml`](inventory/hosts.yml). Setting `idrac_service_tag` skips querying `/redfish/v1/`, and `idrac_port` / `idrac_scheme` override defaults (`443` / `https`):

```yaml
---
all:
  vars:
    ansible_python_interpreter: "{{ ansible_playbook_python }}"
  children:
    idrac:
      hosts:
        # service tag looked up via Redfish
        r650-rack12-u07:
          ansible_host: 10.20.30.41
        # explicit service tag and port
        r650-rack12-u08:
          ansible_host: 10.20.30.42
          idrac_service_tag: 2ZHVAZ2
          idrac_port: 8443
```

## Environment Variables

| Variable | Required | Default | Notes |
|---|---|---|---|
| `VAULT_ADDR` | yes | — | Vault server URL (`https://vault.example.com`) |
| `VAULT_TOKEN` | yes | — | Vault token for reading/writing secrets |
| `VAULT_MOUNT` | yes | — | KV v2 mount path (`secret`) |
| `VAULT_PREFIX` | no | `accounts/idrac` | Base path under the mount (`<service_tag>/<username>`) |
| `IDRAC_USERNAME` | no | Vault | Initial login user; must be set with `IDRAC_PASSWORD` |
| `IDRAC_PASSWORD` | no | Vault | Initial login password; must be set with `IDRAC_USERNAME` |
| `IDRAC_ROTATE_AFTER_DAYS` | no | immediate | Minimum age in days of the Vault admin secret before rotating |
| `IDRAC_ADMIN_USERNAME` | no | `admin` | `Administrator` account name (cannot be `root`) |
| `IDRAC_MONITOR_USERNAME` | no | `monitor` | `ReadOnly` account name (cannot be `root`) |
| `IDRAC_CREATE_MONITOR_USER` | no | `true` | Create the `ReadOnly` account (`true` or `false`) |
| `IDRAC_DISABLE_OTHER_USERS` | no | `true` | Disable other active users on slots 2–16 (`true` or `false`) |
| `IDRAC_VALIDATE_CERTS` | no | `false` | Verify iDRAC TLS certificates |
| `IDRAC_CA_BUNDLE` | no | — | Path to a PEM CA bundle; if set, must be available on the control node or jumphost |
| `IDRAC_JUMPHOST` | no | direct | SSH jumphost (`host` or `user@host`) |

## Tests

Integration tests run against [fake-idrac](https://github.com/paikov/fake-idrac) and a Vault dev container:

```bash
docker run -d --name vault-ci --cap-add=IPC_LOCK -p 8200:8200 \
  -e VAULT_DEV_ROOT_TOKEN_ID=root hashicorp/vault:<tag>
# Empty Vault server needs to be seeded with a dummy secret to create metadata
docker exec -e VAULT_ADDR=http://127.0.0.1:8200 -e VAULT_TOKEN=root vault-ci \
  vault kv put secret/.ci-seed a=b
export VAULT_ADDR=http://127.0.0.1:8200 VAULT_TOKEN=root VAULT_MOUNT=secret VAULT_PREFIX=accounts/idrac-test
pip install -r requirements.txt pytest pytest-xdist "git+https://github.com/paikov/fake-idrac@main"
pytest -n 4 tests/
```

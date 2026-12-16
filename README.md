# idrac-credential-rotator

Ansible playbook that sets up and rotates credentials on Dell iDRACs via Redfish and stores them in HashiCorp Vault (KV v2).

## Features

- Authenticates using credentials from Vault (saved manually or by a previous run), `IDRAC_USERNAME` / `IDRAC_PASSWORD` environment variables, or factory defaults (`root` / `calvin`).
- Creates or rotates an `Administrator` account (default: `admin`) and, optionally, a `ReadOnly` account (default: `monitor`).
- Generates a random 20-character alphanumeric password per account and server (the maximum password length supported across all Dell iDRAC generations).
- Writes new credentials to Vault **before** applying them to the iDRAC, verifies login with the new password, and automatically rolls back the Vault entry if the iDRAC update fails.
- Retrieves each server's Dell Service Tag automatically via Redfish and stores credentials at `<VAULT_MOUNT>/<VAULT_PREFIX>/<service_tag>/<username>`.
- Disables all other active user accounts by default (configurable via `IDRAC_DISABLE_OTHER_USERS`).
- Rotates credentials on a configurable age threshold (`IDRAC_ROTATE_AFTER_DAYS`), or immediately (if unset, missing from Vault, or still using `root` / `calvin`).
- Connects directly to iDRACs or proxies Redfish requests over SSH through a jumphost (`IDRAC_JUMPHOST`), without requiring `racadm` or `idracadm7`.
- Passwords are never printed (`no_log`) and aren't written to disk on the jumphost (pipelining).

## Prerequisites

- Ansible Core with the `community.hashi_vault` collection (`requirements.yml`)
- Python dependencies including `hvac` (`requirements.txt`)
- HashiCorp Vault KV v2 secrets engine with a token permitted to read/list `metadata` and read/write/delete `data` under `<VAULT_MOUNT>/<VAULT_PREFIX>/*`
- Network reachability to iDRAC's Redfish API (TCP/443 by default, configurable in inventory) from either the Ansible control node or the configured SSH jumphost

## Usage

```bash
ansible-galaxy collection install -r requirements.yml
pip install -r requirements.txt
export VAULT_ADDR=https://vault.example.com
export VAULT_TOKEN=$(cat ~/.vault-token)
export VAULT_MOUNT=secret

# new servers using factory credentials
ansible-playbook rotator.yml -i inventory/hosts.yml

# migrate servers with an existing custom admin account
IDRAC_USERNAME=admin IDRAC_PASSWORD=mypass ansible-playbook rotator.yml -i inventory/hosts.yml

# scheduled rotation: read existing admin credentials from Vault and rotate if older than 90 days
IDRAC_ROTATE_AFTER_DAYS=90 ansible-playbook rotator.yml -i inventory/hosts.yml
```

## Inventory

See [`inventory/hosts.yml`](inventory/hosts.yml):

```yaml
---
all:
  vars:
    ansible_python_interpreter: "{{ ansible_playbook_python }}"
  children:
    idrac:
      hosts:
        # service tag extracted automatically from server
        r650-rack12-u07:
          ansible_host: 10.20.30.41
        # service tag configured manually, iDRAC port configured manually
        r650-rack12-u08:
          ansible_host: 10.20.30.42
          idrac_service_tag: 2ZHVAZ2
          idrac_port: 8443
```

## Environment Variables

| variable | required/optional | function |
|---|---|---|
| `VAULT_ADDR` | required | HashiCorp Vault server URL (for example, `https://vault.example.com`) |
| `VAULT_TOKEN` | required | Vault authentication token used to read and write secrets |
| `VAULT_MOUNT` | required | HashiCorp Vault KV v2 secrets engine mount path (for example, `secret`) |
| `VAULT_PREFIX` | optional | *(default `accounts/idrac`)*: Base path inside the KV v2 mount where iDRAC credentials are stored under `<service_tag>/<username>` |
| `IDRAC_USERNAME` | optional | *(read from Vault if unset)*: Existing iDRAC username used for initial authentication. Must be paired with `IDRAC_PASSWORD` |
| `IDRAC_PASSWORD` | optional | *(read from Vault if unset)*: Existing iDRAC password used for initial authentication. Must be paired with `IDRAC_USERNAME` |
| `IDRAC_ROTATE_AFTER_DAYS` | optional | *(rotates immediately if unset)*: Minimum age in days of the current Vault admin secret before rotating credentials |
| `IDRAC_ADMIN_USERNAME` | optional | *(default: `admin`)*: Username for the `Administrator` account, cannot be `root` |
| `IDRAC_MONITOR_USERNAME` | optional | *(default: `monitor`)*: Username for the `ReadOnly` account, cannot be `root` |
| `IDRAC_CREATE_MONITOR_USER` | optional | *(default: `true`)*: Create the `ReadOnly` account if `true`, don't create if `false` |
| `IDRAC_DISABLE_OTHER_USERS` | optional | *(default: `true`)*: Disables active iDRAC user accounts other than the configured admin and monitor users |
| `IDRAC_JUMPHOST` | optional | *(connects directly if unset)*: SSH jumphost (`host` or `user@host`) used to reach iDRAC Redfish endpoints |

## Testing

End-to-end tests run the playbook against [fake-idrac](https://github.com/paikov/fake-idrac) and a Vault dev server.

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

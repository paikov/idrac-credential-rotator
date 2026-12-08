# idrac-credential-rotator

Ansible playbook that sets up and rotates credentials on Dell iDRAC, and saves them to HashiCorp Vault.

## Features

- Uses existing credentials from:
  factory defaults `root`/`calvin` or
  environment variables `IDRAC_USERNAME` / `IDRAC_PASSWORD` or
  credentials in Vault, saved manually or by a previous playbook run.
- Sets up an Administrator account (default: `admin`) and a ReadOnly account (default: `monitor`).
- Generates a random 20-char password for each user on each server (the max password length for Dells of all generations). 
  The new password is written to Vault before it is set on the iDRAC, and the playbook checks that it
  can log in with it after it is set on iDRAC. If setting it fails, the Vault change is automatically rolled back.
  New credentials are saved in Vault, under `<service tag>/<username>`. The service tag is retrieved automatically.
- Disables all previously existing users by default, configurable with environment variable `IDRAC_DISABLE_OTHER_USERS`.
- Rotates previously generated passwords after specified number of days, configurable with `IDRAC_ROTATE_AFTER_DAYS`.
- Connects to iDRAC either directly or through an SSH-accessible jumphost, configurable with `IDRAC_JUMPHOST`.
- Doesn't require or use the `racadm` / `idracadm7` binaries, all iDRAC commands are sent out via API calls.

## Usage

```
ansible-galaxy collection install -r requirements.yml
pip install -r requirements.txt
export VAULT_ADDR=https://vault.example.com
export VAULT_TOKEN=$(cat ~/.vault-token)
export VAULT_MOUNT=/ui/myorg/secrets
# new server with factory settings
ansible-playbook rotator.yml -i inventory/hosts.yml
# existing server with custom admin user
IDRAC_USERNAME=admin IDRAC_PASSWORD=mypass ansible-playbook rotator.yml -i inventory/hosts.yml
# later runs, passwords from Vault, rotate if older than 90 days
IDRAC_ROTATE_AFTER_DAYS=90 ansible-playbook rotator.yml -i inventory/hosts.yml
```

## Jumphost

If the iDRACs are only reachable from a jumphost, set `IDRAC_JUMPHOST` to `host` or `user@host`:

```
IDRAC_JUMPHOST=admin@jumphost.example.com ansible-playbook rotator.yml -i inventory/hosts.yml
```

All the calls to the iDRACs then run on the jumphost over SSH, while calls to Vault are still made
from the host running Ansible. If the variable isn't set, the iDRACs are contacted directly.

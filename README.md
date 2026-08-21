# VDS Panel v1.0

Modern VDS management panel with dark UI (HKVM-inspired), public IP pool, web console, and working cloud-init.

## Features

- **Dark modern UI** matching HKVM Panel style (sidebar, cards, stats)
- **Admin-only VM creation** — regular users cannot create VMs
- **Public IPv4 pool** — store public IPs and assign them when deploying
- **Private (NAT) or Public** network mode per VM
- **Cloud-init** with:
  - `root` user + password
  - OS default sudo user (`ubuntu` / `debian`) with same password
  - SSH password auth + PermitRootLogin
  - Root FS resize
- **Web Terminal (SSH console)** via Paramiko
- **QEMU serial** console + web SSH shell
- **SSH** works out of the box (hostfwd + cloud-init)
- Fixed **edit VM** (port conflict checks, disk grow, password update)
- User management, settings, audit log, notifications

## Requirements (host)

```bash
sudo apt update
sudo apt install -y qemu-system-x86 qemu-utils cloud-image-utils wget curl sshpass python3-pip python3-venv
# KVM support
sudo apt install -y cpu-checker
kvm-ok
```

## Install & Run

```bash
cd vds
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python vds.py
```

Open `http://YOUR_IP:5000`

**Default login:** `admin` / `admin123`

## Notes

- VMs use user-mode networking + SSH port forward. Public IP is stored/displayed and used as the advertised SSH host; traffic still hits the host on the assigned port.
- For true L2 public IP binding you would need bridge/macvtap setup on the host (not included for safety/simplicity).
- Change the default root password under **Settings**.
- Only **admins** can create / edit / delete VMs and manage users & public IPs.


## Additional nodes (node.py)

1. In Panel → Settings set **Node register token**.
2. On another host:

```bash
pip install flask requests psutil
export VDS_PANEL_URL=http://PANEL_IP:5000
export VDS_NODE_TOKEN=your_token
export VDS_NODE_NAME=node-2
export VDS_AGENT_PORT=5050
python3 node.py
```

3. The node appears under **Management → Nodes**.

## Nested KVM / CPU

- Nested KVM on → `-cpu host,+vmx,+svm` (guest can use KVM)
- Nested off + host KVM → `-cpu kvm64`
- No host KVM → TCG `-cpu qemu64`

## SMBIOS

Configured under Settings — shows as manufacturer/product in neofetch/fastfetch (Default Manufacturer: Console).


## REST API

Create a key under **Profile → API Keys**.

```bash
# User API — list my VMs
curl -H "Authorization: Bearer YOUR_KEY" http://HOST:5000/api/v1/user/vms

# User API — start / stop / restart
curl -X POST -H "Authorization: Bearer YOUR_KEY" http://HOST:5000/api/v1/user/vms/VM_ID/start

# Admin API — list all VMs
curl -H "Authorization: Bearer ADMIN_KEY" http://HOST:5000/api/v1/admin/vms

# Admin API — create VM
curl -X POST -H "Authorization: Bearer ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"name":"web1","os_template":"ubuntu-24.04","ram_mb":2048,"cpu_cores":2,"storage_gb":20}' \
  http://HOST:5000/api/v1/admin/vms

# Admin API — delete VM
curl -X DELETE -H "Authorization: Bearer ADMIN_KEY" http://HOST:5000/api/v1/admin/vms/VM_ID
```

Passwords are never returned by the API list/detail endpoints.


## License verification

The product key is **not** stored in plaintext. Activation compares a salted SHA-256
digest against XOR-masked material embedded in the binary. Tampering with
`license_activated` in the database is insufficient without a matching digest.
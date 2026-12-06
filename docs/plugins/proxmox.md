# Proxmox VE

Browse your Proxmox VE servers like a local folder: the files **inside** your running VMs and
containers (view, copy in and out, edit, rename, create folders, delete), plus the ISOs,
container templates, backups and snippets on every storage and the disks of your guests.
Upload ISOs and templates, download backups or a raw disk image, move a VM disk to another
storage.

## How to use

- Click the **pve** drive button (drive bar, Alt+F1 / Alt+F2) or type `pve://` in the path bar:
  one folder per saved Proxmox server, plus `<New connection>`: open it for the "New Proxmox
  connection" form (saved servers: edit or delete them in Ctrl+F, F4 / F8).
- A server needs the host, port (8006), user and password: `root@pam` signs in with the
  password; `root@pam!mytoken` is an API token and the password field is its secret (UUID).
  Tick "insecure" for the default self-signed Proxmox certificate. "Test connection" signs in
  and lists the guests without saving anything.
- Without a saved password Commander asks for it when you open the server (memory only, until
  you quit). A wrong one asks again.

Inside a server:

| Folder | What it shows |
|---|---|
| `<vmid>-<name>/` | one per VM / container of the cluster: the guest's own files (`/` of the guest) |
| `_storage/` | the nodes: their storages and guest disks (below) |
| `_storage/<node>/storage/<storage>/` | one folder per content type of that storage: `iso`, `vztmpl`, `backup`, `images`, `rootdir`, `snippets`, `import` |
| `_storage/<node>/storage/<storage>/<type>/` | the files (name, size, date) |
| `_storage/<node>/qemu/<vmid>-<name>/` | the VM's disks: `scsi0.raw`, `virtio1.qcow2`, `efidisk0.raw`, `tpmstate0.raw`, ... |
| `_storage/<node>/lxc/<vmid>-<name>/` | the container's volumes: `rootfs.raw`, `mp0.raw`, ... |

## Files inside VMs and containers

- The guest must be **running** (a stopped one says so). F3 / F4 / F5 / F6 / F7 / F8 work as on
  disk; links show as links; uploads land in a temporary `.cmdr-part` file first, so a failed
  copy leaves nothing behind. Rename never replaces an existing file.
- **Containers** go through `pct exec` on the container's node (SSH key login to the node, as
  below).
- **VMs** go through the **QEMU guest agent**: install `qemu-guest-agent` in the VM and enable
  "QEMU Guest Agent" in the VM's Options. No network or SSH into the VM is needed. Transfers
  are slower than for containers (the agent moves data in small pieces: about 4 MiB per read,
  48 KB per write step).
- Linux guests only (they need `/bin/sh`; busybox is fine). Windows VMs are not supported.

## Status at a glance, power, container logins

- The guest folders show a VM or container icon and, in the Full view, columns: status, CPU,
  memory used / allocated, uptime, network received / sent (Commander 0.0.55 or newer).
- Right-click a guest folder: Start, Shutdown, Reboot, Stop (asks first), and for VMs
  Hibernate (asks first) and Resume, whichever fits its current state. Commander waits until
  Proxmox has done it, then refreshes the list.
- Containers: `SSH login...` asks for a user (letters, digits, `.`, `_`, `-`) and password of
  the container itself. From then on
  Commander opens that container's files as that user over its own SSH server, reached through
  the cluster node (the container's address doesn't need to be reachable from your PC). The
  container needs a running sshd. `Clear SSH login` goes back to the default (root via
  `pct exec`). Logins are kept in `pve-logins.toml` next to your Commander settings (readable only
  by you on Linux / macOS). A refused login says so; use `SSH login...` again.

## What works

- **F3 / F5 out (read)**: any file or disk. Disk images are the raw bytes of the volume
  (`.qcow2` / `.vmdk` files as stored, LVM / ZFS volumes as raw images).
- **F5 in (write)**: `iso`, `vztmpl` and `import` are uploaded through the Proxmox API;
  `snippets` and `backup` files are copied over SSH into the storage folder. Existing files are
  only replaced when you confirm overwrite; the old file stays until the new one is complete.
  Protected backups are never replaced, and backup files must keep their `vzdump-...` names.
- **F8**: deletes storage files (ISOs, templates, backups, disk images of guests that no longer
  exist). A disk of an existing VM / container (on any node) is refused, like in the web UI.
- **F6**: rename a file inside one storage folder (over SSH; not backups, whose notes and log
  files belong to their name), or move a VM / container disk to
  another storage of the same node: F6 the disk (from the VM folder or the `images` folder) into
  `<node>/storage/<other storage>/images/`. Proxmox picks the new volume name and removes the
  old copy.

## Requirements

- Proxmox VE 7 or newer, reachable on its web port (8006).
- **Reading files and disks, and SSH writes**, need the system `ssh` client (OpenSSH; built into
  Windows 10+, macOS and Linux) and an SSH login to the nodes as `ssh_user` (default `root`)
  on **every node** you use (each node is reached at its cluster address): Proxmox has no API
  to download volumes. Either an **SSH password** (the server's "SSH password"; needs OpenSSH
  8.4 or newer), or **SSH keys** (keys are tried first). A key with a passphrase can't be used:
  make one without, and set it as the server's SSH key file (`~/` allowed, e.g.
  `~/.ssh/id_pve`). When the login is refused, Commander says so and offers to edit the server.
- The first connection to each node trusts that node's SSH host key (like `ssh` does the first
  time). On a network you don't trust, check the key first, or add the nodes to your
  `known_hosts` yourself before connecting.
- The Proxmox user (or API token) needs: **Sys.Audit** (to find each node's address; without
  it only single-node servers work), **VM.Monitor** (PVE 8) or **VM.GuestAgent.Unrestricted** (PVE 9) for files inside VMs, **Datastore.Audit** / **Datastore.AllocateSpace** /
  **Datastore.Allocate** on the storages (browse, upload, delete), and **VM.Audit** (VM and
  container disks; **VM.Config.Disk** to move disks). `root@pam` has all of them.
- Raw reads work on storages with a plain path: directory, NFS, CIFS, LVM, LVM-thin and ZFS
  (not Ceph RBD or iSCSI).

## Limits

- Reading the disk of a **running** VM gives a crash-consistent copy at best: shut the VM down
  (or use a backup) for a clean image.
- VM / container disks are never written (that would overwrite a live disk); disk resize is not
  a file operation. Folders can't be created or deleted (they are Proxmox objects).
- Uploads are first saved to a temporary file on this computer (the API needs the whole file).
- Two-factor logins are not supported: use an API token.
- Bookmarks live in `pve.toml` next to Commander's settings (passwords in plain text, only when
  you tick "Save password").

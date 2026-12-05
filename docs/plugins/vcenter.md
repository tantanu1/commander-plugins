# VMware vCenter

Browse your vCenter servers (or a standalone ESXi host) like a local folder: every datastore
(ISOs, VM folders, virtual disks), each VM's own files, and the files **inside** running VMs
through VMware Tools. Copy in and out, view, edit, rename, create folders, delete.

## How to use

- Click the **vc** drive button (drive bar, Alt+F1 / Alt+F2) or type `vc://` in the path bar:
  one folder per saved server, plus `<New connection>`: open it for the "New vCenter
  connection" form (saved servers: edit or delete them in Ctrl+F, F4 / F8).
- A server needs the host, port (443), user (e.g. `administrator@vsphere.local`, or `root` on
  ESXi) and password. Tick "Allow self-signed certificate" for the default vCenter / ESXi
  certificate. "Test connection" signs in and lists the datacenters without saving anything.
- Without a saved password Commander asks for it when you open the server (memory only, until
  you quit). A wrong one asks again.

Inside a server:

| Folder | What it shows |
|---|---|
| `<datacenter>/datastores/<datastore>/` | the datastore's files and folders (name, size, date) |
| `<datacenter>/vms/<vm>/` | the VM's files (`.vmx`, `.vmdk`, `.nvram`, logs) wherever they are stored, plus `guest/` |
| `<datacenter>/vms/<vm>/guest/` | the VM's own file system (VMware Tools running): `/` on Linux, `C`, `D`, ... on Windows |

## Datastore files

- Downloads and uploads go over the vCenter `/folder` HTTPS endpoint (resumable reads).
  Uploads land in a temporary `.cmdr-part` file first and replace the target only when
  complete, so a failed copy leaves nothing behind.
- Deleting or moving a virtual disk descriptor (`disk.vmdk`) takes its data file
  (`disk-flat.vmdk`) along, as vSphere does. A disk in use by a running VM is refused by the
  server.
- Deleting a folder works only when it is empty (Commander deletes the contents first).

## Files inside VMs

- The VM must be **running with VMware Tools** (the `guest` folder shows only then).
- Set the **guest OS user and password** in the connection form (they are kept in `vc.toml`).
  Without them, or when the guest refuses them, Commander says so and offers
  "Configure connection..." to fix them.

## Not supported

- Creating, renaming or deleting datacenters, datastores or VMs (inventory, not files).
- Moving files between a datastore and a VM's guest, or between two VMs (copy instead).
- Datacenters inside inventory folders: their datastore transfers fail.

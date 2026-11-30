# Docker containers

Browse **and change** the files inside your running Docker containers like a local folder: view,
copy in and out, edit, rename, create folders, delete. No volume, copy or SSH needed.

## How to use

- Type `docker://` in the path bar, or click the **docker** drive button (drive bar, Alt+F1 /
  Alt+F2): one folder per running container (`docker ps`).
- `docker://web/etc` is `/etc` inside container `web`. F3 / F4 / F5 / F6 / F7 / F8 work as on
  disk.

## Requirements

- The `docker` command on PATH and a running daemon (Docker Desktop, Docker Engine, or a
  compatible CLI). No docker / daemon down / no containers = a clear error.
- The container needs a POSIX `sh` and `stat -c` (busybox is fine: alpine works).

## How it works and limits

- Every operation is one `docker exec <container> sh -c <fixed script> sh <path...>`: paths are
  passed as arguments, never pasted into a shell command. No console window opens.
- Read streams the file (`tail -c +N` for an offset); cancel kills the transfer.
- Write streams into `<target>.cmdr-part` inside the container (never overwriting an existing one
  of yours), renamed over the target when complete; a cancelled or failed upload is removed.
- Rename never replaces an existing target. Links show as links.
- Up to Commander v0.0.36 this plugin was built into the app; from v0.0.37 it is installed like
  any other plugin.

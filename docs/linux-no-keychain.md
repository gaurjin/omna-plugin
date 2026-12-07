# Linux without a Keychain: what to check

On a Mac, Omna encrypts `registry.json` and keeps the key in the macOS Keychain. Linux has no macOS Keychain, so Omna cannot keep a key there. It still runs. The registry stays a plain JSON file that only your user can read (mode `0600`), and `omna status` tells you so.

This page is a worked example on a Linux machine. All names, paths, dates and values below are made up.

The same applies to any machine where Omna finds no Keychain: CI, a headless box, or a Mac where you set `OMNA_REGISTRY_ENCRYPTION=off`.

## 1. See what Omna says

Run the full status screen.

```sh
omna status --details
```

Look for the line that starts with `registry:`. Example (the line is cut short here, see below):

```text
registry:     /home/devuser/.omna/registry.json (3 values, NOT ENCRYPTED)  (no macOS Keychain here, so file permissions are the only protection ...
```

What to read in it:

- `NOT ENCRYPTED` means the file is plain JSON on disk.
- `no macOS Keychain here, so file permissions are the only protection` means Omna has nowhere to keep a key on this machine.
- The real line ends with the words `turn FileVault on`. FileVault is the macOS name for full-disk encryption. On Linux, read it as "turn on full-disk encryption" (see step 5).

If no values are stored yet, the same line says `empty` and `no values stored yet` instead. There is nothing to protect yet.

The short screen, plain `omna status`, also warns you. While the proxy is running and the registry holds at least one value, it prints a warning line with this text:

```text
Your real values are NOT encrypted on this Mac
```

It says "Mac" on Linux too. It means the machine you are on.

## 2. Find the file

Omna keeps its files in `~/.omna`, unless `OMNA_HOME` is set to another folder. An empty `OMNA_HOME` counts as not set.

```sh
echo "${OMNA_HOME:-not set}"
```

```text
not set
```

So in this example the registry is `/home/devuser/.omna/registry.json`. If the command prints a path, use that folder in the steps below instead of `~/.omna`.

`registry.json` is the only file Omna writes that holds real values: the address behind `[EMAIL_1]`, the phone number behind `[PHONE_1]`. Secrets such as API keys are never in it. Without a Keychain you can read it with any text tool:

```sh
python3 -m json.tool ~/.omna/registry.json | head -n 5
```

```text
{
    "tokens": {
        "[EMAIL_1]": "demo@example.com",
        "[PHONE_1]": "212-555-0199"
    },
```

That is the point of this page. Anyone who can read this file can read those values.

## 3. Check the permissions and the owner

```sh
ls -ld ~/.omna
ls -l ~/.omna/registry.json
```

```text
drwx------ 2 devuser devuser 4096 Jan 12 09:14 /home/devuser/.omna
-rw------- 1 devuser devuser  412 Jan 12 09:14 /home/devuser/.omna/registry.json
```

Or the same facts as numbers:

```sh
stat -c '%a %U:%G %n' ~/.omna ~/.omna/registry.json
```

```text
700 devuser:devuser /home/devuser/.omna
600 devuser:devuser /home/devuser/.omna/registry.json
```

Check these four things:

1. **The file mode is `600`** (`-rw-------`). Only the owner can read and write. Omna creates the file this way every time it saves.
2. **The folder mode is `700`** (`drwx------`). Omna sets this when it creates the folder.
3. **The owner is you.** Both lines should show your own user (`devuser` here), not `root` and not another account.
4. **Nothing else has read access.** The group and "other" columns must be empty, as above. If your system uses ACLs, `getfacl ~/.omna/registry.json` should list only the owner with `rw-`.

If a mode is looser than this, for example after a restore from a backup, tighten it by hand:

```sh
chmod 700 ~/.omna
chmod 600 ~/.omna/registry.json
```

## 4. Check where the folder lives

File permissions only work on the machine that enforces them. If you set `OMNA_HOME`, make sure it points to a folder on a local disk inside your own home folder.

- Not a shared folder such as `/tmp` or a team directory.
- Not a network share or a folder that a sync tool uploads.
- Not inside a project folder that you commit or zip up.

Also remember what `0600` does not stop:

- any other program that runs as your user,
- the `root` user on the machine,
- a backup that copies your home folder in the clear,
- someone who takes the disk out of a lost or stolen laptop.

The last two are why the next step matters.

## 5. Turn on full-disk encryption

Since the file itself is not encrypted, encrypt the disk it sits on. On Linux this is usually LUKS, which most installers offer as "encrypt the disk" during setup. With LUKS, the disk is unreadable until someone types the passphrase at boot, so a stolen or powered-off machine does not give up `registry.json`.

To see whether the disk that holds your home folder is encrypted:

```sh
findmnt -n -o SOURCE --target ~/.omna
lsblk -l -o NAME,TYPE,FSTYPE,MOUNTPOINT
```

```text
/dev/mapper/cryptroot
NAME       TYPE  FSTYPE      MOUNTPOINT
nvme0n1    disk
nvme0n1p1  part  vfat        /boot/efi
nvme0n1p2  part  crypto_LUKS
cryptroot  crypt ext4        /
```

A `crypto_LUKS` partition with a `crypt` device mounted under it means the disk is encrypted. If you see a plain `ext4` or `btrfs` partition mounted at `/` or `/home` and no `crypt` line, it is not. Turning LUKS on for a system that is already installed usually means a reinstall or a careful migration, so follow your distribution's guide.

Full-disk encryption protects a machine that is off or locked at the boot prompt. It does not protect against other programs running as you while you are logged in. That limit is the same as for the `0600` permissions.

## If you want the values gone

`omna forget` wipes the registry. After that there are no real values on disk until Omna masks something new.

## Quick checklist

- `omna status --details` shows `NOT ENCRYPTED` on the `registry:` line. This is expected on Linux.
- `registry.json` is mode `600` and its folder is mode `700`.
- Both are owned by your own user.
- No group, other or ACL entry can read them.
- `OMNA_HOME` is not set, or points to a private folder on a local disk.
- The disk is encrypted with LUKS (or another full-disk encryption).

See also [Where the real values live, and what protects them](../README.md#where-the-real-values-live-and-what-protects-them) in the README.

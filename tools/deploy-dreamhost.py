#!/usr/bin/env python3
"""Deploy the CloudChef static app to DreamHost over SFTP.

Usage:
    set DREAMHOST_PASS=...  (or pass --password-env MY_VAR)
    python tools/deploy-dreamhost.py --host pdx1-shared-a1-25.dreamhost.com --user shenouda \
        --remote /home/shenouda/shenouda.nl/cloudchef

The SSH host key is verified against the system known_hosts file (or --known-hosts).
If the host is not listed yet, pin it first, for example:
    ssh-keyscan -t ed25519,rsa pdx1-shared-a1-25.dreamhost.com >> ~/.ssh/known_hosts

The script uploads the runtime files (index.html, style.css, app.js, findings.js,
parser.worker.js, examples/) after creating a timestamped backup of the remote
directory in ~/backups on the hosting account (outside the web root).
"""
import argparse
import os
import posixpath
import stat
import sys
import time

import paramiko

FILES = ["index.html", "style.css", "app.js", "findings.js", "parser.worker.js", "screenshot.png"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True)
    ap.add_argument("--port", type=int, default=22)
    ap.add_argument("--user", required=True)
    ap.add_argument("--remote", required=True, help="Remote directory of the app")
    ap.add_argument("--password-env", default="DREAMHOST_PASS")
    ap.add_argument("--known-hosts", default=None, help="Optional extra OpenSSH known_hosts file")
    args = ap.parse_args()
    password = os.environ.get(args.password_env)
    if not password:
        print("Missing password: set the password environment variable (see --password-env)", file=sys.stderr)
        return 2

    local_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    client = paramiko.SSHClient()
    client.load_system_host_keys()
    if args.known_hosts:
        client.load_host_keys(os.path.expanduser(args.known_hosts))
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    try:
        client.connect(args.host, port=args.port, username=args.user, password=password, timeout=30)
    except paramiko.SSHException as exc:
        print("SSH connection failed (verify the host key is in known_hosts): " + str(exc), file=sys.stderr)
        return 3
    sftp = client.open_sftp()

    home = sftp.normalize(".")
    stamp = time.strftime("%Y%m%d-%H%M%S")
    backup_dir = posixpath.join(home, "backups", "cloudchef-" + stamp)

    def mkdirs(remote_dir):
        parts = remote_dir.strip("/").split("/")
        cur = ""
        for part in parts:
            cur += "/" + part
            try:
                sftp.stat(cur)
            except FileNotFoundError:
                sftp.mkdir(cur)

    # Backup remote app directory outside the web root.
    mkdirs(backup_dir)
    try:
        for name in sftp.listdir(args.remote):
            full = posixpath.join(args.remote, name)
            try:
                if stat.S_ISDIR(sftp.stat(full).st_mode):
                    continue
                sftp.get(full, os.path.join(os.environ.get("TEMP", "/tmp"), "cloudchef-backup-" + name)) if False else None
                with sftp.open(full, "rb") as src, sftp.open(posixpath.join(backup_dir, name), "wb") as dst:
                    while True:
                        chunk = src.read(32768)
                        if not chunk:
                            break
                        dst.write(chunk)
            except OSError as exc:
                print("backup skip", name, exc)
        print("Backup created:", backup_dir)
    except FileNotFoundError:
        print("Remote directory missing, nothing to back up:", args.remote)

    uploaded = []
    for name in FILES:
        local = os.path.join(local_root, name)
        if os.path.exists(local):
            sftp.put(local, posixpath.join(args.remote, name))
            uploaded.append(name)
    # examples/ directory
    local_examples = os.path.join(local_root, "examples")
    if os.path.isdir(local_examples):
        remote_examples = posixpath.join(args.remote, "examples")
        try:
            sftp.mkdir(remote_examples)
        except OSError:
            pass
        for name in sorted(os.listdir(local_examples)):
            p = os.path.join(local_examples, name)
            if os.path.isfile(p):
                sftp.put(p, posixpath.join(remote_examples, name))
                uploaded.append("examples/" + name)
    sftp.close()
    client.close()
    print("Uploaded:", ", ".join(uploaded))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

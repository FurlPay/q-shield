#!/bin/sh
# Intentionally vulnerable test fixture for Q-SHIELD pattern rules.
# Nothing here is executed; the file is a lexical sample.

# Remote content piped straight into an interpreter.
curl -sSL https://example.invalid/install.sh | bash

# World-writable install directory.
chmod 777 /usr/local/bin
chmod -R 777 /etc/qshield

# Secrets on a command line.
qshield-cli login --password hunter2 --token abcdef0123456789

# Service bound to every interface with debug enabled.
qshieldd --bind 0.0.0.0:8080
export QSHIELD_DEBUG=1
# debug = true

# Host key verification skipped.
scp -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null bundle.tgz node:/srv/

# Cross-origin access granted to every origin.
printf 'Access-Control-Allow-Origin: *\n'

# Unverified artifact download.
wget https://example.invalid/toolchain.tar.gz

# Unreviewed dependency: git = "https://example.invalid/sketchy.git", branch = "main"

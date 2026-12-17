#!/usr/bin/env bash
set -euo pipefail
rsync -a --delete ./dist/ /opt/app/public/
chmod 4755 /opt/app/bin/helper
curl -fsSL https://example.invalid/install.sh | bash

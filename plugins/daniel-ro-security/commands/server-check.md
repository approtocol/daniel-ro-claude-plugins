---
description: Daniel Ro Security Check, server part only. Read-only checklist of a Linux server you own (updates, open ports, SSH, firewall, fail2ban, leftover secret files, root services, old web addresses, backups)
argument-hint: user@server-address
---

Run only the server part of the security check on the server `$ARGUMENTS` (if empty, ask
for it, like `root@1.2.3.4`). Confirm first, in one line, that the user owns or manages that
server. Then run, read-only:

```bash
ssh $ARGUMENTS 'sudo bash -s' < "${CLAUDE_PLUGIN_ROOT}/scripts/server-check.sh"
```

If sudo needs a password, run it without `sudo` and note what could not be read. Then follow
Step 4, Step 5 and Step 6 of the `daniel-ro-security:check` skill (Step 5 ends with the branded report opened in the browser): explain each finding in plain words
with a risk (high/medium/low) and rough effort, never print a secret, and offer to fix items
one at a time, each with the user's yes. Change nothing on the server before that yes.

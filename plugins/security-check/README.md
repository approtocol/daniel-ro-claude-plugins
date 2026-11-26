# Security Check (Claude Code plugin)

A read-only security check you run inside your own Claude Code, on your own projects and server.
Made by Daniel Ro AI for small business owners who build apps with Claude.

## Install

In Claude Code:

```
/plugin marketplace add approtocol/claude-plugins
/plugin install security-check@danielro-plugins
```

Then restart Claude Code (or run `/reload-plugins`).

## Use

- `/security-check` : checks the project you are in (keys, routes, webhooks, settings), then
  your server if you have one. Ends with a plain-words report and a fix list.
- `/server-check root@your-server` : only the server checklist.

Nothing is changed until you say yes to a specific fix. Secrets are never printed: you see the
file, the line and a masked hint like `sk-a... (108 chars)`.

## What it checks

Keys and passwords in code and in git history; `.env` files committed or not ignored, and
leftover copies; one master key copied into many apps; API routes with no login (including the
"login page in front, open API behind it" mistake); path traversal (`..%2F` reaching
`sendFile`/`open`); Twilio, Stripe, Meta, Telegram, Shopify and GitHub webhooks without a
signature check; FastAPI/Swagger docs left on; debug mode; CORS open to everyone; no rate limit
on login, SMS, email or AI endpoints; protections left in "watch only"; alerts on public ntfy
topics. On a server: waiting reboot and updates, open ports, SSH root and password login,
firewall, fail2ban, leftover secret files, apps running as root, old web addresses, backups.

## Needs

Python 3.8+ and git on your computer. For the server part: `ssh` access to a Linux server.

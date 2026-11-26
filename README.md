# Daniel Ro's Claude Code plugins

Claude Code plugins from [Daniel Ro](https://danielroai.com), for small business owners who build with Claude.

| Plugin | What it does |
|---|---|
| **daniel-ro-security** (Daniel Ro Security Check) | A read-only security check of your own projects and server. Plain-words findings, a branded report in your browser, and fixes one at a time with your yes. |

## Install

In Claude Code, paste these two lines:

```
/plugin marketplace add approtocol/daniel-ro-claude-plugins
/plugin install daniel-ro-security@daniel-ro
```

Restart Claude Code (or run `/reload-plugins`), then run `/daniel-ro-security:check` in any project.

Details: [plugins/daniel-ro-security/README.md](plugins/daniel-ro-security/README.md)

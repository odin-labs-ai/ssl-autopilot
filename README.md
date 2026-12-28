# ssl-autopilot

AI-driven SSL certificate automation. MCP server + CLI for fully automated Let's Encrypt certificates with DNS-01 challenges.

**Zero manual intervention.** Configure once, renew forever. Works as an [MCP](https://modelcontextprotocol.io) tool for Claude Code and other AI agents, or as a standalone CLI with cron.

## Features

- **MCP Server** — 5 tools (`ssl_status`, `ssl_renew`, `ssl_configure`, `ssl_list`, `ssl_remove`) for AI-driven cert management
- **CLI** — `ssl-autopilot renew-all` for cron jobs
- **DNS Providers** — GoDaddy, Cloudflare, AWS Route53
- **Certificate Installers** — cPanel (API), Traefik (file), raw file output
- **Smart Renewal** — only renews when expiry is within threshold (default: 30 days)
- **Backup** — every renewal is backed up with timestamp

## Quick Start

Install a fixed version from this repository:

```bash
git clone --branch v1.1.1 https://github.com/odin-labs-ai/ssl-autopilot.git
cd ssl-autopilot
npm ci     # exactly the dependency versions of this release
npm link   # makes the ssl-autopilot command available; keep this folder
```

ssl-autopilot is not published in the npm registry. A package with this name there is not ours.

### As MCP Server (Claude Code / AI Agents)

Add to your Claude Code settings (`.claude/settings.json`):

```json
{
  "mcpServers": {
    "ssl-autopilot": {
      "command": "ssl-autopilot"
    }
  }
}
```

Then in Claude Code:

```
> Configure SSL for example.com using Cloudflare DNS and cPanel
> Renew the SSL certificate for example.com
> Check SSL status for all my domains
```

### As CLI

```bash
# Configure a domain
ssl-autopilot configure  # (interactive, via MCP)

# Or configure directly in ~/.ssl-autopilot/config.json

# Renew
ssl-autopilot renew example.com
ssl-autopilot renew-all

# Check status
ssl-autopilot status example.com
ssl-autopilot list
```

### As Cron Job

```bash
# Renew all domains daily at 3 AM (only renews if near expiry)
0 3 * * * /usr/local/bin/ssl-autopilot renew-all >> /var/log/ssl-autopilot.log 2>&1
```

Use the path that `which ssl-autopilot` shows: cron often does not know it.

## Configuration

Config lives at `~/.ssl-autopilot/config.json`:

```json
{
  "acmeEnvironment": "production",
  "domains": [
    {
      "domain": "example.com",
      "altNames": ["www.example.com"],
      "contact": "mailto:admin@example.com",
      "renewBeforeDays": 30,
      "dns": {
        "provider": "godaddy",
        "apiKey": "your-api-key",
        "apiSecret": "your-api-secret"
      },
      "installer": {
        "type": "cpanel",
        "host": "server.yourhostingprovider.net",
        "username": "yourusername",
        "apiToken": "your-cpanel-api-token"
      }
    }
  ]
}
```

The settings file holds API keys. It and the backups of private keys are only for their owner; every start and every renewal corrects this for existing files and says so.

## DNS Providers

Challenge values are added next to other TXT records at the same name, and only those values are removed afterwards. GoDaddy and Route 53 replace all values of a name at once, so do not let two programs change the same challenge name at the same moment.

### GoDaddy

```json
{
  "provider": "godaddy",
  "apiKey": "your-key",
  "apiSecret": "your-secret"
}
```

Get API credentials at [developer.godaddy.com](https://developer.godaddy.com).

### Cloudflare

```json
{
  "provider": "cloudflare",
  "apiToken": "your-api-token",
  "zoneId": "optional-zone-id"
}
```

Create an API token at [dash.cloudflare.com/profile/api-tokens](https://dash.cloudflare.com/profile/api-tokens) with `Zone:DNS:Edit` permission.

### AWS Route53

```json
{
  "provider": "route53",
  "accessKeyId": "AKIA...",
  "secretAccessKey": "your-secret",
  "region": "us-east-1",
  "hostedZoneId": "optional-zone-id"
}
```

## Certificate Installers

### cPanel

Auto-installs via cPanel UAPI. Create an API token in cPanel → Security → Manage API Tokens.

```json
{
  "type": "cpanel",
  "host": "server.yourhost.net",
  "username": "yourusername",
  "apiToken": "YOUR_TOKEN"
}
```

### Traefik

Writes cert files and optionally reloads Traefik. Traefik's file provider auto-detects changes.

```json
{
  "type": "traefik",
  "certFile": "/etc/traefik/certs/example.com.crt",
  "keyFile": "/etc/traefik/certs/example.com.key",
  "reloadCommand": ["docker", "restart", "traefik"]
}
```

`reloadCommand` is a program and its arguments. It runs without a shell; text such as `"docker restart traefik"` is split on spaces, and text with shell characters is refused. Only the settings file can set it, `ssl_configure` cannot.

### File

Simple file output for custom workflows.

```json
{
  "type": "file",
  "certDir": "/etc/ssl/custom"
}
```

Output structure: `{certDir}/{domain}/privkey.pem`, `cert.pem`, `fullchain.pem`, `chain.pem`

### Rights of the key file

The key file is only for its owner (mode 0600), and an existing file keeps its owner and group. If your web server reads the key through its group, add `"groupReadableKey": true` to the `traefik` or `file` installer in the settings file: the key then gets mode 0640. Check that the file has the right group.

### Containers

Files are replaced by a rename, so that a reader never sees half a file. Mount the **folder** with the certificates into your container, not the single files: a container with a single file mounted keeps the old file until it is restarted. When ssl-autopilot itself runs in a container and a target is mounted as a single file, it writes that file in place.

## MCP Tools

| Tool | Description |
|------|-------------|
| `ssl_status` | Check certificate expiry, issuer, SANs for any domain |
| `ssl_renew` | Full renewal cycle: ACME → DNS → install |
| `ssl_configure` | Add/update domain configuration |
| `ssl_list` | List all configured domains with status |
| `ssl_remove` | Remove a domain from configuration |

## How It Works

1. **ACME Order** — Creates a Let's Encrypt order for the domain + SANs
2. **DNS Challenge** — Sets `_acme-challenge` TXT records via your DNS provider
3. **Propagation** — Waits for DNS to propagate across public resolvers
4. **Validation** — Let's Encrypt verifies the DNS records
5. **Certificate** — Downloads the signed certificate
6. **Installation** — Installs via your configured installer (cPanel API, Traefik files, etc.)
7. **Cleanup** — Removes its own challenge DNS values, backs up cert files

## Requirements

- Node.js 20+
- `nslookup` available (for DNS propagation checks)
- `openssl` available (for live cert status checks)

## Contributing

PRs welcome! Especially for new DNS providers and installers.

## License

MIT

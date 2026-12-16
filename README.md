# PortGate agent

The open-source agent behind [PortGate](https://portgate.dev), security monitoring for Linux servers, websites and self-hosted AI apps.

It is one Python file with no third-party packages, so you can read all of it before you run it as root.

## What it does

The agent runs from cron every 5 minutes and checks the server for the things that usually go wrong quietly:

- **Exposed ports**, including Docker-published ports that bypass UFW
- **SSH settings**, such as password login or root login switching back on after an update
- **Firewall state** and changes to critical system files
- **Failed SSH logins**
- **Webshells and backdoors** in web folders (read-only: it reports, it never deletes or moves a file)
- **An AI proxy** on `127.0.0.1:8787` in front of OpenAI and Anthropic, with spend caps, secret redaction and prompt-injection blocking

PortGate turns each finding into an alert (email, Slack, Discord, Telegram or a signed webhook) with the command that fixes it.

## Modes

```bash
python3 /opt/portgate/agent.py --mode server     # one host snapshot, sent as a heartbeat
python3 /opt/portgate/agent.py --mode malware    # incremental scan of web roots and /proc
python3 /opt/portgate/agent.py --mode ai-proxy   # local guardrail proxy on 127.0.0.1:8787
python3 /opt/portgate/agent.py --mode all
```

It reads its settings from `/opt/portgate/config.json` (use `--config` for another path).

## What leaves the server

The full list is on [portgate.dev/security](https://portgate.dev/security). In short:

- **Sent:** hostname, primary IP, `/etc/os-release`, listening ports, the Docker container list, firewall status text, disk use, the `PermitRootLogin` and `PasswordAuthentication` values, and up to 20 recent failed SSH log lines.
- **Hashed, not sent:** `/etc/passwd`, `/etc/group`, `/etc/ssh/sshd_config` and `/etc/crontab` are hashed with SHA-256. Only the hash leaves the server.
- **Never sent:** your application source, `.env` values and raw AI prompts. The AI proxy sends counts only.

The agent only makes outgoing HTTPS calls. It never opens a port on your server.

## Install

Add a server in your [PortGate dashboard](https://portgate.dev/register) to get a token, then:

```bash
curl -fsSLO https://portgate.dev/downloads/install.sh
less install.sh
sudo sh install.sh --token '<token>' --mode server --url 'https://portgate.dev'
```

You can check the installer's SHA-256 against the list on [portgate.dev/security](https://portgate.dev/security#verify) before you run it.

## Remove it

```bash
curl -fsSL https://portgate.dev/downloads/uninstall.sh | sudo sh
```

This removes the cron entries, services, `/opt/portgate` and the log files.

## Tests

```bash
python3 -m unittest test_agent.py
```

## Licence

MIT. See [LICENSE](LICENSE).

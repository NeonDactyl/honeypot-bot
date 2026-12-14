# honeypot-bot

A Discord bot that catches compromised user accounts via a honeypot channel.

When any user sends a message in the honeypot channel (default `#do-not-use`), the bot immediately bans them (deleting their last hour of messages) and then automatically unbans them. The ban/unban cycle cleans up spam while allowing the legitimate account owner to rejoin once they've regained control.

The bot creates the `#do-not-use` channel under a **Server Security** category in every guild it joins, if the channel doesn't already exist. Alternatively, point it at an existing channel and category by ID (see below).

Every 2–12 hours, at a random interval, the bot renames the channel and category to the next pair in its name list (up to 10 pairs). The honeypot is tracked by channel ID, so renames don't affect detection, and only messages in that exact channel ID ever trigger a ban.

At startup the bot resolves the honeypot channel in this order: the configured `HONEYPOT_CHANNEL_ID`; otherwise a channel matching any name in the name list; otherwise it creates one. If the honeypot is later deleted, it resolves again the same way.

The bot can be locked to a single guild with `ALLOWED_GUILD_ID`. It then leaves every other guild on startup and as soon as it is added to one. Before leaving a guild at startup, it posts a short notice with a link to this repo and hosting resources. It posts in a channel that only moderator/admin roles can see: the server's community-updates channel if there is one, otherwise a channel whose name suggests mod/staff/admin/bot/log use. If no such channel exists, it leaves without posting.

## Setup

### Prerequisites

- Python 3.12+
- A Discord bot token with **Ban Members** and **Manage Channels** permissions
- The bot's role must be positioned above any roles you want it to be able to ban

### Running locally

```bash
cp .env.example .env
# Add your bot token to .env
pip install -r requirements.txt
python bot.py
```

### Running with Docker

```bash
docker build -t honeypot-bot .
docker run --env-file .env honeypot-bot
# or pass config at deploy time:
docker run -e DISCORD_TOKEN=... -e ALLOWED_GUILD_ID=... \
  -e HONEYPOT_CHANNEL_ID=... -e HONEYPOT_CATEGORY_ID=... honeypot-bot
```

## Environment variables

| Variable | Description |
|---|---|
| `DISCORD_TOKEN` | Your Discord bot token |
| `ALLOWED_GUILD_ID` | Optional. The only guild the bot stays in; it leaves all others |
| `HONEYPOT_CHANNEL_ID` | Optional. Use this text channel as the honeypot (requires `ALLOWED_GUILD_ID`). If it doesn't exist, the bot falls back to finding a channel by the `HONEYPOT_NAMES` list, or creates one |
| `HONEYPOT_CATEGORY_ID` | Optional. Category the honeypot channel lives in; the channel is moved or created there (requires `ALLOWED_GUILD_ID`) |
| `HONEYPOT_NAMES` | Optional. Up to 10 `Category\|channel` pairs separated by `;`, e.g. `Server Security\|do-not-use;Anti-Spam\|spam-trap`. Defaults to a built-in list |
| `ROTATE_MIN_HOURS` / `ROTATE_MAX_HOURS` | Optional. Range of the random rename interval (default 2 and 12) |

## Bot permissions required

| Permission | Reason |
|---|---|
| Ban Members | Ban and unban triggered users |
| Manage Channels | Create the honeypot channel, and rename/move it |
| Read Messages / View Channels | Detect messages in the honeypot channel |

## License

[MIT](LICENSE)

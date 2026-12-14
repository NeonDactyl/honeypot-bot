import asyncio
import logging
import os
import random

import discord
from dotenv import load_dotenv

load_dotenv()

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
log = logging.getLogger(__name__)

DELETE_MESSAGE_SECONDS = 3600  # delete last 1 hour of messages on ban
MAX_NAME_OPTIONS = 10

DEFAULT_CATEGORY_NAME = "Server Security"
DEFAULT_CHANNEL_NAME = "do-not-use"

# (category, channel) pairs the honeypot rotates through. The first entry is
# the default used when creating the channel. Override with HONEYPOT_NAMES.
DEFAULT_NAME_OPTIONS = [
    (DEFAULT_CATEGORY_NAME, DEFAULT_CHANNEL_NAME),
    ("Security", "no-posting"),
    ("Anti-Spam", "spam-trap"),
    ("Server Protection", "off-limits"),
    ("Restricted", "restricted"),
    ("Moderation Tools", "do-not-post"),
    ("Safety", "keep-out"),
    ("Auto-Mod", "bot-trap"),
    ("Trust and Safety", "stay-out"),
    ("Server Security", "dont-type-here"),
]


# --- config -----------------------------------------------------------------

def _env_int(name: str) -> int | None:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return None
    try:
        return int(raw)
    except ValueError:
        raise RuntimeError(f"{name} must be a numeric Discord ID, got {raw!r}")


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError:
        raise RuntimeError(f"{name} must be a number, got {raw!r}")


def _normalize_channel_name(name: str) -> str:
    # Discord stores text channel names lowercased with spaces as hyphens, so
    # normalize config the same way or name comparisons will never match.
    return name.strip().lstrip("#").strip().lower().replace(" ", "-")


def _parse_name_options(raw: str) -> list[tuple[str, str]]:
    """Parse "Category|channel;Category|channel;..." into (category, channel) pairs."""
    options = []
    for entry in raw.split(";"):
        entry = entry.strip()
        if not entry:
            continue
        if "|" not in entry:
            raise RuntimeError(f"HONEYPOT_NAMES entry {entry!r} must look like 'Category|channel'")
        category, channel = (part.strip() for part in entry.split("|", 1))
        if not category or not channel:
            raise RuntimeError(f"HONEYPOT_NAMES entry {entry!r} has an empty category or channel")
        options.append((category, channel))
    return options


ALLOWED_GUILD_ID = _env_int("ALLOWED_GUILD_ID")
HONEYPOT_CHANNEL_ID = _env_int("HONEYPOT_CHANNEL_ID")
HONEYPOT_CATEGORY_ID = _env_int("HONEYPOT_CATEGORY_ID")

if (HONEYPOT_CHANNEL_ID or HONEYPOT_CATEGORY_ID) and not ALLOWED_GUILD_ID:
    raise RuntimeError("HONEYPOT_CHANNEL_ID / HONEYPOT_CATEGORY_ID require ALLOWED_GUILD_ID to be set")

_names_raw = os.environ.get("HONEYPOT_NAMES", "").strip()
NAME_OPTIONS = _parse_name_options(_names_raw) if _names_raw else list(DEFAULT_NAME_OPTIONS)
if len(NAME_OPTIONS) > MAX_NAME_OPTIONS:
    raise RuntimeError(f"HONEYPOT_NAMES has {len(NAME_OPTIONS)} entries; the maximum is {MAX_NAME_OPTIONS}")
NAME_OPTIONS = [(cat, _normalize_channel_name(chan)) for cat, chan in NAME_OPTIONS]

CATEGORY_NAMES = {cat for cat, _ in NAME_OPTIONS}
CHANNEL_NAMES = {chan for _, chan in NAME_OPTIONS}

ROTATE_MIN_HOURS = _env_float("ROTATE_MIN_HOURS", 2)
ROTATE_MAX_HOURS = _env_float("ROTATE_MAX_HOURS", 12)
if not 0 < ROTATE_MIN_HOURS <= ROTATE_MAX_HOURS:
    raise RuntimeError("ROTATE_MIN_HOURS must be > 0 and <= ROTATE_MAX_HOURS")

CHANNEL_TOPIC = (
    "WARNING: Do not send messages in this channel. "
    "Sending a message here will result in an automatic ban."
)


# --- bot state --------------------------------------------------------------

intents = discord.Intents.default()
intents.message_content = True
intents.guilds = True

# max_ratelimit_timeout=None (the default) makes discord.py wait out any HTTP
# rate limit and retry, rather than raising. We set it explicitly to document
# that 429s are handled by the SDK; the dedupe below keeps us from generating
# the request bursts that triggered rate limiting in the first place.
bot = discord.Client(intents=intents, max_ratelimit_timeout=None)

# Guild+user IDs currently being banned. A compromised account often spams the
# honeypot channel, and each message arrives as its own on_message event. Without
# this guard a single spammer triggers N ban/unban cycles back-to-back, which is
# what got us rate limited by Discord.
_processing: set[tuple[int, int]] = set()

# Per-guild locks so overlapping on_ready / on_guild_join runs (on_ready fires
# again on every gateway reconnect) can't both decide to create the channel.
_setup_locks: dict[int, asyncio.Lock] = {}

# guild ID -> honeypot channel ID. The channel is matched by ID rather than name
# because the name rotates.
_honeypots: dict[int, int] = {}

# Index into NAME_OPTIONS of the names currently in use; None until known.
_name_index: int | None = None
_rotation_task: asyncio.Task | None = None


def is_allowed_guild(guild: discord.Guild) -> bool:
    return ALLOWED_GUILD_ID is None or guild.id == ALLOWED_GUILD_ID


SOURCE_URL = "https://github.com/NeonDactyl/honeypot-bot"
HOSTING_SEARCH_URL = "https://www.google.com/search?q=how+to+host+docker+discord+bot"
DISCORD_DOCS_URL = "https://discord.com/developers/docs/intro"

# Angle brackets stop Discord from unfurling the links into big embeds.
LEAVING_MESSAGE = (
    "Hi! This instance of the honeypot bot is moving to serve only one server, "
    "so it's leaving this one.\n\n"
    "If you'd like to keep using it, you can host your own copy:\n"
    f"- Source code: <{SOURCE_URL}>\n"
    f"- Hosting a Discord bot with Docker: <{HOSTING_SEARCH_URL}>\n"
    f"- Discord developer docs: <{DISCORD_DOCS_URL}>"
)

# Having any of these makes a role "moderator type" for picking where to post
# the leaving notice.
MOD_PERMISSIONS = discord.Permissions(
    administrator=True,
    manage_guild=True,
    manage_channels=True,
    manage_roles=True,
    manage_messages=True,
    kick_members=True,
    ban_members=True,
    moderate_members=True,
)

# Channel-name hints, best first, used to rank mod-only channels.
MOD_CHANNEL_HINTS = ("mod", "staff", "admin", "bot", "log")


def is_mod_role(role: discord.Role) -> bool:
    # @everyone never counts: if it had mod permissions, "mod-only" would mean nothing.
    return not role.is_default() and (role.permissions.value & MOD_PERMISSIONS.value) != 0


async def _is_mod_only(channel: discord.TextChannel, mod_role_ids: set[int]) -> bool:
    """True if only moderator/admin roles (and members with them) can see the channel."""
    for role in channel.guild.roles:
        if role.id not in mod_role_ids and channel.permissions_for(role).view_channel:
            return False

    # permissions_for(role) ignores per-member overwrites, so check those
    # separately. Without the members intent the cache is sparse; ask the API.
    for target, overwrite in channel.overwrites.items():
        if isinstance(target, discord.Role) or overwrite.view_channel is not True:
            continue
        try:
            member = await channel.guild.fetch_member(target.id)
        except discord.NotFound:
            continue  # no longer in the server
        if not any(r.id in mod_role_ids for r in member.roles):
            return False
    return True


async def find_mod_channel(guild: discord.Guild) -> discord.TextChannel | None:
    """Pick the best channel only moderators/admins can see that we can post in."""
    mod_role_ids = {r.id for r in guild.roles if is_mod_role(r)}
    if not mod_role_ids:
        return None

    candidates = []
    for channel in guild.text_channels:
        perms = channel.permissions_for(guild.me)
        if not (perms.view_channel and perms.send_messages):
            continue
        if await _is_mod_only(channel, mod_role_ids):
            candidates.append(channel)
    if not candidates:
        return None

    def rank(channel: discord.TextChannel) -> tuple[int, int, int]:
        # 1. The server's own "community updates" channel, which Discord
        #    requires to be moderator-only, is the most intentional choice.
        # 2. Then names that look like a mod/staff channel, in hint order.
        # 3. Then the channel nearest the top of the list.
        is_updates = 0 if channel == guild.public_updates_channel else 1
        name = channel.name.lower()
        hint = next((i for i, h in enumerate(MOD_CHANNEL_HINTS) if h in name), len(MOD_CHANNEL_HINTS))
        return (is_updates, hint, channel.position)

    return min(candidates, key=rank)


async def notify_before_leaving(guild: discord.Guild) -> None:
    try:
        channel = await find_mod_channel(guild)
    except discord.HTTPException as exc:
        log.error("Failed to look for a mod channel in guild '%s' (id=%s): %s", guild.name, guild.id, exc)
        return
    if channel is None:
        log.warning("No moderator-only channel to notify in guild '%s' (id=%s)", guild.name, guild.id)
        return
    try:
        await channel.send(LEAVING_MESSAGE)
        log.info(
            "Posted leaving notice in #%s (id=%s) of guild '%s' (id=%s)",
            channel.name,
            channel.id,
            guild.name,
            guild.id,
        )
    except discord.HTTPException as exc:
        log.error("Failed to post leaving notice in guild '%s' (id=%s): %s", guild.name, guild.id, exc)


async def leave_if_not_allowed(guild: discord.Guild, notify: bool = False) -> bool:
    """Leave the guild if it isn't the allowed one. Returns True if we left."""
    if is_allowed_guild(guild):
        return False
    log.warning("Guild '%s' (id=%s) is not allowed; leaving", guild.name, guild.id)
    if notify:
        await notify_before_leaving(guild)
    try:
        await guild.leave()
        log.info("Left guild '%s' (id=%s)", guild.name, guild.id)
    except discord.HTTPException as exc:
        log.error("Failed to leave guild '%s' (id=%s): %s", guild.name, guild.id, exc)
    _honeypots.pop(guild.id, None)
    return True


def _note_current_names(channel_name: str) -> None:
    """Pick up the rotation position from an existing channel's name."""
    global _name_index
    if _name_index is not None:
        return
    for i, (_, chan) in enumerate(NAME_OPTIONS):
        if chan == channel_name:
            _name_index = i
            return


# --- honeypot setup ---------------------------------------------------------

async def ensure_honeypot_channel(guild: discord.Guild) -> discord.TextChannel | None:
    if guild.unavailable:
        log.warning("Guild %s is unavailable; skipping honeypot setup", guild.id)
        return None

    lock = _setup_locks.setdefault(guild.id, asyncio.Lock())
    async with lock:
        channel = await _resolve_honeypot(guild)
    # From here on the honeypot is this channel ID and nothing else: on_message
    # only acts on messages whose channel ID matches it.
    _honeypots[guild.id] = channel.id
    _note_current_names(channel.name)
    log.info("Honeypot for guild '%s' is channel '%s' (id=%s)", guild.name, channel.name, channel.id)
    return channel


async def _resolve_honeypot(guild: discord.Guild) -> discord.TextChannel:
    """Find the honeypot: the configured ID, else by a configured name, else create it."""
    # Ask the API rather than trusting the gateway cache, which can be empty or
    # partial right after a (re)connect — that's how we ended up with duplicates.
    channels = await guild.fetch_channels()
    by_id = {c.id: c for c in channels}

    configured_category = None
    if HONEYPOT_CATEGORY_ID:
        configured_category = by_id.get(HONEYPOT_CATEGORY_ID)
        if not isinstance(configured_category, discord.CategoryChannel):
            log.warning(
                "HONEYPOT_CATEGORY_ID %s not found (or not a category) in guild '%s'; ignoring it",
                HONEYPOT_CATEGORY_ID,
                guild.name,
            )
            configured_category = None

    channel = None
    if HONEYPOT_CHANNEL_ID:
        channel = by_id.get(HONEYPOT_CHANNEL_ID)
        if not isinstance(channel, discord.TextChannel):
            log.warning(
                "HONEYPOT_CHANNEL_ID %s not found (or not a text channel) in guild '%s'; "
                "falling back to the configured names",
                HONEYPOT_CHANNEL_ID,
                guild.name,
            )
            channel = None

    if channel is None:
        channel = await _find_or_create_by_name(guild, channels, configured_category)
    elif configured_category and channel.category_id != configured_category.id:
        await channel.edit(category=configured_category, reason="Move honeypot channel into configured category")
        log.info("Moved honeypot channel into category %s", configured_category.id)
    return channel


def _looks_like_honeypot(channel: discord.TextChannel) -> bool:
    # Rotation names like "restricted" could collide with a real channel, so
    # beyond the default name we also require the topic we set on creation.
    # Otherwise we'd treat an admin's channel as the honeypot (and possibly
    # delete it as a "duplicate").
    if channel.name == NAME_OPTIONS[0][1]:
        return True
    return channel.name in CHANNEL_NAMES and channel.topic == CHANNEL_TOPIC


async def _find_or_create_by_name(
    guild: discord.Guild,
    channels: list[discord.abc.GuildChannel],
    configured_category: discord.CategoryChannel | None,
) -> discord.TextChannel:
    # If earlier runs left duplicates behind, keep the oldest (lowest snowflake
    # ID) and delete the rest.
    honeypots = sorted(
        (c for c in channels if isinstance(c, discord.TextChannel) and _looks_like_honeypot(c)),
        key=lambda c: c.id,
    )
    categories = sorted(
        (c for c in channels if isinstance(c, discord.CategoryChannel) and c.name in CATEGORY_NAMES),
        key=lambda c: c.id,
    )
    if configured_category:
        # The configured category always wins and is never treated as a duplicate.
        categories = [configured_category] + [c for c in categories if c.id != configured_category.id]

    for dup in honeypots[1:]:
        await dup.delete(reason="Duplicate honeypot channel")
        log.info("Deleted duplicate honeypot channel %s in guild '%s'", dup.id, guild.name)

    removed = {c.id for c in honeypots[1:]}
    for dup in categories[1:]:
        # Only remove the category if nothing else lives in it, so we never
        # orphan channels an admin put there.
        if any(c.category_id == dup.id and c.id not in removed for c in channels):
            log.warning(
                "Duplicate category %s in guild '%s' is not empty; leaving it",
                dup.id,
                guild.name,
            )
            continue
        await dup.delete(reason="Duplicate honeypot category")
        log.info("Deleted duplicate category %s in guild '%s'", dup.id, guild.name)

    category_name, channel_name = NAME_OPTIONS[_name_index or 0]
    category = categories[0] if categories else None

    if honeypots:
        channel = honeypots[0]
        log.info("Found honeypot channel '%s' (id=%s) by name", channel.name, channel.id)
        if configured_category and channel.category_id != configured_category.id:
            await channel.edit(category=configured_category, reason="Move honeypot channel into configured category")
            log.info("Moved honeypot channel into category %s", configured_category.id)
        return channel

    if not category:
        category = await guild.create_category(category_name)
        log.info("Created category '%s' in guild '%s'", category_name, guild.name)

    channel = await guild.create_text_channel(channel_name, category=category, topic=CHANNEL_TOPIC)
    log.info("Created honeypot channel '%s' (id=%s) in guild '%s'", channel_name, channel.id, guild.name)
    return channel


async def setup_guild(guild: discord.Guild, notify_on_leave: bool = False) -> None:
    if await leave_if_not_allowed(guild, notify=notify_on_leave):
        return
    try:
        await ensure_honeypot_channel(guild)
    except discord.Forbidden:
        log.warning("Missing permissions to set up honeypot in guild '%s'", guild.name)
    except discord.HTTPException as exc:
        log.error("HTTP error setting up guild '%s': %s", guild.name, exc)


# --- name rotation ----------------------------------------------------------

async def rotate_names() -> None:
    global _name_index
    if len(NAME_OPTIONS) < 2:
        log.info("Only one honeypot name configured; rotation disabled")
        return

    while True:
        delay = random.uniform(ROTATE_MIN_HOURS * 3600, ROTATE_MAX_HOURS * 3600)
        log.info("Next honeypot rename in %.1f hours", delay / 3600)
        await asyncio.sleep(delay)

        _name_index = ((_name_index if _name_index is not None else -1) + 1) % len(NAME_OPTIONS)
        category_name, channel_name = NAME_OPTIONS[_name_index]

        for guild_id, channel_id in list(_honeypots.items()):
            guild = bot.get_guild(guild_id)
            if guild is None:
                continue
            try:
                await _rename_guild_honeypot(guild, channel_id, category_name, channel_name)
            except discord.HTTPException as exc:
                log.error("Failed to rename honeypot in guild '%s': %s", guild.name, exc)


async def _rename_guild_honeypot(
    guild: discord.Guild, channel_id: int, category_name: str, channel_name: str
) -> None:
    try:
        channel = await guild.fetch_channel(channel_id)
    except discord.NotFound:
        log.warning("Honeypot channel %s in guild '%s' is gone; re-resolving", channel_id, guild.name)
        channel = await ensure_honeypot_channel(guild)
    if channel.name != channel_name:
        await channel.edit(name=channel_name, reason="Honeypot name rotation")
        log.info("Renamed honeypot channel to '%s' in guild '%s'", channel_name, guild.name)

    # Only rename a category we own: the configured one, or one already carrying
    # one of our rotation names. Never rename an admin's arbitrary category.
    if not channel.category_id:
        return
    category = await guild.fetch_channel(channel.category_id)
    if category.id != HONEYPOT_CATEGORY_ID and category.name not in CATEGORY_NAMES:
        return
    if category.name != category_name:
        await category.edit(name=category_name, reason="Honeypot name rotation")
        log.info("Renamed honeypot category to '%s' in guild '%s'", category_name, guild.name)


# --- events -----------------------------------------------------------------

@bot.event
async def on_ready():
    global _rotation_task
    log.info("Logged in as %s (id=%s)", bot.user, bot.user.id)
    for guild in list(bot.guilds):
        # Servers we were already in get a goodbye note in a mod channel;
        # servers that add us later (on_guild_join) are left silently.
        await setup_guild(guild, notify_on_leave=True)

    # on_ready fires again on reconnect; only ever run one rotation loop.
    if _rotation_task is None or _rotation_task.done():
        _rotation_task = asyncio.create_task(rotate_names())


@bot.event
async def on_guild_join(guild: discord.Guild):
    log.info("Joined guild '%s' (id=%s)", guild.name, guild.id)
    await setup_guild(guild)


@bot.event
async def on_guild_channel_delete(channel: discord.abc.GuildChannel):
    if _honeypots.get(channel.guild.id) != channel.id:
        return
    log.warning("Honeypot channel %s was deleted in guild '%s'; re-resolving", channel.id, channel.guild.name)
    _honeypots.pop(channel.guild.id, None)
    await setup_guild(channel.guild)


@bot.event
async def on_message(message: discord.Message):
    if message.author.bot:
        return
    if not message.guild:
        return
    if not is_allowed_guild(message.guild):
        return
    if message.channel.id != _honeypots.get(message.guild.id):
        return

    guild = message.guild
    user = message.author

    # Skip if we're already banning this user (e.g. they spammed the channel).
    key = (guild.id, user.id)
    if key in _processing:
        return
    _processing.add(key)

    try:
        log.warning(
            "Honeypot triggered by %s (id=%s) in guild '%s'",
            user,
            user.id,
            guild.name,
        )

        try:
            await guild.ban(
                user,
                reason="Honeypot channel triggered — possible compromised account",
                delete_message_seconds=DELETE_MESSAGE_SECONDS,
            )
            log.info("Banned %s from guild '%s'", user, guild.name)
        except discord.Forbidden:
            log.error("Missing ban permission in guild '%s'", guild.name)
            return
        except discord.HTTPException as exc:
            log.error("Failed to ban %s: %s", user, exc)
            return

        bans_channel = discord.utils.get(guild.text_channels, name="bans")
        if bans_channel:
            try:
                content_preview = f'\n> {message.content}' if message.content else "(no text)"
                await bans_channel.send(f"{user.name} ({user.id}) - {message.channel.name}{content_preview}")
            except discord.HTTPException as exc:
                log.error("Failed to log to #bans in guild '%s': %s", guild.name, exc)

        # Brief pause so the ban audit log entry is written before unban
        await asyncio.sleep(2)

        try:
            await guild.unban(
                user,
                reason="Automatic unban after honeypot detection — account may have been compromised",
            )
            log.info("Unbanned %s from guild '%s'", user, guild.name)
        except discord.Forbidden:
            log.error("Missing unban permission in guild '%s'", guild.name)
        except discord.HTTPException as exc:
            log.error("Failed to unban %s: %s", user, exc)
    finally:
        _processing.discard(key)


token = os.environ.get("DISCORD_TOKEN")
if not token:
    raise RuntimeError("DISCORD_TOKEN environment variable is not set")

bot.run(token)

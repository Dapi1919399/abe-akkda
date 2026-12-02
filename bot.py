import os
import re
import asyncio
import hashlib
import discord
from dotenv import load_dotenv
import time   # أضفها مع باقي الـ import فوق

async def countdown(channel, prayer):
    total = IQAMA_MINUTES.get(prayer, DEFAULT_IQAMA)
    wait = max(0, total - REMIND_BEFORE)
    left = total - wait
    target = time.time() + wait * 60
    print(f"صلاة {prayer}: سينتظر {wait} دقيقة")
    try:
        while time.time() < target:
            await asyncio.sleep(5)
        await channel.send(
            f"{MENTION} ⏳ باقي **{left}** دقائق على إقامة صلاة {prayer}",
            allowed_mentions=discord.AllowedMentions(everyone=True),
        )
    except discord.HTTPException as e:
        print("خطأ في التذكير:", e)

BAD_HASHES = {
    h.strip().lower()
    for h in [
        "20BD050CF409A23A516DE47493D1691E8E9ADB0BDF93CC1A4FE1914B378689BA",
        "3FFA990ACB86BFB73920B3D14EE60846B5289D3A36A66762F6752073A3F50FBB",
    ]
}

load_dotenv()

TOKEN = os.getenv("DISCORD_TOKEN")
LOG_CHANNEL_ID = os.getenv("LOG_CHANNEL_ID")

# ---- إعدادات تذكير الصلاة ----
PRAYER_CHANNEL_ID = int(os.getenv("PRAYER_CHANNEL_ID", 0))  # روم تذكير-الصلاة
ZMN_BOT_ID = int(os.getenv("ZMN_BOT_ID", 0))                # آيدي بوت ZMN
# الدقائق من رسالة ZMN إلى الإقامة لكل صلاة
IQAMA_MINUTES = {
    "الفجر": 20,
    "الظهر": 15,
    "العصر": 15,
    "المغرب": 8,
    "العشاء": 15,
}
DEFAULT_IQAMA = 15

REMIND_BEFORE = 5   # يرسل التذكير لما يتبقى كذا دقيقة على الإقامة

ALLOWED = {".png", ".jpg", ".jpeg", ".gif", ".webp"}

DANGEROUS = {
    ".exe", ".scr", ".bat", ".cmd", ".com", ".msi", ".jar", ".lnk",
    ".vbs", ".js", ".ps1", ".apk", ".dll", ".zip", ".rar", ".7z",
}

intents = discord.Intents.default()
intents.message_content = True
client = discord.Client(intents=intents)


async def send_log(guild, text):
    if not LOG_CHANNEL_ID:
        return
    channel = guild.get_channel(int(LOG_CHANNEL_ID))
    if channel:
        try:
            await channel.send(text)
        except discord.HTTPException:
            pass


def get_text(message):
    parts = [message.content or ""]
    for e in message.embeds:
        parts += [e.title or "", e.description or ""]
        parts += [f"{f.name} {f.value}" for f in e.fields]
    return "\n".join(parts)


MENTION = "@everyone"

async def countdown(channel, prayer):
    total = IQAMA_MINUTES.get(prayer, DEFAULT_IQAMA)
    wait = max(0, total - REMIND_BEFORE)
    print(f"صلاة {prayer}: سينتظر {wait} دقيقة")
    try:
        await asyncio.sleep(wait * 60)
        left = total - wait
        await channel.send(
            f"{MENTION} ⏳ باقي **{left}** دقائق على إقامة صلاة {prayer}",
            allowed_mentions=discord.AllowedMentions(everyone=True),
        )
    except discord.HTTPException as e:
        print("خطأ في التذكير:", e)

@client.event
async def on_ready():
    print(f"Logged in as {client.user}")


@client.event
async def on_message(message):
    if message.channel.id == PRAYER_CHANNEL_ID:
        print("رسالة في الروم من:", message.author.id, "| ZMN_ID:", ZMN_BOT_ID)

    if (
        message.guild
        and message.channel.id == PRAYER_CHANNEL_ID
        and message.author.id == ZMN_BOT_ID
    ):
        text = get_text(message)
        m = re.search(r"حان\s+(?:ال[آا]ن\s+)?وقت\s+صلاة\s+([\u0621-\u064A]+)", text)
        print("ZMN:", repr(text), "| MATCH:", m.group(1) if m else None)
        if m:
            asyncio.create_task(countdown(message.channel, m.group(1)))
        return

    # ---- كود الحماية (بدون تغيير) ----
    if message.author.bot or not message.guild:
        return
    if not message.attachments:
        return

    perms = message.author.guild_permissions
    if perms.administrator or perms.manage_messages:
        return

    for a in message.attachments:
        ext = os.path.splitext(a.filename.lower())[1]

        if ext in DANGEROUS:
            try:
                await message.delete()
            except discord.HTTPException:
                pass
            try:
                await message.author.ban(
                    reason=f"ملف خبيث: {a.filename}",
                    delete_message_seconds=3600,
                )
                await send_log(
                    message.guild,
                    f"تم حظر {message.author} ({message.author.id}) بسبب الملف {a.filename}",
                )
            except discord.HTTPException:
                await send_log(
                    message.guild,
                    f"ما قدرت أحظر {message.author} (تأكد إن رتبة البوت فوق رتبته). الملف: {a.filename}",
                )
            return

        if ext in ALLOWED and a.size < 8_000_000:
            data = await a.read()
            h = hashlib.sha256(data).hexdigest()
            print("HASH:", a.filename, h)
            if h in BAD_HASHES:
                try:
                    await message.delete()
                    await message.author.ban(
                        reason="صورة نصب معروفة",
                        delete_message_seconds=3600,
                    )
                    await send_log(message.guild, f"تم حظر {message.author} بسبب صورة نصب")
                except discord.HTTPException as e:
                    print("خطأ:", e)
                return

        if ext not in ALLOWED:
            try:
                await message.delete()
                await send_log(
                    message.guild,
                    f"حذفت ملف {a.filename} من {message.author} (بدون حظر)",
                )
            except discord.HTTPException:
                pass
            return


if not TOKEN:
    raise SystemExit("ما لقيت DISCORD_TOKEN في ملف .env")

client.run(TOKEN)
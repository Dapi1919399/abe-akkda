import os
import re
import io
import struct
import asyncio
import hashlib
import discord
from dotenv import load_dotenv
from PIL import Image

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

# ---- إعدادات فحص الصور العميق ----
MAX_SIZE = 50 * 1024 * 1024  # حد أمان فقط، الصور العادية أصغر بكثير

EXT_TO_FORMAT = {
    ".png": "PNG", ".jpg": "JPEG", ".jpeg": "JPEG",
    ".gif": "GIF", ".webp": "WEBP",
}

BAD_SIGS = [
    (b"MZ", "ملف تنفيذي Windows"),
    (b"\x7fELF", "ملف ELF"),
    (b"PK\x03\x04", "أرشيف zip/apk/jar"),
    (b"Rar!", "أرشيف rar"),
    (b"7z\xbc\xaf\x27\x1c", "أرشيف 7z"),
    (b"\xd0\xcf\x11\xe0", "ملف Office/OLE"),
]

BAD_MARKERS = [
    b"This program cannot be run in DOS mode",
    b"powershell", b"PowerShell", b"cmd.exe", b"WScript", b"<script",
    b"/bin/sh", b"/bin/bash", b"base64 -d", b"eval(",
]


def _png_trailing(data: bytes) -> int:
    pos = 8
    while pos + 8 <= len(data):
        length, ctype = struct.unpack(">I4s", data[pos:pos + 8])
        pos += 12 + length
        if ctype == b"IEND":
            return max(0, len(data) - pos)
    return -1  # ما لقينا IEND = ملف تالف


def _trailing_bytes(data: bytes, fmt: str) -> int:
    if fmt == "PNG":
        return _png_trailing(data)
    if fmt == "JPEG":
        i = data.rfind(b"\xff\xd9")
        return len(data) - (i + 2) if i != -1 else -1
    if fmt == "GIF":
        i = data.rfind(b"\x3b")
        return len(data) - (i + 1) if i != -1 else -1
    if fmt == "WEBP":
        if data[:4] != b"RIFF":
            return -1
        total = struct.unpack("<I", data[4:8])[0] + 8
        return max(0, len(data) - total)
    return 0


def inspect_image(data: bytes, filename: str):
    """يرجّع سبب الشك أو None لو الصورة سليمة."""
    ext = os.path.splitext(filename.lower())[1]
    if ext not in EXT_TO_FORMAT:
        return "امتداد غير مسموح"

    # 1) لازم تنفتح كصورة حقيقية وتطابق الامتداد
    try:
        img = Image.open(io.BytesIO(data))
        fmt = img.format
        img.verify()
    except Exception:
        return "الملف مو صورة حقيقية"
    if fmt != EXT_TO_FORMAT[ext]:
        return f"الامتداد {ext} ما يطابق النوع الحقيقي {fmt}"

    # 2) بيانات مخفية بعد نهاية الصورة
    #    (JPEG مستثنى لأن كاميرات الجوال تلصق بيانات بعده مثل Motion Photo)
    extra = _trailing_bytes(data, fmt)
    if extra == -1:
        return "بنية الصورة تالفة أو غير طبيعية"
    if fmt != "JPEG" and extra > 16:
        return f"بيانات مخفية بعد نهاية الصورة ({extra} بايت)"

    # 3) توقيعات ملفات خطيرة داخل الصورة (نتجاوز أول 16 بايت)
    body = data[16:]
    for sig, name in BAD_SIGS:
        if sig in body:
            return f"يحتوي على {name}"
    for marker in BAD_MARKERS:
        if marker in body:
            return "يحتوي على كود/سكربت مشبوه"
    return None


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

    # ---- كود الحماية ----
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

        if ext in ALLOWED:
            # حجم غير طبيعي للصور: نحذف بدون حظر
            if a.size >= MAX_SIZE:
                try:
                    await message.delete()
                    await send_log(
                        message.guild,
                        f"حذفت صورة ضخمة {a.filename} من {message.author} (بدون حظر)",
                    )
                except discord.HTTPException:
                    pass
                return

            data = await a.read()
            h = hashlib.sha256(data).hexdigest()
            print("HASH:", a.filename, h)

            # 1) صور النصب المعروفة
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

            # 2) الفحص العميق (حمولة مخفية / ملف مدمج)
            reason = await asyncio.to_thread(inspect_image, data, a.filename)
            print("INSPECT:", a.filename, "| uploaded:", a.size, "| read:", len(data), "| reason:", reason)
            if reason:
                try:
                    await message.delete()
                except discord.HTTPException:
                    pass
                try:
                    await message.author.ban(
                        reason=f"صورة مشبوهة: {reason}",
                        delete_message_seconds=3600,
                    )
                    await send_log(
                        message.guild,
                        f"تم حظر {message.author} ({message.author.id}) بسبب صورة مشبوهة: {reason} | {a.filename}",
                    )
                except discord.HTTPException:
                    await send_log(
                        message.guild,
                        f"ما قدرت أحظر {message.author} (تأكد إن رتبة البوت فوق رتبته). صورة مشبوهة: {reason} | {a.filename}",
                    )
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
import os
import re
import io
import math
import zlib
import struct
import asyncio
import hashlib
from collections import Counter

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

# توقيعات طويلة عشان ما تطلع إنذارات كاذبة بالصور الكبيرة
BAD_SIGS = [
    (b"\x7fELF\x02\x01\x01", "ملف ELF"),
    (b"\x7fELF\x01\x01\x01", "ملف ELF"),
    (b"Rar!\x1a\x07", "أرشيف rar"),
    (b"7z\xbc\xaf\x27\x1c", "أرشيف 7z"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ملف Office/OLE"),
]

BAD_MARKERS = [
    b"This program cannot be run in DOS mode",
    b"powershell", b"PowerShell", b"cmd.exe", b"WScript", b"<script",
    b"/bin/sh", b"/bin/bash", b"base64 -d", b"eval(",
]

PNG_STD = {
    b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tRNS", b"gAMA", b"cHRM", b"sRGB",
    b"iCCP", b"sBIT", b"bKGD", b"hIST", b"pHYs", b"sPLT", b"tIME", b"acTL",
    b"fcTL", b"fdAT", b"eXIf", b"tEXt", b"zTXt", b"iTXt", b"cICP",
}
B64 = re.compile(rb"[A-Za-z0-9+/=]{200,}")
JPEG_APP_OK = (b"Exif", b"JFIF", b"http://ns.adobe.com", b"ICC_PROFILE",
               b"MPF", b"Adobe", b"Photoshop", b"Ducky", b"XMP", b"Google")


def _entropy(b: bytes) -> float:
    if not b:
        return 0.0
    n = len(b)
    return -sum(c / n * math.log2(c / n) for c in Counter(b).values())


def _has_pe(data: bytes) -> bool:
    """ملف exe حقيقي: MZ + مؤشر PE صحيح (مو أي MZ عشوائي)."""
    i = data.find(b"MZ")
    while i != -1:
        if i + 0x40 <= len(data):
            off = struct.unpack("<I", data[i + 0x3C:i + 0x40])[0]
            if 0 < off < 4096 and data[i + off:i + off + 4] == b"PE\x00\x00":
                return True
        i = data.find(b"MZ", i + 1)
    return False


def _has_zip(data: bytes) -> bool:
    return b"PK\x03\x04" in data and b"PK\x05\x06" in data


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


def png_structure(data: bytes):
    """يفحص أجزاء PNG: أجزاء مخفية، نصوص مشفرة، بيانات زايدة داخل IDAT."""
    pos, ihdr, idat = 8, None, bytearray()
    while pos + 8 <= len(data):
        length, ctype = struct.unpack(">I4s", data[pos:pos + 8])
        body = data[pos + 8:pos + 8 + length]
        pos += 12 + length
        name = ctype.decode("latin1")
        if ctype == b"IHDR":
            ihdr = body
        elif ctype == b"IDAT":
            idat += body
        if ctype == b"caBX":
            # Content Credentials (C2PA): تضيفها أدوات الذكاء الاصطناعي والكاميرات
            ok = (
                length < 200_000
                and body[4:8] == b"jumb"
                and struct.unpack(">I", body[:4])[0] == len(body)
            )
            if not ok:
                return f"جزء مخفي مشبوه في الصورة (caBX, {length} بايت)"
            continue
        if ctype not in PNG_STD and length > 256:
            return f"جزء مخفي غير معروف في الصورة ({name}, {length} بايت)"
        if ctype in (b"tEXt", b"iTXt", b"zTXt", b"eXIf", b"iCCP") and length > 100_000:
            return f"جزء بيانات ضخم غير طبيعي ({name}, {length} بايت)"
        if ctype == b"tEXt" and length > 1000 and (_entropy(body) > 7.2 or B64.search(body)):
            return "نص مشفر داخل الصورة"
        if ctype == b"IEND":
            break

    if ihdr and len(ihdr) >= 13 and idat:
        w, h, depth, color = struct.unpack(">IIBB", ihdr[:10])
        ch = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}.get(color, 4)
        raw = h * (1 + (w * ch * depth + 7) // 8)
        limit = int(raw * 1.25) + 4096
        if len(idat) > limit:
            return "بيانات زايدة داخل بيانات الصورة"
        if raw < 40_000_000:  # لا نفك الصور الضخمة عشان ذاكرة الجوال
            d = zlib.decompressobj()
            try:
                d.decompress(bytes(idat), limit)
            except zlib.error:
                return "بيانات الصورة تالفة"
            if d.eof and d.unused_data:
                return "بيانات مخفية داخل بيانات الصورة"
    return None


def jpeg_structure(data: bytes):
    """يفحص أجزاء JPEG: تعليقات ضخمة وأجزاء APP غير معروفة."""
    pos = 2
    while pos + 4 <= len(data) and data[pos] == 0xFF:
        m = data[pos + 1]
        if m in (0xDA, 0xD9):
            break
        if m == 0xFF:
            pos += 1
            continue
        if 0xD0 <= m <= 0xD7 or m == 0x01:
            pos += 2
            continue
        seg_len = struct.unpack(">H", data[pos + 2:pos + 4])[0]
        body = data[pos + 4:pos + 2 + seg_len]
        if m == 0xEB and body[:2] == b"JP" and b"jumb" in body[:16] and seg_len < 70_000:
            pos += 2 + seg_len  # Content Credentials (C2PA)
            continue
        if m == 0xFE and seg_len > 1000:
            return "تعليق ضخم داخل الصورة"
        if 0xE0 <= m <= 0xEF and seg_len > 2000 and not body.startswith(JPEG_APP_OK):
            return "جزء بيانات غير معروف داخل الصورة"
        pos += 2 + seg_len
    return None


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
    extra = _trailing_bytes(data, fmt)
    if extra == -1:
        return "بنية الصورة تالفة أو غير طبيعية"
    if extra > 16:
        tail = data[-extra:]
        # صور الجوال (Motion Photo) تلصق فيديو بعد الصورة، نستثنيها
        motion = fmt == "JPEG" and (
            b"ftyp" in tail[:4096] or b"SEFH" in tail or b"MotionPhoto" in data[:200_000]
        )
        if not motion:
            return f"بيانات مخفية بعد نهاية الصورة ({extra} بايت)"

    # 3) فحص هيكل الصورة من الداخل
    r = png_structure(data) if fmt == "PNG" else jpeg_structure(data) if fmt == "JPEG" else None
    if r:
        return r

    # 4) ملفات خطيرة أو سكربتات داخل الصورة
    body = data[16:]
    if _has_pe(body):
        return "يحتوي على ملف تنفيذي Windows"
    if _has_zip(body):
        return "يحتوي على أرشيف zip/apk/jar"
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


async def punish(message, a, reason):
    """حذف الرسالة + حظر المرسل + تسجيل في اللوق."""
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

            # 2) ديسكورد قص بيانات زايدة من الصورة = محاولة تهريب
            #    (JPEG مستثنى لأن ديسكورد يشيل EXIF من صور الجوال)
            cut = a.size - len(data)
            if ext in {".png", ".gif", ".webp"} and cut > 16:
                await punish(message, a, f"بيانات زايدة قصها ديسكورد من الصورة ({cut} بايت)")
                return

            # 3) الفحص العميق (حمولة مخفية / ملف مدمج)
            reason = await asyncio.to_thread(inspect_image, data, a.filename)
            if reason:
                print("SUSPICIOUS:", a.filename, "| uploaded:", a.size, "| read:", len(data), "|", reason)
                await punish(message, a, reason)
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

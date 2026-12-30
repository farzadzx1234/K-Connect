<div align="center" dir="rtl">

# کی‌کانکت (K-Connect)

**یک برنامه رایگان و متن‌باز برای کنترل سیستم از راه دور (شبیه AnyDesk) — روی سرور شخصی خودتان**

[فارسی](README.fa.md) · [English](README.md) · [راهنمای کامل سرور](deploy/SELF_HOSTING.fa.md) · [Server Guide (EN)](deploy/SELF_HOSTING.md) · [سلب مسئولیت قانونی](DISCLAIMER.md)

![License](https://img.shields.io/badge/license-Apache--2.0-blue)
![Platform](https://img.shields.io/badge/platform-Windows%20Desktop%20%7C%20Linux%20Server-85CED1)
![Self-Hosted](https://img.shields.io/badge/server-Self--Hosted%20%2F%20No%20Central%20Server-2ea44f)

</div>

<div dir="rtl">

> **سلب مسئولیت قانونی:** کی‌کانکت یک پروژه مستقل و متن‌باز تحت مجوز [Apache License 2.0](LICENSE) است و به‌صورت **«همان‌طور که هست» (AS IS)** بدون هیچ‌گونه ضمانت منتشر شده است. این پروژه **هیچ سرور عمومی پیش‌فرض** ندارد و تمام مسئولیت راه‌اندازی سرور، استفاده، نگهداری کلیدها و رعایت قوانین بر عهده کاربر است. پیش از استفاده حتماً [DISCLAIMER.md](DISCLAIMER.md) را بخوانید.

---

## کی‌کانکت چیست؟ (توضیح ساده)

**کی‌کانکت** به شما اجازه می‌دهد صفحه‌نمایش یک کامپیوتر ویندوزی دیگر را از راه دور ببینید و کنترل کنید — دقیقاً مثل AnyDesk یا TeamViewer — ولی **کاملاً رایگان، بدون تبلیغات، بدون محدودیت زمان و بدون نیاز به ساخت اکانت.**

تفاوت اصلی کی‌کانکت در **حریم خصوصی و مالکیت کامل** است:
- **دو سیستم روی یک شبکه/وای‌فای هستند؟** مستقیم به هم وصل می‌شوند و **اصلاً نیازی به سرور نیست.**
- **می‌خواهید از طریق اینترنت وصل شوید؟** به‌جای اعتماد به سرور یک شرکت دیگر، سرور سبک کی‌کانکت را روی VPS خودتان نصب می‌کنید، لینک دعوتش را داخل برنامه می‌گذارید و مستقیم استفاده می‌کنید.
- **هیچ‌کس نمی‌تواند شما را ببیند:** حتی سرور خودتان فقط بسته‌های رمزنگاری‌شده را جابه‌جا می‌کند و هیچ دسترسی به تصویر، کلیدها، چت یا فایل‌های شما ندارد.
- **کنترل کامل دست میزبان است:** کسی که به سیستمش وصل شده‌اند هر لحظه تصمیم می‌گیرد طرف مقابل فقط صفحه را ببیند یا موس و کیبورد، صدا، کلیپ‌بورد، انتقال فایل و دسترسی به درایوها را هم داشته باشد.

### نحوه کار در ۳ قدم ساده

۱. برنامه **کی‌کانکت** را روی هر دو سیستم ویندوزی باز کنید؛ هر سیستم یک آدرس ۹ رقمی می‌گیرد.  
۲. *(فقط برای اتصال اینترنتی)* **سرور اختصاصی را روی VPS خودتان نصب کنید** و لینک دعوت `kconnect://` را در تب **سرورها** وارد کنید.  
۳. **آدرس ۹ رقمی سیستم مقصد را بزنید**، روی **اتصال** کلیک کنید و طرف مقابل درخواست را **تایید** کند.

### امکانات اصلی برنامه

- **مشاهده و کنترل روان صفحه (تا ۶۰ فریم)** با موس، کیبورد و انتقال صدای سیستم.
- **ارسال و دریافت فایل** با قابلیت ادامه انتقال قطع‌شده (دسترسی کامل به درایوها به‌صورت پیش‌فرض خاموش است و فقط با اجازه میزبان فعال می‌شود).
- **اشتراک کلیپ‌بورد**، **چت متنی**، **نقاشی روی صفحه (تخته سفید)** و **ضبط نشست در فایل MP4**.
- **پرده حریم خصوصی** (سیاه‌کردن مانیتور میزبان در اتصال بدون حضور) و **روشن‌کردن سیستم از راه دور (Wake-on-LAN)**.
- **رابط کاربری دوزبانه:** فارسی کامل (`RTL`) و انگلیسی (`LTR`) با پوسته روشن و تیره.

---

## تصاویر برنامه

| صفحه اصلی — فارسی (حالت تیره) | صفحه اصلی — فارسی (حالت روشن) |
| :---: | :---: |
| ![صفحه اصلی فارسی تیره](docs/screenshots/home-fa-dark.png) | ![صفحه اصلی فارسی روشن](docs/screenshots/home-fa-light.png) |

| صفحه اصلی — انگلیسی (حالت تیره) | تنظیمات و فایروال خودکار |
| :---: | :---: |
| ![صفحه اصلی انگلیسی](docs/screenshots/home-en-dark.png) | ![تنظیمات برنامه](docs/screenshots/settings-fa-dark.png) |

| انتقال فایل دوپنلی | کشف دستگاه‌ها در شبکه محلی |
| :---: | :---: |
| ![انتقال فایل](docs/screenshots/files-fa-dark.png) | ![کشف شبکه محلی](docs/screenshots/lan-fa-dark.png) |

---

## آموزش ساده نصب سرور اختصاصی (`kconnect-server`)

> راهنمای تفصیلی فارسی: [deploy/SELF_HOSTING.fa.md](deploy/SELF_HOSTING.fa.md)

### ۱. باز کردن پورت‌ها روی سرور مجازی (VPS)

| پورت | پروتکل | کاربرد | دسترسی |
| :--- | :--- | :--- | :--- |
| `7443` | TCP | برقراری ارتباط و انتقال رمزنگاری‌شده | عمومی |
| `3478` | UDP | کمک به اتصال مستقیم دو سیستم روی اینترنت | عمومی |
| `7445` | TCP | بررسی سلامت سرور (`/healthz`) | فقط داخل سرور (`127.0.0.1`) |

</div>

```bash
sudo ufw allow 7443/tcp
sudo ufw allow 3478/udp
```

<div dir="rtl">

### ۲. روش اول — نصب سریع با Docker (پیشنهادی)

</div>

```bash
git clone https://github.com/farzadzx1234/K-Connect.git
cd K-Connect
docker compose -f deploy/docker-compose.yml up -d --build
```

<div dir="rtl">

گرفتن لینک دعوت `kconnect://` و QR کد (به‌جای `relay.example.com` دامنه یا IP عمومی سرورتان را بگذارید):

</div>

```bash
docker compose -f deploy/docker-compose.yml exec kconnect-server \
  kconnect-server invite --host relay.example.com --name "My Relay"
```

<div dir="rtl">

### ۳. روش دوم — نصب مستقیم روی لینوکس (`systemd`)

</div>

```bash
cargo build --release --locked -p kconnect-server
sudo install -m 0755 target/release/kconnect-server /usr/local/bin/kconnect-server

sudo useradd --system --home-dir /var/lib/kconnect --shell /usr/sbin/nologin kconnect
sudo mkdir -p /var/lib/kconnect /etc/kconnect
sudo chown kconnect:kconnect /var/lib/kconnect
sudo chmod 0700 /var/lib/kconnect

sudo cp deploy/kconnect-server.service /etc/systemd/system/kconnect-server.service
sudo systemctl daemon-reload
sudo systemctl enable --now kconnect-server

sudo -u kconnect kconnect-server invite --host relay.example.com --name "My Relay"
```

<div dir="rtl">

### ۴. اضافه کردن سرور داخل برنامه ویندوز

۱. برنامه **کی‌کانکت** را باز کنید و به تب **سرورها** بروید.  
۲. لینک دعوت `kconnect://...` را بچسبانید (یا اطلاعات را دستی وارد کنید).  
۳. روی **افزودن سرور** → **آزمایش اتصال** → **فعال‌سازی** بزنید.

### ۵. دستورات پرکاربرد مدیریت سرور

</div>

```bash
# عوض کردن توکن دسترسی (اگر لینک دعوت لو رفت؛ نشست‌های فعال قطع نمی‌شوند)
kconnect-server rotate-token --host relay.example.com

# تغییر حالت به باز (پیش‌فرض private است)
kconnect-server serve --mode open

# بررسی سلامت سرور
curl -s http://127.0.0.1:7445/healthz
```

<div dir="rtl">

> **نکته مهم:** از پوشه `/var/lib/kconnect` (`cert.pem`، `key.pem`، `token.hash`، `invite.token`) بکاپ امن بگیرید. اگر فایل‌های گواهی حذف شوند، اثر انگشت سرور تغییر می‌کند و باید لینک دعوت جدید به کاربران بدهید.

---

## ساخت نسخه ویندوز از سورس‌کد

**پیش‌نیازها:** ویندوز ۱۰/۱۱، `Rust >= 1.89.0` (MSVC)، `Node.js >= 20` و `WebView2 Runtime`.

</div>

```powershell
# ۱. ساخت رابط کاربری
npm --prefix apps/desktop ci
npm --prefix apps/desktop run build

# ۲. ساخت فایل اجرایی ویندوز
cargo build --release -p kconnect-desktop
# خروجی: target\release\kconnect-desktop.exe
```

<div dir="rtl">

### اجرای تست‌ها

</div>

```powershell
cargo test --workspace --lib
cargo test -p kconnect-proto --test adversarial_wire
```

<div dir="rtl">

---

## جزئیات فنی، معماری و امنیت (بخش تخصصی)

> مستندات کامل پروتکل و مدل تهدید: [docs/PROTOCOL.md](docs/PROTOCOL.md) · [docs/SECURITY.md](docs/SECURITY.md)

### رمزنگاری ترکیبی چندلایه (Defense-in-Depth)

- **لایه ۱ (کلاینت ↔ سرور):** پروتکل `PQ-TLS 1.3` (`X25519MLKEM768` در صورت پشتیبانی) با پین‌کردن هش ۳۲ بایتی کلید عمومی سرور (`BLAKE3(SPKI_DER)`).
- **لایه ۲ (نشست سرتاسری کاربر ↔ کاربر):**
  - تبادل کلید ترکیبی پسا-کوانتومی: `X25519 + ML-KEM-768`
  - امضای هویت دوگانه: `Ed25519 + ML-DSA-65`
  - رمزنگاری AEAD: `ChaCha20-Poly1305` / `AES-256-GCM`
  - کد امنیت ۳۰ رقمی (SAS) و مسدودسازی خودکار در صورت تغییر کلید هویت (TOFU)
- **رله بدون دانش (Zero-Knowledge Blind Relay):** سرور صرفاً فریم‌های رمزنگاری‌شده لایه ۲ را فوروارد می‌کند و هیچ کلید نشستی ندارد.

### اولویت مسیر انتقال و پایپ‌لاین مدیا

۱. **LAN Direct TCP (`7446`)** همراه با بیکن‌های امضاشده کشف محلی (`UDP 7444`, `Ed25519 + ML-DSA-65`).  
۲. **WAN Direct P2P QUIC** (مبتنی بر `quinn` با کنترل ازدحام `BBR`، پنجره‌های `8 MiB / 16 MiB` و STUN-lite UDP).  
۳. **Blind Relay Fallback (`7443/tcp`)** روی بستر PQ-TLS.

- **کپچر صفحه:** `DXGI Desktop Duplication` با تایمر با دقت بالا (`CREATE_WAITABLE_TIMER_HIGH_RESOLUTION`)، استخر بازیافت ۳‌بافره و fallback خودکار به **`GDI BitBlt`** برای لپ‌تاپ‌های دوگرافیکی (Optimus).
- **انکودر ویدیو:** شتاب سخت‌افزاری GPU H.264 از طریق Windows Media Foundation (`AMD AMF` / `NVIDIA NVENC` / `Intel QuickSync`) با بررسی همه‌ی آداپتورها، تبدیل موازی ۲ردیفه `BGRA → NV12`، حالت `LowDelayVBR` تا `24 Mbps` و fallback شفاف به **OpenH264** چنداسلایسی.
- **صدا:** کدک pure-Rust کم‌تاخیر **Opus** (`rusty-opus`، استریو `48 kHz` با نرخ `64 kbps`) و پشتیبانی عقب‌رو از PCM.
- **ایزوله‌سازی کیبورد:** هوک سطح سیستم‌عامل `WH_KEYBOARD_LL` روی ترد مستقل `GetMessageW` / `WM_QUIT` با کلید خروج امن **`Ctrl+Alt+Shift+Esc`**.
- **انتقال فایل و تونل:** انتقال تکه‌ای کانال ۵ با بررسی `BLAKE3` (تکه‌ای و کل فایل)، ادامه از `.part`، مسدودسازی symlink/reparse point، نام‌های رزروشده ویندوز، مسدودسازی نوشتن در مسیرهای سیستمی و حفاظت کامل SSRF در تونل پورت کانال ۸.

### نمودار معماری

</div>

```mermaid
flowchart LR
    A["Controller Desktop (Windows)"] -- "1. LAN Direct TCP :7446" --> B["Host Desktop (Windows)"]
    A -- "2. WAN P2P QUIC (BBR)" --> B
    A -. "PQ-TLS :7443 (Signaling / Blind Relay)" .-> S["Self-Hosted kconnect-server"]
    B -. "PQ-TLS :7443 (Signaling / Blind Relay)" .-> S
    A -. "UDP STUN-lite :3478" .-> S
    B -. "UDP STUN-lite :3478" .-> S
```

<div dir="rtl">

### ساختار پروژه (Workspace)

| مسیر | توضیح |
| :--- | :--- |
| `crates/kconnect-proto` | پروتکل باینری، لینک دعوت، مجوزها و اعتبارسنجی مسیر و SSRF |
| `crates/kconnect-crypto` | هندشیک ترکیبی پسا-کوانتومی، AEAD و ذخیره‌سازی امن DPAPI |
| `crates/kconnect-server` | سرور سیگنالینگ PQ-TLS، STUN-lite و رله بدون دانش |
| `crates/kconnect-core` | موتور نشست، لایه‌های انتقال (`LAN` / `QUIC` / `Relay`)، انتقال فایل و تونل |
| `crates/kconnect-win-media` | کپچر DXGI/GDI، انکودر GPU H.264 و OpenH264، صدای Opus و `WH_KEYBOARD_LL` |
| `crates/kconnect-win-service` | سرویس اختیاری سطح `SYSTEM` ویندوز برای پشتیبانی از UAC |
| `apps/desktop` | کلاینت دسکتاپ با Tauri v2 و React/TypeScript |
| `deploy/` | فایل‌های `Dockerfile`، `docker-compose.yml`، `systemd` و راهنماها |
| `docs/` | مستندات پروتکل، امنیت و اسکرین‌شات‌ها |

---

## مجوز و مسائل قانونی

این پروژه تحت مجوز **[Apache License 2.0](LICENSE)** منتشر شده است.  
مطالعه **[DISCLAIMER.md](DISCLAIMER.md)**، **[SECURITY.md](SECURITY.md)**، **[CONTRIBUTING.md](CONTRIBUTING.md)** و **[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)** الزامی است.

**استفاده تنها روی دستگاه‌ها و شبکه‌هایی مجاز است که مالک آن هستید یا اجازه صریح دارید. سازندگان هیچ ضمانت یا مسئولیتی بر عهده نمی‌گیرند.**

</div>

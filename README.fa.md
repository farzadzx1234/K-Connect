<div align="center" dir="rtl">

<img src="docs/screenshots/hero-banner.jpg" alt="بنر معرفی کی‌کانکت" width="100%" />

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

- **مشاهده و کنترل روان و شفاف صفحه (تا ۶۰ فریم)** با کیفیت متنی بالا، صدای سیستم، موس و کیبورد و تنظیم هوشمند کیفیت روی شبکه محلی و رله.
- **دو قالب رابط کاربری قابل انتخاب:** تغییر آنی بین قالب‌های **جزیره شناور (Floating Island)** و **استودیو پرسلن (Porcelain Studio)** در تنظیمات همراه با شیشه مایع دولایه و ظاهر بومی ویندوز.
- **اتصال مجدد آنی هنگام روشن/خاموش کردن VPN یا تغییر شبکه:** احراز هویت رمزنگاری‌شده جایگزینی اتصال قدیمی (بدون خطای «شناسه دستگاه فعال است»).
- **ارسال و دریافت فایل** با قابلیت ادامه انتقال قطع‌شده (دسترسی کامل به درایوها به‌صورت پیش‌فرض خاموش است و فقط با اجازه میزبان فعال می‌شود).
- **اشتراک کلیپ‌بورد**، **چت متنی**، **نقاشی روی صفحه (تخته سفید)** و **ضبط نشست در فایل MP4**.
- **پرده حریم خصوصی** (سیاه‌کردن مانیتور میزبان در اتصال بدون حضور) و **روشن‌کردن سیستم از راه دور (Wake-on-LAN)**.
- **رابط کاربری دوزبانه با فونت آفلاین:** فارسی کامل (`RTL` با فونت `Vazirmatn`) و انگلیسی (`LTR` با فونت آفلاین `Gsans`) در پوسته روشن و تیره.

---

## تصاویر برنامه

| قالب ۱: جزیره شناور — انگلیسی (حالت تیره) | قالب ۱: جزیره شناور — فارسی (حالت تیره) |
| :---: | :---: |
| ![جزیره شناور انگلیسی تیره](docs/screenshots/floating-island-en-dark.png) | ![جزیره شناور فارسی تیره](docs/screenshots/floating-island-fa-dark.png) |

| قالب ۱: جزیره شناور — انگلیسی (حالت روشن) | قالب ۱: جزیره شناور — فارسی (حالت روشن) |
| :---: | :---: |
| ![جزیره شناور انگلیسی روشن](docs/screenshots/floating-island-en-light.png) | ![جزیره شناور فارسی روشن](docs/screenshots/floating-island-fa-light.png) |

| قالب ۲: استودیو پرسلن — انگلیسی (حالت روشن) | قالب ۲: استودیو پرسلن — فارسی (حالت روشن) |
| :---: | :---: |
| ![استودیو پرسلن انگلیسی روشن](docs/screenshots/porcelain-studio-en-light.png) | ![استودیو پرسلن فارسی روشن](docs/screenshots/porcelain-studio-fa-light.png) |

| قالب ۲: استودیو پرسلن — انگلیسی (حالت تیره) | پنجره درخواست ورودی شیشه مایع |
| :---: | :---: |
| ![استودیو پرسلن انگلیسی تیره](docs/screenshots/porcelain-studio-en-dark.png) | ![پنجره درخواست ورودی](docs/screenshots/incoming-modal-en-dark.png) |

| نوار شناور نشست فعال و پیام کیبورد | تنظیمات و انتخاب قالب (فارسی تیره) |
| :---: | :---: |
| ![نوار شناور نشست فعال](docs/screenshots/session-toolbar-en-dark.png) | ![تنظیمات برنامه](docs/screenshots/settings-fa-dark.png) |

| کشف دستگاه‌ها در شبکه محلی | انتقال فایل دوپنلی |
| :---: | :---: |
| ![کشف شبکه محلی](docs/screenshots/lan-fa-dark.png) | ![انتقال فایل](docs/screenshots/files-fa-dark.png) |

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

- **کپچر صفحه:** `DXGI Desktop Duplication` با اسلات آخرین فریم (`<= 1` فریم تاخیر صف)، تایمر دقیق `HighResTimer` (`CREATE_WAITABLE_TIMER_HIGH_RESOLUTION`)، استخر بازیافت ۳‌بافره، fallback به **`GDI BitBlt`** با کش‌کردن `HDC`/`HBITMAP` برای لپ‌تاپ‌های دوگرافیکی، و ارسال فوری فریم کلیدی (IDR) روی دسکتاپ ثابت هنگام دریافت `RequestKeyframe`.
- **پایپ‌لاین ویدیو و دقت رنگ:** انکودر ناهمگام GPU H.264 ویندوز (`AMD AMF` / `NVIDIA NVENC` / `Intel QuickSync`) با زمان‌بندی `HighResTimer` (حذف گام ۱۵.۶ میلی‌ثانیه‌ای خواب ویندوز) همراه با **OpenH264** (`ScreenContentRealTime` برای وضوح بالای متون)، همگام‌سازی کامل فضای رنگ **ITU-R BT.601 limited-range** در کل مسیر، رندر `WebCodecs` (`prefer-hardware` → `no-preference` → `prefer-software`) به همراه شیدر WebGL2 بدون کپی اضافی (`"KCYV"`), تطبیق خودکار AIMD برای بیت‌ریت/فریم‌ریت/رزولوشن (تا عرض `2560`/`3840` روی LAN/P2P سریع)، تشخیص فشار ارسال تکی در QUIC و فلاش دسته‌ای محدود (`<= 16` بسته) در رله سرور.
- **اتصال مجدد آنی در تغییر VPN و شبکه:** پروتکل احراز هویت جایگزینی `CAP_AUTH_TAKEOVER` (`0x80`) با چالش امضاشده `Ed25519` (`kconnect-takeover-v1`) برای حذف فوری اتصال مرده همان دستگاه، `TCP Keepalive` سرور (`15s` بیکاری / `5s` بازه) و `idle_timeout` ۴۵ ثانیه‌ای، پایش `Ping 8s / Pong 4s` در کلاینت، تایم‌اوت `4s`/`5s` اتصال و TLS، و پایشگر تغییر رابط شبکه IPv4 هر `1.5s`.
- **رابط کاربری دسکتاپ و دسترس‌پذیری:** دو قالب ذخیره‌شونده (**جزیره شناور** و **استودیو پرسلن**)، شیشه مایع دولایه در پنجره درخواست ورودی و نوار شناور نشست فعال (`Ctrl+Alt+Shift+Esc`)، ظاهر بومی ویندوز، پشتیبانی از `prefers-reduced-transparency` / `prefers-reduced-motion` و فونت‌های آفلاین `Gsans` و `Vazirmatn`.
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

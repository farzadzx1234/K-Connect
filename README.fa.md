<div align="center" dir="rtl">

# کی‌کانکت (K-Connect)

**نرم‌افزار ریموت دسکتاپ رایگان، متن‌باز و خودمیزبان با رمزنگاری ترکیبی پسا-کوانتومی**

[فارسی](README.fa.md) · [English](README.md) · [راهنمای کامل سرور](deploy/SELF_HOSTING.fa.md) · [Server Guide (EN)](deploy/SELF_HOSTING.md) · [سلب مسئولیت قانونی](DISCLAIMER.md)

![License](https://img.shields.io/badge/license-Apache--2.0-blue)
![Platform](https://img.shields.io/badge/platform-Windows%20Desktop%20%7C%20Linux%20Server-85CED1)
![Crypto](https://img.shields.io/badge/crypto-Hybrid%20PQC%20(ML--KEM--768%20%2B%20ML--DSA--65)-2ea44f)
![Relay](https://img.shields.io/badge/relay-Zero--Knowledge%20%2F%20Self--Hosted-143639)

</div>

<div dir="rtl">

> **سلب مسئولیت قانونی:** کی‌کانکت یک پروژه کاملاً مستقل و متن‌باز تحت مجوز [Apache License 2.0](LICENSE) است و به‌صورت **«همان‌طور که هست» (AS IS)** بدون هیچ‌گونه ضمانت منتشر شده است. این پروژه **هیچ سرور پیش‌فرض عمومی** ندارد. تمام مسئولیت نصب، میزبانی سرور، استفاده، نگهداری کلیدها و رعایت قوانین بر عهده کاربر است و سازندگان هیچ مسئولیتی در قبال استفاده‌های بعدی یا خسارت‌های احتمالی ندارند. پیش از استفاده حتماً [DISCLAIMER.md](DISCLAIMER.md) را مطالعه کنید.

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

## ویژگی‌های کلیدی

- **کاملاً خودمیزبان و بدون سرور مرکزی:** هیچ سرور خارجی یا اکانت اجباری داخل برنامه هاردکد نشده است. سورس سرور (`kconnect-server`) را روی سرور مجازی (VPS) خودتان نصب می‌کنید و لینک دعوت `kconnect://` یا QR کد آن را به کلاینت می‌دهید.
- **رمزنگاری ترکیبی پسا-کوانتومی (دفاع چندلایه):**
  - **لایه ۱ (ارتباط با سرور):** PQ-TLS 1.3 همراه با پین کلید عمومی سرور (`BLAKE3(SPKI_DER)`).
  - **لایه ۲ (نشست سرتاسری کاربر به کاربر):** تبادل کلید `X25519 + ML-KEM-768`، امضای دوگانه `Ed25519 + ML-DSA-65`، رمزنگاری `ChaCha20-Poly1305` / `AES-256-GCM`، کد امنیت ۳۰ رقمی (SAS) و هشدار تغییر کلید (TOFU).
  - **رله بدون دانش (Blind Relay):** حتی در زمان عبور از سرور واسط، سرور هیچ کلیدی برای رمزگشایی تصویر یا ورودی ندارد.
- **اولویت هوشمند مسیر اتصال:**
  1. **اتصال مستقیم شبکه محلی (LAN Direct TCP: 7446)** + کشف خودکار (UDP: 7444) بدون نیاز به سرور.
  2. **اتصال مستقیم اینترنتی (WAN P2P QUIC)** با کنترل ازدحام `BBR` و STUN-lite.
  3. **رله امن بدون دانش (TCP: 7443)** به‌عنوان مسیر پشتیبان.
- **موتور تصویر و صدای کم‌تاخیر:**
  - انکودر سخت‌افزاری **GPU H.264** (`AMD AMF` / `NVIDIA NVENC` / `Intel QuickSync`) با بررسی همه آداپتورها و fallback خودکار به **OpenH264**.
  - کپچر **DXGI Desktop Duplication** با تایمر دقیق ۶۰ فریم و fallback خودکار به **GDI `BitBlt`** (مناسب لپ‌تاپ‌های دوگرافیکی).
  - فشرده‌سازی صدای کم‌تاخیر **Opus** (نسخه pure-Rust با `64 kbps`).
- **ابزارهای کامل و تحت کنترل میزبان:**
  - مدیریت زنده مجوزها **فقط توسط میزبان** (مشاهده/تعاملی، موس و کیبورد، صدا، کلیپ‌بورد، انتقال فایل، دسترسی کامل درایوها، پرده حریم خصوصی و تونل شبکه).
  - ایزوله‌سازی کیبورد روی سیستم کنترل‌کننده (`WH_KEYBOARD_LL`) همراه با کلید خروج امن **`Ctrl+Alt+Shift+Esc`**.
  - انتقال فایل دوپنلی قابل ازسرگیری با بررسی یکپارچگی `BLAKE3` (پیش‌فرض محدود به `shared_files`؛ دسترسی کامل درایوها پیش‌فرض خاموش و تحت اجازه میزبان با محافظت از نوشتن در مسیرهای سیستمی ویندوز).
  - دکمه **تنظیم خودکار فایروال ویندوز**، چت رمزنگاری‌شده، تخته سفید، ضبط محلی MP4، تونل پورت (با مسدودسازی SSRF)، Wake-on-LAN و سرویس اختیاری سطح SYSTEM ویندوز.
- **رابط کاربری دوزبانه:** فارسی خالص (`RTL` با فونت `Vazirmatn`) و انگلیسی (`LTR`) با پوسته روشن و تیره و تم رنگی **Aqua Splash (`#85CED1`)**.

---

## آموزش کامل نصب و راه‌اندازی سرور اختصاصی (`kconnect-server`)

> راهنمای تفصیلی فارسی: [deploy/SELF_HOSTING.fa.md](deploy/SELF_HOSTING.fa.md)

### ۱. پورت‌های مورد نیاز فایروال روی VPS

| پورت | پروتکل | کاربرد | دسترسی |
| :--- | :--- | :--- | :--- |
| `7443` | TCP | سیگنالینگ PQ-TLS و رله امن بدون دانش | عمومی (Public) |
| `3478` | UDP | پروب STUN-lite برای تشخیص آدرس/پورت عمومی | عمومی (Public) |
| `7445` | TCP | وضعیت سلامت سرور (`/healthz`) | فقط لوکال (`127.0.0.1`) |

</div>

```bash
sudo ufw allow 7443/tcp
sudo ufw allow 3478/udp
```

<div dir="rtl">

### ۲. روش اول — نصب سریع با Docker Compose (پیشنهادی)

</div>

```bash
git clone https://github.com/farzadzx1234/K-Connect.git
cd K-Connect
docker compose -f deploy/docker-compose.yml up -d --build
```

<div dir="rtl">

نمایش لینک دعوت `kconnect://` و QR کد در ترمینال (`relay.example.com` را با دامنه یا IP عمومی سرورتان جایگزین کنید):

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

### ۴. افزودن سرور به برنامه ویندوز

۱. برنامه **کی‌کانکت** را باز کنید و به تب **سرورها** بروید.  
۲. لینک دعوت `kconnect://...` خروجی سرور را بچسبانید (یا اطلاعات سرور را دستی وارد کنید).  
۳. روی **افزودن سرور** → **آزمایش اتصال** → **فعال‌سازی** کلیک کنید.

### ۵. دستورات کاربردی مدیریت سرور

</div>

```bash
# تغییر توکن دسترسی (اگر لینک دعوت لو رفت؛ نشست‌های فعال قطع نمی‌شوند)
kconnect-server rotate-token --host relay.example.com

# تغییر حالت دسترسی به باز (پیش‌فرض private است)
kconnect-server serve --mode open

# بررسی وضعیت سلامت محلی سرور
curl -s http://127.0.0.1:7445/healthz
```

<div dir="rtl">

> **هشدار پشتیبان‌گیری:** از مسیر `/var/lib/kconnect` (فایل‌های `cert.pem`، `key.pem`، `token.hash`، `invite.token`) به‌صورت امن نسخه پشتیبان بگیرید. اگر `cert.pem`/`key.pem` حذف شوند، کلید پین‌شده (`spk`) تغییر می‌کند و کلاینت‌ها باید دوباره لینک دعوت جدید بگیرند.

---

## ساخت نسخه ویندوز از سورس‌کد

**پیش‌نیازها:** ویندوز ۱۰/۱۱، `Rust >= 1.89.0` (MSVC)، `Node.js >= 20` و `WebView2 Runtime`.

</div>

```powershell
# ۱. بیلد فرانت‌اند
npm --prefix apps/desktop ci
npm --prefix apps/desktop run build

# ۲. بیلد فایل اجرایی ویندوز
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

## مجوز و مسائل قانونی

این پروژه تحت مجوز **[Apache License 2.0](LICENSE)** منتشر شده است.  
مطالعه **[DISCLAIMER.md](DISCLAIMER.md)**، **[SECURITY.md](SECURITY.md)**، **[CONTRIBUTING.md](CONTRIBUTING.md)** و **[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)** الزامی است.

**استفاده از این پروژه تنها روی دستگاه‌ها و شبکه‌هایی که مالک آن هستید یا مجوز صریح دارید مجاز است و سازندگان هیچ مسئولیتی بابت استفاده از آن نمی‌پذیرند.**

</div>

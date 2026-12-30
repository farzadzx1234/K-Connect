<div dir="rtl">

# راهنمای کامل نصب و خودمیزبانی `kconnect-server`

`kconnect-server` یک سرور سبک، بدون دانش (Zero-Knowledge) برای سیگنالینگ PQ-TLS، کشف آدرس عمومی (STUN-lite) و رله رمزنگاری‌شده برای کی‌کانکت است. این سرور **هرگز** کلیدهای رمزنگاری نشست کاربر به کاربر (لایه ۲) را دریافت یا ذخیره نمی‌کند و **هیچ** ترافیکی را رمزگشایی نمی‌کند.

---

## ۱. نیازمندی‌های شبکه و فایروال

| پورت | پروتکل | کاربرد | نوع دسترسی |
| :--- | :--- | :--- | :--- |
| `7443` | TCP | سیگنالینگ PQ-TLS 1.3 و رله امن بدون دانش | عمومی |
| `3478` | UDP | پروب بی‌حالت STUN-lite برای ارتباط مستقیم P2P | عمومی |
| `7445` | TCP | اندپوینت وضعیت سلامت (`/healthz`) | فقط `127.0.0.1` |

باز کردن پورت‌ها در فایروال `ufw` (یا پنل فایروال سرور مجازی):

</div>

```bash
sudo ufw allow 7443/tcp
sudo ufw allow 3478/udp
```

<div dir="rtl">

---

## ۲. روش اول: نصب با Docker Compose (پیشنهادی)

از ریشه مخزن اجرا کنید:

</div>

```bash
docker compose -f deploy/docker-compose.yml up -d --build
```

<div dir="rtl">

در اولین اجرا، سرور به‌صورت خودکار داخل والیوم `kconnect_data` (مسیر `/var/lib/kconnect`) این فایل‌ها را می‌سازد:
- `cert.pem` و `key.pem` (با مجوز `0600`) — هویت TLS که هش ۳۲ بایتی `spk` (`BLAKE3(SPKI_DER)`) از آن محاسبه می‌شود.
- `token.hash` و `invite.token` (با مجوز `0600`) — در حالت پیش‌فرض `private`.

ساخت و نمایش لینک دعوت `kconnect://` و QR کد (`relay.example.com` را با دامنه یا IP عمومی خودتان جایگزین کنید):

</div>

```bash
docker compose -f deploy/docker-compose.yml exec kconnect-server \
  kconnect-server invite --host relay.example.com --name "My Relay"
```

<div dir="rtl">

مشاهده لاگ و وضعیت:

</div>

```bash
docker compose -f deploy/docker-compose.yml logs -f
docker compose -f deploy/docker-compose.yml ps
```

<div dir="rtl">

---

## ۳. روش دوم: نصب مستقیم روی لینوکس با `systemd`

۱. ساخت باینری `release` (نیازمند Rust `>= 1.89.0`، `cmake` و `pkg-config`):

</div>

```bash
cargo build --release --locked -p kconnect-server
sudo install -m 0755 target/release/kconnect-server /usr/local/bin/kconnect-server
```

<div dir="rtl">

۲. ساخت کاربر سیستمی غیرروت و پوشه‌ها:

</div>

```bash
sudo useradd --system --home-dir /var/lib/kconnect --shell /usr/sbin/nologin kconnect
sudo mkdir -p /var/lib/kconnect /etc/kconnect
sudo chown kconnect:kconnect /var/lib/kconnect
sudo chmod 0700 /var/lib/kconnect
```

<div dir="rtl">

۳. (اختیاری) ساخت فایل تنظیمات `/etc/kconnect/server.toml`:

</div>

```toml
listen_addr = "0.0.0.0:7443"
udp_stun_addr = "0.0.0.0:3478"
health_addr = "127.0.0.1:7445"
data_dir = "/var/lib/kconnect"
access_mode = "private" # یا "open"
public_host = "relay.example.com"
server_name = "My Relay"
max_conns_per_ip = 8
```

<div dir="rtl">

۴. نصب و فعال‌سازی سرویس امن‌سازی‌شده `systemd`:

</div>

```bash
sudo cp deploy/kconnect-server.service /etc/systemd/system/kconnect-server.service
sudo systemctl daemon-reload
sudo systemctl enable --now kconnect-server
sudo systemctl status kconnect-server
```

<div dir="rtl">

۵. دریافت لینک دعوت و QR کد:

</div>

```bash
sudo -u kconnect kconnect-server invite --host relay.example.com
```

<div dir="rtl">

۶. بررسی سلامت سرور:

</div>

```bash
curl -s http://127.0.0.1:7445/healthz
```

<div dir="rtl">

---

## ۴. حالت‌های دسترسی: `private` و `open`

- **`private` (پیش‌فرض و پیشنهادی):** فقط کلاینت‌هایی که توکن دسترسی معتبر دارند اجازه ثبت‌نام روی سرور را دارند.
- **`open`:** هر کلاینتی که لینک `kconnect://` (و هش `spk`) را داشته باشد بدون نیاز به توکن متصل می‌شود. محدودیت نرخ درخواست (Rate Limit) همچنان فعال است.

تغییر حالت:
- **TOML:** مقدار `access_mode = "open"` در `/etc/kconnect/server.toml`
- **Env:** مقدار `KCONNECT_ACCESS_MODE=open`
- **CLI:** اجرای `kconnect-server serve --mode open`

---

## ۵. چرخش (تغییر) توکن دسترسی

اگر لینک دعوت سرور لو رفت، توکن را بلافاصله عوض کنید (سرور در حال اجرا ظرف چند ثانیه فایل جدید را بدون قطع نشست‌های فعال بارگذاری می‌کند):

- **Docker:**

</div>

```bash
docker compose -f deploy/docker-compose.yml exec kconnect-server \
  kconnect-server rotate-token --host relay.example.com
```

<div dir="rtl">

- **systemd:**

</div>

```bash
sudo -u kconnect kconnect-server rotate-token --host relay.example.com
```

<div dir="rtl">

---

## ۶. پشتیبان‌گیری و حفظ کلید `spk`

کلاینت‌ها هش `spk = BLAKE3(SPKI_DER)` سرور شما را پین می‌کنند. اگر فایل‌های `cert.pem` و `key.pem` پاک شوند و دوباره ساخته شوند، کلاینت‌ها برای امنیت (مقابله با MITM) اتصال را رد می‌کنند تا دوباره دعوت جدید دریافت کنند.

از این ۴ فایل در `/var/lib/kconnect` نسخه پشتیبان امن بگیرید:
- `cert.pem`
- `key.pem` (محرمانه، دسترسی `0600`)
- `token.hash`
- `invite.token`

</div>

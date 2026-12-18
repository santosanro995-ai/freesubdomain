# FreeSub

Layanan subdomain gratis berbasis Node.js. Server mendaftarkan nama acak, menyimpan hash token, meneruskan HTTP melalui tunnel agent, dan menampilkan halaman offline saat agent atau aplikasi lokal tidak tersedia.

## Jalankan lokal

Memerlukan Node.js 20 atau lebih baru; tidak ada dependency npm eksternal.

```powershell
npm start
```

Buka `http://127.0.0.1:8080`. Untuk menjalankan tes:

```powershell
npm test
```

Server menyimpan data ke `data/subdomains.json` secara default. Atur `BASE_DOMAIN`, `PUBLIC_HOST`, `PORT`, `LISTEN_HOST`, atau `DATA_FILE` lewat environment sesuai kebutuhan.

## Login Google dan GitHub

Pembuatan subdomain wajib login. Buat OAuth client pada masing-masing provider dan daftarkan callback URL berikut:

- Google: `https://freesubdomain.icodedevs.biz.id/auth/google/callback`
- GitHub: `https://freesubdomain.icodedevs.biz.id/auth/github/callback`

Google meminta scope `openid email profile`; verifikasi email harus aktif. GitHub meminta scope `read:user user:email`; alamat email utama yang terverifikasi digunakan jika tersedia. Masukkan kredensial OAuth hanya di environment server:

```text
AUTH_BASE_URL=https://freesubdomain.icodedevs.biz.id
GOOGLE_CLIENT_ID=...
GOOGLE_CLIENT_SECRET=...
GITHUB_CLIENT_ID=...
GITHUB_CLIENT_SECRET=...
```

Login provider yang belum dikonfigurasi akan tampil nonaktif. Secret OAuth tidak pernah dikirim ke browser. Session cookie `HttpOnly`, `SameSite=Lax`, berlaku tujuh hari; session saat ini disimpan di memori server sehingga restart service meminta pengguna login lagi.

## Deploy VPS dan Cloudflare

1. Pastikan zona `icodecloud.biz.id` dikelola di Cloudflare. Buat DNS record `A` bernama `*` menuju IPv4 VPS dan aktifkan proxy Cloudflare.
2. Arahkan `freesubdomain.icodedevs.biz.id` ke VPS juga. Domain ini mungkin berada di zona Cloudflare yang berbeda.
3. Buat **Cloudflare Origin Certificate** terpisah di masing-masing zona: satu untuk `freesubdomain.icodedevs.biz.id`, satu untuk `*.icodecloud.biz.id`. Simpan certificate dan private key masing-masing sebagai `/etc/caddy/certs/portal-origin.pem`, `/etc/caddy/certs/portal-origin-key.pem`, `/etc/caddy/certs/subdomains-origin.pem`, dan `/etc/caddy/certs/subdomains-origin-key.pem`. Batasi akses file private key ke root.
4. Pasang Caddy, Node.js 20+, dan sertifikat tersebut di VPS. Salin `Caddyfile` ke `/etc/caddy/Caddyfile`, lalu validasi dan muat ulang Caddy:

   ```sh
   sudo caddy validate --config /etc/caddy/Caddyfile
   sudo systemctl reload caddy
   ```

5. Salin file aplikasi ke `/opt/freesubdomain`. Buat user sistem khusus dan direktori data yang hanya dapat ditulis oleh user tersebut. Jalankan proses Node sebagai service systemd dengan:

   ```ini
   [Unit]
   Description=FreeSub domain and tunnel service
   After=network.target

   [Service]
   Type=simple
   User=freesub
   WorkingDirectory=/opt/freesubdomain
   Environment=BASE_DOMAIN=icodecloud.biz.id
   Environment=PUBLIC_HOST=freesubdomain.icodedevs.biz.id
   Environment=PORT=8080
   Environment=LISTEN_HOST=127.0.0.1
   Environment=DATA_FILE=/var/lib/freesubdomain/subdomains.json
   Environment=USERS_FILE=/var/lib/freesubdomain/users.json
   EnvironmentFile=/etc/freesubdomain/oauth.env
   ExecStart=/usr/bin/node /opt/freesubdomain/server.mjs
   Restart=on-failure
   NoNewPrivileges=true
   ProtectSystem=strict
   ProtectHome=true
   ReadWritePaths=/var/lib/freesubdomain

   [Install]
   WantedBy=multi-user.target
   ```

   Buat `/etc/freesubdomain/oauth.env` berisi `AUTH_BASE_URL` dan client ID/secret di atas, batasi file ke root (`chmod 600`), lalu atur kepemilikan `/var/lib/freesubdomain` untuk user `freesub` dan aktifkan unit systemd. Jangan membuka port Node `8080` ke internet; hanya Caddy yang perlu mengaksesnya. Di Cloudflare, gunakan SSL/TLS **Full (strict)**.

6. Setelah portal aktif, buat subdomain dari halaman tersebut. Token dibuat dalam format `fs_live_<43 karakter Base64URL>` (256-bit), disimpan server dalam bentuk hash, dan hanya ditampilkan satu kali. Token adalah kredensial bearer khusus subdomain tersebut; jangan bagikan atau masukkan ke URL. Unduh `agent.mjs`, letakkan di komputer tempat aplikasi berjalan, lalu jalankan dari PowerShell:

   ```powershell
   $env:FREESUB_SERVER_URL = 'https://freesubdomain.icodedevs.biz.id'
   $env:FREESUB_SUBDOMAIN = 'nama-dari-halaman'
   $env:FREESUB_PORT = '3000'
   $env:FREESUB_TOKEN = Read-Host 'Tempel token FreeSub'
   node .\agent.mjs
   Remove-Item Env:FREESUB_TOKEN
   ```

   `FREESUB_PORT` harus cocok dengan port aplikasi lokal. Halaman pendaftaran juga menyiapkan perintah PowerShell dengan token diminta secara terpisah, sehingga tidak ikut tersimpan di command history. Token dipakai oleh agent melalui header `Authorization: Bearer <token>` untuk polling dan respons tunnel, dan juga dapat digunakan untuk menghapus subdomain dengan `DELETE /api/subdomains/{nama}`. Menghapus subdomain mencabut token. Simpan token di tempat aman dan jangan commit ke source control.

Pembuatan dibatasi tiga subdomain per akun per jam. Request tunnel dibatasi 1 MiB dan respons 8 MiB. Layanan ini meneruskan HTTP biasa; bukan pengganti ngrok untuk semua fitur seperti TCP tunnels atau proteksi bot.

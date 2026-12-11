# GeoUy — Render.com uchun tayyor to'liq loyiha

Ushbu arxiv **Render.com** da hech qanday xatolarsiz ishlashi uchun **Node.js + Express** serveri, haqiqiy **Google OAuth 2.0**, haqiqiy **Telegram Bot OTP** hamda kuchli server xavfsizligi (`scrypt`, `HttpOnly` imzolangan cookie, brute-force himoya) bilan tayyorlangan.

## 1. Google Cloud Console'da Client ID olish
1. [Google Cloud Console](https://console.cloud.google.com/) ga kiring va yangi loyiha yarating.
2. **APIs & Services -> Credentials -> Create Credentials -> OAuth client ID** ni tanlang.
3. Application type: **Web application**.
4. **Authorized JavaScript origins** qismiga Render saytingiz manzilini kiriting:
   - Masalan: `https://geouy-app.onrender.com`
   - Mahalliy test uchun: `http://localhost:3000`
5. Olingan **Client ID** (`...apps.googleusercontent.com`) ni saqlab qo'ying.

## 2. Telegram Bot yaratish (`@BotFather`)
1. Telegram'da `@BotFather` ga kiring va `/newbot` buyrug'ini bering.
2. Botga nom va username bering (masalan: `GeoUyAuthBot`).
3. Olingan **Bot Token** ni (`123456:ABC...`) va **Bot Username** ni (`GeoUyAuthBot`, `@` belgisiz) saqlab qo'ying.

## 3. Render.com ga joylash
1. Ushbu papkadagi barcha fayllarni GitHub repozitoriyangizga yuklang (yoki Render Dashboard'dan ulang).
2. Render.com da **New + -> Web Service** ni tanlang:
   - **Environment:** `Node`
   - **Build Command:** `npm install`
   - **Start Command:** `npm start`
   - **Health Check Path:** `/health`
3. **Environment Variables** bo'limiga quyidagilarni qo'shing:
   - `NODE_ENV` = `production`
   - `SESSION_SECRET` = (ixtiyoriy uzun maxfiy matn, masalan 32+ belgili parol)
   - `GOOGLE_CLIENT_ID` = Google Cloud'dan olingan Client ID
   - `TELEGRAM_BOT_TOKEN` = `@BotFather` bergan token
   - `TELEGRAM_BOT_USERNAME` = Botingiz username'i (`@` belgisiz, masalan `GeoUyAuthBot`)
4. **Deploy** tugmasini bosing — tayyor!

## Mahalliy kompyuterda ishga tushirish
```bash
npm install
cp .env.example .env
# .env fayliga kalitlarni yozing
npm start
```
Brauzerda `http://localhost:3000` ni oching.

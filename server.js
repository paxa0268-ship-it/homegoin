require('dotenv').config();

const express = require('express');
const helmet = require('helmet');
const cookieParser = require('cookie-parser');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';

// Render.com reverse proxy orqali HTTPS va haqiqiy IP ni to'g'ri olish
app.set('trust proxy', 1);

const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const GOOGLE_CLIENT_ID = (process.env.GOOGLE_CLIENT_ID || '').trim();
const TELEGRAM_BOT_TOKEN = (process.env.TELEGRAM_BOT_TOKEN || '').trim();
let TELEGRAM_BOT_USERNAME = (process.env.TELEGRAM_BOT_USERNAME || '').replace(/^@/, '').trim();

const SESSION_COOKIE_NAME = 'geouy_session';
const SESSION_TTL_MS = 24 * 60 * 60 * 1000; // 24 soat
const MAX_AUTH_ATTEMPTS = 5;
const LOCKOUT_MS = 60 * 1000; // 60 soniya

// Xavfsizlik sarlavhalari (CDN xarita va Google GSI ishlashi uchun CSP moslangan)
app.use(helmet({
    contentSecurityPolicy: false,
    crossOriginOpenerPolicy: { policy: 'same-origin-allow-popups' }
}));
app.use(express.json({ limit: '1mb' }));
app.use(cookieParser());

// --- MA'LUMOTLAR BAZASI (JSON FAYL) ---
const DATA_DIR = path.join(__dirname, 'data');
const DB_PATH = path.join(DATA_DIR, 'db.json');

function ensureDb() {
    if (!fs.existsSync(DATA_DIR)) {
        fs.mkdirSync(DATA_DIR, { recursive: true });
    }
    if (!fs.existsSync(DB_PATH)) {
        fs.writeFileSync(DB_PATH, JSON.stringify({ users: [], telegramLinks: {}, properties: [] }, null, 2), 'utf8');
    }
}

function readDb() {
    ensureDb();
    try {
        const raw = fs.readFileSync(DB_PATH, 'utf8');
        const parsed = JSON.parse(raw);
        return {
            users: Array.isArray(parsed.users) ? parsed.users : [],
            telegramLinks: parsed.telegramLinks && typeof parsed.telegramLinks === 'object' ? parsed.telegramLinks : {},
            properties: Array.isArray(parsed.properties) ? parsed.properties : []
        };
    } catch (e) {
        return { users: [], telegramLinks: {}, properties: [] };
    }
}

function writeDb(db) {
    ensureDb();
    const tmpPath = `${DB_PATH}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(db, null, 2), 'utf8');
    fs.renameSync(tmpPath, DB_PATH);
}

// --- PAROL XESHLASH (SCRYPT) VA SESSIYA IMZOLASH ---
function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
    const derived = crypto.scryptSync(String(password), salt, 64).toString('hex');
    return { salt, hash: derived };
}

function verifyPassword(password, salt, expectedHash) {
    try {
        const derived = crypto.scryptSync(String(password), salt, 64);
        const expected = Buffer.from(expectedHash, 'hex');
        if (derived.length !== expected.length) return false;
        return crypto.timingSafeEqual(derived, expected);
    } catch (e) {
        return false;
    }
}

function signSessionToken(payloadObj) {
    const payloadB64 = Buffer.from(JSON.stringify(payloadObj), 'utf8').toString('base64url');
    const sig = crypto.createHmac('sha256', SESSION_SECRET).update(payloadB64).digest('base64url');
    return `${payloadB64}.${sig}`;
}

function verifySessionToken(token) {
    if (!token || typeof token !== 'string' || !token.includes('.')) return null;
    const [payloadB64, sig] = token.split('.');
    if (!payloadB64 || !sig) return null;
    const expectedSig = crypto.createHmac('sha256', SESSION_SECRET).update(payloadB64).digest('base64url');
    const sigBuf = Buffer.from(sig);
    const expBuf = Buffer.from(expectedSig);
    if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
        return null;
    }
    try {
        const payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
        if (!payload || !payload.expiresAt || payload.expiresAt <= Date.now()) {
            return null;
        }
        return payload;
    } catch (e) {
        return null;
    }
}

function setSessionCookie(res, user) {
    const issuedAt = Date.now();
    const expiresAt = issuedAt + SESSION_TTL_MS;
    const sessionObj = {
        id: user.id,
        name: user.name,
        contact: user.contact,
        picture: user.picture || '',
        provider: user.provider || 'password',
        issuedAt,
        expiresAt
    };
    const token = signSessionToken(sessionObj);
    res.cookie(SESSION_COOKIE_NAME, token, {
        httpOnly: true,
        secure: IS_PROD,
        sameSite: 'lax',
        maxAge: SESSION_TTL_MS,
        path: '/'
    });
    return sessionObj;
}

// --- BRUTE-FORCE / RATE LIMITING ---
const attemptMap = new Map();

function getClientKey(req, extra = '') {
    return `${req.ip || 'unknown'}:${extra.toLowerCase()}`;
}

function isRateLimited(key) {
    const rec = attemptMap.get(key);
    if (!rec) return 0;
    if (rec.lockedUntil && rec.lockedUntil > Date.now()) {
        return Math.ceil((rec.lockedUntil - Date.now()) / 1000);
    }
    if (rec.lockedUntil && rec.lockedUntil <= Date.now()) {
        attemptMap.delete(key);
    }
    return 0;
}

function recordFailedAttempt(key) {
    const rec = attemptMap.get(key) || { attempts: 0, lockedUntil: 0 };
    rec.attempts += 1;
    if (rec.attempts >= MAX_AUTH_ATTEMPTS) {
        rec.attempts = 0;
        rec.lockedUntil = Date.now() + LOCKOUT_MS;
        attemptMap.set(key, rec);
        return { locked: true, remainingAttempts: 0 };
    }
    attemptMap.set(key, rec);
    return { locked: false, remainingAttempts: MAX_AUTH_ATTEMPTS - rec.attempts };
}

function clearAttempts(key) {
    attemptMap.delete(key);
}

// --- TELEGRAM BOT POLLING & CHALLENGES ---
const tgChallenges = new Map(); // token -> { token, otp, contact, name, chatId, telegramUser, otpSent, confirmedByButton, expiresAt }

function generateOtp6() {
    return String(crypto.randomInt(100000, 1000000));
}

async function tgApiCall(method, body = null) {
    if (!TELEGRAM_BOT_TOKEN) return null;
    const url = `https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/${method}`;
    const opts = body
        ? {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify(body)
          }
        : { method: 'GET' };
    const resp = await fetch(url, opts);
    return resp.json();
}

async function sendTelegramOtpMessage(chatId, otp, loginToken) {
    return tgApiCall('sendMessage', {
        chat_id: chatId,
        text: `🔐 GeoUy tasdiqlash kodi: ${otp}\n\nSaytdagi kataklarga shu kodni kiriting yoki quyidagi tugmani bosing.\nKod 2 daqiqa amal qiladi.`,
        reply_markup: {
            inline_keyboard: [
                [{ text: '✅ Saytga 1 bosishda kirish', callback_data: `confirm:${loginToken}` }]
            ]
        }
    });
}

let tgPollOffset = 0;
let tgPollingActive = false;

async function startTelegramBotPolling() {
    if (!TELEGRAM_BOT_TOKEN || tgPollingActive) return;
    tgPollingActive = true;

    try {
        const me = await tgApiCall('getMe');
        if (me && me.ok && me.result && me.result.username) {
            if (!TELEGRAM_BOT_USERNAME) {
                TELEGRAM_BOT_USERNAME = me.result.username;
            }
            console.log(`[Telegram Bot] Ulandi: @${TELEGRAM_BOT_USERNAME}`);
        } else {
            console.warn('[Telegram Bot] Token tekshiruvida ogohlantirish:', me);
        }
        await tgApiCall('deleteWebhook', { drop_pending_updates: false });
    } catch (e) {
        console.warn('[Telegram Bot] Boshlangich ulanishda xatolik:', e.message);
    }

    const pollLoop = async () => {
        while (tgPollingActive) {
            try {
                const res = await tgApiCall('getUpdates', {
                    offset: tgPollOffset,
                    timeout: 25,
                    allowed_updates: ['message', 'callback_query']
                });

                if (res && res.ok && Array.isArray(res.result)) {
                    for (const upd of res.result) {
                        tgPollOffset = upd.update_id + 1;
                        await handleTelegramUpdate(upd);
                    }
                }
            } catch (err) {
                await new Promise(r => setTimeout(r, 3000));
            }
        }
    };

    pollLoop();
}

async function handleTelegramUpdate(upd) {
    const db = readDb();

    if (upd.message && upd.message.chat) {
        const chatId = upd.message.chat.id;
        const from = upd.message.from || {};
        const username = from.username ? `@${from.username.toLowerCase()}` : '';
        const firstName = [from.first_name, from.last_name].filter(Boolean).join(' ').trim() || 'Telegram Foydalanuvchi';
        const text = (upd.message.text || '').trim();

        if (username) {
            db.telegramLinks[username] = { chatId, name: firstName, updatedAt: Date.now() };
            writeDb(db);
        }

        if (text.startsWith('/start')) {
            const parts = text.split(/\s+/);
            const loginToken = parts[1] ? parts[1].trim() : '';

            if (loginToken && tgChallenges.has(loginToken)) {
                const ch = tgChallenges.get(loginToken);
                if (ch.expiresAt > Date.now()) {
                    ch.chatId = chatId;
                    ch.otpSent = true;
                    ch.telegramUser = {
                        name: ch.name || firstName,
                        contact: username || `tg_${chatId}`
                    };
                    await sendTelegramOtpMessage(chatId, ch.otp, loginToken);
                } else {
                    await tgApiCall('sendMessage', {
                        chat_id: chatId,
                        text: '⏳ Ushbu kirish so\'rovi muddati tugagan. Saytdan qaytadan urinib ko\'ring.'
                    });
                }
            } else {
                await tgApiCall('sendMessage', {
                    chat_id: chatId,
                    text: `👋 Salom, ${firstName}! GeoUy botiga xush kelibsiz.\nSaytga kirish uchun GeoUy sahifasida "Telegram orqali kirish" tugmasini bosing.`
                });
            }
        }
    }

    if (upd.callback_query) {
        const cq = upd.callback_query;
        const data = cq.data || '';
        if (data.startsWith('confirm:')) {
            const loginToken = data.slice('confirm:'.length);
            const ch = tgChallenges.get(loginToken);
            if (ch && ch.expiresAt > Date.now()) {
                ch.confirmedByButton = true;
                await tgApiCall('answerCallbackQuery', {
                    callback_query_id: cq.id,
                    text: '✅ Tasdiqlandi! Endi saytga qaytishingiz mumkin.',
                    show_alert: false
                });
                if (cq.message && cq.message.chat) {
                    await tgApiCall('sendMessage', {
                        chat_id: cq.message.chat.id,
                        text: '✅ GeoUy saytiga kirish muvaffaqiyatli tasdiqlandi!'
                    });
                }
            } else {
                await tgApiCall('answerCallbackQuery', {
                    callback_query_id: cq.id,
                    text: '⏳ Kod muddati tugagan.',
                    show_alert: true
                });
            }
        }
    }
}

// Muddati tugagan Telegram challenge'larni tozalash
setInterval(() => {
    const now = Date.now();
    for (const [k, v] of tgChallenges.entries()) {
        if (v.expiresAt + 60000 < now) {
            tgChallenges.delete(k);
        }
    }
}, 60000);

// --- API ROUTELAR ---

app.get('/health', (req, res) => {
    res.json({ ok: true, uptime: Math.round(process.uptime()) });
});

app.get('/api/config', (req, res) => {
    res.json({
        googleClientId: GOOGLE_CLIENT_ID,
        googleEnabled: Boolean(GOOGLE_CLIENT_ID),
        telegramBotEnabled: Boolean(TELEGRAM_BOT_TOKEN),
        telegramBotUsername: TELEGRAM_BOT_USERNAME
    });
});

app.get('/api/auth/session', (req, res) => {
    const session = verifySessionToken(req.cookies[SESSION_COOKIE_NAME]);
    if (!session) {
        return res.json({ authenticated: false, user: null });
    }
    return res.json({ authenticated: true, user: session });
});

app.post('/api/auth/logout', (req, res) => {
    res.clearCookie(SESSION_COOKIE_NAME, { path: '/' });
    res.json({ ok: true });
});

app.post('/api/auth/register', (req, res) => {
    const name = String(req.body.name || '').trim();
    const contact = String(req.body.contact || '').trim();
    const password = String(req.body.password || '');

    if (name.length < 2) {
        return res.status(400).json({ error: "Iltimos, to'liq ismingizni kiriting." });
    }
    if (contact.length < 5) {
        return res.status(400).json({ error: "Telefon raqam yoki email manzilini to'g'ri kiriting." });
    }
    if (password.length < 6) {
        return res.status(400).json({ error: "Parol kamida 6 ta belgidan iborat bo'lishi kerak." });
    }

    const db = readDb();
    const normContact = contact.toLowerCase();
    if (db.users.some(u => u.contact.toLowerCase() === normContact)) {
        return res.status(409).json({ error: "Bu telefon raqam yoki email allaqachon ro'yxatdan o'tgan." });
    }

    const { salt, hash } = hashPassword(password);
    const newUser = {
        id: crypto.randomUUID(),
        name,
        contact,
        salt,
        passwordHash: hash,
        provider: 'password',
        createdAt: Date.now()
    };

    db.users.push(newUser);
    writeDb(db);

    const session = setSessionCookie(res, newUser);
    return res.status(201).json({ ok: true, user: session });
});

app.post('/api/auth/login', (req, res) => {
    const contact = String(req.body.contact || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    const key = getClientKey(req, contact);

    const waitSec = isRateLimited(key);
    if (waitSec > 0) {
        return res.status(429).json({ error: `Juda ko'p noto'g'ri urinish! ${waitSec} soniyadan keyin urinib ko'ring.` });
    }

    const db = readDb();
    const user = db.users.find(u => u.contact.toLowerCase() === contact);
    if (!user || !user.passwordHash || !user.salt || !verifyPassword(password, user.salt, user.passwordHash)) {
        const resAttempt = recordFailedAttempt(key);
        if (resAttempt.locked) {
            return res.status(429).json({ error: "5 marta noto'g'ri urinish! Xavfsizlik uchun 60 soniyaga bloklandi." });
        }
        return res.status(401).json({ error: `Telefon/email yoki parol noto'g'ri (${resAttempt.remainingAttempts} ta urinish qoldi).` });
    }

    clearAttempts(key);
    const session = setSessionCookie(res, user);
    return res.json({ ok: true, user: session });
});

// HAQIQIY GOOGLE ID TOKENNI SERVERDA TEKSHIRISH
app.post('/api/auth/google', async (req, res) => {
    if (!GOOGLE_CLIENT_ID) {
        return res.status(503).json({ error: "Serverda GOOGLE_CLIENT_ID sozlanmagan." });
    }
    const idToken = String(req.body.credential || '').trim();
    if (!idToken) {
        return res.status(400).json({ error: "Google tokeni yuborilmadi." });
    }

    try {
        const resp = await fetch(`https://oauth2.googleapis.com/tokeninfo?id_token=${encodeURIComponent(idToken)}`);
        if (!resp.ok) {
            return res.status(401).json({ error: "Google tokeni haqiqiy emas yoki muddati tugagan." });
        }
        const payload = await resp.json();
        if (payload.aud !== GOOGLE_CLIENT_ID) {
            return res.status(401).json({ error: "Google Client ID mos kelmadi." });
        }
        if (payload.email_verified !== 'true' && payload.email_verified !== true) {
            return res.status(401).json({ error: "Google email manzili tasdiqlanmagan." });
        }

        const email = String(payload.email || '').toLowerCase();
        const name = String(payload.name || email.split('@')[0]);
        const picture = String(payload.picture || '');

        const db = readDb();
        let user = db.users.find(u => u.contact.toLowerCase() === email);
        if (!user) {
            user = {
                id: crypto.randomUUID(),
                name,
                contact: email,
                picture,
                googleSub: payload.sub || '',
                provider: 'google',
                createdAt: Date.now()
            };
            db.users.push(user);
        } else {
            user.name = name;
            user.picture = picture;
            user.provider = 'google';
        }
        writeDb(db);

        const session = setSessionCookie(res, user);
        return res.json({ ok: true, user: session });
    } catch (err) {
        console.error('[Google Auth] Xatolik:', err);
        return res.status(500).json({ error: "Google serveri bilan bog'lanishda xatolik." });
    }
});

// HAQIQIY TELEGRAM BOT ORQALI KOD YUBORISH
app.post('/api/auth/telegram/start', async (req, res) => {
    if (!TELEGRAM_BOT_TOKEN || !TELEGRAM_BOT_USERNAME) {
        return res.status(503).json({
            error: "Serverda TELEGRAM_BOT_TOKEN yoki TELEGRAM_BOT_USERNAME sozlanmagan."
        });
    }

    const rawContact = String(req.body.contact || '').trim();
    const name = String(req.body.name || '').trim();
    const normContact = rawContact ? (rawContact.startsWith('@') ? rawContact.toLowerCase() : rawContact.toLowerCase()) : '';

    const loginToken = 'g_' + crypto.randomBytes(12).toString('hex');
    const otp = generateOtp6();
    const expiresAt = Date.now() + 2 * 60 * 1000;

    const challenge = {
        token: loginToken,
        otp,
        contact: normContact,
        name,
        chatId: null,
        telegramUser: null,
        otpSent: false,
        confirmedByButton: false,
        expiresAt
    };

    const db = readDb();
    if (normContact && db.telegramLinks[normContact] && db.telegramLinks[normContact].chatId) {
        const linked = db.telegramLinks[normContact];
        challenge.chatId = linked.chatId;
        challenge.telegramUser = {
            name: name || linked.name,
            contact: normContact
        };
        try {
            const sent = await sendTelegramOtpMessage(linked.chatId, otp, loginToken);
            if (sent && sent.ok) {
                challenge.otpSent = true;
            }
        } catch (e) {}
    }

    tgChallenges.set(loginToken, challenge);

    return res.json({
        ok: true,
        token: loginToken,
        otpSentDirect: challenge.otpSent,
        botUsername: TELEGRAM_BOT_USERNAME,
        botDeepLink: `https://t.me/${TELEGRAM_BOT_USERNAME}?start=${loginToken}`,
        expiresInSec: 120
    });
});

app.get('/api/auth/telegram/status', (req, res) => {
    const token = String(req.query.token || '').trim();
    const ch = tgChallenges.get(token);
    if (!ch) {
        return res.json({ status: 'expired' });
    }
    if (ch.expiresAt <= Date.now()) {
        tgChallenges.delete(token);
        return res.json({ status: 'expired' });
    }

    if (ch.confirmedByButton && ch.telegramUser) {
        const db = readDb();
        let user = db.users.find(u => u.contact.toLowerCase() === ch.telegramUser.contact.toLowerCase());
        if (!user) {
            user = {
                id: crypto.randomUUID(),
                name: ch.telegramUser.name,
                contact: ch.telegramUser.contact,
                provider: 'telegram',
                createdAt: Date.now()
            };
            db.users.push(user);
        } else {
            user.provider = 'telegram';
        }
        writeDb(db);
        tgChallenges.delete(token);
        const session = setSessionCookie(res, user);
        return res.json({ status: 'verified', user: session });
    }

    return res.json({
        status: 'pending',
        otpSent: ch.otpSent
    });
});

app.post('/api/auth/telegram/verify', (req, res) => {
    const token = String(req.body.token || '').trim();
    const code = String(req.body.code || '').trim();
    const key = getClientKey(req, `tg:${token}`);

    const waitSec = isRateLimited(key);
    if (waitSec > 0) {
        return res.status(429).json({ error: `Juda ko'p noto'g'ri urinish! ${waitSec} soniya kuting.` });
    }

    const ch = tgChallenges.get(token);
    if (!ch || ch.expiresAt <= Date.now()) {
        return res.status(400).json({ error: "Kodning amal qilish muddati tugagan. Qayta urinib ko'ring." });
    }

    if (code !== ch.otp) {
        const resAttempt = recordFailedAttempt(key);
        if (resAttempt.locked) {
            return res.status(429).json({ error: "5 marta noto'g'ri kod! 60 soniyaga bloklandi." });
        }
        return res.status(401).json({ error: `Tasdiqlash kodi noto'g'ri (${resAttempt.remainingAttempts} ta urinish qoldi).` });
    }

    clearAttempts(key);
    const tgContact = (ch.telegramUser && ch.telegramUser.contact) || ch.contact || `tg_${ch.chatId || Date.now()}`;
    const tgName = (ch.telegramUser && ch.telegramUser.name) || ch.name || tgContact.replace(/^@/, '');

    const db = readDb();
    let user = db.users.find(u => u.contact.toLowerCase() === tgContact.toLowerCase());
    if (!user) {
        user = {
            id: crypto.randomUUID(),
            name: tgName,
            contact: tgContact,
            provider: 'telegram',
            createdAt: Date.now()
        };
        db.users.push(user);
    } else {
        user.provider = 'telegram';
    }
    writeDb(db);
    tgChallenges.delete(token);

    const session = setSessionCookie(res, user);
    return res.json({ ok: true, user: session });
});

// UYLAR API (Foydalanuvchi qo'shgan uylar serverda saqlanishi uchun)
app.get('/api/properties', (req, res) => {
    const db = readDb();
    res.json({ properties: db.properties });
});

app.post('/api/properties', (req, res) => {
    const session = verifySessionToken(req.cookies[SESSION_COOKIE_NAME]);
    if (!session) {
        return res.status(401).json({ error: "Uy qo'shish uchun avval tizimga kiring." });
    }
    const item = req.body || {};
    if (!item.title || !item.price || !item.city) {
        return res.status(400).json({ error: "Majburiy maydonlarni to'ldiring." });
    }
    const newHome = {
        id: Date.now(),
        title: String(item.title).slice(0, 140),
        city: String(item.city).slice(0, 60),
        country: String(item.country || "Yangi E'lon").slice(0, 60),
        address: String(item.address || item.city).slice(0, 160),
        price: Number(item.price),
        type: String(item.type || 'Kvartira').slice(0, 40),
        rooms: Number(item.rooms || 1),
        area: Number(item.area || 50),
        lat: Number(item.lat || 41.3111),
        lng: Number(item.lng || 69.2797),
        contact: String(item.contact || session.contact).slice(0, 80),
        image: 'https://images.unsplash.com/photo-1600585154340-be6161a56a0c?auto=format&fit=crop&w=800&q=80',
        description: String(item.description || '').slice(0, 1000),
        ownerId: session.id
    };

    const db = readDb();
    db.properties.unshift(newHome);
    writeDb(db);
    return res.status(201).json({ ok: true, property: newHome });
});

// Statik frontend fayllar
app.use(express.static(path.join(__dirname, 'public')));

app.get('*', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.listen(PORT, () => {
    console.log(`[GeoUy Server] http://localhost:${PORT} portida ishga tushdi`);
    startTelegramBotPolling();
});

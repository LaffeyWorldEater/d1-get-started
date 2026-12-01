// ====== Типы ======
interface Env {
  DB: D1Database;
}

interface UserRow {
  id: number;
  username: string;
  email: string;
  password_hash: string;
}

// ====== CORS ======
// Для теста оставь '*'. Для продакшена замени на точный origin GitHub Pages,
// например 'https://USERNAME.github.io'.
const CORS_HEADERS: Record<string, string> = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'POST, GET, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type',
  'Access-Control-Max-Age': '86400',
};

// ====== Утилиты ======
function json(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', ...CORS_HEADERS },
  });
}

function toHex(buf: Uint8Array): string {
  return Array.from(buf).map(b => b.toString(16).padStart(2, '0')).join('');
}

function fromHex(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.substr(i * 2, 2), 16);
  }
  return out;
}

// ====== Хеширование пароля (PBKDF2) ======
const ITERATIONS = 100_000;

async function hashPassword(password: string): Promise<string> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(password),
    'PBKDF2',
    false,
    ['deriveBits']
  );
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations: ITERATIONS, hash: 'SHA-256' },
    key,
    256
  );
  return `pbkdf2$${ITERATIONS}$${toHex(salt)}$${toHex(new Uint8Array(bits))}`;
}

async function verifyPassword(password: string, stored: string): Promise<boolean> {
  const [scheme, iterStr, saltHex, hashHex] = stored.split('$');
  if (scheme !== 'pbkdf2') return false;
  const iterations = parseInt(iterStr, 10);
  const salt = fromHex(saltHex);
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(password),
    'PBKDF2',
    false,
    ['deriveBits']
  );
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    key,
    256
  );
  return toHex(new Uint8Array(bits)) === hashHex;
}

// ====== Обработчики ======
async function handleRegister(req: Request, env: Env): Promise<Response> {
  let body: any;
  try {
    body = await req.json();
  } catch {
    return json({ error: 'Некорректный JSON' }, 400);
  }

  const username = String(body.username ?? '').trim();
  const email = String(body.email ?? '').trim().toLowerCase();
  const password = String(body.password ?? '');

  if (!username || !email || !password) {
    return json({ error: 'Заполните все поля' }, 400);
  }
  if (password.length < 8) {
    return json({ error: 'Пароль должен быть не короче 8 символов' }, 400);
  }
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) {
    return json({ error: 'Некорректная почта' }, 400);
  }
  if (!/^[\w.-]{3,32}$/.test(username)) {
    return json({ error: 'Имя: 3–32 символа, буквы/цифры/_-.' }, 400);
  }

  const password_hash = await hashPassword(password);

  try {
    const result = await env.DB.prepare(
      'INSERT INTO Users (username, email, password_hash) VALUES (?, ?, ?)'
    ).bind(username, email, password_hash).run();

    return json({
      ok: true,
      user: { id: result.meta.last_row_id, username, email },
    }, 201);
  } catch (e) {
    const msg = String(e);
    if (msg.includes('UNIQUE')) {
      const lower = msg.toLowerCase();
      if (lower.includes('email')) return json({ error: 'Эта почта уже зарегистрирована' }, 409);
      if (lower.includes('username')) return json({ error: 'Это имя уже занято' }, 409);
      return json({ error: 'Пользователь уже существует' }, 409);
    }
    return json({ error: 'Ошибка сервера' }, 500);
  }
}

async function handleLogin(req: Request, env: Env): Promise<Response> {
  let body: any;
  try {
    body = await req.json();
  } catch {
    return json({ error: 'Некорректный JSON' }, 400);
  }

  const login = String(body.login ?? '').trim();
  const password = String(body.password ?? '');
  if (!login || !password) {
    return json({ error: 'Введите логин и пароль' }, 400);
  }

  const row = await env.DB.prepare(
    'SELECT id, username, email, password_hash FROM Users WHERE email = ? OR username = ? LIMIT 1'
  ).bind(login.toLowerCase(), login).first<UserRow>();

  if (!row) return json({ error: 'Неверный логин или пароль' }, 401);

  const ok = await verifyPassword(password, row.password_hash);
  if (!ok) return json({ error: 'Неверный логин или пароль' }, 401);

  return json({
    ok: true,
    user: { id: row.id, username: row.username, email: row.email },
  });
}

// ====== Точка входа ======
export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    // Preflight
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    // Healthcheck
    if (url.pathname === '/' && request.method === 'GET') {
      return json({ ok: true, service: 'auth-api' });
    }

    if (url.pathname === '/api/register' && request.method === 'POST') {
      return handleRegister(request, env);
    }
    if (url.pathname === '/api/login' && request.method === 'POST') {
      return handleLogin(request, env);
    }
    if (url.pathname === '/api/me' && request.method === 'GET') {
      // Заглушка — полноценную сессию подключим позже
      return json({ ok: false, error: 'Not implemented' }, 501);
    }

    return json({ error: 'Not found' }, 404);
  },
};

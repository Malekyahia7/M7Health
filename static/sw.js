const CACHE_NAME = 'm7health-v1';
const STATIC_ASSETS = [
  '/static/style.css',
  '/static/clinic.css',
  '/static/mobile-app.css',
  '/static/icons/icon-192.png',
  '/static/icons/icon-512.png'
];

const OFFLINE_HTML = `<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>M7Health - Offline</title>
<style>
  body { margin:0; font-family: system-ui, -apple-system, sans-serif; background:#0F172A; color:#F8FAFC; min-height:100vh; display:flex; align-items:center; justify-content:center; padding:24px; text-align:center; }
  .box { max-width:360px; background:#1E293B; border:1px solid #334155; border-radius:16px; padding:28px 22px; }
  h1 { font-size:1.3rem; margin:0 0 8px; color:#10B981; }
  p { font-size:0.92rem; color:#CBD5E1; margin:0 0 18px; line-height:1.6; }
  button { background:#0D9488; color:#fff; border:none; border-radius:10px; padding:12px 24px; font-size:0.95rem; font-weight:700; cursor:pointer; }
</style>
</head>
<body>
  <div class="box">
    <h1>M7Health</h1>
    <p>لا يوجد اتصال بالإنترنت حالياً.<br>You are currently offline.</p>
    <button onclick="location.reload()">إعادة المحاولة / Retry</button>
  </div>
</body>
</html>`;

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(STATIC_ASSETS)).then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k)))
    ).then(() => self.clients.claim())
  );
});

function isPrivateOrAuthPath(pathname) {
  return (
    pathname.startsWith('/api/') ||
    pathname.startsWith('/login') ||
    pathname.startsWith('/logout') ||
    pathname.startsWith('/register') ||
    pathname.startsWith('/admin') ||
    pathname.startsWith('/doctor') ||
    pathname.startsWith('/my-readings') ||
    pathname.startsWith('/checkin') ||
    pathname.startsWith('/delete_assessment')
  );
}

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;

  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  if (isPrivateOrAuthPath(url.pathname)) return;

  event.respondWith(
    fetch(req)
      .then((res) => {
        if (res && res.status === 200 && url.pathname.startsWith('/static/')) {
          const clone = res.clone();
          caches.open(CACHE_NAME).then((cache) => cache.put(req, clone));
        }
        return res;
      })
      .catch(() =>
        caches.match(req).then((cached) => {
          if (cached) return cached;
          if (req.mode === 'navigate') {
            return new Response(OFFLINE_HTML, {
              headers: { 'Content-Type': 'text/html; charset=utf-8' }
            });
          }
          return new Response('', { status: 503, statusText: 'Offline' });
        })
      )
  );
});

const ASSET_CACHE = 'ag-remote-assets-v7';

self.addEventListener('install', e => self.skipWaiting());
self.addEventListener('activate', e => {
  e.waitUntil(
    caches.keys()
      .then(keys => Promise.all(keys.filter(k => k !== ASSET_CACHE).map(k => caches.delete(k))))
      .then(() => self.clients.claim()),
  );
});

// Cache-first for immutable botanical art & icons so mobile 4G/5G never re-downloads images
self.addEventListener('fetch', e => {
  if (e.request.method !== 'GET') return;
  const url = new URL(e.request.url);
  if (url.origin !== self.location.origin) return;
  if (url.pathname.startsWith('/art/') || url.pathname.startsWith('/icons/')) {
    e.respondWith(
      caches.open(ASSET_CACHE).then(async cache => {
        const cached = await cache.match(e.request);
        if (cached) return cached;
        const res = await fetch(e.request);
        if (res && res.ok) cache.put(e.request, res.clone());
        return res;
      }),
    );
  }
});

self.addEventListener('push', e => {
  let d = {};
  try {
    d = e.data ? e.data.json() : {};
  } catch {
    d = { title: 'Antigravity 青笺', body: e.data ? e.data.text() : '有新的任务进展' };
  }
  const title = d.title || 'Antigravity 青笺';
  const body = d.body || '任务有新进展，点击查看';
  const targetUrl = d.url || '/';
  e.waitUntil(
    self.registration.showNotification(title, {
      body,
      tag: d.tag || 'ag-remote',
      icon: '/icons/icon-192.png?v=3',
      badge: '/icons/icon-192.png?v=3',
      data: { url: targetUrl },
      renotify: true,
    }).catch(() => self.registration.showNotification('Antigravity 青笺', { body })),
  );
});

self.addEventListener('notificationclick', e => {
  e.notification.close();
  const targetUrl = (e.notification.data && e.notification.data.url) || '/';
  e.waitUntil((async () => {
    const all = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    for (const c of all) {
      if ('focus' in c) {
        await c.focus();
        try { c.postMessage({ type: 'OPEN_CONV', url: targetUrl }); } catch {}
        if (targetUrl && targetUrl !== '/' && 'navigate' in c) {
          c.navigate(targetUrl).catch(() => {});
        }
        return;
      }
    }
    return self.clients.openWindow(targetUrl);
  })());
});

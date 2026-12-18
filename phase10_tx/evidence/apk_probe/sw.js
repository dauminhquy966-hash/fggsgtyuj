/**
 * 静态资源缓存。
 *
 * 只做一件事：把「文件名带 hash、内容永不变」的 JS / CSS 和站点自己的图标图存下来，
 * 第二次打开直接从本地取，弱网下不用重下一遍。
 *
 * 三条铁律：
 *   1. HTML 页面请求（navigate）一律不碰 —— 缓存 HTML 会让人停在旧页面上；
 *   2. /api/ 和 version.json 一律不碰 —— 站点靠 version.json 判断线上有没有新版；
 *   3. 用户上传的图片不缓存 —— 那是别人的内容，缓存会撑爆存储配额。
 */

const ASSET_CACHE = 'rcs-static-v1';
const IMG_CACHE = 'rcs-img-v1';
const KEEP = [ASSET_CACHE, IMG_CACHE];

self.addEventListener('install', () => {
  // 新版本立刻接班，不让用户停在旧 SW 上
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    (async () => {
      const keys = await caches.keys();
      await Promise.all(
        keys
          .filter((k) => k.startsWith('rcs-') && KEEP.indexOf(k) < 0)
          .map((k) => caches.delete(k)),
      );
      await self.clients.claim();
    })(),
  );
});

async function cacheFirst(request, cacheName) {
  const cache = await caches.open(cacheName);
  const hit = await cache.match(request);
  if (hit) return hit;
  try {
    const res = await fetch(request);
    if (res && res.ok && res.status === 200) cache.put(request, res.clone());
    return res;
  } catch (err) {
    return Response.error();
  }
}

async function staleWhileRevalidate(request, cacheName) {
  const cache = await caches.open(cacheName);
  const hit = await cache.match(request);
  const network = fetch(request)
    .then((res) => {
      if (res && res.ok && res.status === 200) cache.put(request, res.clone());
      return res;
    })
    .catch(() => null);
  return hit || (await network) || Response.error();
}

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;

  let url;
  try {
    url = new URL(req.url);
  } catch (err) {
    return;
  }
  // 只处理本站资源，第三方接口原样放行
  if (url.origin !== self.location.origin) return;

  // 页面导航：直接走网络，绝不返回缓存页面
  if (req.mode === 'navigate') return;
  if (url.pathname.indexOf('/api/') === 0) return;
  if (url.pathname.indexOf('/uploads/') === 0) return;
  if (url.pathname === '/version.json' || url.pathname === '/sw.js' || url.pathname === '/manifest.json') return;

  // 构建产物带 hash，内容不会变 → 可以放心长期复用
  if (url.pathname.indexOf('/assets/') === 0) {
    event.respondWith(cacheFirst(req, ASSET_CACHE));
    return;
  }

  // 站点自己的图标 / 图片 → 先给旧的，后台悄悄更新
  if (/\.(png|jpe?g|webp|svg|ico|woff2?)$/i.test(url.pathname)) {
    event.respondWith(staleWhileRevalidate(req, IMG_CACHE));
  }
});

self.addEventListener('message', (event) => {
  if (event.data === 'SKIP_WAITING') self.skipWaiting();
});

/* 修复群聊分享海报里二维码被裁切（2026-12-15）
 * 1) 关键原因：海报容器 .qrPoster 在 .share-body（display:flex）里是 flex:0 1 auto，
 *    高度不够时被压缩到 330px（内容实际约 490px），再叠加 overflow:hidden，
 *    二维码下半部分连同底部提示一起被切掉 → 看起来"二维码不全"。
 *    改为 flex:0 0 auto，让海报保持自然高度、由外层滚动。
 * 2) 附带问题：海报里的 canvas 由 JS 动态创建，没有 Vue scoped 的 data-v 属性，
 *    .share-qr-code canvas[data-v-...] 不生效，canvas 保持 120px 位图宽度，
 *    超过 118px 的内容区被 overflow:hidden 裁掉 2px。这里用非 scoped 规则让它按容器铺满。 */
(function () {
  if (document.getElementById('kft-qr-fix-style')) return;
  var css =
    '.qrPoster{flex:0 0 auto!important;min-height:auto!important}' +
    '.share-qr-code{overflow:hidden!important;box-sizing:border-box!important;padding:2px!important;background:#fff!important}' +
    '.share-qr-code canvas{width:100%!important;height:100%!important;max-width:100%!important;max-height:100%!important;display:block!important}';
  var s = document.createElement('style');
  s.id = 'kft-qr-fix-style';
  s.textContent = css;
  (document.head || document.documentElement).appendChild(s);
})();

/* 3) 清理空 src 图片（2026-12-15）
 * Vue 模板里的 <img src=""> 会让浏览器把空地址解析成当前页 URL：
 * 多一次无意义请求，部分浏览器还会显示裂图占位。
 * 统一移除空 src 属性，业务代码后续赋真实地址不受影响。 */
(function () {
  var observer = null;
  function clean(root) {
    var list = (root || document).querySelectorAll('img[src=""]');
    for (var i = 0; i < list.length; i++) list[i].removeAttribute('src');
  }
  function boot() {
    clean(document);
    if (!window.MutationObserver) return;
    observer = new MutationObserver(function (muts) {
      for (var i = 0; i < muts.length; i++) {
        var t = muts[i].target;
        if (muts[i].type === 'attributes' && t && t.tagName === 'IMG' && t.getAttribute('src') === '') {
          t.removeAttribute('src');
        }
      }
    });
    observer.observe(document.documentElement, {
      subtree: true, childList: true, attributes: true, attributeFilter: ['src']
    });
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
  else boot();
})();

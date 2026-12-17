(function(){
  function mark(){
    if(document.querySelector('.admin-sidebar-nav')||document.querySelector('.desktop-sidebar-nav')){
      document.body.classList.add('kft-admin-mode');
    }else{
      document.body.classList.remove('kft-admin-mode');
    }
  }
  var n=0; var t=setInterval(function(){ mark(); if(++n>30) clearInterval(t); },800);
  mark();
})();

/* 仅清理旧 Cache Storage；Service Worker 必须保留用于 Web Push */
(function(){
  try{
    var KEY='kft-cache-purged-v2';
    if(localStorage.getItem(KEY)) return;
    localStorage.setItem(KEY,'1');
    if(window.caches&&caches.keys){
      caches.keys().then(function(ks){ ks.forEach(function(k){ caches.delete(k); }); });
    }
  }catch(e){}
})();

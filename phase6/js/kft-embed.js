/* 内嵌页关闭：只隐藏 + 复位滚动，不触发路由跳转（消除跳屏） */
(function(){
  function findEmbed(){ return document.querySelector('.fzpay-embed,.fzparams-embed'); }
  window.addEventListener('message', function(e){
    var d=e.data||{};
    if(d.type!=='fz-close-fukuantu'&&d.type!=='fz-close-params') return;
    var w=findEmbed();
    if(w){
      w.style.transition='opacity .1s ease';
      w.style.opacity='0';
      setTimeout(function(){ if(w&&w.parentNode) w.parentNode.removeChild(w); },110);
    }
    document.body.style.overflow='';
    document.documentElement.style.overflow='';
    var y=window.__kftScrollY||0;
    setTimeout(function(){ window.scrollTo(0,y); },60);
  }, false);
  /* 打开内嵌页时记录滚动位置 */
  document.addEventListener('click',function(e){
    if(e.target&&e.target.closest&&e.target.closest('.c1s-feature-btn')){
      window.__kftScrollY=window.scrollY||document.documentElement.scrollTop||0;
    }
  },true);
})();

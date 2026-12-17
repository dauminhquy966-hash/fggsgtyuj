/* 公告为空时才隐藏；有内容/图片的公告一律保留 */
(function(){
  function isEmpty(el){
    var clone=el.cloneNode(true);
    clone.querySelectorAll('button,.close,.close-btn,svg').forEach(function(n){ n.remove(); });
    var text=(clone.textContent||'').replace(/今日不再显示|不再提示|知道了|确定|关闭|×/g,'').replace(/\s+/g,'');
    var hasMedia=!!clone.querySelector('img,iframe,video,picture,canvas');
    return text.length===0 && !hasMedia;
  }
  function fix(){
    var nodes=document.querySelectorAll('.announcement-overlay,.announcement-card');
    for(var i=0;i<nodes.length;i++){
      var el=nodes[i];
      if(el.getAttribute('data-fz-anno')) continue;
      if(isEmpty(el)){
        el.style.setProperty('display','none','important');
        el.setAttribute('data-fz-anno','hidden');
      } else {
        el.setAttribute('data-fz-anno','keep');
      }
    }
  }
  var n=0;
  var t=setInterval(function(){
    fix();
    if(++n>=12){ clearInterval(t); setTimeout(function(){ setInterval(fix,4000); },3000); }
  },500);
  document.addEventListener('DOMContentLoaded',fix);
})();

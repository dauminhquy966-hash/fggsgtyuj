/* 文本修正 + 精确隐藏会议入口（不得隐藏聊天面板祖先） */
(function(){
  var LEGACY_KEY='kft_meeting_cls';

  function clearLegacyHide(){
    try{ localStorage.removeItem(LEGACY_KEY); }catch(e){}
    var stale=document.getElementById('kft-m-style');
    if(stale&&stale.parentNode) stale.parentNode.removeChild(stale);
    var nodes=document.querySelectorAll('[data-kft-m]');
    for(var i=0;i<nodes.length;i++){
      nodes[i].style.removeProperty('display');
      nodes[i].removeAttribute('data-kft-m');
    }
  }

  function fixText(root){
    try{
      var w=document.createTreeWalker(root||document.body,NodeFilter.SHOW_TEXT,null);
      var n; while(n=w.nextNode()){
        var v=n.nodeValue;
        if(v&&v.indexOf('晴天')>=0) n.nodeValue=v.replace(/晴天/g,'雨季');
      }
    }catch(e){}
  }

  function hideMeeting(root){
    try{
      var nodes=(root||document).querySelectorAll('.more-item-label,.c1s-label,.nav-label,button,span');
      for(var i=0;i<nodes.length;i++){
        var el=nodes[i];
        var t=(el.textContent||'').replace(/\s/g,'');
        if(t!=='会议'&&t!=='会议管理') continue;
        var target=el.closest('.more-item,.c1s-feature-btn,.nav-icon-item,.nav-item,.menu-item');
        if(!target&&el.tagName==='BUTTON') target=el;
        if(!target) continue;
        target.style.setProperty('display','none','important');
        target.setAttribute('data-kft-m','1');
      }
    }catch(e){}
  }

  function scan(root){ fixText(root); hideMeeting(root); }
  clearLegacyHide();
  scan();
  var n=0;
  var t=setInterval(function(){ scan(); if(++n>=25) clearInterval(t); },400);
  try{
    var mo=new MutationObserver(function(muts){
      for(var i=0;i<muts.length;i++){
        var added=muts[i].addedNodes;
        for(var j=0;j<added.length;j++){
          var nd=added[j];
          if(nd.nodeType===1&&/(会议|晴天)/.test(nd.textContent||'')) scan(nd);
        }
      }
    });
    if(document.body) mo.observe(document.body,{childList:true,subtree:true});
    else document.addEventListener('DOMContentLoaded',function(){ mo.observe(document.body,{childList:true,subtree:true}); });
  }catch(e){}
  document.addEventListener('click',function(){ setTimeout(function(){ scan(); },200); },true);
  window.addEventListener('popstate',function(){ setTimeout(function(){ scan(); },200); });
})();

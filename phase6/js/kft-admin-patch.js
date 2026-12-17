/* kft 精简：安全删除 + 日期截断（严格尺寸保护，绝不隐藏大容器） */
(function(){
  var MENU=['订单管理','卡密管理','注册管理','会议管理','会议'];
  var watched=false;

  function vw(){ return window.innerWidth||document.documentElement.clientWidth; }
  function vh(){ return window.innerHeight||document.documentElement.clientHeight; }

  /* 只隐藏尺寸正常的小元素（<160px），大容器一律放过 */
  function safeHide(el){
    if(!el||!el.getBoundingClientRect) return;
    var r=el.getBoundingClientRect();
    if(r.width<=0&&r.height<=0) return;
    if(r.width>220||r.height>220) return;
    el.style.setProperty('display','none','important');
    el.setAttribute('data-kft-x','1');
  }

  function hideMenus(){
    try{
      var labels=document.querySelectorAll('.admin-sidebar-nav .nav-label,.desktop-sidebar-nav .nav-label,.mobile-menu .nav-label');
      for(var i=0;i<labels.length;i++){
        var t=(labels[i].textContent||'').replace(/\s/g,'');
        if(MENU.indexOf(t)<0) continue;
        var item=labels[i].closest('.nav-icon-item,.nav-item,.menu-item')||labels[i].parentElement;
        if(item&&!item.getAttribute('data-kft-hide')){
          item.style.setProperty('display','none','important');
          item.setAttribute('data-kft-hide','1');
        }
      }
    }catch(e){}
  }

  function hideCols(){
    try{
      var tables=document.querySelectorAll('table');
      for(var ti=0;ti<tables.length;ti++){
        var tb=tables[ti];
        var heads=tb.querySelectorAll('thead th');
        if(!heads.length) heads=tb.querySelectorAll('tr:first-child th');
        if(!heads.length) continue;
        var idx=[];
        for(var hi=0;hi<heads.length;hi++){
          var ht=(heads[hi].textContent||'').replace(/\s/g,'');
          if(ht==='VIP'||ht==='会议') idx.push(hi);
        }
        if(!idx.length) continue;
        var rows=tb.querySelectorAll('tr');
        for(var ri=0;ri<rows.length;ri++){
          var cells=rows[ri].children;
          for(var ci=0;ci<cells.length;ci++){
            if(idx.indexOf(ci)>=0) cells[ci].style.setProperty('display','none','important');
          }
        }
      }
    }catch(e){}
  }


  /* 首帧隐藏：抓到「会议」格子后，把它的 class 写成 CSS，后续渲染不再闪现 */
  var cssDone={};
  function injectKillCss(el){
    try{
      var cls=(el.className||'').toString().trim();
      if(!cls||cssDone[cls]) return;
      var sel=cls.split(/\s+/).filter(Boolean).map(function(c){return '.'+c;}).join('');
      if(!sel) return;
      var st=document.getElementById('kft-kill-style')||document.createElement('style');
      st.id='kft-kill-style';
      st.appendChild(document.createTextNode(sel+'{display:none!important}'));
      document.head.appendChild(st);
      cssDone[cls]=1;
    }catch(e){}
  }

  function trimDates(){
    try{
      var walker=document.createTreeWalker(document.body,NodeFilter.SHOW_TEXT,null);
      var n,count=0;
      while((n=walker.nextNode())&&count<300){
        var v=n.nodeValue;
        if(!v||v.indexOf(':')<0) continue;
        if(/\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}/.test(v)){
          n.nodeValue=v.replace(/(\d{4}-\d{2}-\d{2})\s+\d{2}:\d{2}(:\d{2})?/g,'$1');
          count++;
        }
      }
    }catch(e){}
  }


  /* 管理员专区卡片：只删 卡密管理 / 订单管理 / 注册管理 */
  var CARDS=['卡密管理','订单管理','注册管理'];
  function hideAdminCards(){
    try{
      var nodes=document.querySelectorAll('div,button,span,li,a,label');
      for(var i=0;i<nodes.length;i++){
        var el=nodes[i];
        if(el.getAttribute('data-kft-card')) continue;
        if(el.children.length>2) continue;
        var t=(el.textContent||'').replace(/\s/g,'');
        if(CARDS.indexOf(t)<0) continue;
        var r=el.getBoundingClientRect();
        if(r.width<=0&&r.height<=0) continue;
        var vw=window.innerWidth||document.documentElement.clientWidth;
        var box=el.parentElement;
        var br=box?box.getBoundingClientRect():null;
        var target=el;
        if(br&&br.width>0&&br.width<=vw*0.6&&br.height<=220) target=box;
        target.style.setProperty('display','none','important');
        target.setAttribute('data-kft-card','1');
      }
    }catch(e){}
  }

  function addCustomerServiceLinks(){
    try{
      if(!document.querySelector('.admin-layout')) return;
      var rail=document.querySelector('.admin-sidebar-nav');
      if(rail&&!rail.querySelector('[data-kft-service-link]')){
        var item=document.createElement('div');
        item.className='nav-icon-item';
        item.title='客服聊天';
        item.setAttribute('data-kft-service-link','1');
        item.innerHTML='<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15a4 4 0 0 1-4 4H8l-5 3V7a4 4 0 0 1 4-4h10a4 4 0 0 1 4 4z"/></svg><span class="nav-label">客服聊天</span>';
        item.addEventListener('click',function(){ window.location.href='/yuji-console/chat'; });
        rail.insertBefore(item,rail.querySelector('.nav-spacer'));
      }
      var mobile=document.querySelector('.admin-layout .mobile-menu');
      if(mobile&&!mobile.querySelector('[data-kft-service-link]')){
        var link=document.createElement('div');
        link.className='mobile-menu-item';
        link.setAttribute('data-kft-service-link','1');
        link.textContent='客服聊天';
        link.addEventListener('click',function(){ window.location.href='/yuji-console/chat'; });
        mobile.insertBefore(link,mobile.querySelector('.mobile-menu-footer'));
      }
    }catch(e){}
  }

  function scan(){ hideMenus(); hideCols(); trimDates(); hideAdminCards(); addCustomerServiceLinks(); }

  function watchRail(){
    if(watched) return;
    var rails=document.querySelectorAll('.admin-sidebar-nav,.desktop-sidebar-nav');
    if(!rails.length) return;
    watched=true;
    try{
      var mo=new MutationObserver(function(){ hideMenus(); });
      for(var i=0;i<rails.length;i++) mo.observe(rails[i],{childList:true,subtree:true});
    }catch(e){}
    hideMenus();
  }

  scan();
  var fast=0;
  var t1=setInterval(function(){
    scan(); watchRail();
    if(++fast>=20){ clearInterval(t1); setTimeout(function(){ setInterval(function(){ scan(); watchRail(); },1200); },2000); }
  },300);
  ['click','popstate','hashchange'].forEach(function(ev){
    window.addEventListener(ev,function(){ setTimeout(function(){ scan(); watchRail(); },250); });
  });
})();

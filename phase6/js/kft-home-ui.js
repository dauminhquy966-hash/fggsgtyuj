/* 主页功能入口 UI 升级：彩色图标 + 主副标题 + 动效 */
(function(){
  var MAP={
    '分享图':{k:'share',c:'#1E6FFF',g1:'#E8F1FF',g2:'#D6E6FF',s:'生成各平台分享页'},
    '付款图':{k:'pay',c:'#12B76A',g1:'#E9FBF3',g2:'#D5F5E6',s:'生成付款成功截图'},
    '付款页':{k:'paypage',c:'#F79009',g1:'#FFF4E8',g2:'#FFE7CC',s:'管理付款落地页'},
    '风控图':{k:'risk',c:'#7A5AF8',g1:'#F3ECFF',g2:'#E6D9FF',s:'生成风控拦截截图'},
    '聊天室':{k:'room',c:'#06AED4',g1:'#E9F7FF',g2:'#D2EEFF',s:'群聊与商品管理'},
    '参数':{k:'param',c:'#5C6270',g1:'#F5F6FA',g2:'#E9EBF2',s:'聊天页参数设置'},
    '退出':{k:'logout',c:'#F04438',g1:'#FFF1F0',g2:'#FFE4E1',s:''}
  };
  function tag(){
    var btns=document.querySelectorAll('.c1s-feature-btn');
    for(var i=0;i<btns.length;i++){
      var b=btns[i];
      var lab=b.querySelector('.c1s-label');
      if(!lab) continue;
      var name=(lab.textContent||'').trim();
      var cfg=MAP[name];
      if(!cfg) continue;
      if(b.getAttribute('data-kft-ui')!==cfg.k){
        b.setAttribute('data-kft-ui',cfg.k);
        b.style.setProperty('--kft-c',cfg.c);
        b.style.setProperty('--kft-g1',cfg.g1);
        b.style.setProperty('--kft-g2',cfg.g2);
      }
      if(cfg.k==='logout'){ b.setAttribute('data-kft-logout','1'); continue; }
      if(!b.querySelector('.kft-ftext')){
        var wrap=document.createElement('div');
        wrap.className='kft-ftext';
        lab.parentNode.insertBefore(wrap,lab);
        wrap.appendChild(lab);
        var sub=document.createElement('span');
        sub.className='kft-sub';
        sub.textContent=cfg.s;
        wrap.appendChild(sub);
      }
    }
  }
  function boot(){
    tag();
    var n=0;
    var t=setInterval(function(){ tag(); if(++n>=20) clearInterval(t); },500);
    document.addEventListener('click',function(){ setTimeout(tag,300); },true);
  }
  if(document.readyState==='loading') document.addEventListener('DOMContentLoaded',boot); else boot();
})();

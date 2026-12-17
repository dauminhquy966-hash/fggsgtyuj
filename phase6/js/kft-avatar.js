/* 后台头像：先用固定默认图（立即显示），再异步拉数据库；上传后即时更新 */
(function(){
  var BUSY=false, LAST='';
  var DEFAULT='data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCA0OCA0OCI+PHJlY3Qgd2lkdGg9IjQ4IiBoZWlnaHQ9IjQ4IiByeD0iMjQiIGZpbGw9IiNEOUU3RkYiLz48Y2lyY2xlIGN4PSIyNCIgY3k9IjE4IiByPSI3IiBmaWxsPSIjMUU2RkZGIi8+PHBhdGggZD0iTTEwIDQwYzAtOCA2LTEyIDE0LTEyczE0IDQgMTQgMTIiIGZpbGw9IiMxRTZGRkYiLz48L3N2Zz4=';
  function tk(){ return localStorage.getItem('token')||''; }
  function ukey(){ return 'kft_avatar_'+(localStorage.getItem('username')||'anon'); }
  function api(p,o){
    o=o||{};
    var h=o.headers||{};
    if(tk()) h['Authorization']='Bearer '+tk();
    return fetch(p,Object.assign({},o,{headers:h,cache:'no-store'}));
  }
  function paint(img,wrap,url){
    if(!url||url===LAST) return;
    LAST=url;
    img.onload=function(){ wrap.classList.add('has-img'); };
    img.onerror=function(){ wrap.classList.remove('has-img'); };
    img.src=url;
    img.style.display='block';
  }
  function sync(img,wrap){
    if(BUSY||!tk()) return;
    BUSY=true;
    api('/api/auth/avatar').then(function(r){return r.json();}).then(function(j){
      BUSY=false;
      if(j&&j.code===0&&j.data&&j.data.avatar){
        try{ localStorage.setItem(ukey(),j.data.avatar); }catch(e){}
        paint(img,wrap,j.data.avatar+'?v='+Date.now());
      }
    }).catch(function(){ BUSY=false; });
  }
  function build(){
    var hero=document.querySelector('.hero-card');
    if(!hero) return null;
    var wrap=hero.querySelector('.kft-avatar-wrap');
    if(wrap) return {wrap:wrap,img:wrap.querySelector('.kft-avatar-img'),inp:wrap.querySelector('.kft-avatar-input')};
    wrap=document.createElement('div');
    wrap.className='kft-avatar-wrap';
    var img=document.createElement('img');
    img.className='kft-avatar-img';
    img.alt='头像';
    img.src=DEFAULT;               /* 先用默认图，立即有内容 */
    img.style.display='block';
    var inp=document.createElement('input');
    inp.type='file'; inp.accept='image/*'; inp.className='kft-avatar-input';
    wrap.appendChild(img); wrap.appendChild(inp);
    hero.insertBefore(wrap,hero.firstChild);
    /* 本地缓存优先 */
    try{ var c=localStorage.getItem(ukey()); if(c) paint(img,wrap,c); }catch(e){}
    wrap.addEventListener('click',function(e){ e.stopPropagation(); inp.click(); });
    inp.addEventListener('change',function(){
      if(!inp.files||!inp.files[0]) return;
      var fd=new FormData(); fd.append('file',inp.files[0]);
      wrap.classList.add('uploading');
      api('/api/auth/avatar/upload',{method:'POST',body:fd}).then(function(r){return r.json();}).then(function(j){
        wrap.classList.remove('uploading');
        if(j&&j.code===0){
          var src=(j.data&&(j.data.avatar||j.data.url))||'';
          if(src){ try{ localStorage.setItem(ukey(),src); }catch(e){} paint(img,wrap,src+'?v='+Date.now()); }
          else sync(img,wrap);
        }else{ alert((j&&j.msg)||'上传失败'); }
      }).catch(function(){ wrap.classList.remove('uploading'); alert('上传失败'); });
    });
    return {wrap:wrap,img:img,inp:inp};
  }
  var n=0;
  function refresh(){
    var x=build();
    if(x&&x.img) sync(x.img,x.wrap);
  }
  var poll=setInterval(function(){ build(); if(++n>=20) clearInterval(poll); },1200);
  setTimeout(refresh,800);
  window.addEventListener('popstate',function(){ setTimeout(refresh,300); });
})();

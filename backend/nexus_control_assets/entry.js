(function(){'use strict';
function init(){
 const opener=document.getElementById('nexus-control-open');
 const overlay=document.getElementById('nexus-control-overlay');
 if(overlay)overlay.remove();
 if(opener)opener.addEventListener('click',function(e){e.preventDefault();location.assign('/nexus-control');});
 if(new URLSearchParams(location.search).get('admin')==='1')location.replace('/nexus-control');
}
if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',init);else init();
})();

(function(){try{var b=JSON.stringify({path:location.pathname,ref:document.referrer?new URL(document.referrer).hostname:""});
if(navigator.sendBeacon){navigator.sendBeacon("https://muse-cleaner-stats.roozaneh.workers.dev/hit",new Blob([b],{type:"application/json"}));}
else{fetch("https://muse-cleaner-stats.roozaneh.workers.dev/hit",{method:"POST",body:b,keepalive:true});}}catch(e){}})();

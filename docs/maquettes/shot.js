const {chromium}=require('playwright');
(async()=>{const br=await chromium.launch();
for(const [n,w,h] of [['dashboard',1280,800],['rapport-direction',794,1123],['rapport-technique',794,1123]]){
const p=await br.newPage({viewport:{width:w,height:h},deviceScaleFactor:2});await p.goto('file://'+__dirname+'/'+n+'.html');await p.screenshot({path:__dirname+'/'+n+'.png'});}
await br.close();})();

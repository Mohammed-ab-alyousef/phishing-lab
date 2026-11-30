// No network calls, navigation, storage or analytics. Input is parsed as text only.
const flagsText={
  userinfo:['اسم قبل @ قد يخفي الوجهة','النطاق الحقيقي هو HOST؛ ما قبل @ ليس اسم الموقع الذي ستزوره.','high'],
  ip:['الوجهة عنوان IP','يصعب التحقق من هوية الجهة من عنوان IP وحده.','review'],
  idn:['اسم نطاق دولي مشفّر','قد يكون مشروعًا؛ راجع تهجئته لتفادي تشابه الحروف.','review'],
  http:['اتصال HTTP غير مشفّر','ليس دليل تصيّد وحده؛ لا ترسل كلمات مرور أو معلومات حساسة عبره.','review'],
  subdomains:['أجزاء كثيرة في اسم النطاق','اسم جهة مألوفة في بداية النطاق لا يثبت أنها تملكه.','review'],
  length:['رابط طويل','قد يصعب قراءة الوجهة، لكنه شائع أيضًا في روابط سليمة.','review'],
  dotpath:['مقاطع تغيّر تفسير المسار','يحتوي المسار على . أو .. وقد يطويه المتصفح قبل الوصول للوجهة. تحقق من مصدره.','review'],
  port:['منفذ غير معتاد','قد يخدم تطبيقًا مشروعًا؛ تحقق من مصدر الرابط.','review'],
  shortener:['رابط مختصر يخفي الوجهة','لم نفتح الرابط أو نتبع تحويلاته؛ الفحص غير حاسم.','review']
};
export function analyzeURL(value){
  if(typeof value!=='string')throw Error('أدخل الرابط كنص.');
  let text=value.trim();
  if(!text||text.length>4096)throw Error('أدخل رابطًا بطول لا يتجاوز 4096 حرفًا.');
  text=text.replace(/^hxxps:/i,'https:').replace(/^hxxp:/i,'http:').replaceAll('[.]','.');
  if(/[\s\u0000-\u001f\u007f\\]/u.test(text))throw Error('الرابط يحتوي مسافات أو محارف غير صالحة. استخدم الرابط الأصلي المشفّر.');
  const assumed_https=!/^[a-z][a-z0-9+.-]*:/i.test(text);
  if(assumed_https)text='https://'+text;
  if(!/^https?:\/\/[^/?#]/i.test(text))throw Error('استخدم رابطًا كاملًا يبدأ بـ http:// أو https://.');
  let url;try{url=new URL(text);}catch{throw Error('تعذر قراءة الرابط. أدخل اسم نطاق كاملًا أو رابط http/https.');}
  if(!['https:','http:'].includes(url.protocol))throw Error('ندعم روابط http وhttps فقط.');
  const host=url.hostname.toLowerCase();
  if(!host||host.endsWith('.'))throw Error('استخدم اسم نطاق كاملًا دون نقطة أخيرة.');
  const ip4=/^\d+\.\d+\.\d+\.\d+$/.test(host),ip6=host.startsWith('[');
  if(ip4){
    const [a,b,c]=host.split('.').map(Number);
    if(a===0||a===10||a===127||a>=224||(a===100&&b>=64&&b<=127)||(a===169&&b===254)||(a===172&&b>=16&&b<=31)||(a===192&&(b===168||(b===0&&[0,2].includes(c))))||(a===198&&(b===18||b===19||(b===51&&c===100)))||(a===203&&b===0&&c===113))throw Error('العناوين المحلية والخاصة والمحجوزة خارج نطاق الفحص.');
  }else if(ip6){
    // Only global 2000::/3; mapped/loopback/link-local/ULA/documentation addresses are refused.
    if(!/^\[[23][0-9a-f]{3}:/i.test(host)||/^\[2001:db8:/i.test(host))throw Error('العناوين المحلية والخاصة والمحجوزة خارج نطاق الفحص.');
  }else{
    if(!/^[a-z0-9.-]+$/.test(host)||!host.includes('.')||host.split('.').some(p=>!p||p.length>63||p.startsWith('-')||p.endsWith('-')))throw Error('اسم النطاق غير صالح.');
    if(/\.(localhost|local|internal|invalid|test|example)$/.test(host))throw Error('هذا عنوان محلي أو محجوز للتجارب وليس نطاقًا عامًا للفحص.');
  }
  // Preserve the source path text (including dot-segments), matching training.
  // WHATWG URL.pathname silently folds those segments, which would change model input.
  const rawPath=text.replace(/^https?:\/\/[^/?#]*/i,'').split(/[?#]/)[0]||'/';
  const path=rawPath.replace(/[^A-Za-z0-9/%:@!$&'()*+,;=._~-]/gu,c=>encodeURIComponent(c));
  const keys=[...new Set([...url.searchParams.keys()])].sort().map(k=>encodeURIComponent(k).replace(/[!'()*]/g,c=>'%'+c.charCodeAt(0).toString(16).toUpperCase()));
  const model_text=host.replace(/^\[|\]$/g,'')+path+(keys.length?'?'+keys.join('&'):'');
  const flags=[];
  function flag(code){const [title,detail,level]=flagsText[code];flags.push({code,title,detail:detail.replace('HOST',host),level});}
  if(url.username||url.password)flag('userinfo');
  if(ip4||ip6)flag('ip');
  if(host.split('.').some(x=>x.startsWith('xn--')))flag('idn');
  if(url.protocol==='http:')flag('http');
  if((host.match(/\./g)||[]).length>=4)flag('subdomains');
  if(text.length>180)flag('length');
  if(/\/(?:\.|%2e)(?:\.|%2e)?(?:\/|$)/i.test(path))flag('dotpath');
  if(url.port&&!['80','443'].includes(url.port))flag('port');
  if(new Set(['bit.ly','tinyurl.com','t.co','is.gd','ow.ly','buff.ly','rb.gy','cutt.ly']).has(host))flag('shortener');
  return {host,model_text,assumed_https,flags,display_url:url.protocol+'//'+host+(url.port?':'+url.port:'')+path+(url.search?'?[القيم مخفية]':''),query_values_omitted:!!url.search,contains_credentials:!!(url.username||url.password)};
}

export function prepareModel(bundle){
  return {...bundle,index:new Map(bundle.tokens.map((token,i)=>[token,i]))};
}
export function lexicalScore(text,model){
  text=text.toLowerCase().replace(/\s\s+/gu,' ');
  const counts=new Map();let total=0,matched=0;
  for(let n=3;n<=5;n++)for(let j=0;j+n<=text.length;j++){
    total++;const token=text.slice(j,j+n),i=model.index.get(token);
    if(i!==undefined){counts.set(i,(counts.get(i)||0)+1);matched++;}
  }
  let norm=0;const values=[];
  for(const [i,count] of counts){const tfidf=(1+Math.log(count))*model.idf[i];values.push([i,tfidf]);norm+=tfidf*tfidf;}
  norm=Math.sqrt(norm);let z=model.intercept;const effects=[];
  for(const [i,value] of values){const effect=(value/norm)*model.coef[i];z+=effect;effects.push({pattern:model.tokens[i],effect});}
  const score=z>=0?1/(1+Math.exp(-z)):Math.exp(z)/(1+Math.exp(z));
  return {score,coverage:total?matched/total:0,known_patterns:counts.size,
    positive_patterns:effects.filter(x=>x.effect>0).sort((a,b)=>b.effect-a.effect).slice(0,5),
    negative_patterns:effects.filter(x=>x.effect<0).sort((a,b)=>a.effect-b.effect).slice(0,5)};
}
export function checkURL(value,model){
  const analysis=analyzeURL(value);const result=lexicalScore(analysis.model_text,model);
  const uncertain=analysis.flags.some(f=>['shortener','idn','ip'].includes(f.code))||result.coverage<.08||result.known_patterns<8;
  const hard=analysis.flags.some(f=>f.level==='high');
  const status=hard||result.score>=model.high_threshold?'high':uncertain||analysis.flags.length||result.score>=model.low_threshold?'review':'low';
  return {...analysis,...result,status,limited:uncertain,
    status_title:{high:'مؤشرات اشتباه مرتفعة',review:'يحتاج تحققًا إضافيًا',low:'لم تظهر أنماط قوية في نص الرابط'}[status],
    recommendation:status==='high'?'لا تدخل بيانات حساسة. افتح موقع الجهة من تطبيقها أو عنوانها المعروف بدل هذا الرابط.':status==='review'?'تحقق من المرسل والوجهة عبر قناة مستقلة. نتيجة النص وحدها غير كافية للحسم.':'هذه نتيجة محدودة لشكل الرابط، وليست تصريحًا بأنه آمن. تحقق من مصدره قبل إدخال بياناتك.'};
}

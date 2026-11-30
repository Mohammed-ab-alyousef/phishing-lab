import {prepareModel,checkURL} from './url-engine.mjs';
const $=id=>document.getElementById(id);
const escape=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let model,last=null;
function message(text){$('error').textContent=text;$('error').hidden=!text;}
function render(result){
  last=result;$('result').hidden=false;$('result').className='card '+result.status;
  $('verdict').textContent=result.status_title;$('recommendation').textContent=result.recommendation;
  $('state-icon').textContent=result.status==='high'?'!':result.status==='review'?'؟':'◈';
  $('hostname').textContent=result.host;$('display-url').textContent=result.display_url;
  $('score').textContent=(result.score*100).toFixed(1)+' / 100';$('score-meter').value=result.score;
  $('flags').innerHTML=result.flags.length?result.flags.map(f=>`<article class="flag ${escape(f.level)}"><strong>${escape(f.title)}</strong><p>${escape(f.detail)}</p></article>`).join(''):'<p class="quiet">لم نجد مؤشرات بنيوية من القائمة التي نفحصها. غيابها لا يثبت أمان الرابط أو محتوى الموقع.</p>';
  $('patterns').innerHTML='<p>ترفع درجة الاشتباه</p><div class="patterns">'+result.positive_patterns.map(x=>`<span class="pattern">${escape(x.pattern)}</span>`).join('')+'</div><p>تخفض درجة الاشتباه</p><div class="patterns">'+result.negative_patterns.map(x=>`<span class="pattern negative">${escape(x.pattern)}</span>`).join('')+'</div>';
  const notes=[];
  if(result.assumed_https)notes.push('لم تُدخل البروتوكول؛ افترضنا HTTPS للتحليل فقط ولم نختبر الاتصال.');
  if(result.query_values_omitted)notes.push('استُبعدت قيم معاملات الرابط من النموذج والتقرير.');
  if(result.limited)notes.push('هذا الرابط خارج بعض الحالات التي يستطيع النموذج تقديرها جيدًا؛ لا توجد نتيجة حاسمة.');
  $('extra-note').textContent=notes.join(' ');$('copy-status').textContent='';
}
$('check-form').addEventListener('submit',event=>{
  event.preventDefault();message('');if(!model)return;
  try{render(checkURL($('url-input').value,model));$('result').scrollIntoView({behavior:'smooth',block:'start'});}
  catch(error){last=null;$('result').hidden=true;message(error.message);}
});
$('sample').addEventListener('click',()=>{$('url-input').value='https://www.wikipedia.org/';$('url-input').focus();});
$('clear').addEventListener('click',()=>{$('url-input').value='';last=null;$('result').hidden=true;message('');$('batch-input').value='';$('batch-results').textContent='';$('url-input').focus();});
$('copy-domain').addEventListener('click',async()=>{
  if(!last)return;
  try{await navigator.clipboard.writeText(last.host);$('copy-status').textContent='تم نسخ النطاق فقط، دون المسار أو البيانات الحساسة.';}
  catch{$('copy-status').textContent='تعذر النسخ التلقائي؛ يمكنك تحديد النطاق الظاهر ونسخه يدويًا.';}
});
$('download').addEventListener('click',()=>{
  if(!last)return;
  // Report deliberately omits path, query values, credentials and the original input.
  const report={created_at:new Date().toISOString(),model:model.version,domain:last.host,
    status:last.status_title,model_score:last.score,recommendation:last.recommendation,
    indicators:last.flags,checked:'URL text only; no network visit, redirects, page contents or live threat feeds',
    caveat:'A low score is not proof of safety. URL path/query values/credentials omitted from this report.'};
  const url=URL.createObjectURL(new Blob([JSON.stringify(report,null,2)],{type:'application/json;charset=utf-8'}));
  const a=document.createElement('a');a.href=url;a.download='url-check-report.json';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
});
$('batch-check').addEventListener('click',()=>{
  if(!model)return;
  const lines=$('batch-input').value.split(/\r?\n/).map(x=>x.trim()).filter(Boolean);
  if(!lines.length||lines.length>20){$('batch-results').textContent='أدخل من 1 إلى 20 رابطًا، كل رابط في سطر.';return;}
  const rows=lines.map((line,i)=>{
    try{const r=checkURL(line,model);return `<tr><td>${i+1}</td><td class="host">${escape(r.host)}</td><td>${escape(r.status_title)}</td><td>${(r.score*100).toFixed(1)}</td></tr>`;}
    catch(error){return `<tr><td>${i+1}</td><td colspan="3">${escape(error.message)}</td></tr>`;}
  });
  $('batch-results').innerHTML='<div class="table-scroll"><table><thead><tr><th>السطر</th><th>النطاق</th><th>النتيجة المحدودة</th><th>الدرجة / 100</th></tr></thead><tbody>'+rows.join('')+'</tbody></table></div>';
});
try{
  const [bundle,evaluation]=await Promise.all(['url-model.json','evaluation.json'].map(path=>fetch(path,{cache:'no-cache'}).then(r=>{if(!r.ok)throw Error('تعذر تحميل ملف النموذج. أعد فتح الصفحة.');return r.json();})));
  model=prepareModel(bundle);$('ready').textContent='جاهز — الفحص داخل متصفحك';$('check').disabled=false;$('batch-check').disabled=false;
  const percent=n=>(100*n).toFixed(1)+'%';
  const facts=[['روابط التدريب',evaluation.train_rows.toLocaleString()],['روابط الاختبار المستقل بالنطاق',evaluation.test.rows.toLocaleString()],
    ['الدقة على هذا الاختبار فقط',percent(evaluation.test.accuracy_at_0_5)],['استدعاء التصيّد عند عتبة 0.5',percent(evaluation.test.recall_at_0_5)],
    ['AP على البيانات التاريخية',percent(evaluation.test.average_precision)],['تصيّد داخل مجموعة الدرجة المنخفضة',percent(evaluation.test.phishing_fraction_in_low_group)]];
  $('evaluation').innerHTML=facts.map(([name,value])=>`<div><strong>${escape(value)}</strong><span>${escape(name)}</span></div>`).join('');
}catch(error){message(error.message);$('ready').textContent='النموذج غير جاهز';}

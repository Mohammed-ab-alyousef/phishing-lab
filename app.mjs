import {validateRows,predictNumeric,explainNumeric,parseCSV,toCSV} from './engine.mjs';
const $=id=>document.getElementById(id);
const escape=value=>String(value).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let bundle,data,mode='sample',family='SVM',manual={},csvRows=null,last=[];
const groupNames={whole_url:'الرابط كاملًا',domain:'اسم النطاق',directory:'مسار المجلدات',file:'جزء الملف',parameters:'معاملات الرابط',indicators_and_external:'مؤشرات وقياسات إضافية'};
const pct=v=>(v*100).toFixed(2)+'%';
function message(id,text){$(id).textContent=text;$(id).hidden=!text;}
function download(filename,content,type='text/csv;charset=utf-8'){
  const url=URL.createObjectURL(new Blob([content],{type}));const a=document.createElement('a');a.href=url;a.download=filename;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
}
function preview(){
  const s=data.samples[+$('sample-index').value];
  $('sample-preview').innerHTML=['length_url','domain_length','qty_hyphen_url'].map(f=>`<div><span>${escape(f)}</span><b>${s[f]}</b></div>`).join('');
}
function setMode(value){
  mode=value;document.querySelectorAll('.mode').forEach(el=>el.hidden=el.id!==`mode-${mode}`);
  document.querySelectorAll('.tab').forEach(el=>{el.classList.toggle('active',el.dataset.mode===mode);el.setAttribute('aria-selected',String(el.dataset.mode===mode));});
  message('error','');
}
function editFields(){
  const cols=data.groups[$('feature-group').value];
  $('feature-editor').innerHTML=cols.map((f,i)=>`<div class="feature-row"><label for="field-${i}">${escape(f)}</label><input id="field-${i}" type="number" step="any" value="${manual[f]}" data-feature="${escape(f)}" aria-label="${escape(f)}"></div>`).join('');
  $('feature-editor').querySelectorAll('input').forEach(input=>input.addEventListener('input',()=>{manual[input.dataset.feature]=input.value===''?'':Number(input.value);}));
}
function modelButtons(){
  $('model-options').innerHTML=bundle.models.map(info=>`<button class="model-option ${family===info.name?'active':''}" data-model="${escape(info.name)}" aria-pressed="${family===info.name}"><span class="marker"></span><span><strong>${escape(info.name)}</strong><small>${info.kind==='nystroem_svm'?'تقريب RBF + مصنف خطي':info.kind==='tree'?'قواعد قرار قابلة للتفسير':'احتمالات ومعاملات واضحة'}</small></span>${info.name===bundle.winner?'<span class="tag">الأعلى AP</span>':''}</button>`).join('');
  $('model-options').querySelectorAll('button').forEach(el=>el.addEventListener('click',()=>{family=el.dataset.model;modelButtons();}));
}
function rowTable(rows,withRow=true){
  return `<thead><tr>${withRow?'<th>السجل</th>':''}<th>النموذج</th><th>التصنيف</th><th>الدرجة</th><th>العتبة</th><th>نوع الدرجة</th></tr></thead><tbody>${rows.slice(0,100).map(r=>`<tr>${withRow?`<td class="numeric">${r.input_row+1}</td>`:''}<td dir="ltr">${escape(r.model)}</td><td><span class="pill ${r.predicted_phishing?'bad':''}">${r.predicted_phishing?'تصيّد':'سليم'}</span></td><td class="numeric">${r.score_type==='probability'?pct(r.score):r.score.toFixed(5)}</td><td class="numeric">${r.threshold.toFixed(5)}</td><td>${r.score_type==='probability'?'تقدير احتمال':'درجة قرار'}</td></tr>`).join('')}</tbody>`;
}
async function run(){
  message('error','');message('warnings','');$('predict').disabled=true;
  try{
    let records;
    if(mode==='sample')records=$('sample-all').checked?data.samples:[data.samples[+$('sample-index').value]];
    else if(mode==='manual')records=[manual];
    else if(mode==='csv'){if(!csvRows)throw new Error('اختر ملف CSV أولًا.');records=csvRows;}
    else {const parsed=JSON.parse($('json-input').value);records=Array.isArray(parsed)?parsed:[parsed];}
    const numeric=validateRows(records,bundle.features);
    const outside=new Set();
    numeric.forEach(row=>row.forEach((v,i)=>{const f=bundle.features[i],r=data.ranges[f];if(v<r.minimum||v>r.maximum)outside.add(f);}));
    if(outside.size)message('warnings','قيم خارج نطاق التدريب في: '+[...outside].slice(0,7).join(', ')+'. لم نغيّرها؛ قد تكون موثوقية التوقع أقل.');
    // Yield so the browser can render the busy state for a large batch.
    await new Promise(resolve=>requestAnimationFrame(resolve));
    const selected=bundle.models.find(m=>m.name===family);
    last=[];
    for(let i=0;i<numeric.length;i++){
      last.push({input_row:i,...predictNumeric(numeric[i],selected)});
      if(i%100===99)await new Promise(resolve=>setTimeout(resolve,0));
    }
    if(last.length===1){const r=last[0];$('result-summary').innerHTML=`<div class="decision ${r.predicted_phishing?'phishing':''}"><span class="icon">${r.predicted_phishing?'!':'✓'}</span><div><strong>${r.predicted_phishing?'تصيّد — Phishing':'سليم — Legitimate'}</strong><p>${escape(r.model)} · التصنيف وفق العتبة المثبّتة</p></div><div class="score-block"><b>${r.score_type==='probability'?pct(r.score):r.score.toFixed(5)}</b><span>${r.score_type==='probability'?'احتمال التصيّد المقدّر':'DECISION SCORE'}</span></div></div>`;}
    else {$('result-summary').innerHTML=`<div class="stats"><div><strong>${last.length.toLocaleString()}</strong><span>سجلًا</span></div><div><strong>${last.filter(r=>r.predicted_phishing).length.toLocaleString()}</strong><span>تصيّد</span></div><div><strong>${last.filter(r=>!r.predicted_phishing).length.toLocaleString()}</strong><span>سليم</span></div></div>`;}
    $('result-table').innerHTML=rowTable(last);
    $('score-note').textContent=(last.length>100?'نعرض أول 100 نتيجة؛ التنزيل يشمل جميع السجلات. ':'')+'درجة SVM ليست احتمالًا أو نسبة ثقة. التصنيف ليس ضمانًا لأمان موقع حقيقي.';
    if($('compare-all').checked){
      // Bound the UI comparison to 20 inputs; selected-model downloads always include all rows.
      const compared=numeric.slice(0,20).flatMap((row,i)=>bundle.models.map(m=>({input_row:i,...predictNumeric(row,m)})));
      $('comparison-result').innerHTML=`<h3>المقارنة على ${Math.min(20,numeric.length)} سجل${numeric.length>20?' — أول 20 فقط':''}</h3><div class="table-scroll"><table>${rowTable(compared)}</table></div>`;
    }else $('comparison-result').innerHTML='';
    const effects=explainNumeric(numeric[0],validateRows([data.samples[0]],bundle.features)[0],selected,bundle.features);
    $('explanation').innerHTML=`<h3>لماذا اختلفت الدرجة؟ — أول سجل</h3><p class="hint">نستبدل كل خاصية وحدها بقيمتها في المثال 1. الموجب يرفع درجة التصيّد مقارنة بالاستبدال؛ السالب يخفضها. هذه حساسية محلية وليست سببًا مؤكدًا أو مساهمات تجمع إلى النتيجة. قد ينتج عن الاستبدال سجل غير واقعي. لا تقارن حجم الأثر بين النماذج.</p><div class="table-scroll"><table><thead><tr><th>الخاصية</th><th>قيمتك</th><th>المرجع</th><th>فرق الدرجة</th></tr></thead><tbody>${effects.slice(0,10).map(e=>`<tr><td dir="ltr">${escape(e.feature)}</td><td class="numeric">${e.input_value}</td><td class="numeric">${e.reference_value}</td><td class="numeric">${e.score_effect.toFixed(6)}</td></tr>`).join('')}</tbody></table></div><button id="download-explanation" class="secondary">تنزيل تفسير الخصائص ↓</button>`;
    $('download-explanation').addEventListener('click',()=>download('explanation.csv',toCSV(effects)));
    $('results').hidden=false;$('results').scrollIntoView({behavior:'smooth',block:'nearest'});
  }catch(error){message('error',error instanceof SyntaxError?'JSON غير صالح: '+error.message:error.message);$('results').hidden=true;}
  finally{$('predict').disabled=false;}
}
function comparison(){
  $('metrics-table').innerHTML=`<table><thead><tr><th>النموذج</th><th>Accuracy</th><th>Precision</th><th>Recall</th><th>F1</th><th>Average Precision</th></tr></thead><tbody>${data.metrics.map(m=>`<tr><td dir="ltr">${escape(m.family)}</td>${['accuracy','precision','recall','f1','average_precision'].map(k=>`<td class="numeric">${pct(m[k])}</td>`).join('')}</tr>`).join('')}</tbody></table>`;
  $('ci-table').innerHTML=`<h2>فواصل ثقة 95% — التوقعات المثبّتة</h2><div class="table-scroll"><table><thead><tr><th>النموذج</th><th>المقياس</th><th>التقدير</th><th>من</th><th>إلى</th></tr></thead><tbody>${data.confidence_intervals.map(r=>`<tr><td dir="ltr">${escape(r.family)}</td><td dir="ltr">${escape(r.metric)}</td><td class="numeric">${pct(r.estimate)}</td><td class="numeric">${pct(r.ci_low)}</td><td class="numeric">${pct(r.ci_high)}</td></tr>`).join('')}</tbody></table></div><p class="hint">400 إعادة أخذ عينة على مجموعات الخصائص المتطابقة. تصف عدم يقين هذه العينة والنماذج المثبّتة، لا أداء مواقع أو نطاقات مستقبلية.</p>`;
  $('schema-table').innerHTML=`<table><thead><tr><th>المجموعة</th><th>العدد</th><th>أمثلة</th></tr></thead><tbody>${Object.entries(data.groups).map(([key,cols])=>`<tr><td>${groupNames[key]}</td><td>${cols.length}</td><td dir="ltr">${cols.slice(0,3).map(escape).join(', ')}</td></tr>`).join('')}</tbody></table>`;
}
async function init(){
  try{
    [bundle,data]=await Promise.all([fetch('models.json').then(r=>{if(!r.ok)throw Error('تعذر تحميل النماذج.');return r.json();}),fetch('data.json').then(r=>r.json())]);
    $('load-status').textContent='النماذج جاهزة للتجربة';family=bundle.winner;
    for(const id of ['sample-index','manual-index'])$(''+id).innerHTML=data.samples.map((_,i)=>`<option value="${i}">مثال ${i+1}</option>`).join('');
    $('feature-group').innerHTML=Object.keys(data.groups).map(k=>`<option value="${k}">${groupNames[k]}</option>`).join('');
    manual={...data.samples[0]};$('json-input').value=JSON.stringify(data.samples[0],null,2);
    preview();editFields();modelButtons();comparison();
    const errors=await fetch('errors.json').then(r=>{if(!r.ok)throw Error('تعذر تحميل تحليل الأخطاء');return r.json();});
    $('error-analysis').innerHTML=`<h2>أين أخطأت النماذج؟</h2><p>FP: موقع سليم صُنّف تصيّد. FN: موقع تصيّد صُنّف سليم. هذه توقعات الاختبار المحفوظة؛ لم نعد التدريب أو الاختبار.</p><div class="table-scroll"><table><thead><tr><th>النموذج</th><th>الحالة</th><th>العدد</th><th>النسبة داخل الفئة الحقيقية</th></tr></thead><tbody>${errors.summary.map(r=>`<tr><td dir="ltr">${escape(r.family)}</td><td dir="ltr">${escape(r.outcome)}</td><td>${r.count}</td><td>${pct(r.share_of_actual_class)}</td></tr>`).join('')}</tbody></table></div><h3>أمثلة أخطاء محفوظة</h3><p class="hint">أول خمسة أخطاء من كل نوع لكل نموذج. رقم الصف يخص ملف التوقعات المحفوظ، وليس المصدر الخام. درجة SVM ليست احتمالًا.</p><div class="table-scroll"><table><thead><tr><th>النموذج</th><th>الصف المحفوظ</th><th>الحالة</th><th>الحقيقة</th><th>التوقع</th><th>الدرجة</th></tr></thead><tbody>${errors.examples.map(r=>`<tr><td dir="ltr">${escape(r.family)}</td><td>${r.saved_row}</td><td dir="ltr">${escape(r.outcome)}</td><td>${r.actual}</td><td>${r.predicted}</td><td class="numeric">${r.score.toFixed(5)}</td></tr>`).join('')}</tbody></table></div>`;
    $('predict').disabled=false;
  }catch(error){message('error','تعذر تجهيز التجربة: '+error.message);$('load-status').textContent='تعذر التحميل';}
}
document.querySelectorAll('[data-page]').forEach(button=>button.addEventListener('click',()=>{
  document.querySelectorAll('.page').forEach(p=>p.hidden=p.id!==`page-${button.dataset.page}`);
  document.querySelectorAll('.nav').forEach(n=>n.classList.toggle('active',n===button));
  window.scrollTo({top:0,behavior:'smooth'});
}));
document.querySelectorAll('.tab').forEach(b=>b.addEventListener('click',()=>setMode(b.dataset.mode)));
$('sample-index').addEventListener('change',preview);
$('manual-index').addEventListener('change',()=>{manual={...data.samples[+$('manual-index').value]};editFields();});
$('feature-group').addEventListener('change',editFields);
$('reset-manual').addEventListener('click',()=>{manual={...data.samples[+$('manual-index').value]};editFields();});
$('use-manual').addEventListener('click',()=>{$('manual-index').value=$('sample-index').value;manual={...data.samples[+$('sample-index').value]};editFields();setMode('manual');});
$('download-template').addEventListener('click',()=>download('feature_examples.csv',toCSV(data.samples,bundle.features)));
$('download-results').addEventListener('click',()=>download('predictions.csv',toCSV(last)));
$('csv-file').addEventListener('change',async event=>{
  message('error','');csvRows=null;const file=event.target.files[0];if(!file)return;
  try{if(file.size>10*1024*1024)throw Error('الملف أكبر من 10 MB.');csvRows=parseCSV(await file.text());validateRows(csvRows,bundle.features);$('csv-info').textContent=`${file.name} · ${csvRows.length.toLocaleString()} سجلًا جاهزًا للتجربة.`;}
  catch(error){csvRows=null;message('error',error.message);$('csv-info').textContent='تعذر قراءة الملف. استخدم القالب المرفق.';}
});
$('predict').addEventListener('click',run);
document.querySelectorAll('[data-jump-model]').forEach(button=>button.addEventListener('click',()=>{
  if(!bundle)return;
  family=button.dataset.jumpModel;modelButtons();
  const target=[...$('model-options').querySelectorAll('button')].find(el=>el.dataset.model===family);
  target.scrollIntoView({behavior:'smooth',block:'center'});target.focus({preventScroll:true});
}));
init();

// Numeric inference from the frozen Python pipelines. No uploaded data leave the browser.
export function validateRows(records, features, limit=5000) {
  if (!Array.isArray(records) || records.length === 0) throw new Error('أضف سجلًا واحدًا على الأقل.');
  if (records.length > limit) throw new Error(`الحد الأقصى ${limit.toLocaleString()} سجل في التجربة.`);
  return records.map((row, index) => {
    if (!row || typeof row !== 'object' || Array.isArray(row)) throw new Error(`السجل ${index+1} غير صالح.`);
    const missing=features.filter(f=>!(f in row));
    if(missing.length) throw new Error(`السجل ${index+1}: أعمدة ناقصة — ${missing.slice(0,6).join(', ')}${missing.length>6?' …':''}`);
    return features.map(f=>{
      const value=row[f];
      if(value===null || value===undefined || typeof value==='boolean' || typeof value==='object' || String(value).trim()==='') throw new Error(`السجل ${index+1}: قيمة ${f} غير رقمية أو فارغة.`);
      const numeric=Number(value);
      if(!Number.isFinite(numeric))throw new Error(`السجل ${index+1}: قيمة ${f} غير رقمية أو غير منتهية.`);
      return numeric;
    });
  });
}

export function preprocess(raw, info) {
  const p=info.preprocess;
  const source=p.specs.map(s=>{
    const v=raw[s.source];
    if(s.kind==='absence') return v===-1?1:0;
    if(v!==-1)return v;
    return s.kind==='structural'?0:null;
  });
  const values=source.map((v,i)=>v===null?p.statistics[i]:v);
  for(const index of p.indicator_indices)values.push(source[index]===null?1:0);
  return p.mean?values.map((v,i)=>(v-p.mean[i])/p.scale[i]):values;
}

export function predictNumeric(raw, info) {
  const x=preprocess(raw,info);let score;
  if(info.kind==='logistic') {
    let z=info.intercept;
    for(let i=0;i<x.length;i++)z+=x[i]*info.coef[i];
    score=z>=0?1/(1+Math.exp(-z)):Math.exp(z)/(1+Math.exp(z));
  } else if(info.kind==='tree') {
    let node=0;
    while(info.left[node]!==-1)node=Math.fround(x[info.feature[node]])<=info.thresholds[node]?info.left[node]:info.right[node];
    const v=info.values[node];score=v[1]/(v[0]+v[1]);
  } else {
    score=info.intercept;
    for(let j=0;j<info.components.length;j++){
      let squared=0;const component=info.components[j];
      for(let i=0;i<x.length;i++){const d=x[i]-component[i];squared+=d*d;}
      score+=Math.exp(-info.gamma*squared)*info.alpha[j];
    }
  }
  return {model:info.name,predicted_phishing:score>=info.threshold?1:0,label:score>=info.threshold?'phishing':'legitimate',score,score_type:info.score_type,threshold:info.threshold};
}

export function explainNumeric(raw, reference, info, features) {
  const original=predictNumeric(raw,info).score;
  return features.map((feature,i)=>{
    const replacement=raw.slice();replacement[i]=reference[i];
    const replacement_score=predictNumeric(replacement,info).score;
    return {feature,input_value:raw[i],reference_value:reference[i],replacement_score,score_effect:original-replacement_score};
  }).sort((a,b)=>Math.abs(b.score_effect)-Math.abs(a.score_effect));
}

export function parseCSV(text) {
  const rows=[];let row=[],cell='',quoted=false;
  text=text.replace(/^\uFEFF/,'');
  for(let i=0;i<text.length;i++){
    const c=text[i];
    if(c==='"'){
      if(quoted && text[i+1]==='"'){cell+='"';i++;}else quoted=!quoted;
    }else if(c===','&&!quoted){row.push(cell);cell='';}
    else if((c==='\n'||c==='\r')&&!quoted){if(c==='\r'&&text[i+1]==='\n')i++;row.push(cell);if(row.some(v=>v.trim()!==''))rows.push(row);row=[];cell='';}
    else cell+=c;
  }
  if(quoted)throw new Error('CSV يحتوي علامة اقتباس غير مغلقة.');
  row.push(cell);if(row.some(v=>v.trim()!==''))rows.push(row);
  if(rows.length<2)throw new Error('CSV يحتاج أسماء الأعمدة وسجلًا واحدًا على الأقل.');
  const header=rows.shift().map(c=>c.trim());
  if(new Set(header).size!==header.length)throw new Error('أسماء أعمدة CSV مكررة.');
  return rows.map((values,i)=>{
    if(values.length!==header.length)throw new Error(`عدد القيم في سطر CSV ${i+2} لا يطابق الأعمدة.`);
    return Object.fromEntries(header.map((h,j)=>[h,values[j]]));
  });
}

export function toCSV(rows,columns=Object.keys(rows[0]??{})) {
  const cell=v=>'"'+String(v??'').replaceAll('"','""')+'"';
  return '\uFEFF'+[columns.map(cell).join(','),...rows.map(r=>columns.map(c=>cell(r[c])).join(','))].join('\r\n');
}

if(typeof Element!=="undefined"&&!Element.prototype.replaceChildren)Element.prototype.replaceChildren=function(...items){this.textContent="";this.append(...items)}
import {layer} from './lab.js'
let displayId=0;
import {priority,difference,pdf,guidance} from './case.js'
import {fixture} from './sample.js'
import { inspect, entropy } from './core.js';
const $ = id => document.getElementById(id),
  el = (tag, t, cls) => {
    let e = document.createElement(tag);
    e.textContent = t;
    if (cls) e.className = cls;
    return e;
  };
let evidence,
  source,
  serial = 0;
const ctx = $('view').getContext('2d');
function download(blob, name) {
  let a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
function row(parent, k, v) {
  let r = el('div', '', 'row');
  r.append(el('span', k), el('div', Array.isArray(v) ? v.join(', ') : String(v)));
  parent.append(r);
}
async function analyze(file) {
  ++displayId; let job = ++serial;
  $('results').hidden = true;
  $('drop').classList.add('busy');
  $('message').textContent = 'Scanning evidence structure…';
  try {
    if (file.size > 20 * 1024 * 1024) throw Error('File exceeds 20 MB.');
    let b = new Uint8Array(await file.arrayBuffer()),
      info = inspect(b);
    if (info.type === 'Unknown') throw Error('Unsupported or unrecognized image signature.');
    let hash = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', b)), x => x.toString(16).padStart(2, '0')).join('');
    const img = await createImageBitmap(info.appended ? file.slice(0, info.end) : file).catch(()=>null);
    if(job!==serial){img?.close();return}
    for(const id of ['layers','clean']) $(id).hidden=!img
    $('view').closest('.lab').hidden=!img
    if(!img){
      evidence={version:'5.0',name:file.name,bytes:b.length,sha256:hash,...info,flags:['Image decoding failed. Structural results only.']}
      showStructure(b)
      $('cards').replaceChildren()
      $('hash').textContent=hash
      $('flags').textContent=evidence.flags[0]
      $('meta').textContent='See JSON for parsed records.'
      $('results').hidden=false
      $('message').textContent=evidence.flags[0]
      return
    }
    if (job !== serial) {
      img.close();
      return;
    }
    let width = img.width,
      height = img.height;
    let c = document.createElement('canvas');
    c.width = Math.max(1, Math.min(width, 1200));
    c.height = Math.max(1, Math.min(height, 1200));
    let g = c.getContext('2d');
    g.drawImage(img, 0, 0, c.width, c.height, 0, 0, c.width, c.height);
    const thumb=$('preview').getContext('2d')
    thumb.fillStyle='#102030'
    thumb.fillRect(0,0,256,256)
    const k=256/Math.max(width,height)
    thumb.drawImage(img,(256-width*k)/2,(256-height*k)/2,width*k,height*k)
    img.close();
    source = g.getImageData(0, 0, c.width, c.height);
    let hist = new Uint32Array(256),
      ones = 0,
      n = source.data.length / 4 * 3;
    for (let i = 0; i < source.data.length; i += 4) for (let j = 0; j < 3; j++) {
      let x = source.data[i + j];
      hist[x]++;
      ones += x & 1;
    }
    let flags = info.archive ? [info.verdict] : [];
    let pairs = 0,
      adjacent = 0;
    for (let k = 4; k < source.data.length; k += 4) {
      if (k % (4 * c.width) === 0) continue;
      for (let j = 0; j < 3; j++) {
        pairs++;
        adjacent += (source.data[k + j] ^ source.data[k + j - 4]) & 1;
      }
    }
    let ext = file.name.split('.').pop().toLowerCase(),
      allowed = {
        JPEG: ['jpg', 'jpeg', 'jfif'],
        PNG: ['png'],
        WebP: ['webp'],
        GIF: ['gif'],
        BMP: ['bmp']
      };
    if (!allowed[info.type].includes(ext)) flags.push('Extension differs from detected file signature.');
    if (info.appended > 0) flags.push(`${info.appended} bytes after the detected image boundary; inspect for appended content.`);
    if (info.appended === null) flags.push('End boundary not verified for this file.');
    if (info.records['GPS latitude']||info.records['XMP GPSLatitude']) flags.push('GPS metadata present; potential privacy exposure.');
    if (!flags.length) flags.push('No configured structural or privacy indicators triggered. This does not establish safety.');
    evidence = {
      version: '5.0',
      analyzedAt: new Date().toISOString(),
      name: file.name,
      bytes: file.size,
      width,
      height,
      analysisWidth: c.width,
      analysisHeight: c.height,
      sha256: hash,
      ...info,
      byteEntropy: entropy(b),
      lsbFlipRatio: pairs ? adjacent / pairs : null,
      lsbOneRatio: ones / n,
      flags,
      limitations: 'Pixel statistics use browser-decoded RGB, top-left crop up to 1200 px per side. Not a definitive steganography detector.'
    };
    showStructure(b);
    $('cards').replaceChildren();
    for (let [k, v] of [['SIGNATURE', info.type], ['DIMENSIONS', `${width} × ${height}`], ['FILE SIZE', `${(file.size / 1024).toFixed(1)} KB`], ['TRAILING BYTES', info.appended ?? 'Unknown']]) {
      let card = el('div', '', 'card');
      card.append(el('small', k), el('strong', v));
      $('cards').append(card);
    }
    $('hash').textContent = hash;
    $('flags').replaceChildren(...flags.map(x => el('div', x, 'flag')));
    $('meta').replaceChildren();
    let entries = Object.entries(info.records);
    if (!entries.length) $('meta').append(el('p', 'No supported metadata fields found. Other metadata may still exist.'));
    for (let [k, v] of entries) row($('meta'), k, v);
    let r = info.records;
    if (Array.isArray(r['GPS latitude']) && Array.isArray(r['GPS longitude'])) {
      let dec = (a, ref) => (a[0] + a[1] / 60 + a[2] / 3600) * (['S', 'W'].includes(ref) ? -1 : 1);
      row($('meta'), 'GPS decimal coordinates', `${dec(r['GPS latitude'], r['GPS latitude ref']).toFixed(6)}, ${dec(r['GPS longitude'], r['GPS longitude ref']).toFixed(6)}`);
    }
    $('stats').replaceChildren();
    row($('stats'), 'Byte entropy', evidence.byteEntropy.toFixed(3) + ' / 8 bits');
    row($('stats'), 'RGB LSB ones', (100 * evidence.lsbOneRatio).toFixed(2) + '%');
    row($('stats'), 'Horizontal LSB flips', pairs ? (100 * adjacent / pairs).toFixed(2) + '%' : 'N/A');
    row($('stats'), 'Top-left crop', `${c.width} × ${c.height}`);
    let h = $('hist').getContext('2d');
    h.clearRect(0, 0, 320, 150);
    h.fillStyle = '#75f6d0';
    let max = Math.max(...hist);
    hist.forEach((v, i) => h.fillRect(i * 1.25, 150 - Math.log1p(v) / Math.log1p(max) * 145, 1.2, Math.log1p(v) / Math.log1p(max) * 145));
    render('Original');
    $('results').hidden = false;
    $('message').textContent = 'Analysis complete · ' + file.name;
    $('results').scrollIntoView({
      behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'instant' : 'smooth'
    });
  } catch (e) {
    if (job === serial) $('message').textContent = 'Analysis stopped: ' + e.message;
  } finally {
    if (job === serial) $('drop').classList.remove('busy');
  }
}
async function render(mode) {
  const id=++displayId
  const extra=['Noise','ELA','R LSB','G LSB','B LSB'].includes(mode)
  $('hint').textContent=mode==='Noise'?'Local residual ×5. Edges and natural texture also appear bright.':mode==='ELA'?'JPEG recompression at 90% quality, difference ×12. Bright areas alone do not establish editing.':mode.endsWith('LSB')?'Least significant bit of the selected channels. Patterns alone do not prove concealment.':'Browser-decoded pixels · top-left sample up to 1200 × 1200.'
  let reference
  if(mode==='ELA'){
   try{
    const c=document.createElement('canvas')
    c.width=source.width;c.height=source.height
    const g=c.getContext('2d')
    g.putImageData(source,0,0)
    const jpeg=await new Promise(resolve=>c.toBlob(resolve,'image/jpeg',0.9))
    const img=await createImageBitmap(jpeg)
    g.drawImage(img,0,0);img.close()
    if(id!==displayId)return
    reference=g.getImageData(0,0,c.width,c.height).data
   }catch{if(id===displayId)$('hint').textContent='JPEG recompression unavailable in this browser.';return}
  }
  if (!source) return;
  let d = new ImageData(new Uint8ClampedArray(source.data), source.width, source.height);
  if(extra)d.data.set(layer(source.data,source.width,mode,reference))
  else for (let i = 0; i < d.data.length; i += 4) {
    if (mode === 'LSB' || mode.startsWith('Bit')) {
      for (let j = 0; j < 3; j++) d.data[i + j] = (d.data[i + j] >>> (+mode.slice(-1) || 0) & 1) * 255;
    } else if (mode !== 'Original') {
      let x = d.data[i + ['Red', 'Green', 'Blue'].indexOf(mode)];
      d.data[i] = d.data[i + 1] = d.data[i + 2] = x;
    }
  }
  $('view').width = d.width;
  $('view').height = d.height;
  ctx.putImageData(d, 0, 0);
  for (let b of $('tabs').children) {
    b.hidden=b.textContent==='ELA'&&evidence.type!=='JPEG'; b.classList.toggle('active', b.textContent === mode);
    b.setAttribute('aria-pressed', String(b.textContent === mode));
  }
}
for (let mode of ['Original', 'Red', 'Green', 'Blue', 'LSB','R LSB','G LSB','B LSB','Noise','ELA', 'Bit 1', 'Bit 2', 'Bit 3', 'Bit 4', 'Bit 5', 'Bit 6', 'Bit 7']) {
  let b = el('button', mode);
  b.onclick = () => render(mode);
  $('tabs').append(b);
}
$('pick').onclick = () => $('file').click();
$('file').onchange = e => {
  if (e.target.files[0]) intake([...e.target.files]);
  e.target.value = '';
};
for (let event of ['dragover', 'dragleave', 'drop']) $('drop').addEventListener(event, e => {
  e.preventDefault();
  $('drop').classList.toggle('over', event === 'dragover');
  if (event === 'drop' && e.dataTransfer.files[0]) intake([...e.dataTransfer.files]);
});
$('report').onclick = () => download(new Blob([JSON.stringify(reportData(), null, 2)], {
  type: 'application/json'
}), 'forensiclens-report.json');
$('clean').onclick = () => {
  let c = document.createElement('canvas');
  c.width = source.width;
  c.height = source.height;
  c.getContext('2d').putImageData(source, 0, 0);
  c.toBlob(b => download(b, 'forensiclens-reencoded.png'), 'image/png');
};
$('demo').onclick = () => { ++queueId;$('batch').hidden=true;
  let c = document.createElement('canvas');
  c.width = 640;
  c.height = 420;
  let g = c.getContext('2d'),
    grad = g.createLinearGradient(0, 0, 640, 420);
  grad.addColorStop(0, '#10273b');
  grad.addColorStop(1, '#6ad4b7');
  g.fillStyle = grad;
  g.fillRect(0, 0, 640, 420);
  g.strokeStyle = '#d5fff1';
  for (let i = 0; i < 9; i++) {
    g.beginPath();
    g.arc(320, 210, 25 + i * 20, 0, Math.PI * 2);
    g.stroke();
  }
  g.fillStyle = 'white';
  g.font = '24px monospace';
  g.fillText('FORENSIC SAMPLE / 01', 25, 40);
  c.toBlob(async b => analyze(new File([b, fixture], 'sample.png', {
    type: 'image/png'
  })), 'image/png');
};
let raw;
const number = n => n.toLocaleString('en-US');
function showStructure(b) {
  raw = b;
  $('preview').hidden=!evidence.width
  $('include').checked=false
  $('include').disabled=!evidence.width
  evidence.analyzedAt = evidence.analyzedAt || new Date().toISOString()
  evidence.priority=priority(evidence)
  $('caseId').value='FL-'+evidence.sha256.slice(0,12).toUpperCase()
  $('notes').value=''
  $('heat').hidden=true
  $('priority').textContent=evidence.priority+' · Structural triage only'
  $('advice').textContent=guidance(evidence)
  const list=$('inventory')
  list.replaceChildren()
  if(evidence.archive){
    list.append(el('h3','Archive inventory'))
    for(const x of evidence.archive.inventory)row(list,x.name,number(x.bytes)+' bytes · '+number(x.compressed)+' stored'+(x.encrypted?' · Encrypted':'')+(x.review?' · Review':''))
    if(evidence.archive.omitted)list.append(el('p',evidence.archive.omitted+' additional records omitted'))
  }
  const {
    name,
    bytes,
    end,
    appended,
    archive,
    hits,
    verdict
  } = evidence;
  $('filename').textContent = name + '  /  ' + number(bytes) + ' bytes';
  $('verdict').textContent = verdict;
  $('case').classList.toggle('warn', !!appended);
  $('summary').textContent = archive ? 'The archive directory and local headers agree. Contents have not been opened or checked for malware.' : appended ? 'Review the trailing region. Its purpose is unknown.' : 'This check covers the image boundary only. Other forms of concealment remain possible.';
  const map = $('map'),
    g = map.getContext('2d');
  g.fillStyle = appended === null ? '#536675' : '#79e6ce';
  g.fillRect(0, 0, map.width, map.height);
  if (appended) {
    g.fillStyle = '#ffc483';
    g.fillRect(Math.min(map.width - 1, map.width * end / bytes), 0, map.width, map.height);
  }
  const facts = $('facts');
  facts.replaceChildren();
  if (appended !== null) {
    row(facts, 'Image region', number(end) + ' bytes · ' + (100 * end / bytes).toFixed(2) + '%');
    row(facts, 'Trailing region', number(appended) + ' bytes · ' + (100 * appended / bytes).toFixed(2) + '%');
  }
  if (archive) row(facts, 'ZIP structure', number(archive.bytes) + ' bytes at offset ' + number(archive.offset) + ' · Entries: ' + archive.entries);
  $('comparison').replaceChildren();
  $('exportTail').hidden = !appended;
  $('exportTail').onclick = () => download(new Blob([b.subarray(end)], {
    type: 'application/octet-stream'
  }), 'untrusted-trailing-data.bin');
  $('jumps').replaceChildren();
  for (const hit of [{
    label: 'Start',
    offset: 0
  }, ...(appended ? [{
    label: 'Boundary',
    offset: end
  }] : []), ...hits]) {
    const btn = el('button', hit.label + ' · ' + hit.offset);
    btn.onclick = () => hex(hit.offset);
    $('jumps').append(btn);
  }
  $('offset').max = bytes - 1;
  hex(appended ? end : 0);
}
function hex(n) {
  n = Math.max(0, Math.min(raw.length - 1, Math.floor(n) || 0));
  $('offset').value = n;
  const lines = [];
  for (let i = n; i < Math.min(n + 128, raw.length); i += 16) {
    const a = Array.from(raw.subarray(i, i + 16));
    lines.push(i.toString(16).padStart(8, '0') + '   ' + a.map(x => x.toString(16).padStart(2, '0')).join(' ').padEnd(48) + '  ' + a.map(x => x >= 32 && x < 127 ? String.fromCharCode(x) : '.').join(''));
  }
  $('hex').textContent = lines.join('\n');
}
$('offset').onchange = e => hex(+e.target.value);
$('prev').onclick = () => hex(+$('offset').value - 128);
$('next').onclick = () => hex(+$('offset').value + 128);
$('print').onclick = () => download(new Blob([pdf(reportData(),$('include').checked?Array.from(atob($('preview').toDataURL('image/jpeg',.85).split(',')[1]),c=>c.charCodeAt(0).toString(16).padStart(2,'0')).join(''):null)],{type:'application/pdf'}),'ForensicLens-case.pdf');
$('compare').onclick = () => $('reference').click();
$('reference').onchange = async e => {
  const f = e.target.files[0],
    job = serial;
  if (!f) return;
  e.target.value = '';
  const token=++refToken
  $('heat').hidden=true
  delete evidence.comparison;
  if (f.size > 20971520 || !f.size) {
    $('comparison').textContent = 'Choose a non-empty reference up to 20 MB.';
    return;
  }
  const a = new Uint8Array(await f.arrayBuffer());
  if (job !== serial||token!==refToken) return;
  let i = 0;
  while (i < Math.min(a.length, raw.length) && a[i] === raw[i]) i++;
  const result = i === a.length && i === raw.length ? 'Identical files' : i === a.length ? 'Exact prefix match · ' + number(raw.length - i) + ' additional bytes' : i === raw.length ? 'Reference is longer with an identical prefix' : 'First difference at byte ' + number(i);
  evidence.comparison = {
    name: f.name,
    commonPrefix: i,
    bytes: a.length,
    result
  };
  $('comparison').textContent = f.name + ' — ' + result;

  if(!evidence.width)return
  const img=await createImageBitmap(f).catch(()=>null)
  if(job!==serial||token!==refToken){img?.close();return}
  let visual='Visual comparison unavailable. Use a same-size image.'
  if(img&&img.width===evidence.width&&img.height===evidence.height){
    const c=$('heat'),w=c.width=source.width,h=c.height=source.height
    const g=c.getContext('2d')
    g.drawImage(img,0,0)
    const {changed,pixels}=difference(source.data,g.getImageData(0,0,w,h).data)
    g.putImageData(new ImageData(pixels,w,h),0,0)
    c.hidden=changed===0
    visual=changed+' of '+w*h+' sampled pixels differ'+(changed?' (orange)':'')
    evidence.comparison.changedPixels=changed
  }
  img?.close()
  evidence.comparison.visual=visual
  $('comparison').textContent+=' / '+visual
}
let refToken=0
function reportData(){
 return {...evidence,organization:$('organization').value,recommendation:guidance(evidence),caseId:$('caseId').value,analyst:$('analyst').value||'Unassigned',notes:$('notes').value}
}
const optic=$('optic')
optic.onpointermove=e=>{
 if(matchMedia('(prefers-reduced-motion: reduce)').matches)return
 const r=optic.getBoundingClientRect()
 optic.style.transform='perspective(650px) rotateY('+((e.clientX-r.left)/r.width-.5)*32+'deg) rotateX('+(.5-(e.clientY-r.top)/r.height)*24+'deg)'
}
optic.onpointerleave=()=>optic.style.transform=''

let queueId=0
async function intake(files){
 const ticket=++queueId
 $('batch').hidden=files.length<2
 if(files.length<2)return analyze(files[0])
 ++serial
 $('results').hidden=true
 const list=$('queue'),rows=[]
 list.replaceChildren()
 $('batchExport').disabled=true
 const selected=files.slice(0,20)
 let first
 for(const f of selected){
  $('message').textContent='Checking file '+(rows.length+1)+' of '+selected.length
  let item={name:f.name,bytes:f.size}
  try{
   if(f.size>20971520)throw Error('Above 20 MiB')
   const bytes=new Uint8Array(await f.arrayBuffer())
   const r=inspect(bytes)
   if(r.type==='Unknown')throw Error('Unsupported signature')
   item={...item,type:r.type,verdict:r.verdict,appended:r.appended,zipEntries:r.archive?.entries||0}
   first = first || f
  }catch(err){item.error=err.message}
  if(ticket!==queueId)return
  rows.push(item)
 }
 $('batchTitle').textContent='Structural review · '+rows.length+' images'+(files.length>20?' · first 20 only':'')
 rows.forEach((r,i)=>{
  const button=el('button',r.name+' — '+(r.error||r.verdict))
  button.disabled=!!r.error
  button.onclick=()=>analyze(selected[i])
  list.append(button)
 })
 $('batchExport').onclick=()=>download(new Blob([JSON.stringify(rows,null,2)],{type:'application/json'}),'structural-review.json')
 $('batchExport').disabled=false
 if(first)await analyze(first)
 else $('message').textContent='No supported images in selection.'
}
$('theme').onclick=()=>{
 const light=document.body.classList.toggle('light')
 $('theme').textContent=light?'Dark mode':'Light mode'
}

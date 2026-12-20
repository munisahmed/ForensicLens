export function priority(r){
 if(r.archive?.inventory.some(x=>x.review))return 'High review priority'
 if(r.appended||r.appended===null||r.flags.some(x=>/extension|decoding/i.test(x)))return 'Review required'
 return 'Informational'
}
export function difference(a,b){
 const pixels=new Uint8ClampedArray(a.length)
 let changed=0
 for(let i=0;i<a.length;i+=4){
  let d=0
  for(let j=0;j<4;j++)d=Math.max(d,Math.abs(a[i+j]-b[i+j]))
  if(d)changed++
  pixels.set(d?[255,Math.min(225,d*4),60,255]:[9,24,38,255],i)
 }
 return {changed,pixels}
}
// A fixed-layout summary. Store complete Unicode fields in the companion JSON.
export function guidance(r){
 if(r.archive)return 'Confirm the archive was expected. Preserve the original before further review.'
 if(r.appended===null)return 'Boundary unavailable. Check the original format and compare a trusted copy.'
 if(r.appended)return 'Inspect the trailing bytes and compare this file with a trusted original.'
 if(r.priority==='Review required')return 'Review file decoding and extension warnings in the JSON report.'
 return 'No extra bytes detected. Check metadata before sharing this image.'
}
export function pdf(r,thumb){
 const ink='0.055 0.13 0.21',teal='0.02 0.40 0.38',grey='0.31 0.38 0.45',mint='0.42 0.91 0.79',amber='1 0.72 0.35'
 let s=''
 function box(x,y,w,h,c){s+=c+' rg '+[x,y,w,h].join(' ')+' re f\n'}
 function t(x,y,msg,size=11,c=ink,font='F',max=548-x){
  let str=String(msg??'').replace(/[^ -~]/g,'?')
  const limit=Math.floor(max/(size*(font==='M'?.601:.62)))
  if(str.length>limit)str=str.slice(0,limit-3)+'...'
  s+=c+' rg BT /'+font+' '+size+' Tf '+x+' '+y+' Td ('+str.replace(/[()\\]/g,'\\$&')+') Tj ET\n'
 }
 const title=(y,v)=>t(44,y,v,10,teal,'B')
 const n=x=>Number(x).toLocaleString('en-US')
 const a=r.archive,known=r.appended!=null
 box(0,724,595,118,ink)
 t(44,806,'FORENSICLENS   /   05     +     IMAGE FORENSICS',11,mint,'B')
 const badge=r.priority==='Informational'?mint:r.priority==='High review priority'?'1 0.56 0.52':amber
 box(403,796,149,25,badge)
 t(412,804,r.priority,10,ink,'B')
 t(44,761,r.verdict,21,'1 1 1','B')
 t(44,739,r.analyzedAt,10,mint,'M')
 t(304,739,r.caseId,10,mint,'M')
 t(44,699,'Analyst   '+r.analyst,10,grey,'F',245)
 t(304,699,r.organization||'Independent review',10,grey)
 title(668,'01    EVIDENCE')
 t(44,645,r.name,15,ink,'B',395)
 t(44,624,r.type+'    /    '+(r.width?r.width+' x '+r.height:'No preview')+'    /    '+n(r.bytes)+' bytes ('+(r.bytes/1024).toFixed(1)+' KiB)')
 if(thumb)s+='q 88 0 0 88 462 605 cm /Im Do Q\n'
 t(44,599,'SHA-256',9,grey,'B')
 t(44,583,r.sha256,10,ink,'M')
 title(550,'02    BYTE MAP')
 box(44,522,507,15,grey)
 if(known){
  const w=507*r.end/r.bytes
  box(44,522,w,15,'0.08 0.68 0.58')
  box(44+w,522,507-w,15,amber)
  for(const [x,name,val,color] of [[44,'Image',r.end,'0.08 0.68 0.58'],[304,'Trailing',r.appended,amber]]){
   box(x,500,9,9,color)
   t(x+15,500,name+'   '+n(val)+' bytes   '+(100*val/r.bytes).toFixed(2)+'%',10,ink,'B')
  }
 }else t(44,500,'Boundary undetermined')
 t(44,472,a?'ZIP at offset '+n(a.offset)+'   /   '+n(a.bytes)+' bytes   /   '+a.entries+(a.entries===1?' entry':' entries'):'No supported ZIP verified',12,ink,'B')
 if(a){
  box(44,441,507,20,'0.90 0.95 0.95')
  for(const [x,label] of [[50,'NAME  /  FIRST THREE'],[267,'PACKED'],[369,'ORIGINAL'],[470,'ENCRYPTED']])t(x,447,label,9,teal,'B')
  a.inventory.slice(0,3).forEach((v,i)=>{
   const y=425-i*18
   t(50,y,v.name,10,ink,'F',210)
   t(267,y,n(v.compressed)+' B',10)
   t(369,y,n(v.bytes)+' B',10)
   t(470,y,v.encrypted?'Yes':'No',10)
  })
 }else r.flags?.slice(0,3).forEach((v,i)=>t(44,440-i*18,v,10))
 title(354,'03    MEASUREMENTS')
 t(44,333,r.width?'Entropy '+r.byteEntropy.toFixed(4)+' bits/byte    |    LSB ones '+(r.lsbOneRatio*100).toFixed(2)+'%    |    Metadata fields '+Object.keys(r.records).length:'Pixel analysis unavailable',10)
 title(298,'04    REFERENCE COMPARISON')
 t(44,277,r.comparison?.result||'No reference selected')
 t(44,260,r.comparison?.visual,10)
 box(44,191,507,54,'0.91 0.97 0.96')
 t(55,224,'NEXT STEP',10,teal,'B')
 t(55,204,guidance(r),10)
 title(164,'05    ANALYST NOTES')
 const notes=r.notes||'No notes recorded.'
 for(let i=0;i<3;i++)t(44,143-i*15,notes.slice(i*65,i*65+65),10,ink,'M')
 box(44,88,507,1,'0.78 0.84 0.86')
 t(44,69,'Structure alone cannot establish malicious intent. Archive contents were not executed.',9,grey)
 t(44,54,'See JSON for additional findings and Unicode text. Unsupported PDF characters appear as ?.',9,grey)
 t(44,28,'FORENSICLENS    /    LOCAL ANALYSIS                                                  1 OF 1',9,teal,'M')
 const objects=['<< /Type /Catalog /Pages 2 0 R >>','<< /Type /Pages /Kids [3 0 R] /Count 1 >>','<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F 4 0 R /B 5 0 R /M 6 0 R >> '+(thumb?'/XObject << /Im 8 0 R >>':'')+' >> /Contents 7 0 R >>',...['Helvetica','Helvetica-Bold','Courier'].map(f=>'<< /Type /Font /Subtype /Type1 /BaseFont /'+f+' >>'),'<< /Length '+s.length+' >>\nstream\n'+s+'endstream']
 if(thumb)objects.push('<< /Type /XObject /Subtype /Image /Width 256 /Height 256 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter [/ASCIIHexDecode /DCTDecode] /Length '+(thumb.length+1)+' >>\nstream\n'+thumb+'>\nendstream')
 let out='%PDF-1.4\n',xref='xref\n0 '+(objects.length+1)+'\n0000000000 65535 f \n'
 objects.forEach((o,i)=>{xref+=String(out.length).padStart(10,'0')+' 00000 n \n';out+=(i+1)+' 0 obj\n'+o+'\nendobj\n'})
 return out+xref+'trailer\n<< /Root 1 0 R /Size '+(objects.length+1)+' >>\nstartxref\n'+out.length+'\n%%EOF'
}

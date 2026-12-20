// Per-channel residuals. Clamp edges to the closest pixel and preserve the original data.
export function layer(src,w,mode,reference){
 const out=new Uint8ClampedArray(src.length),stride=4*w
 const channel=['R LSB','G LSB','B LSB'].indexOf(mode)
 for(let i=0;i<src.length;i+=4){
  for(let j=0;j<3;j++){
   const p=i+j
   if(channel>=0)out[p]=(src[i+channel]&1)*255
   else if(mode==='ELA')out[p]=Math.abs(src[p]-reference[p])*12
   else{
    const avg=(src[i%stride?p-4:p]+src[(i+4)%stride?p+4:p]+src[i>=stride?p-stride:p]+src[i+stride<src.length?p+stride:p])/4
    out[p]=Math.abs(src[p]-avg)*5
   }
  }
  out[i+3]=255
 }
 return out
}
export function xmp(bytes){
 const fields={}
 const packet=new TextDecoder().decode(bytes.subarray(0,262144))
 for(const tag of ['CreatorTool','CreateDate','ModifyDate','MetadataDate','Rating','Label','DocumentID','InstanceID','Make','Model','Lens','GPSLatitude','GPSLongitude','title','creator','rights']){
  const name='[a-zA-Z0-9_]{1,24}:'+tag
  const attr=new RegExp(name+'\\s*=\\s*["\']([^"\']{1,512})["\']').exec(packet)
  const node=new RegExp('<'+name+'(?: [^>]{0,128})?>([\\s\\S]{1,1024}?)</'+name+'>').exec(packet)
  const val=attr?.[1]||node?.[1]?.replace(/<[^>]*>/g,' ').trim()
  if(val)fields['XMP '+tag]=val.slice(0,512)
 }
 return fields
}

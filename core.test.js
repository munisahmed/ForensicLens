import { test } from 'node:test';
import assert from 'node:assert/strict';
import { inspect, entropy } from './core.js';
test('JPEG trailing bytes', () => assert.equal(inspect(Uint8Array.from([255, 216, 255, 217, 1, 2])).appended, 2));
test('unknown signature', () => assert.equal(inspect(new Uint8Array(8)).type, 'Unknown'));
test('PNG end marker', () => assert.equal(inspect(Uint8Array.from([137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 0, 73, 69, 78, 68, 0, 0, 0, 0, 42])).appended, 1));
test('entropy', () => {
  assert.equal(entropy(Uint8Array.from([1, 1, 1])), 0);
  assert.equal(entropy(Uint8Array.from([0, 1, 2, 3])), 2);
});
import {fixture} from './sample.js'
const jpg=[255,216,255,225,0,4,255,217,255,218,0,2,1,255,0,217,255,208,4,255,217]
const scan=tail=>inspect(Uint8Array.from([...jpg,...tail]))
test('ignore thumbnail, stuffed bytes and restart marker',()=>assert.equal(scan([]).end,jpg.length))
test('ZIP containing a misleading EOI',()=>{
 const r=scan(fixture)
 assert.equal(r.archive.offset,jpg.length)
 assert.equal(r.appended,fixture.length)
 assert.equal(r.archive.entries,1)
})
test('truncated ZIP remains a candidate',()=>assert.equal(scan(fixture.slice(0,40)).archive,null))
test('invalid local record cannot verify',()=>{
 const bad=fixture.slice();bad[0]=1
 assert.equal(scan(bad).archive,null)
})
test('missing EOI remains unknown',()=>assert.equal(inspect(Uint8Array.from(jpg.slice(0,-2))).appended,null))
test('GIF skips comment bytes',()=>assert.equal(inspect(Uint8Array.from([...Buffer.from('GIF89a'),0,0,0,0,0,0,0,33,254,1,59,0,59,1])).appended,1))
test('WebP uses RIFF length',()=>assert.equal(inspect(Buffer.from('RIFF\x04\x00\x00\x00WEBPxx')).appended,2))
test('archive after padding',()=>assert.equal(scan([0,0,...fixture]).archive.offset,jpg.length+2))
test('signature matches alone are inconclusive',()=>assert.deepEqual(scan(Buffer.from('%PDF-Rar!\x1a\x07')).hits.map(x=>x.label),['RAR','PDF']))
import {difference,priority,pdf} from './case.js'
test('inventory',()=>assert.equal(scan(fixture).archive.inventory[0].name,'readme.txt'))
test('pixel differences',()=>assert.equal(difference([0,1,2,3],[0,1,3,3]).changed,1))
test('review priority',()=>assert.equal(priority(scan(fixture)),'Review required'))
test('PDF offsets',()=>{
 const doc=pdf({...scan(fixture),caseId:'a',analyst:'b',notes:'',records:{},name:'test'})
 assert.equal(doc.indexOf('xref'),Number(doc.split('startxref\n')[1].split('\n')[0]))
})
import {guidance} from './case.js'
test('no preview by default',()=>{
 const r=scan(fixture)
 const doc=pdf({...r,bytes:200,records:{},priority:priority(r),flags:[]})
 assert.ok(doc.includes('1 entry'))
 assert.ok(!doc.includes('/Subtype /Image'))
})
test('review suspicious entry names',()=>assert.equal(priority({archive:{inventory:[{review:true}]}}),'High review priority'))
test('unknown boundaries have explicit guidance',()=>assert.match(guidance({appended:null}),/unavailable/))
test('BMP declared boundary',()=>assert.equal(inspect(Buffer.from([66,77,6,0,0,0,9])).appended,1))
test('repeated JPEG scans',()=>assert.equal(inspect(Uint8Array.from([...jpg.slice(0,-2),255,218,0,2,1,255,217,9])).appended,1))
test('WebP truncated header region',()=>assert.equal(inspect(Buffer.from('RIFF\x20\x00\x00\x00WEBP')).appended,null))
import {layer,xmp} from './lab.js'
test('isolate channels',()=>{
 const a=[1,2,3,255]
 assert.deepEqual(['R','G','B'].map(c=>layer(a,1,c+' LSB')[0]),[255,0,255])
})
test('constant has zero residual',()=>assert.equal(layer([10,10,10,255],1,'Noise')[1],0))
test('ELA gain and clipping',()=>assert.deepEqual([...layer([1,2,99,255],1,'ELA',[0,4,0,255])],[12,24,255,255]))
test('XMP attributes and Dublin Core',()=>{
 const packet=Buffer.from('<rdf:Description xmp:Rating="5"><dc:title><rdf:li>Demo</rdf:li></dc:title></rdf:Description>')
 assert.equal(xmp(packet)['XMP title'],'Demo')
 const data=Buffer.concat([Buffer.from('http://ns.adobe.com/xap/1.0/\0'),packet])
 assert.equal(inspect(Buffer.concat([Buffer.from([255,216,255,225,0,data.length+2]),data,Buffer.from([255,217])])).records['XMP Rating'],'5')
})

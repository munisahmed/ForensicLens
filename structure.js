// Return exclusive offsets. Never treat marker bytes inside length-delimited segments as EOI.
export function jpeg(b) {
  let p = 2,
    scan = false;
  while (p < b.length) {
    if (scan) {
      p = b.indexOf(255, p);
      if (p < 0) return null;
    }
    if (b[p++] !== 255) return null;
    while (b[p] === 255) p++;
    const m = b[p++];
    if (m === 217) return p;
    if (scan && (m === 0 || m >= 208 && m <= 215)) continue;
    if (m === 1) continue;
    if (!m || m === 216 || p + 2 > b.length) return null;
    const size = b[p] * 256 + b[p + 1];
    if (size < 2) return null;
    p += size;
    scan = m === 218 || scan && m === 220;
  }
  return null;
}
export function gif(b) {
  let p = 13 + (b[10] & 128 ? 6 << (b[10] & 7) : 0);
  while (p < b.length) {
    const tag = b[p++];
    if (tag === 59) return p;
    if (tag === 33) p++;else if (tag === 44) {
      const f = b[p + 8];
      p += 10 + (f & 128 ? 6 << (f & 7) : 0);
    } else return null;
    while (p < b.length && b[p]) p += 1 + b[p];
    p++;
  }
  return null;
}
// Classic single-disk ZIP. Cross-check directory, local records and data bounds without unpacking.
function zip(b, start) {
  const v = new DataView(b.buffer, b.byteOffset, b.length);
  const w = i => v.getUint16(i, true),
    d = i => v.getUint32(i, true);
  for (let e = b.length - 22; e >= start; e--) {
    if (b[e] !== 80 || d(e) !== 0x06054b50 || e + 22 + w(e + 20) > b.length || d(e + 4) !== 0) continue;
    let count = w(e + 10),
      p = e - d(e + 12),
      base = p - d(e + 16);
    if (!count || count !== w(e + 8) || base < start || p < base || count > 20000 || d(base) !== 0x04034b50) continue;
    let i = 0;
    const inventory=[];
    for (; i < count; i++) {
      if (p + 46 > e || d(p) !== 0x02014b50) break;
      let local = base + d(p + 42);
      if (local + 30 > e - d(e + 12) || d(local) !== 0x04034b50 || w(local + 8) !== w(p + 10) || w(local + 26) !== w(p + 28)) break;
      if (local + 30 + w(local + 26) + w(local + 28) + d(p + 20) > e - d(e + 12)) break;
      if(i<100){
        const len=w(p+28)
        const name=new TextDecoder().decode(b.subarray(p+46,p+46+Math.min(256,len))).replace(/[\x00-\x1f\u202a-\u202e]/g,'?')
        const encrypted=Boolean(w(p+8)&1)
        inventory.push({name,encrypted,compressed:d(p+20),bytes:d(p+24),method:w(p+10),review:encrypted||/\.(exe|cmd|js|bat|scr|ps1|vbs|lnk)$/i.test(name)||name.includes('..')})
      }
      p += 46 + w(p + 28) + w(p + 30) + w(p + 32);
    }
    if (i === count && p === e) return {
      format: 'ZIP',
      offset: base,
      bytes: e + 22 + w(e + 20) - base,
      entries: count, inventory, omitted:count-inventory.length
    };
  }
  return null;
}
export function assess(b, end) {
  const appended = end === null || end > b.length ? null : b.length - end;
  const archive = appended ? zip(b, end) : null;
  const hits = [];
  if (appended) {
    const patterns = ['PK\x03\x04', 'Rar!\x1a\x07', '7z\xbc\xaf\x27\x1c', '%PDF-', '\x89PNG\r\n\x1a\n', '\xff\xd8\xff', '\x7fELF', '\x1f\x8b\x08'];
    const labels = ['ZIP', 'RAR', '7z', 'PDF', 'PNG', 'JPEG', 'ELF', 'gzip'];
    patterns.forEach((s, i) => {
      let p = end;
      while ((p = b.indexOf(s.charCodeAt(0), p)) >= 0) {
        let j = 1;
        while (j < s.length && b[p + j] === s.charCodeAt(j)) j++;
        if (j === s.length) {
          hits.push({
            offset: p,
            label: labels[i]
          });
          break;
        }
        p++;
      }
    });
  }
  return {
    appended,
    archive,
    hits,
    verdict: archive ? 'Appended ZIP structure verified' : appended === null ? 'Boundary undetermined' : appended ? 'Trailing data detected' : 'No trailing bytes detected'
  };
}

import {xmp} from './lab.js'
import { jpeg, gif, assess } from './structure.js';
export function inspect(b) {
  const ascii = (s, n) => String.fromCharCode(...b.slice(s, s + n));
  let type = 'Unknown',
    end = null,
    records = {};
  const v = new DataView(b.buffer, b.byteOffset, b.byteLength);
  if (b[0] === 255 && b[1] === 216) {
    type = 'JPEG';
    let p = 2;
    while (p + 4 <= b.length && b[p] === 255) {
      let m = b[p + 1];
      if (m === 218 || m === 217) break;
      let n = v.getUint16(p + 2);
      if (n < 2 || p + 2 + n > b.length) break;
      if(m===225 && ascii(p+4,28)==='http://ns.adobe.com/xap/1.0/')Object.assign(records,xmp(b.subarray(p+4,p+2+n)))
      if (m === 225 && ascii(p + 4, 6) === 'Exif\0\0') {
        try {
          Object.assign(records, exif(b.subarray(p + 10, p + 2 + n)));
        } catch {
          records['EXIF status'] = 'Malformed or unsupported EXIF';
        }
      }
      p += 2 + n;
    }
    end = jpeg(b);
  } else if (ascii(0, 8) === '\x89PNG\r\n\x1a\n') {
    type = 'PNG';
    let p = 8;
    while (p + 12 <= b.length) {
      let n = v.getUint32(p),
        tag = ascii(p + 4, 4);
      if (n > b.length - p - 12) break;
      if (tag === 'tEXt' && n < 65536) {
        let t = new TextDecoder('latin1').decode(b.slice(p + 8, p + 8 + n));
        let z = t.indexOf('\0');
        if (z >= 0) records['PNG ' + t.slice(0, z)] = t.slice(z + 1);
      }
      if(tag==='iTXt'&&ascii(p+8,17)==='XML:com.adobe.xmp'&&b[p+26]===0)Object.assign(records,xmp(b.subarray(p+8,p+8+n)))
      if (tag === 'eXIf') {
        try {
          Object.assign(records, exif(b.subarray(p + 8, p + 8 + n)));
        } catch {
          records['EXIF status'] = 'Malformed EXIF';
        }
      }
      p += 12 + n;
      if (tag === 'IEND') {
        end = p;
        break;
      }
    }
  } else if (ascii(0, 4) === 'RIFF' && ascii(8, 4) === 'WEBP') {
    type = 'WebP';
    end = v.getUint32(4, true) + 8;
    let p = 12;
    while (p + 8 <= Math.min(end, b.length)) {
      let n = v.getUint32(p + 4, true);
      if (n > b.length - p - 8) break;
      if(ascii(p,4)==='XMP ')Object.assign(records,xmp(b.subarray(p+8,p+8+n)))
      if (ascii(p, 4) === 'EXIF') {
        let s = p + 8;
        if (ascii(s, 6) === 'Exif\0\0') s += 6;
        try {
          Object.assign(records, exif(b.subarray(s, p + 8 + n)));
        } catch {
          records['EXIF status'] = 'Malformed EXIF';
        }
      }
      p += 8 + n + n % 2;
    }
  } else if (/^GIF8[79]a$/.test(ascii(0, 6))) {
    type = 'GIF';
    end = gif(b);
  } else if (ascii(0, 2) === 'BM') {
    type = 'BMP';
    if (b.length >= 6) end = v.getUint32(2, true);
  }
  return {
    type,
    end,
    ...assess(b, end),
    records
  };
}
function exif(b) {
  const v = new DataView(b.buffer, b.byteOffset, b.byteLength),
    le = v.getUint16(0) === 0x4949;
  if (!le && v.getUint16(0) !== 0x4d4d) throw Error();
  const u16 = p => v.getUint16(p, le),
    u32 = p => v.getUint32(p, le);
  if (u16(2) !== 42) throw Error();
  const out = {},
    seen = new Set(),
    names = {
      270:'Description', 42033:'Body serial', 42037:'Lens serial', 37386:'Focal length', 37385:'Flash', 41987:'White balance', 40961:'Color space', 42035:'Lens make', 36881:'Original UTC offset',
      271: 'Camera make',
      272: 'Camera model',
      274: 'Orientation',
      305: 'Software',
      306: 'Modified date',
      315: 'Artist',
      33432: 'Copyright',
      36867: 'Original date',
      36868: 'Digitized date',
      42036: 'Lens model',
      33434: 'Exposure time',
      33437: 'F-number',
      34855: 'ISO'
    };
  function read(p, gps = false) {
    if (seen.has(p) || seen.size > 8) return;
    seen.add(p);
    let n = Math.min(u16(p), 512);
    for (let i = 0; i < n; i++) {
      let q = p + 2 + i * 12,
        tag = u16(q),
        t = u16(q + 2),
        count = u32(q + 4),
        size = {
          1: 1,
          2: 1,
          3: 2,
          4: 4,
          5: 8,
          7: 1
        }[t];
      if (!size || count > 65536) continue;
      let a = count * size <= 4 ? q + 8 : u32(q + 8);
      if (a + count * size > b.length) continue;
      if (!gps && (tag === 34665 || tag === 34853)) {
        read(u32(q + 8), tag === 34853);
        continue;
      }
      let key = gps ? {
        1: 'GPS latitude ref',
        2: 'GPS latitude',
        3: 'GPS longitude ref',
        4: 'GPS longitude'
      }[tag] : names[tag];
      if (!key) continue;
      let val = t === 2 ? new TextDecoder().decode(b.slice(a, a + count)).replace(/\0+$/, '') : t === 5 ? Array.from({
        length: Math.min(count, 8)
      }, (_, j) => u32(a + j * 8) / u32(a + j * 8 + 4)) : t === 3 ? u16(a) : t === 4 ? u32(a) : b[a];
      out[key] = val;
    }
  }
  read(u32(4));
  return out;
}
export function entropy(b) {
  let h = new Uint32Array(256);
  for (let x of b) h[x]++;
  return 0 - Array.from(h).reduce((s, n) => n ? s + n / b.length * Math.log2(n / b.length) : s, 0);
}

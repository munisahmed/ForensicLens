# ForensicLens 5.0
Local image triage for evidence review. Static HTML, CSS and JavaScript. No backend, keys, database or runtime packages.

![ForensicLens evidence intake](docs/home.png)

## What's in version 5
- Investigate JPEG, PNG, WebP, GIF and BMP in a local browser session.
- Select up to 20 images at once for structural triage. The first supported image opens automatically. Choose a row for full analysis. Batch JSON contains structural results only. Export individual case reports before switching images.
- Inspect red, green and blue LSB maps, eight bit planes, local residuals and JPEG error levels. See [methodology](method.html) for algorithms and limits.
- Read additional EXIF fields and selected namespace-prefixed XMP text in JPEG APP1, PNG uncompressed iTXt and WebP XMP chunks. The parser samples the first 256 KiB per packet. Extended or compressed XMP, full RDF and XML entity decoding are outside scope.
- Toggle light mode and download a case PDF or JSON. Case notes and ID reset when selecting another image. Analyst and organization remain during the session.

![Demo archive finding](docs/result.png)

## Reproduce the detection test
Choose Explore sample evidence. Expect a verified ZIP containing readme.txt. Inspect the boundary in the hex viewer. Compare the original image bytes against a reference when available. No private case files are distributed.


## Start
From this folder run `py -m http.server 8000 --bind 127.0.0.1` on Windows with Python installed (or use python3 in place of py). Open http://localhost:8000. ES modules require a server. Web Crypto requires localhost or HTTPS.

To publish, push the contents of this directory to GitHub. Import the repository in Vercel with Other as the framework, no build command and the project root as output. Keep private evidence outside this directory. Security headers are in vercel.json.

## Try a case
1. Choose Explore sample evidence. The browser creates a training PNG with a harmless one-entry ZIP. Its comment contains a misleading JPEG end marker.
2. Check the boundary and ZIP offsets. Click a signature to position the hex viewer. Input offsets are decimal, displayed row addresses hexadecimal. All offsets are zero-based and the image end is exclusive.
3. Compare original checks the exact shared byte prefix of two files. It does not measure visual similarity.
4. Save a JSON report or use Case PDF. Reports may include filenames and precise GPS data. Save trailing bytes exports the entire untrusted region as .bin, including any padding. Never execute it.
5. Re-encode preview PNG creates a new pixel copy without copying source metadata. It may retain pixel-embedded information. Preserve the original.

## Methods and limits
- structure.js follows JPEG markers, segment lengths, stuffed scan bytes and restart markers. GIF sub-blocks, PNG IEND, WebP RIFF size and BMP declared size provide format-specific boundaries. Invalid declarations can mislead analysis. Full image validation and PNG CRC verification are outside scope.
- ZIP checks compare classic single-disk directory records, local headers and data bounds (up to 20,000 entries). One qualifying archive is reported. ZIP64, split and empty archives are unsupported. No decompression, integrity guarantee, malware verdict or proof of intent. First signature per type in the trailing region only. RAR, 7z, PDF, PNG, JPEG, gzip and ELF hits are candidate indicators. This is not a general polyglot detector.
- core.js reads selected EXIF and PNG text fields, including GPS when available. SHA-256 and entropy cover all bytes. RGB histogram, horizontal bit changes and bit planes use a browser-decoded top-left crop up to 1200 × 1200, without resizing. Animated input uses a single frame. Color conversion can change low bits. Statistics cannot establish or rule out steganography.
- 20 MiB input limit. Large decoded dimensions can exhaust browser memory. Use an updated browser. No uploads during analysis.

## Tests
Run `node --test` with Node 20+. The synthetic JPEG regression includes a misleading marker in a segment and a second one inside the archive. The test suite requires no private evidence.

## Version 3
Case PDF generates a one-page English summary locally. Up to three entries appear. JSON preserves Unicode and includes the first 100 inventory records with names capped at 256 bytes, decoded as UTF-8. Legacy encodings may display incorrectly. Reports can contain private filenames and notes.
Priority is a review aid. Encryption, double dots or selected script and executable suffixes in listed names raise priority. Other trailing bytes, unknown boundaries, decode failures and extension mismatches require review. Informational does not mean safe.
Compare original also checks decoded RGBA differences in the same-size top-left sample. Orange shows changed pixels. Identical pixels can coexist with different bytes.

## Version 4
The case summary now includes an analyst and organization, review priority, a labeled byte map, archive sizes, encryption flags and a suggested next step. Check Include image in PDF to embed a reduced JPEG preview. This is off by default and resets when a new file is opened. The JSON report includes the recommendation and organization without embedding pixels. Case fields are local and temporary. The optional preview may reveal sensitive information.

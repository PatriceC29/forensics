#!/usr/bin/env python3
"""Writes embedded.pdf: a two-page PDF with a JPEG picture used on both
pages, a Flate RGB picture, a page thumbnail, a document attachment (name
tree) with declared size/dates/MD5 and a file attachment annotation.
Test data for filesystem::embedded::pdf; needs /tmp/pic.jpg (any JPEG)."""
import hashlib, zlib

jpeg = open('/tmp/pic.jpg', 'rb').read()
rgb = bytes([200, 30, 30] * (8 * 8))
flate = zlib.compress(rgb)
note = b'Rapport confidentiel : pi\xe8ce jointe.\n'
note_md5 = hashlib.md5(note).digest()
memo = b'Memo (annotation)\n'

objs = {}
def add(n, body):
    objs[n] = body
def stream(d, data):
    return b'<< ' + d + b' /Length ' + str(len(data)).encode() + b' >>\nstream\n' + data + b'\nendstream'

add(1, b'<< /Type /Catalog /Pages 2 0 R /Names << /EmbeddedFiles << /Names [(note.txt) 10 0 R] >> >> >>')
add(2, b'<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>')
add(3, b'<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << /XObject << /Im1 5 0 R /Im2 6 0 R >> >> /Contents 7 0 R /Thumb 8 0 R >>')
add(4, b'<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << /XObject << /Im1 5 0 R >> >> /Contents 7 0 R /Annots [13 0 R] >>')
add(5, stream(b'/Type /XObject /Subtype /Image /Width 48 /Height 32 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode', jpeg))
add(6, stream(b'/Type /XObject /Subtype /Image /Width 8 /Height 8 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode', flate))
add(7, stream(b'', b'q 100 0 0 100 10 10 cm /Im1 Do Q q 50 0 0 50 120 10 cm /Im2 Do Q'))
add(8, stream(b'/Width 48 /Height 32 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode', jpeg))
add(10, b'<< /Type /Filespec /F (note.txt) /UF (note.txt) /Desc (Pi\xe8ce jointe) /EF << /F 11 0 R >> >>')
add(11, stream(b'/Type /EmbeddedFile /Subtype /text#2Fplain /Params << /Size ' + str(len(note)).encode() + b' /CreationDate (D:20260301080000+01\'00\') /ModDate (D:20260302163000Z) /CheckSum <' + note_md5.hex().encode() + b'> >>', note))
add(12, b'<< /Type /Filespec /F (memo.txt) /EF << /F 14 0 R >> >>')
add(13, b'<< /Type /Annot /Subtype /FileAttachment /Rect [10 10 30 30] /FS 12 0 R /Contents (Voir le memo) /T (Alice Martin) /M (D:20260303090000Z) >>')
add(14, stream(b'/Type /EmbeddedFile /Params << /Size ' + str(len(memo)).encode() + b' >>', memo))

out = bytearray(b'%PDF-1.7\n%\xe2\xe3\xcf\xd3\n')
offsets = {}
for n in sorted(objs):
    offsets[n] = len(out)
    out += f'{n} 0 obj\n'.encode() + objs[n] + b'\nendobj\n'
xref = len(out)
size = max(objs) + 1
out += f'xref\n0 {size}\n'.encode()
out += b'0000000000 65535 f \n'
for n in range(1, size):
    out += (f'{offsets[n]:010d} 00000 n \n' if n in offsets else '0000000000 65535 f \n').encode()
out += f'trailer\n<< /Size {size} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n'.encode()
open('embedded.pdf', 'wb').write(out)

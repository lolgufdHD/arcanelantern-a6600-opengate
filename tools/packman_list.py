"""Parse the Sony 'PackmanExtractor' overlay of newer firmware updater .exe files.

Layout found in Update_ILCE6600V110.exe (overlay = end of last PE section):
  FILETIME, FILETIME, u32 groupCount, u32 0, u32 ?
  per group: u32 nameLen, u32 fileCount, UTF-16 name
    per file: u32 nameLen, u32 size, UTF-16 name, FILETIME
Data follows the directory, stored raw in directory order (checked below via MZ/size sums).
"""
import struct, sys, json

def pe_overlay(d):
    pe = struct.unpack_from('<I', d, 0x3c)[0]
    n = struct.unpack_from('<H', d, pe + 6)[0]
    opt = struct.unpack_from('<H', d, pe + 20)[0]
    sec = pe + 24 + opt
    end = max(sum(struct.unpack_from('<II', d, sec + 40 * i + 16)[::-1]) for i in range(n))
    sec_dir = struct.unpack_from('<II', d, pe + 24 + 96 + 8 * 4)  # security directory (file offset, size)
    return end, sec_dir

def parse(d):
    o, (cert_off, _) = pe_overlay(d)
    groups = struct.unpack_from('<I', d, o + 16)[0]
    p = o + 28
    entries = []
    for _ in range(groups):
        nl, cnt = struct.unpack_from('<II', d, p); p += 8
        gname = d[p:p + 2 * nl].decode('utf-16le'); p += 2 * nl
        for _ in range(cnt):
            nl, size = struct.unpack_from('<II', d, p); p += 8
            name = d[p:p + 2 * nl].decode('utf-16le'); p += 2 * nl + 8
            entries.append({'group': gname, 'name': name, 'size': size})
    return o, p, cert_off, entries

if __name__ == '__main__':
    d = open(sys.argv[1], 'rb').read()
    o, dir_end, cert_off, entries = parse(d)
    total = sum(e['size'] for e in entries)
    print(f'overlay {o:#x}, directory end {dir_end:#x}, certificate {cert_off:#x}')
    print(f'{len(entries)} files, sum of sizes {total:#x}, room before certificate {cert_off - dir_end:#x}')
    for e in entries: print(f"{e['size']:>11}  {e['group'][:12]}  {e['name']}")

def extract(d, name, out_path):
    _, p, _, entries = parse(d)
    for e in entries:
        if e['name'] == name:
            with open(out_path, 'wb') as f: f.write(d[p:p + e['size']])
            return e['size']
        p += e['size']
    raise KeyError(name)

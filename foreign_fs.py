"""Bounded, read-only recovery from raw filesystem images. No mounting or replay."""
from hashlib import sha256
from zlib import crc32
from upgrade_files import require

LIMIT = 256 << 20
MAX_FILE = 32 << 20
PNG = b"\x89PNG\r\n\x1a\n"


def number(buf, pos, size=4):
    require(0 <= pos <= len(buf)-size, "Truncated metadata")
    return int.from_bytes(buf[pos:pos+size], "little")


def bit(bitmap, index):
    return bool(number(bitmap, index//8, 1) & (1 << (index%8)))


def count(n, unit):
    return (n+unit-1)//unit


class Candidates(dict):
    """User-visible IDs never become host paths. Bound total exhibit storage."""
    def __init__(self):
        super().__init__()
        self.items_info = []
        self.total = 0

    def add(self, key, name, data, method, offset=None):
        self.total += len(data)
        require(len(self) < 4096 and self.total <= LIMIT, "Too many candidates")
        require(key not in self, "Duplicate candidate")
        self[key] = data
        self.items_info.append(dict(path=key, name_hint=name, size=len(data), method=method,
                                    offset=offset, sha256=sha256(data).hexdigest()))


def fat32(buf, results):
    sector, per = number(buf,11,2), buf[13]
    reserved, copies, length = number(buf,14,2), buf[16], number(buf,36)
    total = number(buf,32)
    require(sector in (512,1024,2048,4096) and per in (1,2,4,8,16,32,64,128)
            and reserved and copies in (1,2) and length and total*sector == len(buf)
            and not number(buf,17,2) and not number(buf,22,2)
            and not number(buf,42,2) and not number(buf,40,2)&128, "Bad FAT32 geometry")
    first = reserved + copies*length
    end = (total-first)//per + 2
    require(end >= 65527 and end*4 <= length*sector, "Invalid FAT32 cluster count")
    unit = per*sector

    def fat(cluster):
        require(2 <= cluster < end, "Invalid cluster")
        off = reserved*sector + 4*cluster
        val = number(buf,off) & 0xfffffff
        if copies == 2:
            require(val == number(buf,off+length*sector)&0xfffffff, "FAT copies disagree")
        return val

    def pos(cluster):
        return first*sector + (cluster-2)*unit

    queue = [number(buf,44)]
    seen = set()
    while queue:
        cluster = queue.pop()
        while True:
            require(cluster not in seen, "Directory cycle")
            seen.add(cluster)
            nxt = fat(cluster)
            require(2 <= nxt < end or nxt >= 0xffffff8, "Invalid directory chain")
            for off in range(pos(cluster),pos(cluster)+unit,32):
                row = buf[off:off+32]
                if not row[0]:
                    break
                if row[11]&8 or row[0] == 46:
                    continue
                start = (number(row,20,2)<<16) | number(row,26,2)
                if row[11]&16:
                    if row[0] != 229:
                        require(len(queue) < end, "Excessive directory links")
                        queue.append(start)
                    continue
                size = number(row,28)
                if row[0] != 229 or not 0 < size <= MAX_FILE:
                    continue
                last = start + count(size,unit)
                if not 2 <= start < last <= end:
                    continue
                if any(fat(c) for c in range(start,last)):
                    continue
                hint = b"?" + row[1:8].rstrip() + b"." + row[8:11].rstrip()
                results.add(f"fat-{off}",hint.decode("cp437"),buf[pos(start):pos(start)+size],
                            "free clusters, contiguous layout assumed",pos(start))
            if nxt >= 0xffffff8:
                break
            cluster = nxt


def nt_record(raw, sector):
    require(raw[:4] == b"FILE", "Missing NTFS record")
    record = bytearray(raw)
    usa, n = number(raw,4,2), number(raw,6,2)
    require(usa >= 40 and usa+2*n <= sector-2 and (n-1)*sector == len(raw), "Bad NTFS fixup")
    for i in range(1,n):
        end = i*sector
        require(raw[end-2:end] == raw[usa:usa+2], "Torn NTFS record")
        record[end-2:end] = raw[usa+2*i:usa+2*i+2]
    offset, used = number(record,20,2), number(record,24)
    require(usa+2*n <= offset < used <= len(raw), "Invalid attribute bounds")
    attrs = {}
    while offset+4 <= used:
        kind = number(record,offset)
        if kind == 0xffffffff:
            return attrs
        size = number(record,offset+4)
        require(size >= 24 and offset+size <= used, "Invalid NTFS attribute")
        attr = bytes(record[offset:offset+size])
        if not attr[9]:
            require(kind != 128 or kind not in attrs, "Split data attribute")
            attrs[kind] = attr
        offset += size
    raise ValueError("Missing attribute terminator")


def stream(buf, attr, unit, available=None):
    require(not number(attr,12,2), "Encoded NTFS attribute")
    if not attr[8]:
        start, size = number(attr,20,2), number(attr,16)
        require(24 <= start <= start+size <= len(attr), "Bad resident value")
        return attr[start:start+size]
    require(attr[8] == 1 and not number(attr,16,8), "Unsupported NTFS extent")
    pos, size = number(attr,32,2), number(attr,48,8)
    require(64 <= pos < len(attr) and 0 < size <= MAX_FILE and number(attr,56,8) == size,
            "Unsupported NTFS stream")
    data, lcn, seen = bytearray(), 0, set()
    while pos < len(attr) and attr[pos]:
        width, delta = attr[pos]&15, attr[pos]>>4
        pos += 1
        require(1 <= width <= 8 and 1 <= delta <= 8 and pos+width+delta <= len(attr),
                "Bad NTFS run")
        length = number(attr,pos,width)
        pos += width
        lcn += int.from_bytes(attr[pos:pos+delta],"little",signed=True)
        pos += delta
        require(length and lcn > 0 and (lcn+length)*unit <= len(buf)
                and len(data)+length*unit <= MAX_FILE, "NTFS run out of bounds")
        for c in range(lcn,lcn+length):
            require(c not in seen and (available is None or not bit(available,c)), "Reused cluster")
            seen.add(c)
        data.extend(buf[lcn*unit:(lcn+length)*unit])
    require(pos < len(attr) and len(seen) == number(attr,24,8)+1 and len(data) >= size,
            "Incomplete NTFS runlist")
    return bytes(data[:size])


def ntfs(buf, results):
    sector, per = number(buf,11,2), buf[13]
    unit = sector*per
    require(sector in (512,1024,2048,4096) and per in (1,2,4,8,16,32,64,128)
            and number(buf,40,8) in (len(buf)//sector,len(buf)//sector-1)
            and len(buf)%sector == 0, "Bad NTFS geometry")
    size = 1 << (256-buf[64]) if buf[64] >= 128 else unit*buf[64]
    require(sector <= size <= 65536 and size%sector == 0, "Bad NTFS record size")
    base = number(buf,48,8)*unit
    master = nt_record(buf[base:base+size],sector)
    require(128 in master and 176 in master and 32 not in master, "Unsupported MFT")
    mft = stream(buf,master[128],unit)
    used = stream(buf,master[176],unit)
    bitmap = nt_record(mft[6*size:7*size],sector)
    require(128 in bitmap and bit(used,6) and bit(used,0), "Missing NTFS bitmap")
    clusters = stream(buf,bitmap[128],unit)
    require(len(used)*8 >= len(mft)//size and len(clusters)*8 >= number(buf,40,8)//per,
            "Short NTFS bitmap")
    for i in range(16,len(mft)//size):
        raw = mft[i*size:(i+1)*size]
        if bit(used,i) or raw[:4] != b"FILE" or number(raw,22,2) or number(raw,32,8):
            continue
        try:
            attrs = nt_record(raw,sector)
            if 32 in attrs or 128 not in attrs:
                continue
            hint = None
            if 48 in attrs and not attrs[48][8]:
                name = stream(buf,attrs[48],unit)
                if len(name) >= 66 and name[64] and len(name) >= 66+2*name[64]:
                    hint = name[66:66+2*name[64]].decode("utf-16le")
            data = stream(buf,attrs[128],unit,clusters)
        except ValueError:
            continue  # stale, torn, reused, encoded or partial record
        if data:
            results.add(f"mft-{i}",hint,data,"free NTFS record, " +
                        ("free data runs" if attrs[128][8] else "resident bytes"))


def png_length(buf, start, unit, free):
    pos, limit = start+8, min(len(buf),start+MAX_FILE)
    seen_data = False
    while pos+12 <= limit:
        length = int.from_bytes(buf[pos:pos+4],"big")
        kind = buf[pos+4:pos+8]
        end = pos+12+length
        if end > limit or (pos == start+8 and (kind != b"IHDR" or length != 13)):
            return 0
        if not all(free(b) for b in range(pos//unit,count(end,unit))):
            return 0
        if crc32(buf[pos+4:end-4]) != int.from_bytes(buf[end-4:end],"big"):
            return 0
        if kind == b"IEND":
            return end-start if seen_data and not length else 0
        seen_data |= kind == b"IDAT"
        pos = end
    return 0


def ext4(buf, results):
    sb = buf[1024:2048]
    log, incompat = number(sb,24), number(sb,96)
    require(log <= 6 and incompat&64 and not incompat&(4|16|0x10000)
            and not number(sb,100)&0x200, "Unsupported ext4 features or pending replay")
    unit = 1024 << log
    first, per, ipg = number(sb,20), number(sb,32), number(sb,40)
    total, nodes, size = number(sb,4), number(sb,0), number(sb,88,2)
    desc = number(sb,254,2) if incompat&128 else 32
    require(total*unit == len(buf) and first == int(unit == 1024)
            and 1 <= per <= 8*unit and 1 <= ipg <= 8*unit
            and size in (128,256,512,1024) and desc in (32,64)
            and not number(sb,336) and 0 < nodes <= len(buf)//size, "Bad ext4 geometry")
    groups = count(total-first,per)
    require(groups <= 4096 and groups == count(nodes,ipg), "Bad ext4 group count")
    tables = []
    for g in range(groups):
        pos = (first+1)*unit+g*desc
        row = buf[pos:pos+desc]
        block, inode, table = (number(row,k) for k in (0,4,8))
        require(0 < block < total and 0 < inode < total and 0 < table
                and table*unit+ipg*size <= len(buf)
                and (desc == 32 or not any(row[32:44])), "Invalid ext4 group")
        tables.append((block,inode,table,number(row,18,2)))

    def free(b):
        if not first <= b < total:
            return False
        group, idx = divmod(b-first,per)
        block, _, _, flags = tables[group]
        return not flags&2 and not buf[block*unit+idx//8] & (1 << (idx%8))

    for i in range(max(11,number(sb,84))-1,nodes):
        group, idx = divmod(i,ipg)
        _, inode, table, flags = tables[group]
        if flags&1 or buf[inode*unit+idx//8] & (1 << (idx%8)):
            continue
        pos = table*unit+idx*size
        row = buf[pos:pos+size]
        length, attrs = number(row,4), number(row,32)
        if (number(row,0,2)&0xf000 != 0x8000 or number(row,26,2) or not number(row,20)
                or not attrs&0x80000 or attrs&(0x800|0x10000000|4)
                or number(row,108) or not 0 < length <= MAX_FILE):
            continue
        entries = number(row,42,2)
        if number(row,40,2) != 0xf30a or number(row,46,2) or not 1 <= entries <= 4:
            continue
        blocks = []
        for n in range(entries):
            off = 52+n*12
            run, start = number(row,off+4,2), number(row,off+8)
            if (number(row,off) != len(blocks) or number(row,off+6,2)
                    or not 1 <= run <= 32768 or len(blocks)+run > count(length,unit)):
                break
            blocks.extend(range(start,start+run))
        else:
            if (len(blocks) == count(length,unit) == len(set(blocks))
                    and all(free(b) for b in blocks)):
                data = b"".join(buf[b*unit:(b+1)*unit] for b in blocks)[:length]
                results.add(f"inode-{i+1}",None,data,"free ext4 inode and free extents")
    # Metadata may have been cleared on unlink. Never join noncontiguous fragments.
    for b in range(first,total):
        off = b*unit
        if buf.startswith(PNG,off) and free(b):
            length = png_length(buf,off,unit,free)
            if length:
                results.add(f"png-{off}",None,buf[off:off+length],"free blocks, PNG chunk CRCs",off)


def scan(buf):
    require(2048 <= len(buf) <= LIMIT, "Expected raw partition up to 256 MiB")
    found = Candidates()
    if buf[3:11] == b"NTFS    " and buf[510:512] == b"\x55\xaa":
        label, reader = "NTFS", ntfs
    elif buf[82:90] == b"FAT32   " and buf[510:512] == b"\x55\xaa":
        label, reader = "FAT32", fat32
    elif buf[1080:1082] == b"\x53\xef":
        label, reader = "ext4", ext4
    else:
        raise ValueError("Unknown raw filesystem")
    reader(buf,found)
    return label, found

"""Bounded, read-only recovery from raw filesystem images. No mounting or replay."""
from hashlib import sha256
from bisect import bisect_right
from zlib import crc32
from upgrade_files import require

LIMIT = 256 << 20
CHUNK = 1 << 20
PNG = b"\x89PNG\r\n\x1a\n"


def number(buf, pos, size=4):
    require(0 <= pos <= len(buf)-size, "Truncated metadata")
    return int.from_bytes(buf[pos:pos+size], "little")


def bit(bitmap, index):
    return bool(number(bitmap, index//8, 1) & (1 << (index%8)))


def count(n, unit):
    return (n+unit-1)//unit


def chunks(data):
    for i in range(0,len(data),CHUNK):
        yield data[i:i+CHUNK]


def checksum(data):
    h = sha256()
    for part in chunks(data):
        h.update(part)
    return h.hexdigest()


def contiguous(buf, pos, size):
    return Runs(buf,[(0,pos,size)],size)


class Candidates(dict):
    """User-visible IDs never become host paths. Bound total exhibit storage."""
    def __init__(self, large):
        self.large = large
        super().__init__()
        self.items_info = []
        self.total = 0

    def add(self, key, name, data, method, offset=None):
        self.total += len(data)
        require(len(self) < 4096 and (self.large or self.total <= LIMIT), "Too many candidates")
        require(key not in self, "Duplicate candidate")
        self[key] = data if self.large else data[:]
        self.items_info.append(dict(path=key, name_hint=name, size=len(data), method=method,
                                    offset=offset, sha256=checksum(data)))


def fat32(buf, results, fragments=None):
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
                if row[0] != 229 or not 0 < size <= len(buf):
                    continue
                last = start + count(size,unit)
                if not 2 <= start < end:
                    continue
                if fragments and fragments[0] == f"fat-{off}":
                    _, runs, expected = fragments
                    require(runs and runs[0][0] == start and sum(n for _,n in runs) == last-start,
                            "Wrong starting cluster or fragment length")
                    spans, offset, prev = [], 0, 0
                    for c,n in sorted(runs):
                        require(2 <= c and prev <= c and 0 < n and c+n <= end, "Bad FAT fragment")
                        require(not any(fat(i) for i in range(c,c+n)), "Allocated cluster")
                        prev = c+n
                    for c,n in runs:
                        spans.append((offset,pos(c),n*unit))
                        offset += n*unit
                    data = Runs(buf,spans,size)
                    require(checksum(data) == expected.lower(), "Fragment digest mismatch")
                    results.add(f"fat-{off}",None,data,"supplied free runs, expected SHA-256 matched")
                    continue
                if last > end or any(fat(c) for c in range(start,last)):
                    continue
                hint = b"?" + row[1:8].rstrip() + b"." + row[8:11].rstrip()
                results.add(f"fat-{off}",hint.decode("cp437"),contiguous(buf,pos(start),size),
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


class Runs:
    """Read NTFS runs in logical order without loading an entire MFT."""
    def __init__(self, buf, spans, size):
        self.buf, self.spans, self.size = buf, spans, size

    def __len__(self):
        return self.size

    def __getitem__(self, key):
        start, end, _ = key.indices(self.size)
        data = bytearray()
        i = bisect_right(self.spans,(start, float("inf")))-1
        while start < end:
            logical, physical, length = self.spans[i]
            take = min(length-(start-logical),end-start)
            offset = physical + start-logical
            data.extend(self.buf[offset:offset+take])
            start += take
            i += 1
        return bytes(data)


def stream(buf, attr, unit, available=None, *, lazy=False):
    require(not number(attr,12,2), "Encoded NTFS attribute")
    if not attr[8]:
        start, size = number(attr,20,2), number(attr,16)
        require(24 <= start <= start+size <= len(attr), "Bad resident value")
        return attr[start:start+size]
    require(attr[8] == 1 and not number(attr,16,8), "Unsupported NTFS extent")
    pos, size = number(attr,32,2), number(attr,48,8)
    require(64 <= pos < len(attr) and 0 < size <= len(buf) and number(attr,56,8) == size,
            "Unsupported NTFS stream")
    spans, lcn, allocated = [], 0, 0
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
                and allocated+length*unit <= len(buf),
                "NTFS run out of bounds")
        if available is not None:
            require(not any(bit(available,c) for c in range(lcn,lcn+length)), "Reused cluster")
        spans.append((allocated,lcn*unit,length*unit))
        allocated += length*unit
    require(pos < len(attr) and allocated == (number(attr,24,8)+1)*unit and allocated >= size,
            "Incomplete NTFS runlist")
    end = 0
    for _,offset,length in sorted(spans,key=lambda span:span[1]):
        require(offset >= end, "Overlapping NTFS runs")
        end = offset+length
    result = Runs(buf,spans,size)
    return result if lazy else result[:]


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
    mft = stream(buf,master[128],unit,lazy=True)
    used = stream(buf,master[176],unit,lazy=True)
    bitmap = nt_record(mft[6*size:7*size],sector)
    require(128 in bitmap and bit(used,6) and bit(used,0), "Missing NTFS bitmap")
    clusters = stream(buf,bitmap[128],unit,lazy=True)
    require(len(used)*8 >= len(mft)//size and len(clusters)*8 >= number(buf,40,8)//per,
            "Short NTFS bitmap")
    for i in range(16,len(mft)//size):
        if bit(used,i):
            continue
        raw = mft[i*size:(i+1)*size]
        if raw[:4] != b"FILE" or number(raw,22,2) or number(raw,32,8):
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
            data = stream(buf,attrs[128],unit,clusters,lazy=True)
        except ValueError:
            continue  # stale, torn, reused, encoded or partial record
        if data:
            results.add(f"mft-{i}",hint,data,"free NTFS record, " +
                        ("free data runs" if attrs[128][8] else "resident bytes"))


def png_length(buf, start, unit, free):
    pos, limit = start+8, len(buf)
    seen_data = False
    while pos+12 <= limit:
        length = int.from_bytes(buf[pos:pos+4],"big")
        kind = buf[pos+4:pos+8]
        end = pos+12+length
        if end > limit or (pos == start+8 and (kind != b"IHDR" or length != 13)):
            return 0
        if not all(free(b) for b in range(pos//unit,count(end,unit))):
            return 0
        crc = 0
        for chunk in chunks(contiguous(buf,pos+4,length+4)):
            crc = crc32(chunk,crc)
        if crc != int.from_bytes(buf[end-4:end],"big"):
            return 0
        if kind == b"IEND":
            return end-start if seen_data and not length else 0
        seen_data |= kind == b"IDAT"
        pos = end
    return 0


def extent_blocks(root, buf, unit, free, needed):
    """Walk the retained ext4 index. Only accept complete, disjoint free runs."""
    metadata, spans, total = set(), [], 0

    def walk(node, depth):
        nonlocal total
        entries = number(node,2,2)
        require(number(node,0,2) == 0xf30a and number(node,6,2) == depth
                and 0 < entries <= (len(node)-12)//12, "Invalid extent header")
        for i in range(entries):
            pos = 12+i*12
            require(number(node,pos) == total, "Hole or duplicate logical block")
            if depth:
                child = number(node,pos+4)
                require(not number(node,pos+8,2) and child not in metadata
                        and len(metadata) < 1024 and free(child), "Invalid extent index")
                metadata.add(child)
                walk(buf[child*unit:(child+1)*unit],depth-1)
            else:
                run, start = number(node,pos+4,2), number(node,pos+8)
                require(not number(node,pos+6,2) and 1 <= run <= 32768
                        and total+run <= needed and start+run <= len(buf)//unit, "Bad extent length")
                spans.append((total*unit,start*unit,run*unit))
                total += run

    depth = number(root,6,2)
    require(depth <= 5, "Excessive tree depth")
    walk(root,depth)
    require(total == needed, "Incomplete extents")
    prev = 0
    for _,offset,length in sorted(spans,key=lambda row:row[1]):
        require(offset >= prev and all(b not in metadata and free(b)
                for b in range(offset//unit,(offset+length)//unit)), "Overlapping or reused extent")
        prev = offset+length
    return spans


def ext4(buf, results):
    sb = buf[1024:2048]
    log, incompat = number(sb,24), number(sb,96)
    require(log <= 6 and incompat&64 and not incompat&(4|16|0x10000)
            and not number(sb,100)&0x200, "Unsupported ext4 features or pending replay")
    unit = 1024 << log
    first, per, ipg = number(sb,20), number(sb,32), number(sb,40)
    total, nodes, size = number(sb,4), number(sb,0), number(sb,88,2)
    desc = number(sb,254,2) if incompat&128 else 32
    require(total*unit <= len(buf) < (total+1)*unit and first == int(unit == 1024)
            and 1 <= per <= 8*unit and 1 <= ipg <= 8*unit
            and size in (128,256,512,1024) and desc in (32,64)
            and not number(sb,336) and 0 < nodes <= len(buf)//size, "Bad ext4 geometry")
    groups = count(total-first,per)
    require(groups <= 131072 and groups == count(nodes,ipg), "Bad ext4 group count")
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
        length += number(row,108)<<32
        if (number(row,0,2)&0xf000 != 0x8000 or number(row,26,2) or not number(row,20)
                or not attrs&0x80000 or attrs&(0x800|0x10000000|4)
                or not 0 < length <= len(buf)):
            continue
        try:
            spans = extent_blocks(row[40:100],buf,unit,free,count(length,unit))
        except ValueError:
            continue
        data = Runs(buf,spans,length)
        results.add(f"inode-{i+1}",None,data,"free ext4 inode and free extents")
    # Metadata may have been cleared on unlink. Never join noncontiguous fragments.
    for b in range(first,total):
        off = b*unit
        if buf.startswith(PNG,off) and free(b):
            length = png_length(buf,off,unit,free)
            if length:
                results.add(f"png-{off}",None,contiguous(buf,off,length),"free blocks, PNG chunk CRCs",off)


def scan(buf, *, large=False, fragments=None):
    require(2048 <= len(buf) and (large or len(buf) <= LIMIT), "Expected raw partition up to 256 MiB")
    found = Candidates(large)
    if buf[3:11] == b"NTFS    " and buf[510:512] == b"\x55\xaa":
        label, reader = "NTFS", ntfs
    elif buf[82:90] == b"FAT32   " and buf[510:512] == b"\x55\xaa":
        label, reader = "FAT32", fat32
    elif buf[1080:1082] == b"\x53\xef":
        label, reader = "ext4", ext4
    else:
        raise ValueError("Unknown raw filesystem")
    if fragments:
        require(label == "FAT32", "Explicit cluster maps require FAT32")
        fat32(buf,found,fragments)
        require(fragments[0] in found, "Fragment target not found")
    else:
        reader(buf,found)
    return label, found

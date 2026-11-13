"""Minimal reader for Android binary XML (AndroidManifest.xml inside an APK).

Standard library only. Returns the start elements of the document as
(tag, attributes) pairs, which is all the scanner needs.
"""
import struct

RES_STRING_POOL = 0x0001
RES_XML_START_ELEMENT = 0x0102
TYPE_BOOLEAN = 0x12


def _read_string_pool(data, pos):
    scount, _styles, flags, sstart, _ststart = struct.unpack_from("<IIIII", data, pos + 8)
    utf8 = bool(flags & (1 << 8))
    offsets = struct.unpack_from(f"<{scount}I", data, pos + 28)
    base = pos + sstart
    strings = []
    for off in offsets:
        p = base + off
        if utf8:
            n = data[p]
            p += 1 if n < 0x80 else 2           # skip UTF-16 char count
            b = data[p]
            if b & 0x80:
                b = ((b & 0x7F) << 8) | data[p + 1]
                p += 2
            else:
                p += 1
            strings.append(data[p:p + b].decode("utf-8", "replace"))
        else:
            n = struct.unpack_from("<H", data, p)[0]
            p += 2
            if n & 0x8000:
                n = ((n & 0x7FFF) << 16) | struct.unpack_from("<H", data, p)[0]
                p += 2
            strings.append(data[p:p + n * 2].decode("utf-16le", "replace"))
    return strings


def parse_manifest(data):
    """Return a list of (tag, {attribute: value}) for every start element."""
    if len(data) < 8:
        raise ValueError("Manifest is too short to be binary XML")
    pos = 8
    strings, elements = [], []
    while pos + 8 <= len(data):
        ctype, _hsize, size = struct.unpack_from("<HHI", data, pos)
        if size == 0:
            break
        if ctype == RES_STRING_POOL:
            strings = _read_string_pool(data, pos)
        elif ctype == RES_XML_START_ELEMENT:
            _ns, name_idx = struct.unpack_from("<ii", data, pos + 16)
            attr_count = struct.unpack_from("<H", data, pos + 28)[0]
            attrs, ap = {}, pos + 36
            for _ in range(attr_count):
                a_name, a_raw = struct.unpack_from("<ii", data, ap + 4)
                a_type = data[ap + 15]
                a_data = struct.unpack_from("<i", data, ap + 16)[0]
                key = strings[a_name] if 0 <= a_name < len(strings) else str(a_name)
                if 0 <= a_raw < len(strings):
                    val = strings[a_raw]
                elif a_type == TYPE_BOOLEAN:
                    val = "true" if a_data != 0 else "false"
                else:
                    val = str(a_data)
                attrs[key] = val
                ap += 20
            tag = strings[name_idx] if 0 <= name_idx < len(strings) else "?"
            elements.append((tag, attrs))
        pos += size
    return elements

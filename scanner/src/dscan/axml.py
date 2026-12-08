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


# ---- Android App Bundle (.aab) manifests -------------------------------------------------------
# Inside an .aab the manifest is not binary XML but a protobuf message (aapt2's XmlNode). Only the
# fields we need are read: XmlNode.element(1) -> XmlElement{name(3), attribute(4), child(5)}
# and XmlAttribute{name(2), value(3)}. Unknown fields are skipped, and a hard depth limit
# protects against hostile files.

def _varint(data, pos):
    shift = result = 0
    while True:
        if pos >= len(data):
            raise ValueError("Truncated protobuf data")
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, pos
        shift += 7
        if shift > 63:
            raise ValueError("Bad varint")


def _fields(data):
    """Yield (field_number, wire_type, value) for one protobuf message; value is bytes for type 2."""
    pos = 0
    while pos < len(data):
        key, pos = _varint(data, pos)
        num, wt = key >> 3, key & 7
        if wt == 0:
            val, pos = _varint(data, pos)
        elif wt == 2:
            ln, pos = _varint(data, pos)
            if pos + ln > len(data):
                raise ValueError("Truncated protobuf field")
            val, pos = data[pos:pos + ln], pos + ln
        elif wt == 1:
            val, pos = data[pos:pos + 8], pos + 8
        elif wt == 5:
            val, pos = data[pos:pos + 4], pos + 4
        else:
            raise ValueError("Unsupported protobuf wire type")
        yield num, wt, val


def parse_manifest_proto(data, max_depth=64):
    """Same output as parse_manifest(), for the protobuf manifest of an .aab module."""
    elements = []

    def walk(node, depth):
        if depth > max_depth:
            raise ValueError("Manifest is nested too deeply")
        for num, wt, val in _fields(node):
            if num != 1 or wt != 2:
                continue                                  # not an element (text nodes are ignored)
            name, attrs, children = "", {}, []
            for n2, w2, v2 in _fields(val):
                if n2 == 3 and w2 == 2:
                    name = v2.decode("utf-8", "replace")
                elif n2 == 4 and w2 == 2:
                    an = av = ""
                    for n3, w3, v3 in _fields(v2):
                        if n3 == 2 and w3 == 2:
                            an = v3.decode("utf-8", "replace")
                        elif n3 == 3 and w3 == 2:
                            av = v3.decode("utf-8", "replace")
                    if an:
                        attrs[an] = av
                elif n2 == 5 and w2 == 2:
                    children.append(v2)
            elements.append((name, attrs))
            for c in children:
                walk(c, depth + 1)

    walk(data, 0)
    if not elements:
        raise ValueError("No elements found in the bundle manifest")
    return elements

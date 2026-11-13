"""Minimal reader for DEX files: class names, method references and strings.

Standard library only. Reads the header tables (string_ids, type_ids,
method_ids) and nothing else, so it is fast and cannot execute app code.
"""
import struct


class Dex:
    def __init__(self, data):
        if data[:4] != b"dex\n":
            raise ValueError("Not a DEX file")
        self.data = data
        (self._str_n, self._str_off,
         self._type_n, self._type_off) = struct.unpack_from("<IIII", data, 0x38)
        self._meth_n, self._meth_off = struct.unpack_from("<II", data, 0x58)
        self._cache = {}

    def string(self, idx):
        if idx in self._cache:
            return self._cache[idx]
        off = struct.unpack_from("<I", self.data, self._str_off + idx * 4)[0]
        p = off
        while self.data[p] & 0x80:      # skip the uleb128 length prefix
            p += 1
        p += 1
        end = self.data.index(b"\x00", p)
        s = self.data[p:end].decode("utf-8", "replace")
        self._cache[idx] = s
        return s

    def type_name(self, idx):
        sidx = struct.unpack_from("<I", self.data, self._type_off + idx * 4)[0]
        return self.string(sidx)

    def classes(self):
        """Class descriptors such as 'Lcom/foo/Bar;' (arrays and primitives skipped)."""
        out = []
        for i in range(self._type_n):
            name = self.type_name(i)
            if name.startswith("L") and name.endswith(";"):
                out.append(name)
        return out

    def method_refs(self):
        """Yield (class_descriptor, method_name) for every method the DEX references."""
        for i in range(self._meth_n):
            class_idx, _proto, name_idx = struct.unpack_from(
                "<HHI", self.data, self._meth_off + i * 8)
            yield self.type_name(class_idx), self.string(name_idx)

    def strings(self):
        for i in range(self._str_n):
            yield self.string(i)

    # ---- caller attribution -------------------------------------------------
    def callers_of(self, wanted):
        """Return {method_idx: set(caller class descriptors)} for the wanted method ids.

        Walks the Dalvik bytecode of every method and records invoke-* instructions
        whose target is in `wanted`. Malformed methods are skipped, not fatal.
        """
        found = {}
        if not wanted:
            return found
        data = self.data
        class_defs_n, class_defs_off = struct.unpack_from("<II", data, 0x60)
        for i in range(class_defs_n):
            cls_idx, _acc, _sup, _ifc, _src, _ann, class_data_off, _sv = struct.unpack_from(
                "<8I", data, class_defs_off + i * 32)
            if not class_data_off:
                continue
            try:
                code_offs = _class_code_offsets(data, class_data_off)
                cls_name = None
                for code_off in code_offs:
                    for target in _invoke_targets(data, code_off, wanted):
                        if cls_name is None:
                            cls_name = self.type_name(cls_idx)
                        found.setdefault(target, set()).add(cls_name)
            except (struct.error, IndexError):
                continue
        return found


def _uleb(data, p):
    result = shift = 0
    while True:
        b = data[p]
        p += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, p
        shift += 7


def _class_code_offsets(data, p):
    sf, p = _uleb(data, p)
    inf, p = _uleb(data, p)
    dm, p = _uleb(data, p)
    vm, p = _uleb(data, p)
    for _ in range(sf + inf):           # fields: idx_diff, access_flags
        _, p = _uleb(data, p)
        _, p = _uleb(data, p)
    offs = []
    for count in (dm, vm):
        for _ in range(count):
            _, p = _uleb(data, p)       # method_idx_diff
            _, p = _uleb(data, p)       # access_flags
            code_off, p = _uleb(data, p)
            if code_off:
                offs.append(code_off)
    return offs


def _build_lengths():
    """Instruction length in 16-bit units for every opcode (Dalvik format table)."""
    n = [1] * 256
    def setr(lo, hi, v):
        for op in range(lo, hi + 1):
            n[op] = v
    for op, v in ((0x02, 2), (0x03, 3), (0x05, 2), (0x06, 3), (0x08, 2), (0x09, 3)):
        n[op] = v
    for op, v in ((0x13, 2), (0x14, 3), (0x15, 2), (0x16, 2), (0x17, 3), (0x18, 5), (0x19, 2),
                  (0x1A, 2), (0x1B, 3), (0x1C, 2), (0x1F, 2), (0x20, 2), (0x22, 2), (0x23, 2),
                  (0x24, 3), (0x25, 3), (0x26, 3), (0x29, 2), (0x2A, 3)):
        n[op] = v
    setr(0x2B, 0x2C, 3)
    setr(0x2D, 0x31, 2)
    setr(0x32, 0x3D, 2)
    setr(0x44, 0x6D, 2)
    setr(0x6E, 0x72, 3)
    setr(0x74, 0x78, 3)
    setr(0x90, 0xAF, 2)
    setr(0xD0, 0xE2, 2)
    n[0xFA] = n[0xFB] = 4
    n[0xFC] = n[0xFD] = 3
    n[0xFE] = n[0xFF] = 2
    return n


_LEN = _build_lengths()
_INVOKE = frozenset(list(range(0x6E, 0x73)) + list(range(0x74, 0x79)) + [0xFA, 0xFB, 0xFC, 0xFD])


def _invoke_targets(data, code_off, wanted):
    insns_size = struct.unpack_from("<I", data, code_off + 12)[0]
    pos = code_off + 16
    end = pos + insns_size * 2
    hits = []
    while pos < end:
        unit = data[pos] | (data[pos + 1] << 8)
        op = unit & 0xFF
        if op == 0x00 and unit != 0:                      # payload pseudo-instructions
            kind = unit
            if kind == 0x0100:                            # packed-switch
                size = data[pos + 2] | (data[pos + 3] << 8)
                length = size * 2 + 4
            elif kind == 0x0200:                          # sparse-switch
                size = data[pos + 2] | (data[pos + 3] << 8)
                length = size * 4 + 2
            elif kind == 0x0300:                          # fill-array-data
                width = data[pos + 2] | (data[pos + 3] << 8)
                size = struct.unpack_from("<I", data, pos + 4)[0]
                length = (size * width + 1) // 2 + 4
            else:
                length = 1
            pos += length * 2
            continue
        if op in _INVOKE:
            midx = data[pos + 2] | (data[pos + 3] << 8)
            if midx in wanted:
                hits.append(midx)
        pos += _LEN[op] * 2
    return hits

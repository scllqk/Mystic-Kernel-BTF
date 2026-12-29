#!/usr/bin/env python3
"""Validate a raw detached BTF file against Linux 4.19 kernel/bpf/btf.c verifier rules."""
import struct
import sys
from collections import Counter

BTF_MAGIC = 0xeb9f
BTF_VERSION = 1
BTF_MAX_TYPE = 0x000fffff
BTF_MAX_NAME_OFFSET = 0x00ffffff
BTF_MAX_VLEN = 0xffff
BTF_MAX_SIZE = 16 * 1024 * 1024
BTF_KIND_MAX = 15

# extra metadata length after struct btf_type (12 bytes), per include/uapi/linux/btf.h
# INT: btf_int(4), ARRAY: btf_array(12), STRUCT/UNION: vlen*btf_member(12),
# ENUM: vlen*btf_enum(8), FUNC_PROTO: vlen*btf_param(8), VAR: btf_var(4),
# DATASEC: vlen*btf_var_secinfo(12)
EXTRA = {1: 4, 3: 12, 4: 'm12', 5: 'm12', 6: 'm8', 13: 'm8', 14: 4, 15: 'm12'}


def main(path):
    data = open(path, 'rb').read()
    assert len(data) <= BTF_MAX_SIZE, f'BTF size {len(data)} > BTF_MAX_SIZE({BTF_MAX_SIZE})'
    magic, ver, flags, hdr_len, type_off, type_len, str_off, str_len = struct.unpack_from('<HBB5I', data, 0)
    assert magic == BTF_MAGIC, f'bad magic {magic:#x}'
    assert ver == BTF_VERSION, f'bad version {ver}'
    assert flags == 0, f'unsupported header flags {flags}'
    assert hdr_len + type_len + str_len == len(data), 'section sizes do not match file size'
    assert type_off + type_len <= len(data) - hdr_len
    assert str_off + str_len <= len(data) - hdr_len
    td = data[hdr_len + type_off: hdr_len + type_off + type_len]
    sd = data[hdr_len + str_off: hdr_len + str_off + str_len]

    kinds, kflags = Counter(), Counter()
    tid, p = 0, 0
    while p < len(td):
        assert p + 12 <= len(td), f'truncated type header at type_id={tid}'
        name_off, info, size = struct.unpack_from('<IIi', td, p)
        kind = (info >> 24) & 0x0f
        kf = (info >> 31) & 1
        vlen = info & 0xffff
        assert 1 <= kind <= BTF_KIND_MAX, f'kind {kind} > BTF_KIND_MAX({BTF_KIND_MAX}) at type_id={tid}'
        assert name_off == 0 or name_off < len(sd), f'name_off {name_off} out of str_sec at type_id={tid}'
        assert tid <= BTF_MAX_TYPE, 'BTF_MAX_TYPE exceeded'
        assert name_off <= BTF_MAX_NAME_OFFSET, 'BTF_MAX_NAME_OFFSET exceeded'
        assert vlen <= BTF_MAX_VLEN, 'BTF_MAX_VLEN exceeded'
        if kind in (6, 15) and kf:
            raise AssertionError(f'kind {kind} kflag unsupported by 4.19 verifier at type_id={tid}')
        kinds[kind] += 1
        kflags[(kind, kf)] += 1
        ml = EXTRA.get(kind, 0)
        if ml == 'm8':
            ml = vlen * 8
        elif ml == 'm12':
            ml = vlen * 12
        p += 12 + ml
        tid += 1
    assert p == len(td), f'type section tail mismatch: consumed {p} of {len(td)}'
    assert b'task_struct\x00' in sd, 'task_struct missing from BTF strings'
    print(f'BTF OK: size={len(data)} types={tid} str_len={str_len} type_len={type_len}')
    print(f'kinds={dict(sorted(kinds.items()))}')
    print(f'kflags={dict(sorted(kflags.items()))}')


if __name__ == '__main__':
    main(sys.argv[1])

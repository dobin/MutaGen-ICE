"""Minimal MessagePack codec used by the Metasploit RPC callback plugin.

Metasploit's in-console RPC plugin (``msgrpc``) speaks MessagePack over HTTP via
``lib/msf/core/rpc/v10/service.rb``. MutaGen-ICE avoids third-party Python
dependencies, so this module implements the subset of Value types required to
encode RPC requests and decode the session/auth responses (nil, booleans,
ints, floats, UTF-8 strings, bytes, arrays and maps).
"""

from __future__ import annotations

import struct
from typing import Any


class MsgpackError(ValueError):
    """Raised for malformed or unsupported MessagePack data."""


def packb(value: Any) -> bytes:
    out = bytearray()
    _pack(value, out)
    return bytes(out)


def _pack(value: Any, out: bytearray) -> None:
    if value is None:
        out.append(0xC0)
    elif value is True:
        out.append(0xC3)
    elif value is False:
        out.append(0xC2)
    elif isinstance(value, int):
        _pack_int(value, out)
    elif isinstance(value, float):
        out.append(0xCB)
        out.extend(struct.pack(">d", value))
    elif isinstance(value, str):
        data = value.encode("utf-8")
        _pack_str_header(len(data), out)
        out.extend(data)
    elif isinstance(value, (bytes, bytearray, memoryview)):
        data = bytes(value)
        size = len(data)
        if size <= 0xFF:
            out.append(0xC4)
            out.append(size)
        elif size <= 0xFFFF:
            out.append(0xC5)
            out.extend(struct.pack(">H", size))
        elif size <= 0xFFFFFFFF:
            out.append(0xC6)
            out.extend(struct.pack(">I", size))
        else:
            raise MsgpackError("bytes object too large for MessagePack")
        out.extend(data)
    elif isinstance(value, (list, tuple)):
        size = len(value)
        if size <= 0x0F:
            out.append(0x90 | size)
        elif size <= 0xFFFF:
            out.append(0xDC)
            out.extend(struct.pack(">H", size))
        elif size <= 0xFFFFFFFF:
            out.append(0xDD)
            out.extend(struct.pack(">I", size))
        else:
            raise MsgpackError("array too large for MessagePack")
        for item in value:
            _pack(item, out)
    elif isinstance(value, dict):
        size = len(value)
        if size <= 0x0F:
            out.append(0x80 | size)
        elif size <= 0xFFFF:
            out.append(0xDE)
            out.extend(struct.pack(">H", size))
        elif size <= 0xFFFFFFFF:
            out.append(0xDF)
            out.extend(struct.pack(">I", size))
        else:
            raise MsgpackError("map too large for MessagePack")
        for key, item in value.items():
            _pack(key, out)
            _pack(item, out)
    else:
        raise MsgpackError(f"unsupported value type for MessagePack: {type(value).__name__}")


def _pack_int(value: int, out: bytearray) -> None:
    if 0 <= value <= 0x7F:
        out.append(value)
    elif -32 <= value < 0:
        out.append(value & 0xFF)
    elif 0 <= value <= 0xFF:
        out.append(0xCC)
        out.extend(struct.pack(">B", value))
    elif 0 <= value <= 0xFFFF:
        out.append(0xCD)
        out.extend(struct.pack(">H", value))
    elif 0 <= value <= 0xFFFFFFFF:
        out.append(0xCE)
        out.extend(struct.pack(">I", value))
    elif 0 <= value <= 0xFFFFFFFFFFFFFFFF:
        out.append(0xCF)
        out.extend(struct.pack(">Q", value))
    elif -0x80 <= value < 0:
        out.append(0xD0)
        out.extend(struct.pack(">b", value))
    elif -0x8000 <= value < 0:
        out.append(0xD1)
        out.extend(struct.pack(">h", value))
    elif -0x80000000 <= value < 0:
        out.append(0xD2)
        out.extend(struct.pack(">i", value))
    elif -0x8000000000000000 <= value < 0:
        out.append(0xD3)
        out.extend(struct.pack(">q", value))
    else:
        raise MsgpackError("integer out of MessagePack range")


def _pack_str_header(size: int, out: bytearray) -> None:
    if size <= 31:
        out.append(0xA0 | size)
    elif size <= 0xFF:
        out.append(0xD9)
        out.append(size)
    elif size <= 0xFFFF:
        out.append(0xDA)
        out.extend(struct.pack(">H", size))
    elif size <= 0xFFFFFFFF:
        out.append(0xDB)
        out.extend(struct.pack(">I", size))
    else:
        raise MsgpackError("string too large for MessagePack")


def unpackb(data: bytes) -> Any:
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise MsgpackError("MessagePack input must be bytes")
    raw = memoryview(data)
    value, offset = _unpack(raw, 0)
    if offset != len(raw):
        raise MsgpackError(f"trailing bytes after MessagePack value: {len(raw) - offset}")
    return value


def _need(raw: memoryview, offset: int, size: int, total_len: int) -> None:
    if offset + size > total_len:
        raise MsgpackError("truncated MessagePack value")


def _unpack(raw: memoryview, offset: int) -> tuple[Any, int]:
    total = len(raw)
    _need(raw, offset, 1, total)
    marker = raw[offset]
    offset += 1

    if marker <= 0x7F:
        return marker, offset
    if marker >= 0xE0:
        return marker - 0x100, offset
    if 0x80 <= marker <= 0x8F:
        return _unpack_map(raw, offset, marker & 0x0F)
    if 0x90 <= marker <= 0x9F:
        return _unpack_array(raw, offset, marker & 0x0F)
    if 0xA0 <= marker <= 0xBF:
        return _unpack_str(raw, offset, marker & 0x1F)

    if marker == 0xC0:
        return None, offset
    if marker == 0xC2:
        return False, offset
    if marker == 0xC3:
        return True, offset
    if marker == 0xC4:
        _need(raw, offset, 1, total)
        size = raw[offset]
        return _unpack_bin(raw, offset + 1, size)
    if marker == 0xC5:
        _need(raw, offset, 2, total)
        size = struct.unpack_from(">H", raw, offset)[0]
        return _unpack_bin(raw, offset + 2, size)
    if marker == 0xC6:
        _need(raw, offset, 4, total)
        size = struct.unpack_from(">I", raw, offset)[0]
        return _unpack_bin(raw, offset + 4, size)
    if marker in (0xC7, 0xC8, 0xC9):
        if marker == 0xC7:
            _need(raw, offset, 1, total)
            size = raw[offset]
            offset += 1
        elif marker == 0xC8:
            _need(raw, offset, 2, total)
            size = struct.unpack_from(">H", raw, offset)[0]
            offset += 2
        else:
            _need(raw, offset, 4, total)
            size = struct.unpack_from(">I", raw, offset)[0]
            offset += 4
        _need(raw, offset, 1 + size, total)
        payload = bytes(raw[offset + 1 : offset + 1 + size])
        return payload, offset + 1 + size
    if marker == 0xCA:
        _need(raw, offset, 4, total)
        return struct.unpack_from(">f", raw, offset)[0], offset + 4
    if marker == 0xCB:
        _need(raw, offset, 8, total)
        return struct.unpack_from(">d", raw, offset)[0], offset + 8
    if marker == 0xCC:
        _need(raw, offset, 1, total)
        return raw[offset], offset + 1
    if marker == 0xCD:
        _need(raw, offset, 2, total)
        return struct.unpack_from(">H", raw, offset)[0], offset + 2
    if marker == 0xCE:
        _need(raw, offset, 4, total)
        return struct.unpack_from(">I", raw, offset)[0], offset + 4
    if marker == 0xCF:
        _need(raw, offset, 8, total)
        return struct.unpack_from(">Q", raw, offset)[0], offset + 8
    if marker == 0xD0:
        _need(raw, offset, 1, total)
        return struct.unpack_from(">b", raw, offset)[0], offset + 1
    if marker == 0xD1:
        _need(raw, offset, 2, total)
        return struct.unpack_from(">h", raw, offset)[0], offset + 2
    if marker == 0xD2:
        _need(raw, offset, 4, total)
        return struct.unpack_from(">i", raw, offset)[0], offset + 4
    if marker == 0xD3:
        _need(raw, offset, 8, total)
        return struct.unpack_from(">q", raw, offset)[0], offset + 8
    if 0xD4 <= marker <= 0xD8:
        sizes = {0xD4: 1, 0xD5: 2, 0xD6: 4, 0xD7: 8, 0xD8: 16}
        size = sizes[marker]
        _need(raw, offset, 1 + size, total)
        payload = bytes(raw[offset + 1 : offset + 1 + size])
        return payload, offset + 1 + size
    if marker == 0xD9:
        _need(raw, offset, 1, total)
        return _unpack_str(raw, offset + 1, raw[offset])
    if marker == 0xDA:
        _need(raw, offset, 2, total)
        size = struct.unpack_from(">H", raw, offset)[0]
        return _unpack_str(raw, offset + 2, size)
    if marker == 0xDB:
        _need(raw, offset, 4, total)
        size = struct.unpack_from(">I", raw, offset)[0]
        return _unpack_str(raw, offset + 4, size)
    if marker == 0xDC:
        _need(raw, offset, 2, total)
        size = struct.unpack_from(">H", raw, offset)[0]
        return _unpack_array(raw, offset + 2, size)
    if marker == 0xDD:
        _need(raw, offset, 4, total)
        size = struct.unpack_from(">I", raw, offset)[0]
        return _unpack_array(raw, offset + 4, size)
    if marker == 0xDE:
        _need(raw, offset, 2, total)
        size = struct.unpack_from(">H", raw, offset)[0]
        return _unpack_map(raw, offset + 2, size)
    if marker == 0xDF:
        _need(raw, offset, 4, total)
        size = struct.unpack_from(">I", raw, offset)[0]
        return _unpack_map(raw, offset + 4, size)
    raise MsgpackError(f"unsupported MessagePack marker 0x{marker:02x}")


def _unpack_bin(raw: memoryview, offset: int, size: int) -> tuple[bytes, int]:
    _need(raw, offset, size, len(raw))
    return bytes(raw[offset : offset + size]), offset + size


def _unpack_str(raw: memoryview, offset: int, size: int) -> tuple[str, int]:
    _need(raw, offset, size, len(raw))
    data = bytes(raw[offset : offset + size])
    return data.decode("utf-8", errors="replace"), offset + size


def _unpack_array(raw: memoryview, offset: int, size: int) -> tuple[list[Any], int]:
    result: list[Any] = []
    for _ in range(size):
        item, offset = _unpack(raw, offset)
        result.append(item)
    return result, offset


def _unpack_map(raw: memoryview, offset: int, size: int) -> tuple[dict[Any, Any], int]:
    result: dict[Any, Any] = {}
    for _ in range(size):
        key, offset = _unpack(raw, offset)
        try:
            hash(key)
        except TypeError as exc:
            raise MsgpackError(f"unhashable MessagePack map key: {key!r}") from exc
        value, offset = _unpack(raw, offset)
        result[key] = value
    return result, offset

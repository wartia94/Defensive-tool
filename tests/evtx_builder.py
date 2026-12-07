"""Costruisce file EVTX sintetici (solo per i test), con la stessa struttura dei file reali.

Per ogni "forma" di evento (insieme dei nomi dei campi) scrive una sola definizione di template
nel chunk e le istanze successive la richiamano per offset; anche i nomi degli elementi sono
scritti una volta sola e poi richiamati: cosi' i test esercitano i percorsi "in linea" e
"per riferimento" del parser, come nei file generati da Windows.
"""

from __future__ import annotations

import datetime as dt
import struct
from typing import Dict, List, Sequence, Tuple

CHUNK = 65536
FILETIME_EPOCH = dt.datetime(1601, 1, 1)


def to_filetime(ts: dt.datetime) -> int:
    return int((ts.replace(tzinfo=None) - FILETIME_EPOCH).total_seconds() * 10_000_000)


def _u16(v: int) -> bytes:
    return struct.pack("<H", v)


def _u32(v: int) -> bytes:
    return struct.pack("<I", v)


def _u64(v: int) -> bytes:
    return struct.pack("<Q", v)


def _utf16(s: str) -> bytes:
    return s.encode("utf-16-le")


class _Chunk:
    def __init__(self, first_record_id: int) -> None:
        self.buf = bytearray(CHUNK)
        self.buf[0:8] = b"ElfChnk\x00"
        self.pos = 512
        self.names: Dict[str, int] = {}
        self.templates: Dict[Tuple[str, ...], int] = {}
        self.first_id = first_record_id
        self.last_id = first_record_id - 1

    # --- scrittura di XML binario: ogni funzione restituisce i byte e riceve la posizione assoluta
    def name_ref(self, name: str, at: int) -> bytes:
        """u32 con l'offset del nome; se nuovo, la struttura del nome segue in linea."""
        if name in self.names:
            return _u32(self.names[name])
        self.names[name] = at + 4
        return _u32(at + 4) + _u32(0) + _u16(0) + _u16(len(name)) + _utf16(name) + b"\x00\x00"

    def attr_sub(self, name: str, at: int, idx: int, vtype: int) -> bytes:
        n = self.name_ref(name, at + 1)
        return b"\x06" + n + b"\x0d" + _u16(idx) + bytes([vtype])

    def attr_text(self, name: str, at: int, text: str) -> bytes:
        n = self.name_ref(name, at + 1)
        return b"\x06" + n + b"\x05\x01" + _u16(len(text)) + _utf16(text)

    @staticmethod
    def sub(idx: int, vtype: int) -> bytes:
        return b"\x0d" + _u16(idx) + bytes([vtype])

    def template_body(self, fields: Sequence[str], at: int) -> bytes:
        """Corpo del template alla posizione assoluta `at` (i nomi in linea dipendono dalla posizione)."""
        return self._compose(fields, at)

    def _compose(self, fields: Sequence[str], at: int) -> bytes:
        out = bytearray(b"\x0f\x01\x01\x00")

        def here() -> int:
            return at + len(out)

        # <Event>
        ev_head = bytes([0x01]) + _u16(0xFFFF) + _u32(0)
        out += ev_head + self.name_ref("Event", here() + len(ev_head)) + b"\x02"
        # <System>
        sy_head = bytes([0x01]) + _u16(0xFFFF) + _u32(0)
        out += sy_head + self.name_ref("System", here() + len(sy_head)) + b"\x02"

        def simple(name: str, idx: int, vtype: int) -> None:
            head = bytes([0x01]) + _u16(0xFFFF) + _u32(0)
            out.extend(head + self.name_ref(name, here() + len(head)) + b"\x02" + self.sub(idx, vtype) + b"\x04")

        def with_attr(name: str, attr_name: str, idx: int, vtype: int) -> None:
            head = bytes([0x41]) + _u16(0xFFFF) + _u32(0)
            nm = self.name_ref(name, here() + len(head))
            start = here() + len(head) + len(nm) + 4  # dopo la dimensione dell'elenco attributi
            attr = self.attr_sub(attr_name, start, idx, vtype)
            out.extend(head + nm + _u32(len(attr)) + attr + b"\x03")

        with_attr("Provider", "Name", 0, 0x01)
        simple("EventID", 1, 0x06)
        with_attr("TimeCreated", "SystemTime", 2, 0x11)
        simple("EventRecordID", 3, 0x0A)
        simple("Channel", 4, 0x01)
        simple("Computer", 5, 0x01)
        with_attr("Security", "UserID", 6, 0x13)
        out += b"\x04"  # fine System
        if fields:
            ed_head = bytes([0x01]) + _u16(0xFFFF) + _u32(0)
            out += ed_head + self.name_ref("EventData", here() + len(ed_head)) + b"\x02"
            for i, field in enumerate(fields):
                head = bytes([0x41]) + _u16(0xFFFF) + _u32(0)
                nm = self.name_ref("Data", here() + len(head))
                start = here() + len(head) + len(nm) + 4
                attr = self.attr_text("Name", start, field)
                out.extend(head + nm + _u32(len(attr)) + attr + b"\x02" + self.sub(7 + i, 0x01) + b"\x04")
            out += b"\x04"
        out += b"\x04\x00"  # fine Event + EOF
        return bytes(out)

    # --- record --------------------------------------------------------------------------
    def add_record(self, record_id: int, when: dt.datetime, provider: str, event_id: int, channel: str,
                   computer: str, sid: str, data: Dict[str, str]) -> bool:
        fields = tuple(data)
        start = self.pos
        rec_head = b"\x2a\x2a\x00\x00" + _u32(0) + _u64(record_id) + _u64(to_filetime(when))
        p = start + len(rec_head)
        frag = b"\x0f\x01\x01\x00"
        p += len(frag)
        inst = b"\x0c" + b"\x01" + _u32(0x1000 + len(self.templates))
        tmpl_off_at = p + len(inst)
        known = fields in self.templates
        definition = b""
        if known:
            inst += _u32(self.templates[fields])
        else:
            def_pos = tmpl_off_at + 4
            self.templates[fields] = def_pos
            body = self.template_body(fields, def_pos + 24)
            definition = _u32(0) + b"\x00" * 16 + _u32(len(body)) + body
            inst += _u32(def_pos)
        values: List[Tuple[int, bytes]] = [
            (0x01, _utf16(provider)), (0x06, _u16(event_id)), (0x11, _u64(to_filetime(when))),
            (0x0A, _u64(record_id)), (0x01, _utf16(channel)), (0x01, _utf16(computer)),
            (0x13, self._sid(sid)) if sid else (0x00, b""),
        ] + [(0x01, _utf16(str(v))) for v in data.values()]
        inst += definition + _u32(len(values))
        for vtype_bytes, raw in values:
            inst += _u16(len(raw)) + bytes([vtype_bytes, 0])
        inst += b"".join(raw for _t, raw in values)
        xml = frag + inst + b"\x00"
        size = len(rec_head) + len(xml) + 4
        if start + size > CHUNK:
            return False
        rec = rec_head[:4] + _u32(size) + rec_head[8:] + xml + _u32(size)
        self.buf[start:start + size] = rec
        self.pos = start + size
        self.last_id = record_id
        return True

    @staticmethod
    def _sid(sid: str) -> bytes:
        parts = [int(x) for x in sid.split("-")[1:]]
        rev, auth, subs = parts[0], parts[1], parts[2:]
        return bytes([rev, len(subs)]) + auth.to_bytes(6, "big") + b"".join(_u32(s) for s in subs)

    def finish(self) -> bytes:
        struct.pack_into("<QQQQ", self.buf, 8, self.first_id, self.last_id, self.first_id, self.last_id)
        struct.pack_into("<III", self.buf, 40, 128, self.pos, self.pos)
        return bytes(self.buf)


def build_evtx(events: Sequence[Dict]) -> bytes:
    """events: dict con event_id, provider, channel, computer, time (datetime), data (dict), sid opzionale."""
    chunks: List[_Chunk] = []
    chunk = _Chunk(1)
    for i, ev in enumerate(events, start=1):
        args = (i, ev["time"], ev.get("provider", "Microsoft-Windows-Security-Auditing"), ev["event_id"],
                ev.get("channel", "Security"), ev.get("computer", "HOST1"), ev.get("sid", ""), ev.get("data", {}))
        if not chunk.add_record(*args):
            chunks.append(chunk)
            chunk = _Chunk(i)
            if not chunk.add_record(*args):
                raise ValueError("evento troppo grande per un chunk")
    chunks.append(chunk)
    header = bytearray(4096)
    header[0:8] = b"ElfFile\x00"
    struct.pack_into("<QQQ", header, 8, 0, len(chunks) - 1, len(events) + 1)
    struct.pack_into("<IHHHH", header, 32, 128, 1, 3, 4096, len(chunks))
    return bytes(header) + b"".join(c.finish() for c in chunks)

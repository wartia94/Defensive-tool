"""Parser EVTX nativo (solo libreria standard) per i registri eventi di Windows.

Legge il formato binario `.evtx` senza Hayabusa, Chainsaw o altre dipendenze:
intestazione del file, chunk da 64 KiB, record e XML binario (con template,
sostituzioni e tipi di valore). Il parser e' tollerante: un record o un chunk
corrotto viene contato e saltato, non interrompe la lettura (i file raccolti da
macchine compromesse sono spesso danneggiati).

Riferimento al formato: libyal/libevtx (documentazione "Windows XML Event Log").
La correttezza e' verificata nei test confrontando i risultati con `python-evtx`
su file reali, ma la lettura dei campioni e' l'unica prova possibile: per
indagini di rilievo conviene incrociare i risultati con un secondo strumento
(`dtool evtx --engine hayabusa`).
"""

from __future__ import annotations

import datetime as dt
import struct
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

FILE_MAGIC = b"ElfFile\x00"
CHUNK_MAGIC = b"ElfChnk\x00"
RECORD_MAGIC = b"\x2a\x2a\x00\x00"
HEADER_SIZE = 4096
CHUNK_SIZE = 65536
CHUNK_RECORDS_START = 512
MAX_DEPTH = 64

_FILETIME_EPOCH = dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc)

# tipi di valore (parte bassa del byte; 0x80 = array)
T_NULL, T_STR, T_ANSI, T_I8, T_U8, T_I16, T_U16, T_I32, T_U32, T_I64, T_U64 = range(11)
T_F32, T_F64, T_BOOL, T_BIN, T_GUID, T_SIZE, T_FILETIME, T_SYSTIME, T_SID = range(11, 20)
T_HEX32, T_HEX64 = 0x14, 0x15
T_BINXML = 0x21
ARRAY = 0x80

_FIXED = {T_I8: ("<b", 1), T_U8: ("<B", 1), T_I16: ("<h", 2), T_U16: ("<H", 2), T_I32: ("<i", 4),
          T_U32: ("<I", 4), T_I64: ("<q", 8), T_U64: ("<Q", 8), T_F32: ("<f", 4), T_F64: ("<d", 8)}

_ENTITIES = {"lt": "<", "gt": ">", "amp": "&", "quot": '"', "apos": "'"}


class EvtxError(ValueError):
    """File non riconoscibile come EVTX o struttura illeggibile."""


def filetime_to_iso(value: int) -> str:
    if value <= 0:
        return ""
    try:
        t = _FILETIME_EPOCH + dt.timedelta(microseconds=value // 10)
    except OverflowError:
        return ""
    return t.strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"


def _guid(b: bytes) -> str:
    if len(b) != 16:
        return ""
    d1, d2, d3 = struct.unpack("<IHH", b[:8])
    return "{%08x-%04x-%04x-%s-%s}" % (d1, d2, d3, b[8:10].hex(), b[10:].hex())


def _sid(b: bytes) -> str:
    if len(b) < 8:
        return ""
    rev, n = b[0], b[1]
    auth = int.from_bytes(b[2:8], "big")
    parts = [f"S-{rev}-{auth}"]
    for i in range(n):
        chunk = b[8 + 4 * i:12 + 4 * i]
        if len(chunk) < 4:
            break
        parts.append(str(struct.unpack("<I", chunk)[0]))
    return "-".join(parts)


def _utf16(b: bytes) -> str:
    if len(b) % 2:
        b = b[:-1]
    return b.decode("utf-16-le", errors="replace")


def _scalar(vtype: int, data: bytes) -> str:
    if vtype in _FIXED:
        fmt, size = _FIXED[vtype]
        if len(data) < size:
            return ""
        v = struct.unpack(fmt, data[:size])[0]
        return repr(v) if isinstance(v, float) else str(v)
    if vtype == T_BOOL:
        return "true" if data and any(data[:4]) else "false"
    if vtype == T_BIN:
        return data.hex().upper()
    if vtype == T_GUID:
        return _guid(data)
    if vtype == T_SIZE:
        if len(data) == 8:
            return "0x%x" % struct.unpack("<Q", data)[0]
        if len(data) == 4:
            return "0x%x" % struct.unpack("<I", data)[0]
        return data.hex()
    if vtype == T_FILETIME:
        return filetime_to_iso(struct.unpack("<Q", data[:8])[0]) if len(data) >= 8 else ""
    if vtype == T_SYSTIME:
        if len(data) < 16:
            return ""
        y, mo, _dow, d, h, mi, s, ms = struct.unpack("<8H", data[:16])
        return "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ" % (y, mo, d, h, mi, s, ms)
    if vtype == T_SID:
        return _sid(data)
    if vtype == T_HEX32:
        return "0x%x" % struct.unpack("<I", data[:4])[0] if len(data) >= 4 else ""
    if vtype == T_HEX64:
        return "0x%x" % struct.unpack("<Q", data[:8])[0] if len(data) >= 8 else ""
    return data.hex().upper()


def format_value(vtype: int, data: bytes) -> str:
    """Rende testo un valore di sostituzione."""
    base = vtype & 0x7F
    if base == T_NULL or not data:
        return ""
    if base == T_STR:
        if vtype & ARRAY:
            return "\n".join(s for s in _utf16(data).split("\x00") if s)
        return _utf16(data).rstrip("\x00")
    if base == T_ANSI:
        text = data.decode("latin-1", errors="replace")
        return "\n".join(s for s in text.split("\x00") if s) if vtype & ARRAY else text.rstrip("\x00")
    if vtype & ARRAY:
        sizes = {T_GUID: 16, T_FILETIME: 8, T_SYSTIME: 16, T_HEX32: 4, T_HEX64: 8, T_SIZE: 8, T_BOOL: 4}
        size = _FIXED[base][1] if base in _FIXED else sizes.get(base, 0)
        if size:
            return ",".join(_scalar(base, data[i:i + size]) for i in range(0, len(data) - size + 1, size))
        return data.hex().upper()
    return _scalar(base, data)


@dataclass
class EvtxEvent:
    record_id: int
    timestamp: str
    event_id: int
    provider: str = ""
    channel: str = ""
    computer: str = ""
    level: Optional[int] = None
    user_sid: str = ""
    data: Dict[str, str] = field(default_factory=dict)
    element: Any = field(default=None, repr=False, compare=False)

    @property
    def xml(self) -> str:
        return ET.tostring(self.element, encoding="unicode") if self.element is not None else ""

    def to_dict(self) -> Dict[str, Any]:
        return {"record_id": self.record_id, "timestamp": self.timestamp, "event_id": self.event_id,
                "provider": self.provider, "channel": self.channel, "computer": self.computer,
                "level": self.level, "user_sid": self.user_sid, "data": dict(self.data)}


@dataclass
class EvtxStats:
    chunks: int = 0
    records: int = 0
    bad_chunks: int = 0
    bad_records: int = 0


class _ChunkParser:
    """Decodifica l'XML binario di un chunk. Le posizioni sono relative all'inizio del chunk."""

    def __init__(self, chunk: bytes) -> None:
        self.b = chunk

    # --- primitive -----------------------------------------------------------------
    def _u16(self, p: int) -> int:
        return struct.unpack_from("<H", self.b, p)[0]

    def _u32(self, p: int) -> int:
        return struct.unpack_from("<I", self.b, p)[0]

    def _name(self, pos: int, off: int) -> Tuple[str, int]:
        """Legge un nome a `off`. Se e' in linea (off == pos) restituisce anche la nuova posizione."""
        length = self._u16(off + 6)
        text = _utf16(self.b[off + 8:off + 8 + 2 * length])
        if off == pos:
            return text, pos + 8 + 2 * length + 2
        return text, pos

    @staticmethod
    def _add_text(parent: ET.Element, text: str) -> None:
        if not text:
            return
        if len(parent):
            last = parent[-1]
            last.tail = (last.tail or "") + text
        else:
            parent.text = (parent.text or "") + text

    # --- struttura -----------------------------------------------------------------
    def record_root(self, pos: int, end: int) -> Optional[ET.Element]:
        holder = ET.Element("root")
        self._content(pos, end, holder, [], 0)
        return holder[0] if len(holder) else None

    def _substitution(self, token: int, pos: int, subs: List[Tuple[int, bytes, int]],
                      parent: Optional[ET.Element], depth: int) -> Tuple[str, int]:
        idx = self._u16(pos)
        pos += 3  # indice (2) + tipo dichiarato (1)
        if idx >= len(subs):
            return "", pos
        vtype, data, off = subs[idx]
        if vtype == T_BINXML and parent is not None:
            self._content(off, off + len(data), parent, [], depth + 1)
            return "", pos
        return format_value(vtype, data), pos

    def _template(self, pos: int, parent: ET.Element, depth: int) -> int:
        # pos: subito dopo il token 0x0c
        tmpl_off = self._u32(pos + 5)
        pos += 9
        if tmpl_off == pos:  # definizione in linea
            size = self._u32(pos + 20)
            body, body_end = pos + 24, pos + 24 + size
            pos = body_end
        else:
            size = self._u32(tmpl_off + 20)
            body, body_end = tmpl_off + 24, tmpl_off + 24 + size
        count = self._u32(pos)
        pos += 4
        descs = []
        for _ in range(count):
            descs.append((self._u16(pos), self.b[pos + 2]))
            pos += 4
        subs: List[Tuple[int, bytes, int]] = []
        for size_i, vtype in descs:
            subs.append((vtype, self.b[pos:pos + size_i], pos))
            pos += size_i
        self._content(body, body_end, parent, subs, depth + 1)
        return pos

    def _attributes(self, pos: int, end: int, el: ET.Element, subs, depth) -> int:
        while pos < end:
            tok = self.b[pos]
            if tok & 0x3F != 0x06:
                break
            pos += 1
            name_off = self._u32(pos)
            pos += 4
            name, pos = self._name(pos, name_off)
            vt = self.b[pos]
            if vt in (0x05, 0x45):
                vtype = self.b[pos + 1]
                if vtype == T_STR:
                    n = self._u16(pos + 2)
                    value = _utf16(self.b[pos + 4:pos + 4 + 2 * n])
                    pos += 4 + 2 * n
                else:
                    value, pos = "", pos + 2
            elif vt in (0x0d, 0x0e):
                value, pos = self._substitution(vt, pos + 1, subs, None, depth)
            else:
                value = ""
            el.set(name, value)
        return pos

    def _content(self, pos: int, end: int, parent: ET.Element, subs, depth: int) -> int:
        if depth > MAX_DEPTH:
            raise EvtxError("annidamento XML binario eccessivo")
        b = self.b
        while pos < end:
            tok = b[pos]
            base = tok & 0x3F  # 0x40 = "ha attributi/altri dati"
            if tok == 0x00:  # fine fragment
                return pos + 1
            if tok == 0x0F:  # intestazione del fragment
                pos += 4
            elif base == 0x01 and tok in (0x01, 0x41):  # apertura elemento
                has_attrs = tok == 0x41
                name_off = self._u32(pos + 7)  # token(1) + id dipendenza(2) + dimensione(4)
                pos += 11
                name, pos = self._name(pos, name_off)
                el = ET.SubElement(parent, name)
                if has_attrs:
                    attr_size = self._u32(pos)
                    pos += 4
                    pos = self._attributes(pos, pos + attr_size, el, subs, depth)
                close = b[pos]
                pos += 1
                if close == 0x02:  # contenuto
                    pos = self._content(pos, end, el, subs, depth + 1)
                # 0x03 = elemento vuoto: nessun contenuto
            elif tok == 0x04:  # fine elemento
                return pos + 1
            elif tok in (0x05, 0x45):  # valore testuale in linea
                vtype = b[pos + 1]
                if vtype == T_STR:
                    n = self._u16(pos + 2)
                    self._add_text(parent, _utf16(b[pos + 4:pos + 4 + 2 * n]))
                    pos += 4 + 2 * n
                else:
                    pos += 2
            elif tok in (0x07, 0x47):  # CDATA
                n = self._u16(pos + 1)
                self._add_text(parent, _utf16(b[pos + 3:pos + 3 + 2 * n]))
                pos += 3 + 2 * n
            elif tok in (0x08, 0x48):  # riferimento a carattere
                self._add_text(parent, chr(self._u16(pos + 1)))
                pos += 3
            elif tok in (0x09, 0x49):  # riferimento a entita'
                name_off = self._u32(pos + 1)
                pos += 5
                name, pos = self._name(pos, name_off)
                self._add_text(parent, _ENTITIES.get(name, f"&{name};"))
            elif tok == 0x0C:  # istanza di template
                pos = self._template(pos + 1, parent, depth)
            elif tok in (0x0D, 0x0E):  # sostituzione normale / opzionale
                text, pos = self._substitution(tok, pos + 1, subs, parent, depth)
                self._add_text(parent, text)
            else:
                raise EvtxError(f"token XML binario sconosciuto 0x{tok:02x} a {pos}")
        return pos


def _text(el: Optional[ET.Element]) -> str:
    return (el.text or "").strip() if el is not None else ""


def _build_event(record_id: int, filetime: int, root: ET.Element) -> EvtxEvent:
    system = root.find("System")
    ev = EvtxEvent(record_id=record_id, timestamp=filetime_to_iso(filetime), event_id=0, element=root)
    if system is not None:
        eid = system.find("EventID")
        try:
            ev.event_id = int(_text(eid) or 0)
        except ValueError:
            ev.event_id = 0
        prov = system.find("Provider")
        ev.provider = prov.get("Name", "") if prov is not None else ""
        ev.channel = _text(system.find("Channel"))
        ev.computer = _text(system.find("Computer"))
        lvl = _text(system.find("Level"))
        ev.level = int(lvl) if lvl.isdigit() else None
        sec = system.find("Security")
        ev.user_sid = sec.get("UserID", "") if sec is not None else ""
        tc = system.find("TimeCreated")
        if tc is not None and tc.get("SystemTime"):
            ev.timestamp = tc.get("SystemTime", ev.timestamp)
    ed = root.find("EventData")
    if ed is not None:
        for i, d in enumerate(ed):
            name = d.get("Name") or (f"Data{i + 1}" if d.tag == "Data" else d.tag)
            ev.data[name] = _text(d) if len(d) == 0 else "".join(d.itertext()).strip()
    ud = root.find("UserData")
    if ud is not None:
        for child in ud.iter():
            if child is not ud and len(child) == 0:
                ev.data.setdefault(child.tag, _text(child))
    return ev




def read_header(path: Path) -> Dict[str, Any]:
    """Informazioni di intestazione del file (utile per validare e per il report)."""
    with open(path, "rb") as fh:
        head = fh.read(HEADER_SIZE)
    if len(head) < 128 or head[:8] != FILE_MAGIC:
        raise EvtxError(f"{path}: non e' un file EVTX (firma 'ElfFile' assente)")
    first, last, nxt = struct.unpack_from("<QQQ", head, 8)
    minor, major, hdr_block, chunks, = struct.unpack_from("<HHHH", head, 36)
    flags = struct.unpack_from("<I", head, 120)[0]
    return {"first_chunk": first, "last_chunk": last, "next_record_id": nxt, "version": f"{major}.{minor}",
            "header_block_size": hdr_block, "chunk_count": chunks, "dirty": bool(flags & 1), "full": bool(flags & 2)}


def _chunks(path: Path) -> Iterator[Tuple[int, bytes]]:
    with open(path, "rb") as fh:
        head = fh.read(HEADER_SIZE)
        if len(head) < 128 or head[:8] != FILE_MAGIC:
            raise EvtxError(f"{path}: non e' un file EVTX (firma 'ElfFile' assente)")
        n = 0
        while True:
            fh.seek(HEADER_SIZE + n * CHUNK_SIZE)
            chunk = fh.read(CHUNK_SIZE)
            if len(chunk) < CHUNK_RECORDS_START:
                return
            yield n, chunk
            n += 1


def iter_events(path: Path, stats: Optional[EvtxStats] = None,
                record_ids: Optional[Tuple[int, int]] = None) -> Iterator[EvtxEvent]:
    """Genera gli eventi del file in ordine di chunk.

    `record_ids=(min, max)` salta i chunk che non contengono quell'intervallo (usato per
    ritrovare velocemente un record citato). `stats` raccoglie i conteggi e gli errori.
    """
    st = stats if stats is not None else EvtxStats()
    for _n, chunk in _chunks(Path(path)):
        if chunk[:8] != CHUNK_MAGIC:
            if any(chunk[:16]):
                st.bad_chunks += 1
            continue
        st.chunks += 1
        first_id, last_id = struct.unpack_from("<QQ", chunk, 24)
        if record_ids and (last_id < record_ids[0] or first_id > record_ids[1]):
            continue
        free = struct.unpack_from("<I", chunk, 48)[0]
        limit = free if CHUNK_RECORDS_START < free <= CHUNK_SIZE else CHUNK_SIZE
        parser = _ChunkParser(chunk)
        pos = CHUNK_RECORDS_START
        while pos + 24 <= limit:
            if chunk[pos:pos + 4] != RECORD_MAGIC:
                break
            size = struct.unpack_from("<I", chunk, pos + 4)[0]
            if size < 28 or pos + size > CHUNK_SIZE:
                st.bad_records += 1
                break
            rec_id, ftime = struct.unpack_from("<QQ", chunk, pos + 8)
            try:
                root = parser.record_root(pos + 24, pos + size - 4)
                if root is None:
                    raise EvtxError("record senza evento")
                ev = _build_event(rec_id, ftime, root)
            except (EvtxError, struct.error, IndexError, ValueError, RecursionError):
                st.bad_records += 1
                pos += size
                continue
            st.records += 1
            if record_ids and not (record_ids[0] <= rec_id <= record_ids[1]):
                pos += size
                continue
            yield ev
            pos += size


def find_record(path: Path, record_id: int) -> Optional[EvtxEvent]:
    for ev in iter_events(path, record_ids=(record_id, record_id)):
        if ev.record_id == record_id:
            return ev
    return None

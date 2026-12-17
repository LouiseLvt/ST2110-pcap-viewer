#!/usr/bin/env python3
"""ST 2110 viewer: audio (ST 2110-30, -31), uncompressed video
(ST 2110-20) and ancillary data (ST 2110-40).

Opens a pcap / pcapng capture (optionally .gz), finds the SMPTE ST 2110-30 /
AES67 PCM and ST 2110-31 AES3 audio streams in it, draws the waveform of every channel,
plays them and exports them as WAV. A part of the capture can be cut out into a new capture.

    pip install numpy PySide6
    pip install av                  (optional: decodes Dolby E)
    python st2110_30_viewer.py [capture.pcap ...]

Several captures can be open at once. They are put on one time line, by the packets or
the PTP they have in common.

Nothing in RTP says how many channels a stream has, its sample rate or its bit
depth (that is in the SDP), so they are worked out like this:
    samples per packet = RTP timestamp step between consecutive packets
    channels           = payload size / samples per packet / bytes per sample
    sample rate        = RTP timestamp speed against the capture clock
    L24 or L16         = L24, unless only L16 divides evenly or L16 gives a
                         clearly smoother signal
    ST 2110-31         = the AES3 framing bits are where they belong
The format and rate can be overridden in the toolbar.
"""
import bisect
import csv
import datetime
import gzip
import html
import ipaddress
import math
import mmap
import os
import struct
import sys
import zlib
from array import array
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from fractions import Fraction

import numpy as np
from PySide6.QtCore import (
    QAbstractTableModel, QElapsedTimer, QLineF, QObject, QPointF, QRectF, Qt, QThread, QTimer,
    Signal)
from PySide6.QtGui import (
    QAction, QColor, QFontDatabase, QFontMetrics, QImage, QKeySequence, QPainter, QPalette, QPen, QPixmap, QPolygonF,
    QTextCursor)
from PySide6.QtWidgets import (
    QAbstractItemView, QAbstractScrollArea, QApplication, QCheckBox, QComboBox, QDialog, QDialogButtonBox,
    QDockWidget, QDoubleSpinBox, QFileDialog, QFrame, QHBoxLayout, QLabel, QLineEdit, QListWidget, QListWidgetItem,
    QMainWindow, QMenu, QMessageBox, QPlainTextEdit, QProgressBar, QProgressDialog, QPushButton, QRadioButton,
    QScrollArea, QSlider, QSplitter, QStackedWidget, QTableView, QTableWidget, QTableWidgetItem, QTabWidget,
    QTextEdit, QToolBar, QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget)

try:
    from PySide6.QtMultimedia import QAudioFormat, QAudioSink, QMediaDevices
except ImportError:             # e.g. a Linux system without the sound libraries
    QAudioSink = None

try:
    import av                   # FFmpeg, only used to decode Dolby E
except ImportError:
    av = None

RATES = (44100, 48000, 96000)
FORMATS = {3: "L24", 2: "L16", 4: "AM824"}       # by bytes per sample; AM824 is ST 2110-31
BLOCK = 64              # samples per entry in the waveform overview
MAX_CHANNELS = 128
MAX_SAMPLES_PER_PACKET = 1024


class Cancelled(Exception):
    pass


class CaptureError(Exception):
    pass


# ───────────────────────── capture file → packets ─────────────────────────

def iter_packets(buf, sections=None, at=None):
    """Yield (time_ns, linktype, offset, captured_length, record_start,
    record_end) for each packet. The record is the packet with its file header.
    `sections` collects what is needed to start reading `at` a later record."""
    if len(buf) < 24:
        raise CaptureError("The file is too short to be a capture.")
    magic = bytes(buf[:4])
    if magic == b"\x0a\x0d\x0d\x0a":
        yield from _iter_pcapng(buf, [] if sections is None else sections, at)
        return
    formats = {b"\xd4\xc3\xb2\xa1": ("<", 1000), b"\xa1\xb2\xc3\xd4": (">", 1000),
               b"\x4d\x3c\xb2\xa1": ("<", 1), b"\xa1\xb2\x3c\x4d": (">", 1)}
    if magic not in formats:
        raise CaptureError("This is not a pcap or pcapng file.")
    endian, scale = formats[magic]
    linktype = struct.unpack_from(endian + "I", buf, 20)[0] & 0xFFFF
    header = struct.Struct(endian + "IIII")
    pos, size = at or 24, len(buf)
    while pos + 16 <= size:
        sec, frac, caplen, _ = header.unpack_from(buf, pos)
        pos += 16
        if pos + caplen > size:
            return                       # capture was cut off mid-packet
        yield (sec * 1_000_000_000 + frac * scale, linktype, pos, caplen,
               pos - 16, pos + caplen)
        pos += caplen


def _iter_pcapng(buf, sections, at):
    endian, interfaces = "<", []
    pos, size, last_time = at or 0, len(buf), 0
    if at and sections:
        _, endian, interfaces = sections[bisect.bisect_right(sections, at, key=lambda s: s[0]) - 1]
    while pos + 12 <= size:
        if buf[pos:pos + 4] == b"\x0a\x0d\x0d\x0a":
            endian = "<" if buf[pos + 8:pos + 12] == b"\x4d\x3c\x2b\x1a" else ">"
            interfaces = []
            if at is None:
                sections.append((pos, endian, interfaces))
            else:                                            # read before
                interfaces = next((i for p, _, i in sections if p == pos), interfaces)
        kind, length = struct.unpack_from(endian + "II", buf, pos)
        if length < 12 or pos + length > size:
            return
        if kind in (2, 6) and length >= 32:                  # enhanced (or old-style) packet
            iface, high, low, caplen = struct.unpack_from(endian + "IIII", buf, pos + 8)
            if kind == 2:                                    # 16-bit interface, drop count
                iface = struct.unpack_from(endian + "H", buf, pos + 8)[0]
            if iface < len(interfaces) and caplen <= length - 32:
                linktype, num, den, offset = interfaces[iface]
                last_time = ((high << 32) | low) * num // den + offset
                yield last_time, linktype, pos + 28, caplen, pos, pos + length
        elif kind == 3 and interfaces:                       # simple packet
            original = struct.unpack_from(endian + "I", buf, pos + 8)[0]
            yield (last_time, interfaces[0][0], pos + 12, min(original, length - 16),
                   pos, pos + length)
        elif kind == 1 and length >= 20 and at is None:      # interface description
            linktype = struct.unpack_from(endian + "H", buf, pos + 8)[0]
            num, den, offset = 1000, 1, 0
            opt, end = pos + 16, pos + length - 4
            while opt + 4 <= end:
                code, olen = struct.unpack_from(endian + "HH", buf, opt)
                if code == 0:
                    break
                if code == 9 and olen >= 1:                  # if_tsresol
                    res = buf[opt + 4]
                    num, den = 1_000_000_000, (1 << (res & 127)) if res & 128 else 10 ** res
                elif code == 14 and olen >= 8:               # if_tsoffset
                    offset = struct.unpack_from(endian + "q", buf, opt + 4)[0] * 1_000_000_000
                opt += 4 + olen + (-olen % 4)
            interfaces.append((linktype, num, den, offset))
        pos += length


class Flow:
    """Every RTP packet seen for one source / destination / SSRC."""

    def __init__(self):
        self.off, self.plen = array("Q"), array("H")
        self.seq, self.ts, self.time = array("H"), array("I"), array("q")
        self.marker = array("B")
        # Packets cut short by the capture's snap length
        self.cut_off, self.cut_time = array("Q"), array("q")


INDEX_STEP = 256                # packets between two entries of a capture's index


def scan(buf, progress, sections=None, starts=None):
    """Sort the capture's RTP packets into flows, and collect its PTP messages as
    (time, packet number, offset, length, sender). `starts` gets the place of every
    INDEX_STEP-th record."""
    flows, notes, ptp = {}, Counter(), []
    first = last = None
    u16 = struct.Struct(">H").unpack_from
    rtp = struct.Struct(">BBHII").unpack_from
    size = max(len(buf), 1)
    for count, (time, link, pos, caplen, start, _) in enumerate(iter_packets(buf, sections)):
        if count % INDEX_STEP == 0:
            if starts is not None:
                starts.append(start)
            if count % 20480 == 0:
                progress(pos / size)
        if first is None:
            first = last = time
        elif time > last:
            last = time
        elif time < first:
            first = time
        notes["packets"] += 1
        end = pos + caplen
        try:
            # Link layer: leave `ip` pointing at the IP header
            if link == 1:
                ip, ethertype = pos + 14, u16(buf, pos + 12)[0]
                while ethertype in (0x8100, 0x88A8, 0x9100):
                    ethertype = u16(buf, ip + 2)[0]
                    ip += 4
                if ethertype == 0x88F7:                      # PTP without IP
                    ptp.append((time, count + 1, ip, end - ip, buf[pos + 6:pos + 12].hex(":")))
                    continue
                if ethertype not in (0x0800, 0x86DD):
                    continue
            elif link in (12, 14, 101, 228, 229):
                ip = pos
            elif link in (0, 108):
                ip = pos + 4
            elif link == 113:
                ip = pos + 16
            elif link == 276:
                ip = pos + 20
            else:
                notes["unsupported link"] += 1
                continue
            if ip + 28 > end:
                continue
            version = buf[ip] >> 4
            if version == 4:
                if buf[ip + 9] != 17:
                    continue
                if u16(buf, ip + 6)[0] & 0x3FFF:
                    notes["fragments"] += 1
                    continue
                udp, addresses = ip + (buf[ip] & 15) * 4, buf[ip + 12:ip + 20]
            elif version == 6:
                if buf[ip + 6] != 17:
                    continue
                udp, addresses = ip + 40, buf[ip + 8:ip + 40]
            else:
                continue
            if udp + 20 > end:
                continue
            sport, dport, udp_len = struct.unpack_from(">HHH", buf, udp)
            head = udp + 8
            if dport in (319, 320):
                half = len(addresses) // 2
                ptp.append((time, count + 1, head, min(end, udp + udp_len) - head,
                            str(ipaddress.ip_address(bytes(addresses[:half])))))
                continue
            b0, b1, seq, ts, ssrc = rtp(buf, head)
            if b0 >> 6 != 2 or 72 <= (b1 & 127) <= 79:       # not RTP, or RTCP
                continue
            payload, stop = head + 12 + (b0 & 15) * 4, udp + udp_len
            if b0 & 16:
                payload += 4 + 4 * u16(buf, payload + 2)[0]
            sliced = stop > end
            if b0 & 32 and not sliced:
                stop -= buf[stop - 1]
            if stop <= payload:
                continue
        except (struct.error, IndexError):
            continue
        key = (bytes(addresses), sport, dport, ssrc, b1 & 127)
        flow = flows.get(key)
        if flow is None:
            flow = flows[key] = Flow()
        if sliced:
            flow.cut_off.append(head)
            flow.cut_time.append(time)
            continue
        flow.off.append(payload)
        flow.plen.append(stop - payload)
        flow.seq.append(seq)
        flow.ts.append(ts)
        flow.time.append(time)
        flow.marker.append(b1 >> 7)
    notes["first"], notes["last"] = first or 0, last or 0
    return flows, notes, ptp


# ───────────────────────── flow → audio stream ─────────────────────────

def mode(values):
    found, counts = np.unique(values, return_counts=True)
    best = counts.argmax()
    return int(found[best]), counts[best] / len(values)


class AudioStream:
    """One PCM stream. Samples are decoded from the capture on demand."""

    def __init__(self, raw, key, flow, like=None):
        """Raises ValueError if the flow does not look like PCM audio. If the flow is only
        a part of a stream, `like` is the whole one, whose format is known."""
        addresses, self.sport, self.dport, self.ssrc, self.pt = key
        half = len(addresses) // 2
        self.src = str(ipaddress.ip_address(addresses[:half]))
        self.dst = str(ipaddress.ip_address(addresses[half:]))
        self.raw = raw
        self.like = like
        if len(flow.off) < 4 and not like:
            raise ValueError("too few packets")

        plen = np.array(flow.plen)
        self.plen, share = (like.plen, 1) if like else mode(plen)
        if share < 0.9:
            raise ValueError("packet size varies")
        keep = plen == self.plen
        if not keep.any():
            raise ValueError("no usable packets")
        self.odd_packets = int((~keep).sum())
        self.sliced = len(flow.cut_off)
        off = np.array(flow.off, dtype=np.int64)[keep]
        seq = np.array(flow.seq)[keep]
        ts = np.array(flow.ts)[keep]
        time = np.array(flow.time)[keep]

        # Differences modulo 2^16 / 2^32, so counter wrap-around is harmless
        dseq = np.diff(seq).astype(np.int16).astype(np.int64)
        dts = np.diff(ts).astype(np.int32).astype(np.int64)
        dtime = np.diff(time) / 1e9
        steps = dts[dseq == 1]
        if not len(steps) and not like:
            raise ValueError("no consecutive packets")
        self.spp, share = (like.spp, 1) if like else mode(steps)
        if share < 0.5 or not 1 <= self.spp <= MAX_SAMPLES_PER_PACKET:
            raise ValueError("timestamps do not advance like audio")
        self.frame_bytes, rest = divmod(self.plen, self.spp)
        self.formats = [b for b in FORMATS if not rest and self.frame_bytes % b == 0
                        and 1 <= self.frame_bytes // b <= MAX_CHANNELS
                        and (b < 4 or self.frame_bytes % 8 == 0)]     # AES3 comes in pairs
        if not self.formats:
            raise ValueError("payload size does not fit L16 or L24 audio")

        regular = (dseq == 1) & (dts == self.spp)
        elapsed = dtime[regular].sum()
        self.measured_rate = regular.sum() * self.spp / elapsed if elapsed > 0 else 0
        nearest = min(RATES, key=lambda r: abs(r - self.measured_rate))
        self.rate_known = abs(nearest - self.measured_rate) < 0.04 * nearest
        self.auto_rate = nearest if self.rate_known else 48000
        if like:
            self.rate_known, self.auto_rate = like.rate_known, like.auto_rate

        self.stamps, self.stamp_times, self.stamp_off = ts.astype(np.int64), time, off
        # Place packets by RTP timestamp. If the timestamp jumps by more than a
        # second compared with the capture clock, the sender restarted: carry on
        # directly after the previous packet rather than showing a huge gap.
        rate = self.auto_rate
        jump = (abs(dts) > rate) & (abs(dts - dtime * rate) > rate)
        self.restarts = int(jump.sum())
        dts[jump], dseq[jump] = self.spp, 1
        pos = np.concatenate(([0], np.cumsum(dts)))
        seqs = np.concatenate(([0], np.cumsum(dseq)))
        pos -= pos.min()
        self.reordered = int((dseq < 0).sum())
        # Every packet, for cutting captures: (offset in the file, capture time,
        # sample position). Those that could not be decoded have position -1.
        whole = np.full(len(keep), -1, np.int64)
        whole[keep] = pos
        offsets = np.concatenate((np.array(flow.off, np.int64), np.array(flow.cut_off, np.int64)))
        order = np.argsort(offsets)
        self.packet_off = offsets[order]
        self.packet_time = np.concatenate(
            (np.array(flow.time), np.array(flow.cut_time, np.int64)))[order]
        self.packet_pos = np.concatenate((whole, np.full(self.sliced, -1, np.int64)))[order]
        # Capture time of sample 0, to carry in / out points between streams
        self.epoch = int(np.median(time[:1000] - time[0] - pos[:1000] * 1e9 / rate)) + int(time[0])
        if like:                                         # stays where it is on the time line
            self.epoch = like.time_at(like.place_of(int(off[0]))) - round(int(pos[0]) * 1e9 / rate)
        self.pos, first = np.unique(pos, return_index=True)
        self.off = off[first]
        self.duplicates = len(pos) - len(self.pos)
        self.lost = max(0, int(seqs.max() - seqs.min()) + 1 - len(np.unique(seqs)))
        self.length = int(self.pos[-1]) + self.spp
        ends = self.pos[:-1] + self.spp
        holes = self.pos[1:] > ends
        self.gaps = np.stack([ends[holes], self.pos[1:][holes]], axis=1)

        self.source, self.decoded_pair = self, None
        self.pairs = [dict(p) for p in like.pairs] if like else []       # see _read_aes3
        self.auto_bytes = like.auto_bytes if like else self._guess_format()
        self.rate = self.auto_rate
        self.set_format(None)

    def set_format(self, sample_bytes):
        wanted = sample_bytes if sample_bytes in self.formats else self.auto_bytes
        self.sample_bytes = wanted
        self.channels = self.frame_bytes // wanted
        if wanted == 4 and not self.pairs:
            self.pairs = [self._read_aes3(pair) for pair in range(self.channels // 2)]
        # Channels that hold something other than PCM: {channel: what it is}
        self.data = {}
        for pair, about in enumerate(self.pairs if wanted == 4 else ()):
            if about["data"]:
                self.data[pair * 2] = self.data[pair * 2 + 1] = about["data"]
        self.low = self.high = self.peak = None

    def _payload(self, offsets, sample_bytes):
        """Packets → their bytes as (samples, channels, sample_bytes), big-endian."""
        rows = np.lib.stride_tricks.sliding_window_view(self.raw, self.plen)[offsets]
        return rows.reshape(len(offsets) * self.spp, -1, sample_bytes)

    def _decode(self, offsets, sample_bytes, c0, c1):
        """Packets → float32 array (samples, channels), full scale = ±1."""
        b = self._payload(offsets, sample_bytes)[:, c0:c1]
        if sample_bytes == 4:                            # the first byte holds AES3 flags
            b, sample_bytes = b[..., 1:], 3
        value = b[..., 0].astype(np.int8).astype(np.int32)
        for i in range(1, sample_bytes):
            value = (value << 8) | b[..., i]
        return value.astype(np.float32) / float(1 << (8 * sample_bytes - 1))

    def _guess_format(self):
        """L24 read as L16 (or the reverse) puts low-order bytes where the high
        ones belong, which looks like noise; the right reading is smoother."""
        if 4 in self.formats and self._looks_like_aes3():
            return 4
        formats = [b for b in self.formats if b < 4]
        if len(formats) == 1:
            return formats[0]
        n = len(self.off)
        starts = np.linspace(0, max(0, n - 32), 12).astype(int)
        roughness = {}
        for width in formats:
            change = level = 0
            for start in starts:
                x = self._decode(self.off[start:start + 32], width, 0, None)
                change = change + np.abs(np.diff(x, axis=0)).sum(0)
                level = level + np.abs(x).sum(0)
            active = level > 0
            roughness[width] = (change[active] / level[active]).mean() if active.any() else 0
        return 2 if roughness[2] < 0.7 * roughness[3] else 3

    # ST 2110-31: each sample is a byte 0 0 B F P C U V, then 24 bits of audio or data.
    # B marks the start of a 192-frame block, F the first channel of each pair, P makes
    # the parity even, C is the channel status, U user data, V set means "not valid".

    def _looks_like_aes3(self):
        n = len(self.off)
        chosen = np.unique(np.linspace(0, n - 1, min(n, 400)).astype(int))
        flags = self._payload(self.off[chosen], 4)[..., 0]
        first = (flags >> 4) & 1
        return ((flags < 64).mean() > 0.999 and first[:, ::2].mean() > 0.99
                and first[:, 1::2].mean() < 0.01)

    def words(self, start, stop, c0=0, c1=None):
        """The 32-bit words of samples [start, stop); lost ones are zero."""
        c1 = self.channels if c1 is None else c1
        out = np.zeros((stop - start, c1 - c0), np.uint32)
        offsets, at, ok = self._locate(start, stop)
        if len(offsets):
            b = self._payload(offsets, 4)[:, c0:c1].astype(np.uint32)
            out[at[ok]] = (b[..., 0] << 24 | b[..., 1] << 16 | b[..., 2] << 8 | b[..., 3])[ok]
        return out

    def _read_aes3(self, pair):
        """Channel status of a pair, and what it carries if that isn't PCM."""
        status, kinds = None, Counter()
        size = int(0.12 * self.auto_rate)                # longer than any data burst's period
        for start in np.linspace(0, max(0, self.length - size), 5).astype(int).tolist():
            words = self.words(start, min(self.length, start + size), pair * 2, pair * 2 + 2)
            for begin in np.flatnonzero(words[:, 0] >> 29 & 1).tolist():
                bits = words[begin:begin + 192, 0] >> 26 & 1
                if status is None and len(bits) == 192:
                    block = np.packbits(bits.astype(np.uint8), bitorder="little").tobytes()
                    if status_crc(block) == block[23] or not block[0] & 1:
                        status = block
            for at, bits in find_bursts(words):
                if at + 1 < len(words):
                    kinds[int(words[at + 1, 0] >> 8 & 31), bits] += 1
        data, about = "", {"status": status, "parity": 0, "invalid": 0, "kind": None}
        if kinds:
            about["kind"], about["bits"] = kinds.most_common(1)[0][0]
            data = {1: "AC-3", DOLBY_E: "Dolby E"}.get(about["kind"], "SMPTE 337 data")
        elif status and status[0] & 2:
            data = "non-audio data"
        about["data"] = data
        return about

    def status_text(self, pair):
        """Description of an AES3 pair for the interface."""
        about, parts = self.pairs[pair], []
        status = about["status"]
        if status is None:
            parts.append("no valid channel status")
        else:
            professional = status[0] & 1
            parts.append("professional" if professional else "consumer")
            parts.append("non-audio" if status[0] & 2 else "audio")
            rate = ({1: "44.1 kHz", 2: "48 kHz", 3: "32 kHz"}.get(status[0] >> 6) if professional
                    else {0: "44.1 kHz", 2: "48 kHz", 3: "32 kHz", 10: "96 kHz"}.get(status[3] & 15))
            parts.append(rate or "rate not indicated")
        if about["kind"] is not None:
            parts.append(f"{about['data']} in {about['bits']}-bit SMPTE 337 bursts")
        return f"AES3 pair {pair + 1}: " + " · ".join(parts)

    @property
    def pcm_bytes(self):
        return min(3, self.sample_bytes)

    def channel_name(self, c):
        return f"Ch {c + 1}"

    def _locate(self, start, stop):
        """Packets covering [start, stop): their offsets, where each of their
        samples belongs relative to start, and which of those are in range."""
        p0 = np.searchsorted(self.pos, start - self.spp, "right")
        p1 = np.searchsorted(self.pos, stop, "left")
        at = (self.pos[p0:p1, None] + np.arange(self.spp)).ravel() - start
        return self.off[p0:p1], at, (at >= 0) & (at < stop - start)

    def read(self, start, stop, c0=0, c1=None):
        """Samples [start, stop) as (samples, channels); lost audio is zero."""
        c1 = self.channels if c1 is None else c1
        out = np.zeros((stop - start, c1 - c0), np.float32)
        offsets, at, ok = self._locate(start, stop)
        if len(offsets):
            out[at[ok]] = self._decode(offsets, self.sample_bytes, c0, c1)[ok]
        return out

    def read_pcm(self, start, stop, channels):
        """The same samples untouched, as little-endian bytes for a WAV file:
        (samples, channels, pcm_bytes)."""
        out = np.zeros((stop - start, len(channels), self.pcm_bytes), np.uint8)
        offsets, at, ok = self._locate(start, stop)
        if len(offsets):
            payload = self._payload(offsets, self.sample_bytes)
            out[at[ok]] = payload[:, channels, :-self.pcm_bytes - 1:-1][ok]
        return out

    def build_overview(self, progress):
        """Min / max per BLOCK samples, plus the peak of each channel."""
        blocks = -(-self.length // BLOCK)
        low = np.zeros((blocks, self.channels), np.float32)
        high = np.zeros_like(low)
        chunk = max(16, 2_000_000 // self.channels // BLOCK)
        for b0 in range(0, blocks, chunk):
            progress(b0 / blocks)
            b1 = min(blocks, b0 + chunk)
            x = self.read(b0 * BLOCK, b1 * BLOCK)
            if self.sample_bytes == 4:
                self._check_aes3(b0 * BLOCK, b1 * BLOCK, restart=b0 == 0)
            x = x.reshape(b1 - b0, BLOCK, -1)
            low[b0:b1], high[b0:b1] = x.min(1), x.max(1)
        self.low, self.high = low, high
        self.peak = np.maximum(high.max(0), -low.min(0))

    def _check_aes3(self, start, stop, restart):
        words = self.words(start, stop)
        parity = words & 0x0FFFFFFF                      # B and F are not part of it
        for shift in (16, 8, 4, 2, 1):
            parity ^= parity >> shift
        wrong, invalid = (parity & 1).sum(0), (words >> 24 & 1).sum(0)
        for pair, about in enumerate(self.pairs):
            if restart:
                about["parity"] = about["invalid"] = 0
            about["parity"] += int(wrong[pair * 2:pair * 2 + 2].sum())
            about["invalid"] += int(invalid[pair * 2:pair * 2 + 2].sum())

    def envelope(self, edges, c0, c1):
        """Min and max between successive sample positions in `edges`."""
        s0, s1 = int(edges[0]), int(edges[-1])
        if (s1 - s0) / (len(edges) - 1) >= 4 * BLOCK:
            b0, b1 = s0 // BLOCK, min(len(self.low), s1 // BLOCK + 1)
            index = np.clip(edges[:-1] // BLOCK - b0, 0, b1 - b0 - 1)
            return (np.minimum.reduceat(self.low[b0:b1, c0:c1], index),
                    np.maximum.reduceat(self.high[b0:b1, c0:c1], index))
        x = self.read(s0, s1, c0, c1)
        index = np.clip(edges[:-1] - s0, 0, len(x) - 1)
        return np.minimum.reduceat(x, index), np.maximum.reduceat(x, index)

    def time_at(self, sample):
        return self.epoch + round(sample * 1e9 / self.auto_rate)

    def packet_at(self, sample):
        """(offset of the packet holding a sample, or the last one before it; is it there?)"""
        k = max(0, int(np.searchsorted(self.pos, sample, "right")) - 1)
        return int(self.off[k]), bool(self.pos[k] <= sample < self.pos[k] + self.spp)

    def place_of(self, offset):
        """The position of the packet whose payload is at this offset of the file."""
        k = int(np.searchsorted(self.packet_off, offset))
        return max(0, int(self.packet_pos[k]))

    def sample_at(self, time):
        sample = round((time - self.epoch) * self.auto_rate / 1e9)
        return min(max(sample, 0), self.length)

    # Text for the interface
    def title(self):
        host = f"[{self.dst}]" if ":" in self.dst else self.dst
        return f"{host}:{self.dport}"

    def summary(self):
        ms = self.spp / self.rate * 1000
        return (f"{self.channels} ch · {FORMATS[self.sample_bytes]} · {self.rate / 1000:g} kHz · "
                f"{ms:.3g} ms packets · {self.length / self.rate:.2f} s")

    def _aes3_problems(self):
        pairs = self.pairs if self.sample_bytes == 4 else []
        return ((sum(p["parity"] for p in pairs), "AES3 parity errors"),
                # Data is always flagged as not being valid PCM
                (sum(p["invalid"] for p in pairs if not p["data"]), "samples flagged invalid"))

    def problems(self):
        out = []
        if self.lost:
            out.append(f"{self.lost:,} lost packets")
        for count, text in ((self.reordered, "out of order"), (self.duplicates, "duplicated"),
                            (self.restarts, "timestamp restarts"),
                            (self.odd_packets, "odd-sized packets skipped"),
                            (self.sliced, "truncated packets skipped"),
                            *self._aes3_problems()):
            if count:
                out.append(f"{count:,} {text}")
        return out


# ───────────────────────── SMPTE 337 and Dolby E ─────────────────────────

DOLBY_E = 28                    # SMPTE 337 data type
SYNC_WORDS = ((16, 8, 0xF872, 0x4E1F), (20, 4, 0x6F872, 0x54E1F), (24, 0, 0x96F872, 0xA54E1F))
DOLBY_FRAME = 1792              # samples per channel in a Dolby E frame, one per video frame
# 48 kHz samples per video frame at 25, 24, 23.976, 30 and 29.97 frames per second
VIDEO_FRAMES = {Fraction(1920): "25", Fraction(2000): "24", Fraction(2002): "23.98",
                Fraction(1600): "30", Fraction(8008, 5): "29.97"}
DOLBY_PROGRAMS = ("5.1+2", "5.1+1+1", "4+4", "4+2+2", "4+2+1+1", "4+1+1+1+1", "2+2+2+2",
                  "2+2+2+1+1", "2+2+1+1+1+1", "2+1+1+1+1+1+1", "1+1+1+1+1+1+1+1", "5.1", "4+2",
                  "4+1+1", "2+2+2", "2+2+1+1", "2+1+1+1+1", "1+1+1+1+1+1", "4", "2+2", "2+1+1",
                  "1+1+1+1", "7.1", "7.1")
SPEAKERS = {"FL": "L", "FR": "R", "FC": "C", "LFE": "LFE", "SL": "Ls", "SR": "Rs", "BC": "Cs"}


def status_crc(block):
    """CRC of an AES3 channel status block, which is sent as its last byte."""
    crc = 0xFF
    for byte in block[:23]:
        crc ^= byte
        for _ in range(8):
            crc = crc >> 1 ^ (0xB8 if crc & 1 else 0)
    return crc


def find_bursts(words):
    """(position, bits per word) of each SMPTE 337 burst in the words of a pair."""
    a, b = words[:, 0] & 0xFFFFFF, words[:, 1] & 0xFFFFFF
    found = []
    for bits, shift, first, second in SYNC_WORDS:
        found += [(at, bits) for at in
                  np.flatnonzero((a >> shift == first) & (b >> shift == second)).tolist()]
    return sorted(found)


def resample(x, step):
    """Resample (samples, channels) so that output n is the input at n * step.
    step is a Fraction, so the result keeps exact time however long it is."""
    half = 64
    cutoff = 0.5 * min(1.0, 1 / float(step)) * 0.955
    phases = step.denominator
    t = np.arange(1 - half, half + 1) - np.arange(phases)[:, None] / phases
    taps = 2 * cutoff * np.sinc(2 * cutoff * t) * np.kaiser(2 * half * 64 + 1, 9)[
        np.clip(np.round((t + half) * 64).astype(int), 0, 2 * half * 64)]
    taps = (taps / taps.sum(1, keepdims=True)).astype(np.float32)
    count = int(len(x) / step)
    padded = np.pad(x, ((half - 1, half + 1), (0, 0)))
    out = np.empty((count, x.shape[1]), np.float32)
    windows = np.lib.stride_tricks.sliding_window_view(padded, 2 * half, axis=0)
    for start in range(0, count, 16384):
        n = np.arange(start, min(count, start + 16384), dtype=np.int64) * step.numerator
        out[start:start + len(n)] = np.einsum("nct,nt->nc", windows[n // phases], taps[n % phases])
    return out


class DolbyE(AudioStream):
    """The programme decoded from a pair of an ST 2110-31 stream.

    It shares the time line of that stream: the audio of a frame starts where the
    frame's data burst starts. Decoded on first use and kept in memory."""

    def __init__(self, source, pair):
        self.__dict__.update(source.__dict__)
        self.source, self.decoded_pair = source, pair
        self.formats, self.sample_bytes, self.auto_bytes = [3], 3, 3
        self.period = None                               # samples per frame
        self.pairs, self.data, self.channels = [], {}, 0
        self.low = self.high = self.peak = None
        self.lost = self.reordered = self.duplicates = self.restarts = 0
        self.odd_packets = self.sliced = self.frames = self.bad_frames = 0
        self.audio, self.names, self.layout, self.fps = None, [], "", ""
        self.gaps = np.zeros((0, 2), np.int64)

    def set_format(self, sample_bytes):
        pass                                             # decoded audio has only one

    def title(self):
        return f"{self.source.title()} · Dolby E, pair {self.decoded_pair + 1}"

    def summary(self):
        if self.audio is None:
            return ""
        return (f"{self.layout} · {self.channels} ch · {self.fps} fps · {self.frames:,} frames · "
                f"{self.length / self.rate:.2f} s")

    def brief(self):
        return f"{self.layout} · {self.fps} fps" if self.audio is not None else "Select to decode"

    def problems(self):
        return [f"{self.bad_frames:,} Dolby E frames lost or damaged"] if self.bad_frames else []

    def channel_name(self, c):
        return f"Ch {c + 1} · {self.names[c]}" if self.names else f"Ch {c + 1}"

    def read(self, start, stop, c0=0, c1=None):
        return self.audio[start:stop, c0:c1]

    def read_pcm(self, start, stop, channels):
        x = np.clip(np.round(self.audio[start:stop][:, channels] * 8388608.0), -8388608, 8388607)
        return x.astype("<i4")[..., None].view(np.uint8)[..., :3]

    def build_overview(self, progress):
        if self.audio is None:
            self._decode_all(lambda fraction: progress(fraction * 0.9))
        # The last block may be incomplete, which read() cannot pad here
        padded = -(-self.length // BLOCK) * BLOCK
        if len(self.audio) < padded:
            self.audio = np.pad(self.audio, ((0, padded - len(self.audio)), (0, 0)))
        super().build_overview(lambda fraction: progress(0.9 + fraction * 0.1))

    def _bursts(self, progress):
        """(position, bits, packed data or None if incomplete) of each burst."""
        s, c, chunk = self.source, self.decoded_pair * 2, 1 << 20
        for start in range(0, s.length, chunk):
            words = s.words(start, min(s.length, start + chunk), c, c + 2)
            for at, bits in find_bursts(words):
                at += start
                progress(at / s.length)
                head = s.words(at + 1, min(s.length, at + 2), c, c + 2) & 0xFFFFFF
                if not len(head) or head[0, 0] >> 8 & 31 != DOLBY_E:
                    continue
                count = int(head[0, 1] >> (24 - bits)) // bits           # in words
                stop = at + 2 + -(-count // 2)
                if stop > s.length and s.like:           # goes on after the timeframe in focus
                    continue
                lost = s.gaps[np.searchsorted(s.gaps[:, 1], at, "right"):][:1]
                if stop > s.length or (len(lost) and lost[0, 0] < stop):
                    yield at, bits, None
                    continue
                body = (s.words(at + 2, stop, c, c + 2) & 0xFFFFFF).ravel()[:count]
                data = body.astype(">u4")[:, None].view(np.uint8)[:, 1:]
                yield at, bits, data[:, :2 if bits == 16 else 3].tobytes()

    def _decode_all(self, progress):
        runs, previous, decoder, period = [], None, None, None
        programme, shape = "", None
        self.frames = self.bad_frames = 0
        av.logging.set_level(av.logging.INFO)
        with av.logging.Capture(local=True) as log:
            bursts = list(self._bursts(lambda f: progress(f * 0.3)))
            starts = np.array([b[0] for b in bursts])
            if len(starts) > 1:
                spacing = float(np.median(np.diff(starts)))
                period = min(VIDEO_FRAMES, key=lambda p: abs(float(p) - spacing))
            elif len(starts) and self.like and self.like.period:
                period = self.like.period
                spacing = float(period)
            if self.source.like and len(starts) < 2 and period is None:
                raise CaptureError("The timeframe in focus is too short to decode Dolby E: it takes two frames.")
            if period is None or abs(float(period) - spacing) > 8:
                raise CaptureError("No regular sequence of Dolby E frames was found.")
            for number, (at, bits, data) in enumerate(bursts):
                progress(0.3 + 0.4 * number / len(bursts))
                if runs:                                 # whole frames missing in between?
                    missed = round((at - previous) / float(period)) - 1
                    self.bad_frames += max(0, missed)
                previous = at
                audio = None
                if data is not None:
                    # A run is a stretch of frames without a break, on one time line
                    if decoder is None or abs(at - runs[-1][0] - len(runs[-1][1]) * period) > 32:
                        decoder = av.CodecContext.create("dolby_e", "r")
                        runs.append((at, []))
                    try:
                        for frame in decoder.decode(av.Packet(data)):
                            audio = frame.to_ndarray().T
                            layout = frame.layout
                    except av.FFmpegError:
                        audio = None
                    if audio is not None and shape is None:
                        shape, programme = audio.shape, layout
                if audio is None or audio.shape != shape:
                    self.bad_frames += 1
                    decoder = None
                    continue
                self.frames += 1
                runs[-1][1].append(audio)
            messages = " ".join(message for _, _, message in log)
        if shape is None:
            raise CaptureError("The Dolby E data could not be decoded.")
        self.period, self.fps, self.channels = period, VIDEO_FRAMES[period], shape[1]
        self._name_channels(programme, messages)
        self.audio = np.zeros((self.length, self.channels), np.float32)
        covered = 0
        gaps = []
        runs = [run for run in runs if run[1]]
        for number, (at, blocks) in enumerate(runs):
            progress(0.7 + 0.3 * number / len(runs))
            x = resample(np.concatenate(blocks), Fraction(DOLBY_FRAME) / period)
            end = min(self.length, at + len(x))
            self.audio[at:end] = x[:end - at]
            if covered and at > covered + 32:
                gaps.append((covered, at))
            covered = end
        self.gaps = np.array(gaps, np.int64).reshape(-1, 2)

    def _name_channels(self, layout, messages):
        """FFmpeg names loudspeakers, but that is only right for a single programme."""
        self.names, self.layout = [], f"{self.channels} channels"
        if "programs (configuration " in messages:
            number = int(messages.split("programs (configuration ")[1].split(")")[0])
            if number < len(DOLBY_PROGRAMS):
                self.layout = DOLBY_PROGRAMS[number]
        elif self.channels == 6:
            names = [SPEAKERS.get(channel.name) for channel in layout.channels]
            if None not in names:
                self.names, self.layout = names, "5.1"


# ───────────────────────── ST 2110-20 video ─────────────────────────

class Pixels:
    """A way of packing pixels: `size` bytes hold `width` × `rows` pixels."""

    def __init__(self, name, kind, depth, size, width, rows=1):
        self.name, self.kind, self.depth = name, kind, depth
        self.size, self.width, self.rows = size, width, rows
        self.per_pixel = Fraction(size, width)           # bytes per pixel along a line


PIXELS = [Pixels(*row) for row in (
    ("4:2:2 8-bit", "422", 8, 4, 2), ("4:2:2 10-bit", "422", 10, 5, 2),
    ("4:2:2 12-bit", "422", 12, 6, 2), ("4:2:2 16-bit", "422", 16, 8, 2),
    ("RGB 8-bit", "RGB", 8, 3, 1), ("RGB 10-bit", "RGB", 10, 15, 4),
    ("RGB 12-bit", "RGB", 12, 9, 2), ("RGB 16-bit", "RGB", 16, 6, 1),
    ("4:4:4 8-bit", "444", 8, 3, 1), ("4:4:4 10-bit", "444", 10, 15, 4),
    ("4:4:4 12-bit", "444", 12, 9, 2), ("4:4:4 16-bit", "444", 16, 6, 1),
    ("4:2:0 8-bit", "420", 8, 6, 2, 2), ("4:2:0 10-bit", "420", 10, 15, 4, 2),
    ("4:2:0 12-bit", "420", 12, 9, 2, 2),
    ("Key 8-bit", "KEY", 8, 1, 1), ("Key 10-bit", "KEY", 10, 5, 4), ("Key 12-bit", "KEY", 12, 3, 2))]
SIZES = ((720, 480), (720, 486), (720, 576), (1280, 720), (1920, 1080), (2048, 1080),
         (3840, 2160), (4096, 2160), (7680, 4320))
VIDEO_RATES = [Fraction(n, d) for n, d in (
    (24000, 1001), (24, 1), (25, 1), (30000, 1001), (30, 1), (48000, 1001), (48, 1), (50, 1),
    (60000, 1001), (60, 1), (100, 1), (120000, 1001), (120, 1))]
# Kr, Kb of the conversion from Y'CbCr
MATRICES = {"BT.709": (0.2126, 0.0722), "BT.2020": (0.2627, 0.0593), "BT.601": (0.299, 0.114)}
NEVER = np.iinfo(np.int32).max
WORKERS = ThreadPoolExecutor(min(8, os.cpu_count() or 2))


def unpack(data, depth):
    """Packed big-endian samples along the last axis → uint16."""
    if depth == 8:
        return data.astype(np.uint16)
    if depth == 16:
        return data.reshape(*data.shape[:-1], -1, 2).view(">u2")[..., 0].astype(np.uint16)
    group = 5 if depth == 10 else 3
    b = data.reshape(*data.shape[:-1], -1, group)
    out = np.empty((*b.shape[:-1], group * 8 // depth), np.uint16)
    b = [b[..., i].astype(np.uint16) for i in range(group)]
    if depth == 10:
        out[..., 0] = b[0] << 2 | b[1] >> 6
        out[..., 1] = (b[1] & 63) << 4 | b[2] >> 4
        out[..., 2] = (b[2] & 15) << 6 | b[3] >> 2
        out[..., 3] = (b[3] & 3) << 8 | b[4]
    else:
        out[..., 0] = b[0] << 4 | b[1] >> 4
        out[..., 1] = (b[1] & 15) << 8 | b[2]
    return out.reshape(*data.shape[:-1], -1)


def frame_rate(stamps):
    """(frames per second or None, the distinct RTP timestamps, which one each packet has)"""
    distinct, which = np.unique(stamps, return_inverse=True)
    if len(distinct) < 2:
        return None, distinct, which
    steps = np.diff(distinct)
    usual = np.percentile(steps, 50, method="lower")
    rate = 90000 / steps[abs(steps - usual) <= 2].mean()
    nearest = min(VIDEO_RATES, key=lambda r: abs(float(r) - rate))
    return nearest if abs(float(nearest) - rate) < 0.002 * rate + 0.02 else None, distinct, which


class PacketStream:
    """What video and ancillary data have in common: the 90 kHz clock, 32-bit sequence
    numbers, and a position that is the number of a packet, in order of capture."""
    decoded_pair, rate_known, spp, rate, auto_rate = None, True, 1, 90000, 90000
    channels, data, pairs, like = 0, {}, (), None

    def _read_key(self, raw, key):
        addresses, self.sport, self.dport, self.ssrc, self.pt = key
        half = len(addresses) // 2
        self.src = str(ipaddress.ip_address(addresses[:half]))
        self.dst = str(ipaddress.ip_address(addresses[half:]))
        self.source, self.raw = self, raw

    def _read_packets(self, flow, off, sound):
        """Order, timing and losses of the packets marked in `sound`."""
        self.odd, self.sliced = int((~sound).sum()), len(flow.cut_off)
        self.packet_off = off[sound]
        self.packet_time = np.array(flow.time, np.int64)[sound]
        self.packet_pos = np.arange(len(self.packet_off))
        self.length = len(self.packet_off)
        # Capture times made strictly increasing, so that each names one packet
        steady = np.maximum.accumulate(self.packet_time - self.packet_pos) + self.packet_pos
        self.times = np.append(steady, steady[-1] + 1)
        self.epoch = int(self.times[0])
        self.marker = np.array(flow.marker)[sound].astype(bool)
        extended = self.raw[self.packet_off].astype(np.int64) << 8 | self.raw[self.packet_off + 1]
        sequence = extended << 16 | np.array(flow.seq, np.int64)[sound]
        step = (np.diff(sequence) + 2 ** 31) % 2 ** 32 - 2 ** 31
        self.sequence = np.concatenate(([0], np.cumsum(step)))
        self.first_sequence = int(sequence[0])
        self.reordered = int((step < 0).sum())
        ts = np.array(flow.ts, np.int64)[sound]
        self.stamps, self.stamp_times, self.stamp_off = ts, self.packet_time, self.packet_off
        self.ts = (ts - ts[0] + 2 ** 31) % 2 ** 32 - 2 ** 31
        order = np.argsort(self.sequence, kind="stable")
        repeated = np.zeros(self.length, bool)
        repeated[order[1:]] = np.diff(self.sequence[order]) == 0
        self.repeated, self.duplicates = repeated, int(repeated.sum())
        span = int(self.sequence.max() - self.sequence.min()) + 1
        self.lost = span - self.length + self.duplicates

    def set_format(self, _):
        pass

    def time_at(self, position):
        return int(self.times[min(max(int(position), 0), self.length)])

    def sample_at(self, time):
        return int(np.searchsorted(self.times[:-1], time))

    def packet_at(self, position):
        return int(self.packet_off[min(max(int(position), 0), self.length - 1)]), True

    def place_of(self, offset):
        return int(np.searchsorted(self.packet_off, offset))

    def title(self):
        return AudioStream.title(self)

    def problems(self):
        return [f"{n:,} {text}" for n, text in (
            (self.lost, "lost packets"), (self.reordered, "out of order"),
            (self.duplicates, "duplicated"), (self.odd, "unreadable packets skipped"),
            (self.sliced, "truncated packets skipped")) if n]


class VideoFrame:
    """One frame: which packets belong to it, and how complete it is."""
    __slots__ = ("packets", "pieces", "first", "last", "covered", "lost", "sequence", "span", "ts")


class VideoStream(PacketStream):
    """An ST 2110-20 stream. Frames are assembled from the capture on demand."""

    def __init__(self, raw, key, flow, like=None):
        """Raises ValueError if the flow does not look like uncompressed video. `like` is
        the whole stream, if this is only a part of it."""
        self._read_key(raw, key)
        self.like = like
        off, plen = np.array(flow.off, np.int64), np.array(flow.plen, np.int64)
        good = (plen > 8) & (off + 20 <= len(raw))
        if good.sum() < (1 if like else 2):
            raise ValueError("too few packets")
        parts, sound = self._read_headers(off, plen, good)
        if not sound.any() or not like and (sound.sum() < 0.95 * len(off) or sound.sum() < 2):
            raise ValueError("neither audio nor uncompressed video")
        number = np.cumsum(sound) - 1                    # packet → its number here
        self.packet, self.line, self.field, self.offset, self.size, self.at = parts
        self.packet = number[self.packet]
        self._read_packets(flow, off, sound)
        self.matrix, self.full_range, self.cache = None, False, {}
        if like:
            for name in ("formats", "pixels", "auto_pixels", "width", "height", "auto_size", "width_known",
                         "height_known", "interlaced", "matrix", "full_range"):
                setattr(self, name, getattr(like, name))
            self._find_frames()
        else:
            self._find_geometry()

    def _read_headers(self, off, plen, good):
        """Each packet holds up to three pieces of lines, with a header for each."""
        head = np.zeros((len(off), 20), np.uint8)
        head[good] = np.lib.stride_tricks.sliding_window_view(self.raw, 20)[off[good]]
        more, total = good.copy(), np.full(len(off), 2)
        pieces, start = [], 2
        for _ in range(3):
            h = head[:, start:start + 6].astype(np.int64)
            size = h[:, 0] << 8 | h[:, 1]
            line, field = (h[:, 2] & 127) << 8 | h[:, 3], h[:, 2] >> 7
            offset, follows = (h[:, 4] & 127) << 8 | h[:, 5], h[:, 4] >> 7
            pieces.append((more.copy(), line, field, offset, np.where(more, size, 0)))
            total += np.where(more, size + 6, 0)
            good &= ~more | ((line < 4320) & (offset < 8192))            # up to 8K
            more &= follows == 1
            start += 6
        sound = good & ~more & (total == plen)
        columns, at = [], off + 2 + 6 * sum(p[0].astype(np.int64) for p in pieces)
        for present, line, field, offset, size in pieces:
            use = np.flatnonzero(present & sound & (size > 0))
            columns.append((use, line[use], field[use], offset[use], size[use], at[use]))
            at = at + size
        merged = [np.concatenate(c) for c in zip(*columns)]
        order = np.lexsort((merged[5], merged[0]))
        return [c[order] for c in merged], sound

    def _find_geometry(self):
        line, offset, size = self.line, self.offset, self.size
        near = np.diff(self.sequence[self.packet]) <= 1
        near &= np.diff(self.sequence[self.packet]) >= 0
        onward = near & (np.diff(line) == 0) & (np.diff(offset) > 0)
        ratios = size[:-1][onward] / np.diff(offset)[onward]
        if len(ratios):
            ratio = Fraction(mode(np.round(ratios * 100).astype(int))[0], 100)
        else:                                            # no line is split: go by divisibility
            ratio = Fraction(5, 2) if (size % 5 == 0).all() else Fraction(2)
        fitting = [p for p in PIXELS if p.per_pixel == ratio]
        if not fitting:
            raise ValueError("pixel layout not recognised as ST 2110-20")
        halved = len(np.unique(line)) > 1 and not (line & 1).any()
        self.formats = [p for p in fitting if (p.rows == 2) == halved] or fitting
        self.pixels = self.auto_pixels = self.formats[0]

        # Width: where a line ends and the next begins; otherwise the next usual width
        # Everywhere the most common value counts, so a damaged packet cannot mislead
        ends = offset + (size / float(ratio)).astype(int)
        wrapped = near & (np.diff(line) != 0) & (offset[1:] == 0)
        seen = int(np.percentile(ends, 99, method="higher"))
        self.width_known = bool(wrapped.any())
        self.width = (mode(ends[:-1][wrapped])[0] if self.width_known else
                      next((w for w in (1920, 2048, 3840, 4096, 7680) if w >= seen), seen))
        self.width = min(8192, max(self.width, self.pixels.width))

        # Height: from the marker bit, which ends a frame or field, else the usual height
        self.interlaced = bool(self.field.any())
        rows, seen = 2 if halved else 1, int(np.percentile(line, 99, method="higher"))
        last = np.flatnonzero(self.marker[self.packet] & (np.diff(self.packet, append=-1) != 0))
        usual = next((h for w, h in SIZES if w == self.width), 0)
        self.height_known = bool(len(last))
        if self.height_known:
            height = max(mode(line[last])[0], seen) + rows
            if (self.width, height * 2) in SIZES and height * 2 != 720:
                self.interlaced = True                   # only one field was captured
        else:
            height = max((usual or seen + rows) // (1 + self.interlaced), seen + rows)
        self.height = height * (1 + self.interlaced)
        self.auto_size = self.width, self.height
        self._find_frames()
        if len(self.formats) > 1 and self.formats[0].per_pixel == 3:
            self.pixels = self.auto_pixels = self._smoothest()

    def set_size(self, size):
        self.width, self.height = size or self.auto_size
        self.cache = {}
        self._find_frames()

    def _find_frames(self):
        self.fps, stamps, which = frame_rate(self.ts)    # of fields, if interlaced
        counts, steps = len(stamps), np.diff(stamps)
        if self.interlaced and counts > 1:
            # A second field joins the first field before it
            second = np.zeros(counts, bool)
            second[which[self.packet[self.field == 1]]] = True
            first = np.zeros(counts, bool)
            first[which[self.packet[self.field == 0]]] = True
            joins = np.zeros(counts, bool)
            joins[1:] = second[1:] & ~first[1:] & first[:-1] & ~second[:-1]
            joins[1:] &= steps <= 1.5 * np.median(steps)
            which = (np.cumsum(~joins) - 1)[which]
            if self.fps and not (first & second).any():
                self.fps /= 2
        if self.like:
            self.fps = self.like.fps
        self.frame_of = which
        order = np.argsort(which, kind="stable")
        bounds = np.searchsorted(which[order], np.arange(which.max() + 2))
        useful = np.where(self.repeated[self.packet], 0, self.size)
        received = np.bincount(which[self.packet], useful, minlength=which.max() + 1)
        per_frame = float(self.width * self.pixels.per_pixel) * self.height / self.pixels.rows
        piece = np.argsort(which[self.packet], kind="stable")
        piece_bounds = np.searchsorted(which[self.packet][piece], np.arange(which.max() + 2))
        self.frames, previous = [], None
        for n in range(which.max() + 1):
            f = VideoFrame()
            f.packets = order[bounds[n]:bounds[n + 1]]
            f.first, f.last = int(f.packets[0]), int(f.packets[-1])
            f.covered = min(1.0, received[n] / per_frame)
            f.sequence = self.sequence[f.packets]
            low, high = int(f.sequence.min()), int(f.sequence.max())
            if previous is not None and 0 < low - previous - 1 < 10 * len(f.packets) + 100:
                low = previous + 1                       # lost in between: count them here
            f.span = (low, high)
            f.lost = high - low + 1 - len(np.unique(f.sequence))
            f.ts = int(self.ts[f.first])
            f.pieces = piece[piece_bounds[n]:piece_bounds[n + 1]]
            self.frames.append(f)
            previous = high

    def _smoothest(self):
        """Formats with equally long lines: in the right one, neighbours differ little."""
        raster, arrival = self.raster(max(range(len(self.frames)),
                                          key=lambda n: self.frames[n].covered))
        best, choice = None, self.formats[0]
        for pixels in self.formats:
            if pixels.name == "4:4:4 8-bit":
                continue                                 # can't be told from RGB this way
            groups = self.width // pixels.width
            full = (arrival != NEVER).all(1)
            rows = raster[full][::max(1, int(full.sum()) // 64), :groups * pixels.size]
            if not len(rows):
                break
            samples = unpack(rows, pixels.depth).reshape(len(rows), -1, {"422": 4, "RGB": 3}[pixels.kind])
            luma = (samples[..., 1::2] if pixels.kind == "422" else samples[..., 1:2])
            luma = luma.reshape(len(rows), -1) / (1 << pixels.depth)
            change = np.abs(np.diff(luma, axis=1))       # flat areas look the same either way
            rough = (change > 1 / 32).sum() / max(1, (change > 0).sum())
            if best is None or rough < 0.7 * best:
                best, choice = rough, pixels
        return choice

    # Interface shared with the audio streams
    def format_text(self):
        text = f"{self.width}×{self.height}{'i' if self.interlaced else 'p'}"
        if self.fps:
            text += f"{float(self.fps) * (1 + self.interlaced):.4g}"
        return f"{text} · {self.pixels.name}"

    def brief(self):
        n, full = len(self.frames), sum(f.covered > 0.9999 for f in self.frames)
        return (f"{self.format_text()}\n{full} of {n} frames complete" if n > 1 else
                f"{self.format_text()}\n{self.frames[0].covered:.1%} of one frame")

    def summary(self):
        return (f"{self.format_text()} · {len(self.frames)} frame{'s' * (len(self.frames) > 1)} · "
                f"{self.length:,} packets · {(self.times[-2] - self.times[0]) / 1e6:.3f} ms")

    def assumptions(self):
        out = []
        if (self.width, self.height) == self.auto_size:
            out = [name for name, known in (("width", self.width_known),
                                            ("height", self.height_known)) if not known]
        text = [f"The {' and '.join(out)} could not be measured from this short capture, so "
                f"{self.width}×{self.height} is assumed. Set it with Size if that is wrong."] if out else []
        if not self.fps:
            text.append("The frame rate needs packets from at least two frames.")
        return text

    # Assembling and converting pictures
    def row_of(self, line, field):
        line = line // self.pixels.rows
        return line * 2 + field if self.interlaced else line

    def raster(self, n, below=None):
        """Frame n as (rows × bytes), and for each pixel group the place of the packet
        that brought it among the frame's packets, or NEVER. `below` is drawn over."""
        pixels, pieces = self.pixels, self.frames[n].pieces
        rows, groups = self.height // pixels.rows, -(-self.width // pixels.width)
        raster = np.zeros((rows, groups * pixels.size), np.uint8) if below is None else below[0]
        arrival = np.full((rows, groups), NEVER, np.int32) if below is None else below[1]
        place = np.searchsorted(self.frames[n].packets, self.packet[pieces]).tolist()
        row = self.row_of(self.line[pieces], self.field[pieces]).tolist()
        group = (self.offset[pieces] // pixels.width).tolist()
        size, at = self.size[pieces].tolist(), self.at[pieces].tolist()
        target, source, stride = memoryview(raster).cast("B"), memoryview(self.raw), raster.shape[1]
        for k in range(len(place) - 1, -1, -1):          # backwards: the first copy to arrive wins
            r, g = row[k], group[k]
            length = min(size[k], stride - g * pixels.size)
            if r >= rows or length < pixels.size:
                continue
            start = r * stride + g * pixels.size
            target[start:start + length] = source[at[k]:at[k] + length]
            arrival[r, g:g + length // pixels.size] = place[k]
        return raster, arrival

    def matrix_name(self):
        return self.matrix or ("BT.601" if self.height < 720 else
                               "BT.709" if self.height <= 1200 else "BT.2020")

    def _convert(self, rows, quick):
        """Raster rows → 8-bit B G R X pixels."""
        p = self.pixels
        x = unpack(rows, p.depth).reshape(len(rows), -1, {"422": 4, "420": 6, "KEY": 1}.get(p.kind, 3))
        if p.kind == "420":                              # Y00 Y01 Y10 Y11 Cb Cr
            y = x[:, :, :4].reshape(len(x), -1, 2, 2).swapaxes(1, 2).reshape(2 * len(x), -1)
            chroma = x[:, :, 4:].repeat(2, 0)
        elif p.kind == "422":                            # Cb Y0 Cr Y1
            y, chroma = x[:, :, 1::2].reshape(len(x), -1), x[:, :, ::2]
        elif p.kind == "444":
            y, chroma = x[:, :, 1], x[:, :, ::2]
        unit = float(1 << (p.depth - 8))
        black, white, colour = (0.0, 255.0, 255.0) if self.full_range else (16.0, 219.0, 224.0)
        if p.kind in ("RGB", "KEY"):
            value = (x.astype(np.float32) / unit - black) * (255 / white)
            out = np.empty((*x.shape[:2], 4), np.uint8)
            out[..., :3] = np.clip(value[..., ::-1] if p.kind == "RGB" else value, 0, 255)
            out[..., 3] = 255
            return out
        if quick and p.kind != "444":
            y = y[:, ::2]
        red, blue = MATRICES[self.matrix_name()]
        scale = 255 / colour / unit
        cb = chroma[..., 0].astype(np.float32) * scale - 128 * 255 / colour
        cr = chroma[..., 1].astype(np.float32) * scale - 128 * 255 / colour
        luma = y.astype(np.float32) * (255 / white / unit) - (black * 255 / white - 0.5)
        green = 1 - red - blue
        parts = (cb * (2 * (1 - blue)),
                 cb * (-2 * blue * (1 - blue) / green) + cr * (-2 * red * (1 - red) / green),
                 cr * (2 * (1 - red)))
        out = np.empty((*luma.shape, 4), np.uint8)
        for c, part in enumerate(parts):
            if part.shape[1] != luma.shape[1]:
                part = part.repeat(2, 1)
            out[..., c] = np.clip(luma + part[:, :luma.shape[1]], 0, 255)
        out[..., 3] = 255
        return out

    def convert(self, raster, quick=False):
        if quick:                                        # half the rows, half the pixels
            raster = raster[::2]
        bands = np.array_split(np.arange(len(raster)), max(1, min(16, len(raster) // 32)))
        done = WORKERS.map(lambda b: self._convert(raster[b[0]:b[-1] + 1], quick), bands)
        picture = np.concatenate(list(done))
        return picture if quick else picture[:self.height, :self.width]

    def picture(self, n, quick=False):
        """Frame n complete, as (B G R X pixels, arrival)."""
        key = (n, quick, self.pixels, self.matrix, self.full_range)
        if key not in self.cache:
            while len(self.cache) > 5:
                del self.cache[next(iter(self.cache))]
            raster, arrival = self.raster(n)
            self.cache[key] = self.convert(raster, quick), arrival
        return self.cache[key]

    def backdrop(self, n):
        """What other frames can show where frame n is empty: the frame after it,
        overlaid with the ones before. Returns (pixels, filled groups) or None."""
        others = [k for k in (n + 1, n - 2, n - 1) if 0 <= k < len(self.frames)]
        if not others:
            return None
        key = (n, "backdrop", self.pixels, self.matrix, self.full_range)
        if key not in self.cache:
            while len(self.cache) > 5:
                del self.cache[next(iter(self.cache))]
            below = None
            for k in others:
                below = self.raster(k, below)
            self.cache[key] = self.convert(below[0]), below[1] != NEVER
        return self.cache[key]

    def values(self, n, x, y):
        """Code values of a pixel, as text."""
        p = self.pixels
        if getattr(self, "kept", (None,))[0] != (n, p, self.width, self.height):
            self.kept = (n, p, self.width, self.height), self.raster(n)[0]
        group = x // p.width
        data = self.kept[1][y // p.rows, group * p.size:(group + 1) * p.size]
        v, within = unpack(data, p.depth).tolist(), x % p.width
        if p.kind == "RGB":
            return "R {} G {} B {}".format(*v[within * 3:within * 3 + 3])
        if p.kind == "KEY":
            return f"Key {v[within]}"
        if p.kind == "422":
            cb, luma, cr = v[0], v[1 + 2 * within], v[2]
        elif p.kind == "444":
            cb, luma, cr = v[within * 3:within * 3 + 3]
        else:
            v = v[within // 2 * 6:]
            cb, luma, cr = v[4], v[y % 2 * 2 + within % 2], v[5]
        return f"Y {luma} Cb {cb} Cr {cr}"

    def lost_mask(self, n, arrival):
        """Empty groups of frame n that were lost, as opposed to sent before the
        capture began or after it ended."""
        empty = arrival == NEVER
        if not empty.any() or empty.all():
            return np.zeros_like(empty)
        order = np.arange(empty.size).reshape(empty.shape)
        if self.interlaced:                              # the first field is sent first
            half = (empty.shape[0] + 1) // 2
            rows = np.arange(empty.shape[0])
            order = order[np.where(rows % 2, half + rows // 2, rows // 2)]
        low, high = 0, empty.size
        if n == 0:
            low = order[~empty].min()
        if n == len(self.frames) - 1:
            high = order[~empty].max()
        return empty & (order >= low) & (order <= high)

    def packet_text(self, i):
        frame = self.frames[self.frame_of[i]]
        place = int(np.searchsorted(frame.packets, i))
        a, b = np.searchsorted(self.packet, (i, i + 1))
        scale = float(self.pixels.per_pixel)
        where = ", ".join(
            f"line {self.line[k]}{' of field ' + str(self.field[k] + 1) if self.interlaced else ''} "
            f"pixels {self.offset[k]}–{self.offset[k] + int(self.size[k] / scale) - 1}"
            for k in range(a, b))
        text = (f"Packet {place + 1:,} of {len(frame.packets):,} in this frame · {where} · "
                f"sequence {(self.first_sequence + int(self.sequence[i])) % 2 ** 32:,} · "
                f"{(self.times[i] - self.times[0]) / 1e6:.6f} ms")
        missed = int(self.sequence[i] - self.sequence[i - 1]) - 1 if i else 0
        if missed > 0:
            text += f" · {missed:,} lost just before"
        if self.repeated[i]:
            text += " · duplicate"
        if self.marker[i]:
            text += " · marker"
        return text

    def frame_text(self, n):
        f = self.frames[n]
        text = f"Frame {n + 1} of {len(self.frames)} · {f.covered:.1%} of the picture"
        return text + (f" · {f.lost:,} packets lost" if f.lost else "")


# ───────────────────────── ST 2110-40 ancillary data ─────────────────────────

# What DID / SDID values stand for (SMPTE registry, abridged)
ANC_TYPES = {
    (0x41, 0x01): "Video payload ID (ST 352)", (0x41, 0x05): "AFD and bar data",
    (0x41, 0x06): "Pan-scan data", (0x41, 0x07): "SCTE 104 (ad triggers)",
    (0x41, 0x08): "DVB / SCTE VBI data", (0x41, 0x0C): "HDR metadata (ST 2108-1)",
    (0x43, 0x01): "Inter-station control", (0x43, 0x02): "Teletext subtitles (OP-47)",
    (0x43, 0x03): "OP-47 multipacket", (0x44, 0x04): "KLV metadata", (0x44, 0x14): "KLV metadata",
    (0x50, 0x01): "Wide screen signalling", (0x51, 0x01): "Film transfer codes",
    (0x60, 0x60): "Timecode (ATC)", (0x61, 0x01): "Captions (CEA-708 CDP)",
    (0x61, 0x02): "Captions (CEA-608)", (0x62, 0x01): "Programme description",
    (0x62, 0x02): "Data broadcast", (0x62, 0x03): "VBI data",
    **{(0x45, n): "Dolby audio metadata (ST 2020)" for n in range(1, 10)}}
ANC_TYPES_1 = {0x80: "Marked for deletion", 0x84: "End marker", 0x88: "Start marker",
               0xF4: "Error detection (EDH)",
               **{0xE0 + n: f"HD audio control, group {4 - n}" for n in range(4)},
               **{0xE4 + n: f"HD audio, group {4 - n}" for n in range(4)},
               **{0xEC + n: f"SD audio control, group {4 - n}" for n in range(4)},
               **{0xF8 + n * 2 + 1: f"SD audio, group {4 - n}" for n in range(4)}}
LINE_PLACES = {0x7FF: "any", 0x7FE: "any VANC line", 0x7FD: "over 2044"}
OFFSET_PLACES = {0xFFF: "no specific position", 0xFFE: "in HANC", 0xFFD: "between SAV and EAV",
                 0xFFC: "offset too large to state"}
VPID_RATES = {2: "23.98", 3: "24", 4: "47.95", 5: "25", 6: "29.97", 7: "30", 8: "48", 9: "50",
              10: "59.94", 11: "60"}
VPID_STANDARDS = {0x81: "SD", 0x84: "720-line 1.5G", 0x85: "1080-line 1.5G", 0x87: "1080-line dual link",
                  0x88: "720-line 3G-A", 0x89: "1080-line 3G-A", 0x8A: "1080-line 3G-B dual link",
                  0x8B: "2 × 720-line 3G-B", 0x8C: "2 × 1080-line 3G-B", 0xC0: "2160-line 6G",
                  0xC1: "1080-line 6G", 0xCE: "2160-line 12G"}
AFD = {2: "letterbox 16:9, at top", 3: "letterbox 14:9, at top", 4: "letterbox wider than 16:9",
       8: "full frame", 9: "4:3 full frame, or pillarbox", 10: "16:9 full frame, or letterbox",
       11: "14:9", 13: "4:3, safe for 14:9", 14: "16:9, safe for 14:9", 15: "16:9, safe for 4:3"}
SCTE104 = {0x0000: "general response", 0x0001: "initialise", 0x0003: "alive", 0x0101: "splice request",
           0x0102: "splice null", 0x0104: "time signal", 0x0105: "transmit schedule",
           0x0106: "component mode DPI", 0x0107: "encrypted DPI", 0x0108: "insert descriptor",
           0x0109: "insert DTMF descriptor", 0x010A: "insert avail descriptor",
           0x010B: "insert segmentation descriptor", 0x010C: "proprietary command",
           0x010F: "insert tier", 0x0110: "insert time descriptor"}
SPLICES = {1: "start, normal", 2: "start, immediate", 3: "end, normal", 4: "end, immediate", 5: "cancel"}
CDP_RATES = {1: "23.98", 2: "24", 3: "25", 4: "29.97", 5: "30", 6: "50", 7: "59.94", 8: "60"}
# Teletext: the 13 characters that differ between languages, by control bits C12-C14
TELETEXT_CODES = (0x23, 0x24, 0x40, 0x5B, 0x5C, 0x5D, 0x5E, 0x5F, 0x60, 0x7B, 0x7C, 0x7D, 0x7E)
TELETEXT_SETS = ("£$@←½→↑#―¼‖¾÷", "#$§ÄÖÜ^_°äöüß", "#¤ÉÄÖÅÜ_éäöåü", "£$é°ç→↑#ùàòèì",
                 "éïàëêùî#èâôûç", "ç$¡áéíóú¿üñèà", "#ůčťžýířéáěúš")
CEA608_BASIC = {0x27: "’", 0x2A: "á", 0x5C: "é", 0x5E: "í", 0x5F: "ó", 0x60: "ú", 0x7B: "ç", 0x7C: "÷",
                0x7D: "Ñ", 0x7E: "ñ", 0x7F: "█"}
CEA608_SPECIAL = "®°½¿™¢£♪à èâêîôû"
CEA608_EXTENDED = {0x12: "ÁÉÓÚÜü‘¡*’—©℠•“”ÀÂÇÈÊËëÎÏïÔÙùÛ«»", 0x13: "ÃãÍÌìÒòÕõ{}\\^_¦~ÄäÖöß¥¤|ÅåØø┌┐└┘"}
CEA608_COMMANDS = {0x20: "RCL", 0x21: "BS", 0x24: "DER", 0x25: "RU2", 0x26: "RU3", 0x27: "RU4",
                   0x29: "RDC", 0x2A: "TR", 0x2B: "RTD", 0x2C: "EDM", 0x2D: "CR", 0x2E: "ENM",
                   0x2F: "EOC"}


def _hamming_table():
    """Byte → its 4 data bits after correcting one wrong bit, or -1 (Hamming 8/4)."""
    table = [-1] * 256
    for value in range(16):
        d = [value >> i & 1 for i in range(4)]
        p1, p2 = 1 ^ d[0] ^ d[2] ^ d[3], 1 ^ d[0] ^ d[1] ^ d[3]
        p3 = 1 ^ d[0] ^ d[1] ^ d[2]
        p4 = 1 ^ p1 ^ d[0] ^ p2 ^ d[1] ^ p3 ^ d[2] ^ d[3]
        byte = sum(bit << i for i, bit in enumerate((p1, d[0], p2, d[1], p3, d[2], p4, d[3])))
        for code in [byte] + [byte ^ 1 << i for i in range(8)]:
            table[code] = value
    return table


HAMMING = _hamming_table()
ODD = [bin(i).count("1") & 1 for i in range(256)]


def with_parity(value):
    """An 8-bit value as a 10-bit ancillary word."""
    return value | ODD[value] << 8 | (ODD[value] ^ 1) << 9


class Captions608:
    """Follows the CEA-608 code pairs of one field, to give whole lines of text."""

    def __init__(self, field):
        self.field, self.channel, self.last = field, 0, None
        self.mode, self.shown, self.hidden = ["", ""], ["", ""], ["", ""]

    def pair(self, a, b):
        """Returns (what the pair says, a text that was completed or None)."""
        a, b = a & 127, b & 127
        if not a and not b:
            return "", None
        if a < 0x10:                                     # extended data services
            return "XDS", None
        if a < 0x20:
            repeated, self.last = self.last == (a, b), (a, b)
            self.channel = a >> 3 & 1
            name = f"CC{self.field * 2 + self.channel + 1}"
            if repeated:                                 # commands are sent twice
                self.last = None
                return f"{name} (repeat)", None
            return self._command(name, a & ~8, b)
        self.last = None
        text = "".join(CEA608_BASIC.get(x, chr(x)) for x in (a, b) if x >= 0x20)
        self._write(text)
        return f"CC{self.field * 2 + self.channel + 1} “{text}”", None

    def _write(self, text):
        store = self.hidden if self.mode[self.channel] == "pop" else self.shown
        store[self.channel] += text

    def _erase(self):
        store = self.hidden if self.mode[self.channel] == "pop" else self.shown
        store[self.channel] = store[self.channel][:-1]

    def _command(self, name, a, b):
        c = self.channel
        if a == 0x11 and 0x30 <= b <= 0x3F:
            self._write(CEA608_SPECIAL[b - 0x30])
            return f"{name} “{CEA608_SPECIAL[b - 0x30]}”", None
        if a in CEA608_EXTENDED and 0x20 <= b <= 0x3F:   # replaces the plain letter before it
            self._erase()
            self._write(CEA608_EXTENDED[a][b - 0x20])
            return f"{name} “{CEA608_EXTENDED[a][b - 0x20]}”", None
        if a in (0x14, 0x15) and 0x20 <= b <= 0x2F:
            command, done = CEA608_COMMANDS.get(b, "command"), None
            if command == "RCL":
                self.mode[c] = "pop"
            elif command == "BS":
                self._erase()
            elif command in ("RU2", "RU3", "RU4"):
                self.mode[c] = "roll"
            elif command == "RDC":
                self.mode[c] = "paint"
            elif command == "ENM":
                self.hidden[c] = ""
            elif command == "EOC":
                self.mode[c] = "pop"
                done, self.hidden[c], self.shown[c] = self.hidden[c], "", self.hidden[c]
            elif command in ("CR", "EDM"):
                if self.mode[c] != "pop":
                    done = self.shown[c]
                self.shown[c] = ""
            done = " ".join((done or "").split())
            return f"{name} {command}", f"{name}: {done}" if done else None
        if a == 0x17 and 0x21 <= b <= 0x23:
            return f"{name} tab {b - 0x20}", None
        if b >= 0x40:                                    # a new row or indent
            self._write(" ")
            return f"{name} position", None
        self._write(" ")
        return f"{name} style", None


class AncPacket:
    """One ancillary data packet."""
    __slots__ = ("packet", "line", "offset", "chroma", "link", "did", "sdid", "words", "checksum",
                 "good_sum", "good_parity", "text")

    @property
    def data(self):
        return bytes(w & 255 for w in self.words)

    @property
    def kind(self):
        return (self.did, None) if self.did >= 0x80 else (self.did, self.sdid)

    def name(self):
        if self.did >= 0x80:
            return ANC_TYPES_1.get(self.did, "Unknown")
        return ANC_TYPES.get((self.did, self.sdid), "Unknown")

    def where(self):
        return LINE_PLACES.get(self.line, str(self.line))


def read_ancillary(payload):
    """The ancillary packets in the payload of an ST 2110-40 packet, or None if it is
    not one. The checks are strict enough to tell from a single packet."""
    if len(payload) < 8 or len(payload) % 4:
        return None
    length, count, flags = struct.unpack_from(">HBB", payload, 2)
    if length != len(payload) - 8 or flags & 63 or payload[6:8] != b"\0\0":
        return None
    found, at = [], 8
    for _ in range(count):
        if at + 12 > len(payload):
            return None
        words = int.from_bytes(payload[at:at + 12], "big")
        size = 3 + (words >> 34 & 255) + 1               # DID, SDID, count, data, checksum
        octets = -(-(32 + 10 * size) // 32) * 4
        if at + octets > len(payload):
            return None
        value = int.from_bytes(payload[at:at + octets], "big")
        bits = octets * 8
        all_words = [value >> bits - 42 - 10 * k & 1023 for k in range(size)]
        p = AncPacket()
        p.chroma, p.line = payload[at] >> 7, value >> bits - 12 & 2047
        p.offset = value >> bits - 24 & 4095
        p.link = value >> bits - 32 & 127 if value >> bits - 25 & 1 else None
        p.did, p.sdid, p.words, p.checksum = (all_words[0] & 255, all_words[1] & 255, all_words[3:-1],
                                              all_words[-1])
        total = sum(w & 511 for w in all_words[:-1]) & 511
        p.good_sum = p.checksum == (total | (~total & 256) << 1)
        p.good_parity = all(with_parity(w & 255) == w for w in all_words[:3])
        p.text = None
        found.append(p)
        at += octets
    return found if at == len(payload) else None


def timecode_text(d):
    """(text, details) of an ST 12-2 timecode: each byte holds 4 bits in its top half."""
    n = [x >> 4 for x in d]
    kind = sum((d[i] >> 3 & 1) << i for i in range(8))
    kind = {0: "LTC", 1: "VITC 1", 2: "VITC 2"}.get(kind, f"type {kind}")
    drop = n[2] & 4
    text = (f"{n[14] & 3}{n[12]}:{n[10] & 7}{n[8]}:{n[6] & 7}{n[4]}{';' if drop else ':'}"
            f"{n[2] & 3}{n[0]}")
    user = " ".join(f"{n[i]:X}" for i in range(15, 0, -2))
    return f"{text}  {kind}", [f"Timecode {text}, {kind}{', drop frame' if drop else ''}",
                               f"User bits {user}",
                               f"Flags: bit 27 {n[6] >> 3}, bit 43 {n[10] >> 3}, "
                               f"bit 58 {n[14] >> 2 & 1}, bit 59 {n[14] >> 3}"]


def scte104_text(d):
    out, lines = [], []
    if d and d[0] != 0x08:
        lines.append(f"Payload descriptor {d[0]:02X}: the message may be split over several packets")
    m = d[1:]
    if len(m) < 4:
        return "too short", lines
    code, size = struct.unpack_from(">HH", m)
    lines.append(f"Message size {size}")

    def operation(code, body):
        name = SCTE104.get(code, f"operation {code:04X}")
        lines.append(f"{name[0].upper()}{name[1:]} (operation {code:04X})")
        if code == 0x0101 and len(body) >= 14:
            kind, event, programme, before, length, avail, expected, auto = struct.unpack_from(
                ">BIHHHBBB", body)
            text = f"splice {SPLICES.get(kind, kind)}, event {event}"
            lines.extend([f"  Type: {SPLICES.get(kind, kind)}", f"  Event {event}, programme {programme}",
                          f"  Pre-roll {before} ms, break {length / 10:g} s",
                          f"  Avail {avail} of {expected}, auto return {'on' if auto else 'off'}"])
            if kind in (1, 3):
                text += f", in {before} ms"
            return text + (f", break {length / 10:g} s" if kind in (1, 2) and length else "")
        if code == 0x0104 and len(body) >= 2:
            before = struct.unpack_from(">H", body)[0]
            lines.append(f"  Pre-roll {before} ms")
            return f"time signal, in {before} ms"
        if body:
            lines.append("  Data " + body.hex(" ").upper())
        return name
    if code == 0xFFFF and len(m) >= 10:                  # several operations in one message
        protocol, index, number, pid, _, stamp = struct.unpack_from(">BBBHBB", m, 4)
        lines.append(f"Automation system {index}, message {number}, DPI PID index {pid}")
        at = 11
        if stamp == 1 and len(m) >= at + 6:
            lines.append(f"UTC time {struct.unpack_from('>IH', m, at)[0]} s")
            at += 6
        elif stamp == 2 and len(m) >= at + 4:
            lines.append("At timecode {:02}:{:02}:{:02}:{:02}".format(*m[at:at + 4]))
            at += 4
        elif stamp == 3:
            at += 2
        count = m[at] if at < len(m) else 0
        at += 1
        for _ in range(count):
            if at + 4 > len(m):
                break
            code, size = struct.unpack_from(">HH", m, at)
            out.append(operation(code, m[at + 4:at + 4 + size]))
            at += 4 + size
    else:
        out.append(operation(code, m[13:] if len(m) > 13 else b""))
    return "; ".join(out), lines


class AncReader:
    """Describes ancillary packets. Captions build up over many packets, so those go
    through `follow` once, in order."""

    def __init__(self):
        self.fields = Captions608(0), Captions608(1)
        self.language = {}                               # teletext magazine → character set

    def follow(self, p):
        """Set p.text to the subtitle or caption text that this packet completes."""
        try:
            if p.kind == (0x61, 0x01):
                texts = [self.fields[kind].pair(a, b)[1] for kind, a, b in self.cdp(p.data)[2] if kind < 2]
            elif p.kind == (0x61, 0x02) and len(p.words) >= 3:
                d = p.data
                texts = [self.fields[0 if d[0] & 128 else 1].pair(d[1], d[2])[1]]
            elif p.kind in ((0x43, 0x02), (0x43, 0x03)):
                texts = [self.teletext(p)[0]]
            else:
                return
            p.text = " · ".join(t for t in texts if t) or None
        except (IndexError, struct.error):
            p.text = None

    def describe(self, p):
        """(one line, list of details)"""
        try:
            return self._describe(p)
        except (IndexError, struct.error):
            return "damaged or incomplete", []

    def _describe(self, p):
        d, kind = p.data, p.kind
        if kind == (0x60, 0x60) and len(d) >= 16:
            return timecode_text(d)
        if kind == (0x41, 0x07):
            return scte104_text(d)
        if kind == (0x41, 0x01) and len(d) >= 4:
            standard = VPID_STANDARDS.get(d[0], f"standard {d[0]:02X}")
            rate = VPID_RATES.get(d[1] & 15, "?")
            scan = "p" if d[1] & 64 else "i"
            return f"{standard}, {rate} {scan}", [
                f"Standard: {standard} ({d[0]:02X})", f"Picture rate {rate}, "
                f"{'progressive' if d[1] & 64 else 'interlaced'} picture, "
                f"{'progressive' if d[1] & 128 else 'interlaced'} transport",
                f"Bytes {d[:4].hex(' ').upper()}"]
        if kind == (0x41, 0x05) and len(d) >= 8:
            code, wide = d[0] >> 3 & 15, d[0] >> 2 & 1
            text = f"AFD {code} ({AFD.get(code, 'not defined')}), {'16:9' if wide else '4:3'} frame"
            details = [text]
            for flag, name, k in ((8, "Top", 4), (4, "Bottom", 6), (2, "Left", 4), (1, "Right", 6)):
                if d[3] >> 4 & flag:
                    details.append(f"{name} bar: {d[k] << 8 | d[k + 1]}")
            return text, details
        if kind == (0x61, 0x01):
            summary, details, pairs = self.cdp(d)
            return (p.text or summary), ([p.text] if p.text else []) + details
        if kind == (0x61, 0x02) and len(d) >= 3:
            text = Captions608(0 if d[0] & 128 else 1).pair(d[1], d[2])[0] or "nothing"
            return p.text or text, [f"Field {1 if d[0] & 128 else 2}, line {d[0] & 31}", text]
        if kind in ((0x43, 0x02), (0x43, 0x03)):
            text, details = self.teletext(p)
            return text or details[0], details
        if kind == (0x41, 0x0C):
            names, at = [], 0
            while at + 2 <= len(d):
                names.append({0: "mastering display", 1: "light level (MaxCLL / MaxFALL)",
                              2: "dynamic metadata"}.get(d[at], f"frame type {d[at]}"))
                at += 2 + d[at + 1]
            return ", ".join(names), names
        if p.did == 0x44 and d[:4] == b"\x06\x0e\x2b\x34":
            return f"key {d[:16].hex(' ', 4)}", [f"Key {d[:16].hex(' ', 4)}"]
        return d[:16].hex(" ").upper() + (" …" if len(d) > 16 else ""), []

    def cdp(self, d):
        """(summary, details, [(type, byte, byte)]) of a caption distribution packet."""
        if len(d) < 7 or d[0] != 0x96 or d[1] != 0x69:
            return "not a caption distribution packet", [], []
        size, rate = d[2], CDP_RATES.get(d[3] >> 4, "?")
        number, details, pairs = d[5] << 8 | d[6], [], []
        details.append(f"Caption distribution packet {number}, {rate} frames per second")
        if size > len(d) or sum(d[:size]) & 255:
            details.append("⚠ Wrong length or checksum inside the packet")
        at, end, services = 7, min(size, len(d)), False
        while at < end:
            section = d[at]
            if section == 0x71:
                t = d[at + 1:at + 5]
                details.append(f"Timecode {t[0] >> 4 & 3}{t[0] & 15}:{t[1] >> 4 & 7}{t[1] & 15}:"
                               f"{t[2] >> 4 & 7}{t[2] & 15}:{t[3] >> 4 & 3}{t[3] & 15}")
                at += 5
            elif section == 0x72:
                count = d[at + 1] & 31
                for k in range(at + 2, at + 2 + count * 3, 3):
                    if d[k] & 4:                         # valid
                        pairs.append((d[k] & 3, d[k + 1], d[k + 2]))
                at += 2 + count * 3
            elif section == 0x73:
                services = True
                at += 2 + (d[at + 1] & 15) * 7
            elif section == 0x74:
                break
            elif section >= 0x75:
                at += 2 + d[at + 1]
            else:
                details.append(f"⚠ Unknown section {section:02X}")
                break
        older, parts = [x for x in pairs if x[0] < 2], []
        for kind, a, b in older:
            # Described without memory: `follow` has put the lines together
            text = Captions608(kind).pair(a, b)[0]
            if text:
                parts.append(text)
        newer = sum(x[0] > 1 for x in pairs)
        details.append("CEA-608: " + (", ".join(parts) if parts else "nothing"))
        details.append(f"CEA-708: {newer * 2} bytes" + (", with service information" if services else ""))
        return ", ".join(parts) or (f"{newer * 2} bytes of CEA-708" if newer else "no captions"), details, pairs

    def teletext(self, p):
        """(text or None, details) of an OP-47 packet, alone or inside a multipacket."""
        d, rows, details = p.data, [], []
        if p.sdid == 3:                                  # a multipacket: take out what it holds
            at, inner = 1, []
            while at + 4 <= len(d):
                inner.append((d[at + 1], d[at + 2], d[at + 4:at + 4 + d[at + 3]]))
                at += 4 + d[at + 3]
            details.append("Multipacket with " + ", ".join(
                ANC_TYPES.get((a, b), f"{a:02X}/{b:02X}") for a, b, _ in inner))
            blocks = [x for a, b, x in inner if (a, b) == (0x43, 0x02)]
        else:
            blocks = [d]
        for block in blocks:
            if block[:2] != b"\x51\x15":
                details.append("Not a subtitle distribution packet")
                continue
            size = block[2]
            if size > len(block) or sum(block[:size]) & 255:
                details.append("⚠ Wrong length or checksum inside the packet")
            details.append(f"Subtitle distribution packet {block[size - 3] << 8 | block[size - 2]}")
            at = 9
            for place in block[4:9]:
                if not place:
                    continue
                line = block[at:at + 45]
                at += 45
                if len(line) == 45 and line[:3] == b"\x55\x55\x27":
                    details.append(f"VBI line {place & 31}, field {1 if place & 128 else 2}: "
                                   + self._teletext_line(line[3:], rows))
        lines = [r[1] for r in rows if r[0] == "row" and r[1]]
        pages = [f"p{r[1]}" for r in rows if r[0] == "page"]
        if lines:
            return " ".join(pages + ["“" + " / ".join(lines) + "”"]), details
        if pages:
            details.insert(0, f"{', '.join(pages)} without text")
        elif not details:
            details.append("empty")
        return None, details

    def _teletext_line(self, t, rows):
        a, b = HAMMING[t[0]], HAMMING[t[1]]
        if a < 0 or b < 0:
            return "unreadable address"
        magazine, row = (a & 7) or 8, a >> 3 | b << 1
        if row == 0:
            h = [HAMMING[x] for x in t[2:10]]
            if min(h) < 0:
                return f"magazine {magazine}, damaged page header"
            page = f"{magazine}{h[1]:X}{h[0]:X}"
            if page.endswith("FF"):
                return f"magazine {magazine}, filler header"
            c12, c13, c14 = h[7] >> 1 & 1, h[7] >> 2 & 1, h[7] >> 3 & 1
            self.language[magazine] = c12 << 2 | c13 << 1 | c14
            rows.append(("page", page))
            flags = [name for name, on in (("erase", h[3] >> 3 & 1), ("subtitle", h[5] >> 3 & 1)) if on]
            return f"header of page {page}" + (f" ({', '.join(flags)})" if flags else "")
        if row > 24:
            return f"magazine {magazine}, packet {row} (enhancement data)"
        text = self._teletext_text(t[2:], magazine)
        rows.append(("row", text))
        return f"magazine {magazine}, row {row}: {text or '(blank)'}"

    def _teletext_text(self, codes, magazine):
        chosen = self.language.get(magazine, 0)
        special = dict(zip(TELETEXT_CODES, TELETEXT_SETS[chosen if chosen < 7 else 0]))
        out = []
        for code in codes:
            if not ODD[code]:
                out.append("\N{REPLACEMENT CHARACTER}")  # wrong parity
                continue
            code &= 127
            out.append(" " if code < 0x20 else "█" if code == 0x7F else special.get(code, chr(code)))
        return " ".join("".join(out).split())


class AncStream(PacketStream):
    """An ST 2110-40 stream. A position is the number of an RTP packet."""

    def __init__(self, raw, key, flow, like=None):
        """Raises ValueError if the flow does not carry ancillary data. `like` is the whole
        stream, if this is only a part of it."""
        view, kept, parsed = memoryview(raw), [], []
        proof = empty = 0
        for number, (off, size) in enumerate(zip(flow.off, flow.plen)):
            found = read_ancillary(bytes(view[off:off + size]))
            if found is None:
                if number - len(kept) >= 4 and not like:              # not worth reading on
                    raise ValueError("not ancillary data")
                continue
            proof += any(p.good_sum and p.good_parity for p in found)
            empty += not found
            kept.append(number)
            parsed.append(found)
        if not kept or not like and (len(kept) < 0.9 * len(flow.off) or not (proof or (empty >= 2 and empty == len(kept)))):
            raise ValueError("not ancillary data")
        self._read_key(raw, key)
        self.like = like
        keep = np.zeros(len(flow.off), bool)
        keep[kept] = True
        self._read_packets(flow, np.array(flow.off, np.int64), keep)
        self.fields = [raw[off + 5] >> 6 for off in self.packet_off.tolist()]
        self.interlaced = any(f > 1 for f in self.fields)
        self.rate_found, stamps, which = frame_rate(self.ts)
        if like:
            self.interlaced, self.rate_found = like.interlaced, like.rate_found
        self.frame_of = which                            # frames, or fields if interlaced
        self.frame_count = len(stamps)
        self.empty_packets = empty
        self.reader, self.entries = AncReader(), []
        for number, found in enumerate(parsed):
            if self.repeated[number]:
                continue
            for p in found:
                p.packet = number
                self.reader.follow(p)
                self.entries.append(p)
        self.kinds = Counter(p.kind for p in self.entries)
        self.names = {p.kind: p.name() for p in self.entries}

    def brief(self):
        n = len(self.kinds)
        return "Ancillary data\n" + (f"{n} type{'s' * (n > 1)}" if n else "no packets in it")

    def summary(self):
        rate = ""
        if self.rate_found:
            rate = f"{float(self.rate_found):.4g} {'fields' if self.interlaced else 'frames'} per second · "
        return (f"Ancillary data (ST 2110-40) · {rate}{len(self.entries):,} ancillary packets · "
                f"{(self.times[-2] - self.times[0]) / 1e9:.3f} s")

    def problems(self):
        wrong = sum(not p.good_sum for p in self.entries)
        parity = sum(not p.good_parity for p in self.entries)
        return super().problems() + [f"{n:,} {text}" for n, text in (
            (wrong, "with a wrong checksum"), (parity, "with wrong parity")) if n]

    def frame_label(self, p):
        n, field = int(self.frame_of[p.packet]) + 1, self.fields[p.packet]
        return f"{n:,}" + (f" (field {field - 1})" if field > 1 else "")

    def did_label(self, p):
        return f"{p.did:02X}" if p.did >= 0x80 else f"{p.did:02X} / {p.sdid:02X}"

    def cells(self, p):
        """The text for a row of the table."""
        content = self.reader.describe(p)[0]
        if not p.good_sum:
            content = "⚠ wrong checksum  " + content
        elif not p.good_parity:
            content = "⚠ wrong parity  " + content
        return (f"{(self.times[p.packet] - self.times[0]) / 1e9:.6f}", self.frame_label(p), p.where(),
                self.did_label(p), p.name(), str(len(p.words)), content)

    def details(self, p):
        """Everything about a packet, as lines of text."""
        out = [f"{p.name()}  ({self.did_label(p)})", ""]
        out += self.reader.describe(p)[1]
        place = OFFSET_PLACES.get(p.offset, f"offset {p.offset}")
        out += ["", f"Line {p.where()}, {place}, {'colour difference' if p.chroma else 'luma'} channel"
                + (f", stream {p.link + 1}" if p.link is not None else "")]
        if p.did >= 0x80:
            out.append(f"Data block number {p.sdid}")
        out.append(f"Checksum {p.checksum:03X} {'correct' if p.good_sum else 'WRONG'}, parity "
                   f"{'correct' if p.good_parity else 'WRONG'}")
        sequence = (self.first_sequence + int(self.sequence[p.packet])) % 2 ** 32
        out.append(f"RTP packet {p.packet + 1:,}, sequence {sequence:,}"
                   + (", marker" if self.marker[p.packet] else ""))
        d = p.data
        out += ["", f"{len(d)} data words"]
        for k in range(0, len(d), 16):
            part = d[k:k + 16]
            plain = "".join(chr(x) if 32 <= x < 127 else "." for x in part)
            out.append(f"{k:4}  {part.hex(' ').upper():47}  {plain}")
        if any(w != with_parity(w & 255) for w in p.words):
            out += ["", "As 10-bit words (these are not 8 bits with parity)"]
            out += [f"{k:4}  " + " ".join(f"{w:03X}" for w in p.words[k:k + 12])
                    for k in range(0, len(p.words), 12)]
        return out


# ───────────────────────── PTP and timing ─────────────────────────

PTP_KINDS = {0: "Sync", 1: "Delay_Req", 2: "Pdelay_Req", 3: "Pdelay_Resp", 8: "Follow_Up",
             9: "Delay_Resp", 10: "Pdelay_Resp_Follow_Up", 11: "Announce", 12: "Signaling",
             13: "Management"}
SYNC, DELAY_REQ, FOLLOW_UP, DELAY_RESP, ANNOUNCE = 0, 1, 8, 9, 11
CLOCK_CLASSES = {6: "locked to a primary reference such as GNSS",
                 7: "holdover: has lost its reference, still within specification",
                 13: "locked to an application-specific reference",
                 14: "holdover on an application-specific reference",
                 52: "degraded: holdover out of specification",
                 58: "degraded: holdover out of specification",
                 187: "degraded: holdover out of specification",
                 193: "degraded: holdover out of specification",
                 248: "free-running, not locked to any reference", 255: "follower only"}
ACCURACIES = {0x20: "25 ns", 0x21: "100 ns", 0x22: "250 ns", 0x23: "1 µs", 0x24: "2.5 µs",
              0x25: "10 µs", 0x26: "25 µs", 0x27: "100 µs", 0x28: "250 µs", 0x29: "1 ms",
              0x2A: "2.5 ms", 0x2B: "10 ms", 0x2C: "25 ms", 0x2D: "100 ms", 0x2E: "250 ms",
              0x2F: "1 s", 0x30: "10 s"}
TIME_SOURCES = {0x10: "atomic clock", 0x20: "GNSS", 0x30: "terrestrial radio",
                0x39: "serial time code", 0x40: "PTP", 0x50: "NTP", 0x60: "set by hand",
                0x90: "other", 0xA0: "internal oscillator"}
PTP_FLAGS = ((0x0100, "alternate master"), (0x0200, "two-step"), (0x0400, "unicast"),
             (0x0001, "leap second: 61 s"), (0x0002, "leap second: 59 s"),
             (0x0004, "UTC offset valid"), (0x0008, "PTP timescale (TAI)"),
             (0x0010, "time traceable"), (0x0020, "frequency traceable"))
TAI_MINUS_UTC = 37              # only used when no clock in the capture says


def clock_name(identity):
    return identity.hex("-").upper()


def duration(ns, signed=False):
    """Nanoseconds as text with a fitting unit."""
    size = abs(ns)
    unit, name = next(((u, n) for u, n in ((1e9, "s"), (1e6, "ms"), (1e3, "µs")) if size >= u),
                      (1, "ns"))
    value = ns / unit
    digits = 3 if unit == 1e9 else max(0, 2 - int(math.log10(max(1, abs(value)))))
    if unit == 1:
        digits = 0
    return f"{value:{'+' if signed else ''}.{digits}f} {name}"


def tai_text(ns):
    try:
        moment = datetime.datetime(1970, 1, 1) + datetime.timedelta(microseconds=int(ns) // 1000)
        return moment.strftime("%Y-%m-%d %H:%M:%S.%f")
    except (OverflowError, ValueError):
        return "not a valid date"


class PtpMessage:
    """One PTP version 2 message."""
    __slots__ = ("time", "raw_time", "number", "offset", "file", "address", "kind", "domain", "flags", "correction", "port",
                 "sequence", "interval", "stamp", "body", "minor")

    @property
    def clock(self):
        return self.port[:8]

    def port_name(self):
        return f"{clock_name(self.port[:8])}, port {self.port[8] << 8 | self.port[9]}"


def read_ptp(data):
    """A PtpMessage, or the version number if it isn't version 2, or None."""
    if len(data) < 34:
        return 1 if len(data) > 2 and data[0] == 0 and data[1] == 1 else None
    if data[1] & 15 != 2:
        return data[1] & 15 or None
    length = struct.unpack_from(">H", data, 2)[0]
    kind = data[0] & 15
    if kind not in PTP_KINDS or not 34 <= length <= len(data):
        return None
    m = PtpMessage()
    m.kind, m.minor, m.domain = kind, data[1] >> 4, data[4]
    m.flags, correction = struct.unpack_from(">Hq", data, 6)
    m.correction = correction / 65536                    # in nanoseconds
    m.port = bytes(data[20:30])
    m.sequence, _, m.interval = struct.unpack_from(">HBb", data, 30)
    m.body = bytes(data[34:length])
    m.stamp = None
    if kind != 12 and kind != 13 and len(m.body) >= 10:
        high, low, ns = struct.unpack_from(">HII", m.body)
        seconds = high << 32 | low
        if seconds < 2 ** 33 and ns < 10 ** 9:
            m.stamp = seconds * 10 ** 9 + ns
    return m


class Announce:
    """What an Announce message says about the clock at the top, the grandmaster."""
    __slots__ = ("utc_offset", "priority1", "quality", "accuracy", "variance", "priority2",
                 "grandmaster", "steps", "source", "flags")

    def __init__(self, m):
        (self.utc_offset, _, self.priority1, self.quality, self.accuracy, self.variance,
         self.priority2, self.grandmaster, self.steps, self.source) = struct.unpack_from(
             ">hBBBBHB8sHB", m.body, 10)
        self.flags = m.flags & 0xFF

    def rank(self):
        """Lower wins, in the order of the best master clock algorithm."""
        return (self.priority1, self.quality, self.accuracy, self.variance, self.priority2,
                self.grandmaster)

    def state(self):
        return self.grandmaster, self.priority1, self.quality, self.accuracy, self.priority2, \
            self.utc_offset, self.source, self.flags & 0x3F

    def class_text(self):
        return f"{self.quality}, {CLOCK_CLASSES.get(self.quality, 'no standard meaning')}"


class Source:
    """A port that sends PTP time in a domain: a grandmaster, or a boundary clock
    passing one on."""

    def __init__(self, domain, port):
        self.domain, self.port = domain, port
        self.announces, self.syncs, self.follow_ups = [], [], {}
        self.points = []                                 # (capture time, capture - PTP time, Sync)
        self.without_follow_up = 0
        self.address = ""

    def periods(self):
        """[(start, end, first Announce, last Announce)] of the times it was active. A clock
        that finds a better one goes quiet, and comes back when that one is gone."""
        if not self.announces:
            return []
        times = [m.time for m, _ in self.announces]
        pause = 4 * self.usual()
        out, begin = [], 0
        for k in range(1, len(times) + 1):
            if k == len(times) or times[k] - times[k - 1] > pause:
                out.append((times[begin], times[k - 1], self.announces[begin][1],
                            self.announces[k - 1][1]))
                begin = k
        return out

    def usual(self):
        """The usual time between Announce messages, in nanoseconds."""
        interval = self.announces[0][0].interval
        if -10 <= interval <= 10:
            return 2.0 ** interval * 1e9
        times = [m.time for m, _ in self.announces]
        return float(np.median(np.diff(times))) if len(times) > 1 else 1e9


class Timing:
    """The PTP clocks in a capture, how the capture's own clock compares to them, and
    whether the media streams' timestamps follow them."""

    def __init__(self, captures, streams, window=None, whole=None):
        """With a `window` (start, end), only the messages captured in that time count, and
        `whole` is the Timing of everything. How the capture clock relates to PTP is then
        still taken from all of it, since a short time can be too little to tell."""
        self.captures, self.several = captures, len(captures) > 1
        self.window, self.whole = window, whole
        if whole:
            self.old_version, self.repeated = 0, 0
            self.messages = [m for m in whole.messages if window[0] <= m.time < window[1]]
        else:
            self.old_version = sum(c.old_version for c in captures)
            self.messages, self.repeated = self._unique(captures)
        self.media = [s for s in streams if s.decoded_pair is None]
        starts = [int(s.stamp_times.min()) for s in self.media]
        starts += [m.time for m in self.messages[:1]]
        self.start = whole.start if whole else min(starts) if starts else 0
        self.sources, self.delays = {}, []
        self.findings, self.events = [], []              # (level, text), (capture time, text)
        self.requests = self.unanswered = 0
        self.delay_requests = []
        self.reference, self.utc_offset = None, None
        self.base, self.path, self.times, self.offsets = 0, None, np.zeros(0), np.zeros(0)
        self._collect()
        self._compare_clocks()
        self.basis = whole or self                       # what PTP time is worked out from
        if whole:
            self.path = whole.path if self.path is None else self.path
            self._check_window()
        else:
            self._check_files()
        if self.messages or not whole:
            self._check_sources()
        self._check_capture_clock()
        for time, text in whole.events if whole else ():
            # Seen only next to what came before the timeframe, like a change of class
            if window[0] <= time < window[1] and (time, text) not in self.events:
                self.events.append((time, text))
                self.found("warn", f"{self.at(time).capitalize()}: {text[0].lower()}{text[1:]}.")
        self.rows = [self._check_stream(s) for s in self.media]
        self._summarise_streams()
        self.problems = self._list_problems()

    @staticmethod
    def _unique(captures):
        """All PTP messages in order. One that several files hold counts once, from the
        file with the most PTP, so that the clocks are compared at a single place."""
        kept, known, repeated = [], {}, 0
        for c in sorted(captures, key=lambda c: -len(c.messages)):
            for m in c.messages:
                key = (m.kind, m.domain, m.port, m.sequence, m.body)
                other = known.get(key)
                if other is None or other.file is c or abs(other.time - m.time) > 2e9:
                    known[key] = m
                    kept.append(m)
                else:
                    repeated += 1
        return sorted(kept, key=lambda m: m.time), repeated

    def name(self, stream):
        return f"{stream.title()} in {stream.file.name}" if self.several else stream.title()

    def found(self, level, text):
        self.findings.append((level, text))

    def at(self, time):
        return f"at {(time - self.start) / 1e9:.3f} s"

    # What was sent
    def _collect(self):
        requests, seen = {}, set()
        for m in self.messages:
            key = (m.kind, m.domain, m.port, m.sequence, m.body[10:20] if m.kind == DELAY_RESP else b"")
            if m.kind in (SYNC, FOLLOW_UP, ANNOUNCE):
                s = self.sources.setdefault((m.domain, m.port), Source(m.domain, m.port))
                s.address = s.address or m.address
                if m.kind == SYNC:
                    if s.syncs and s.syncs[-1].sequence == m.sequence:
                        continue                         # a second copy, from a mirror port
                    s.syncs.append(m)
                elif m.kind == FOLLOW_UP:
                    s.follow_ups.setdefault(m.sequence, []).append(m)
                elif len(m.body) >= 30:
                    if s.announces and s.announces[-1][0].sequence == m.sequence:
                        continue
                    s.announces.append((m, Announce(m)))
            elif m.kind == DELAY_REQ and key not in seen:
                requests[m.domain, m.port, m.sequence] = m
                self.requests += 1
            elif m.kind == DELAY_RESP and len(m.body) >= 20 and m.stamp is not None:
                asked = requests.pop((m.domain, m.body[10:20], m.sequence), None)
                if asked and 0 <= m.time - asked.time < 2e9:
                    # PTP time of arrival at the master, less capture time when it passed here
                    self.delays.append((m.domain, asked.time,
                                        m.stamp - asked.time - round(m.correction + asked.correction),
                                        asked))
        last = self.messages[-1].time if self.messages else 0
        self.unanswered = sum(m.time < last - 10 ** 9 for m in requests.values())

    def _compare_clocks(self):
        """Capture time less PTP time, at every Sync."""
        for s in self.sources.values():
            for m in s.syncs:
                stamp, correction = m.stamp, m.correction
                if m.flags & 0x0200:                     # two-step: the time follows separately
                    near = [f for f in s.follow_ups.get(m.sequence, ()) if abs(f.time - m.time) < 2e9]
                    if not near:
                        s.without_follow_up += 1
                        continue
                    follow = min(near, key=lambda f: abs(f.time - m.time))
                    stamp, correction = follow.stamp, correction + follow.correction
                if stamp:
                    s.points.append((m.time, m.time - stamp - round(correction), m))
        usable = sorted((s for s in self.sources.values() if len(s.points) > 1),
                        key=lambda s: -len(s.points))
        if not usable:
            return
        self.reference = usable[0]
        points = list(self.reference.points)
        for s in usable[1:]:                             # others count while the main one is quiet
            if s.domain == self.reference.domain:
                have = np.array([p[0] for p in points], np.int64)
                pause = 4 * float(np.median(np.diff(have)))
                points += [p for p in s.points if np.abs(have - p[0]).min() > pause]
                points.sort(key=lambda p: p[0])
        self.times = np.array([p[0] for p in points], np.int64)
        self.syncs = [p[2] for p in points]
        raw = [p[1] for p in points]
        self.base = int(sorted(raw)[len(raw) // 2])
        self.raw_offsets = np.array([r - self.base for r in raw], np.float64)
        width = min(9, len(raw) | 1) if len(raw) % 2 else min(9, len(raw) - 1)
        padded = np.pad(self.raw_offsets, width // 2, mode="edge")
        self.offsets = np.median(np.lib.stride_tricks.sliding_window_view(padded, width), axis=1)
        back = [(t, d, m) for domain, t, d, m in self.delays if domain == self.reference.domain]
        if back:
            # Both directions together separate the network delay from the clock difference
            self.delay_times = np.array([t for t, _, _ in back], np.int64)
            self.delay_requests = [m for _, _, m in back]
            there = np.interp(self.delay_times - self.times[0], self.times - self.times[0], self.offsets)
            self.delay_values = (there + np.array([d + self.base for _, d, _ in back], np.float64)) / 2
            self.path = float(np.median(self.delay_values))
        announced = [a for _, a in self.reference.announces]
        if announced:
            self.utc_offset = announced[-1].utc_offset

    def lead_at(self, times):
        """Capture time less PTP time; beyond the ends it goes on drifting at the same rate."""
        at = (np.asarray(times, np.int64) - self.times[0]).astype(float)
        known = (self.times - self.times[0]).astype(float)
        lead = np.interp(at, known, self.offsets)
        if known[-1] >= 2e9 and len(known) >= 8:
            slope, _ = fit_slope(known / 1e9, self.offsets / 1e9)
            lead = lead + slope * (np.minimum(0, at) + np.maximum(0, at - known[-1]))
        return self.base + np.round(lead - (self.path or 0)).astype(np.int64)

    def ptp_time(self, times):
        """PTP time of each capture time, as (whole, fraction of) nanoseconds."""
        if self.whole:
            return self.whole.ptp_time(times)
        if self.reference is None:
            return times + TAI_MINUS_UTC * 10 ** 9, np.zeros(len(times))
        drift = np.interp(times - self.times[0], self.times - self.times[0], self.offsets)
        return times - self.base, (self.path or 0.0) - drift

    def range(self):
        """First and last moment to draw, in seconds."""
        ends = [m.time for m in self.messages[-1:]] + [int(r["times"].max()) for r in self.rows
                                                               if len(r["times"])]
        ends = [(t - self.start) / 1e9 for t in ends]
        if not self.window:
            return 0.0, max(1e-3, *ends)
        low, high = self.window
        low = 0.0 if math.isinf(low) else (low - self.start) / 1e9
        high = max([low + 1e-6, *ends]) if math.isinf(high) else (high - self.start) / 1e9
        return low, max(high, low + 1e-6)

    # What is wrong with it
    def _check_window(self):
        """What should have been there in the timeframe, but was not."""
        low, high = self.window
        here = {s.like: s for s in self.media}
        for s in self.whole.media:
            if s in here:
                continue
            times, name = np.sort(s.packet_time), self.whole.name(s)
            before, after = int(np.searchsorted(times, low)), int(np.searchsorted(times, high))
            if before == 0:
                self.found("info", f"{name} has not begun yet in this timeframe.")
            elif after >= len(times):
                self.found("info", f"{name} has ended before this timeframe.")
            else:
                pause = float(times[after] - times[before - 1])
                usual = float(np.percentile(np.diff(times), 99))
                self.found("warn" if pause > 3 * usual else "info", f"{name} has no packets in this timeframe. "
                           f"Around it, there is nothing for {duration(pause)}.")
        for s in self.whole.sources.values():
            name, now = clock_name(s.port[:8]), self.sources.get((s.domain, s.port))
            for label, every, inside in (
                    ("Announce", [m.time for m, _ in s.announces], now and now.announces),
                    ("Sync", [m.time for m in s.syncs], now and now.syncs)):
                times = np.array(every, np.int64)
                after = int(np.searchsorted(times, low))
                if inside or len(times) < 2 or after in (0, len(times)):
                    continue
                pause, usual = float(times[after] - times[after - 1]), float(np.median(np.diff(times)))
                if pause > 4 * usual and not self.whole._covered(s, int(times[after - 1]), int(times[after])):
                    self.found("warn", f"{name} sends no {label} in this timeframe. It is missing for "
                               f"{duration(pause)}, from {(int(times[after - 1]) - self.start) / 1e9:.3f} s on.")
            if not (now and now.announces):
                last = next((a for m, a in reversed(s.announces) if m.time < low), None)
                if last:
                    self.found("info" if last.quality == 6 else "warn", f"The last Announce of {name} before "
                               f"this timeframe says class {last.class_text()}.")
        if not self.messages:
            self.found("info", "There is no PTP in this timeframe." if self.whole.messages else
                       "There is no PTP in this capture. Timestamps are compared with the capture "
                       "computer's clock instead, so the results are estimates.")

    def _check_files(self):
        if not self.several:
            return
        for c in self.captures[1:]:
            if c.trusted:
                self.found("info", f"{c.name} shares neither packets nor PTP with the other files, so it is "
                           "placed by its capture times alone. That is only as good as the clocks of the "
                           "computers that made the files. The Files dialog can change it.")
        spans = sorted(((c.aligned(c.first), c.aligned(c.last), c) for c in self.captures),
                       key=lambda span: span[:2])
        end, name = spans[0][1], spans[0][2].name
        for start, stop, c in spans[1:]:
            if start > end + 5e7:                        # less is usual between files of a ring
                self.found("info", f"Nothing was captured for {duration(start - end)} between the end of "
                           f"{name} and the start of {c.name}.")
            if stop > end:
                end, name = stop, c.name
        if self.repeated:
            self.found("info", f"{self.repeated:,} PTP messages are in more than one file. They count once.")

    def _check_sources(self):
        if not self.messages:
            if self.old_version:
                self.found("info", f"Only PTP version 1 is in this capture ({self.old_version:,} "
                           "messages), as Dante uses. ST 2110 needs version 2.")
            else:
                self.found("info", "There is no PTP in this capture. Timestamps are compared with the "
                           "capture computer's clock instead, so the results are estimates.")
            return
        if self.old_version:
            self.found("info", f"There are also {self.old_version:,} PTP version 1 messages, "
                       "as Dante uses. They are not analysed.")
        domains = sorted({s.domain for s in self.sources.values()})
        if len(domains) > 1:
            self.found("warn", f"PTP is sent in {len(domains)} domains: {', '.join(map(str, domains))}. "
                       "Devices only follow the one they are set to.")
        elif domains and domains[0] != 127:
            self.found("info", f"PTP uses domain {domains[0]}. The ST 2059-2 default is 127, so check "
                       "that every device is set to the same.")
        if not self.sources:
            self.found("warn", "No clock sends time here: there are PTP messages, but no Announce or Sync.")
        for s in self.sources.values():
            self._check_source(s)
        self._check_rivals()
        if self.unanswered > max(3, 0.02 * self.requests):
            self.found("warn", f"{self.unanswered:,} of {self.requests:,} delay requests were not answered "
                       "in this capture.")

    def _check_source(self, s):
        name = clock_name(s.port[:8])
        known = self.whole.sources.get((s.domain, s.port)) if self.whole else None
        if known and (known.announces and not s.announces or known.syncs and not s.syncs):
            pass                                         # see _check_window
        elif not s.announces:
            self.found("warn", f"{name} sends Sync but no Announce, so devices will not follow it.")
        elif not s.syncs:
            self.found("warn", f"{name} sends Announce but no Sync.")
        previous = None
        for m, a in s.announces:
            if previous and a.state() != previous.state():
                for text in self._changes(previous, a):
                    self.events.append((m.time, text))
                    self.found("warn", f"{self.at(m.time).capitalize()}: {text[0].lower()}{text[1:]}.")
            previous = a
        if previous:
            if previous.quality in (7, 14):
                self.found("warn", f"Grandmaster {clock_name(previous.grandmaster)} is in holdover: it has "
                           "lost its reference.")
            elif previous.quality == 248:
                self.found("warn", f"Grandmaster {clock_name(previous.grandmaster)} is free-running, not "
                           "locked to GNSS or another reference.")
            elif previous.quality not in (6, 13):
                self.found("warn", f"Grandmaster {clock_name(previous.grandmaster)} reports class "
                           f"{previous.class_text()}.")
            if not previous.flags & 8:
                self.found("warn", "The clock does not use the PTP timescale (TAI). ST 2110 timestamps "
                           "count from the TAI epoch.")
            elif not previous.flags & 4:
                self.found("info", "The clock marks its UTC offset as not valid, so devices cannot rely "
                           "on it for the time of day.")
            if previous.flags & 3:
                self.found("info", "A leap second is announced for the end of the day.")
        for label, kind in (("Announce", [m for m, _ in s.announces]), ("Sync", s.syncs)):
            if len(kind) < 3:
                continue
            times = np.array([m.time for m in kind], np.int64)
            steps = np.diff(times)
            usual = np.median(steps)
            longest = int(steps.argmax())
            if steps[longest] > 4 * usual and steps[longest] > 5e7 and not self._covered(
                    s, int(times[longest]), int(times[longest + 1])):
                self.events.append((int(times[longest]), f"No {label} for {duration(steps[longest])}"))
                self.found("warn", f"{name}: no {label} for {duration(steps[longest])} "
                           f"{self.at(times[longest])}. The usual interval is {duration(usual)}.")
            missing = sum((b.sequence - a.sequence) % 65536 - 1 for a, b in zip(kind, kind[1:])
                          if 1 < (b.sequence - a.sequence) % 65536 < 1000
                          and b.time - a.time <= 4 * usual)                # longer gaps: see above
            if missing:
                self.found("warn", f"{name}: {missing:,} {label} messages are missing from the sequence.")
        if s.without_follow_up > max(1, 0.01 * len(s.syncs)):
            self.found("warn", f"{name}: {s.without_follow_up:,} of {len(s.syncs):,} Sync messages have "
                       "no Follow_Up.")

    @staticmethod
    def _changes(a, b):
        if a.grandmaster != b.grandmaster:
            return [f"The grandmaster changed from {clock_name(a.grandmaster)} to "
                    f"{clock_name(b.grandmaster)}"]
        out = []
        if a.quality != b.quality:
            out.append(f"The grandmaster's class changed from {a.quality} to {b.quality} "
                       f"({CLOCK_CLASSES.get(b.quality, 'no standard meaning')})")
        if a.utc_offset != b.utc_offset:
            out.append(f"The UTC offset changed from {a.utc_offset} s to {b.utc_offset} s")
        if a.flags & 0x3F != b.flags & 0x3F:
            changed = (a.flags ^ b.flags) & 0x3F
            names = ", ".join(f"“{n}” {'on' if b.flags & f else 'off'}" for f, n in PTP_FLAGS
                              if f < 256 and changed & f)
            out.append(f"The grandmaster's flags changed: {names}")
        if not out:
            out.append("The grandmaster's priority, accuracy or time source changed")
        return out

    def _covered(self, s, start, end):
        """Did another clock of the domain do the work for most of this time?"""
        shared = [min(end, b) - max(start, a) for o in self.sources.values()
                  if o is not s and o.domain == s.domain for a, b, _, _ in o.periods()]
        return bool(shared) and max(shared) > 0.5 * (end - start)

    def _check_rivals(self):
        """Clocks announcing in the same domain: at once, or one after the other."""
        for domain in sorted({s.domain for s in self.sources.values()}):
            here = [s for s in self.sources.values() if s.domain == domain and s.announces]
            periods = sorted(((s, *p) for s in here for p in s.periods()), key=lambda p: p[1])
            told = set()
            for i, (a, a_start, a_end, _, a_last) in enumerate(periods):
                for b, b_start, b_end, b_first, _ in periods[i + 1:]:
                    pair = frozenset((a.port, b.port))
                    if a is b or pair in told or min(a_end, b_end) - b_start <= 4 * a.usual():
                        continue
                    told.add(pair)
                    if a_last.grandmaster == b_first.grandmaster:
                        self.found("info", f"Two ports pass on the same grandmaster in domain {domain}: "
                                   f"{clock_name(a.port[:8])} and {clock_name(b.port[:8])}. That is normal "
                                   "with boundary clocks.")
                        continue
                    best = min(a_last, b_first, key=Announce.rank)
                    self.found("warn", f"Two grandmasters announce at the same time in domain {domain}: "
                               f"{clock_name(a_last.grandmaster)} and {clock_name(b_first.grandmaster)}. "
                               f"{clock_name(best.grandmaster)} should win, and the other should go quiet.")
            now = periods[0] if periods else None
            for after in periods[1:]:                    # who was in charge, one after the other
                outlived = after[2] - now[2]             # by how long, if both were active
                if outlived <= (4 * now[0].usual() if after[1] < now[2] else 0):
                    continue
                if after[3].grandmaster != now[4].grandmaster:
                    when = max(after[1], now[2])
                    text = (f"{clock_name(after[3].grandmaster)} took over from "
                            f"{clock_name(now[4].grandmaster)}")
                    self.events.append((when, text))
                    old = [m.time for m in now[0].syncs if m.time <= now[2] + 2e9 and m.time < after[2]]
                    new = [m.time for m in after[0].syncs if m.time >= after[1]]
                    gap = ""
                    if old and new and new[0] - old[-1] > 1e8:
                        gap = f", after {duration(new[0] - old[-1])} without Sync"
                    self.found("warn", f"{self.at(when).capitalize()}: {text}{gap}.")
                now = after

    def _check_capture_clock(self):
        self.clock_text, self.drift = [], None
        if self.reference is None:
            return
        offset = self.base - (self.path or 0)            # capture clock less PTP time
        utc = self.utc_offset if self.utc_offset is not None else TAI_MINUS_UTC
        if abs(offset) <= abs(offset + utc * 1e9) or not utc:
            kind, rest = "PTP time", offset
        else:
            kind, rest = f"UTC (PTP less {utc} s)", offset + utc * 1e9
        self.clock_rest = rest
        self.clock_text.append(f"The capture computer's clock runs on {kind}, {duration(abs(rest))} "
                               f"{'ahead' if rest > 0 else 'behind'}."
                               + ("" if self.path is not None else
                                  " That includes the network delay, which is not known here."))
        if abs(rest) > 1e9:
            self.found("info", f"The capture computer's clock is {duration(abs(rest))} "
                       f"{'ahead of' if rest > 0 else 'behind'} the expected time. Only its own reading is "
                       "affected: this tool corrects for it.")
        seconds = (self.times - self.times[0]) / 1e9
        if seconds[-1] >= 2 and len(seconds) >= 8:
            slope, error = fit_slope(seconds, self.raw_offsets / 1e9)
            self.drift = slope * 1e6
            self.clock_text.append(f"Against PTP it drifts by {self.drift:+.2f} ppm (±{error * 2e6:.2f}).")
        noise = self.raw_offsets - self.offsets
        self.clock_text.append(f"Sync arrival varies by {duration(np.ptp(noise))} around that (peak to peak).")
        # A sudden step, of the master's time or of the capture clock
        if len(self.offsets) >= 12:
            width = 5
            # The usual drift is no jump, even where it adds up over a gap
            rates = ((self.raw_offsets[width:] - self.raw_offsets[:-width])
                     / np.maximum(1, self.times[width:] - self.times[:-width]))
            steady = self.raw_offsets - np.median(rates) * (self.times - self.times[0])
            middle = np.median(np.lib.stride_tricks.sliding_window_view(steady, width), axis=1)
            step = middle[width:] - middle[:-width]
            worst = int(np.abs(step).argmax())
            size = step[worst]
            if abs(size) > max(20 * np.median(np.abs(step)), 1e4):
                near = np.abs(np.diff(steady[worst:worst + 2 * width]))
                when = int(self.times[worst + int(near.argmax()) + 1])
                text = f"Time jumped by about {duration(abs(size))}"
                self.events.append((when, text))
                self.found("warn", f"{text} {self.at(when)}: either the grandmaster's or the capture "
                           "computer's clock was stepped.")

    def _check_stream(self, s):
        """When each packet passed, compared with the time its RTP timestamp stands for."""
        row = {"stream": s, "rate": None, "aligned": None, "level": "info"}
        stamps, times = s.stamps, s.stamp_times
        first = np.flatnonzero(np.concatenate(([True], np.diff(stamps) != 0)))       # of each timestamp
        if isinstance(s, PacketStream):                  # where that one was lost, the next says nothing
            whole = first[(first == 0) | (s.sequence[first] - s.sequence[first - 1] == 1)]
            first = whole if len(whole) >= 2 else first
        if self.whole:
            # A timestamp whose first packet came before the timeframe says nothing either
            known = next(r for r in self.whole.rows if r["stream"] is s.like)
            first = first[np.isin(s.stamp_off[first], known["off"])]
            if not len(first):
                return {**known, **row, "times": times[:0], "late": np.zeros(0), "off": s.stamp_off[:0],
                        "aligned": known["aligned"], "jump": 0.0, "jitter": None,
                        "gap": float(np.diff(times).max()) if len(times) > 1 else 0.0}
        gaps = np.diff(times)
        row["gap"] = float(gaps.max()) if len(gaps) else 0.0
        stamps, times = stamps[first], times[first]
        whole, part = self.ptp_time(times)
        rate = int(s.auto_rate)
        ticks = (whole // 10 ** 9 % 2 ** 32 * rate) % 2 ** 32
        exact = (whole % 10 ** 9 + part) * rate / 1e9
        late = (ticks - stamps + exact + 2 ** 31) % 2 ** 32 - 2 ** 31
        late = late[0] + (late - late[0] + 2 ** 31) % 2 ** 32 - 2 ** 31
        late = late / rate                               # seconds after its timestamp
        row["times"], row["late"], row["off"] = times, late, s.stamp_off[first]
        middle = float(np.median(late))
        row["delay"] = middle
        utc = self.basis.utc_offset or TAI_MINUS_UTC
        guess = self.basis.reference is None
        slack = 1.0 if guess else 0.1
        if -slack <= middle <= 1.0:
            row["aligned"], row["timescale"] = True, "PTP"
        elif guess and -slack <= middle - utc <= 1.0:
            row["aligned"], row["timescale"] = True, "PTP, if the capture clock runs on TAI"
            late = row["late"] = late - utc
            row["delay"] = middle - utc
        elif -slack <= middle - utc <= 1.0:
            row["aligned"], row["timescale"] = False, "UTC"
        else:
            row["aligned"], row["timescale"] = False, "other"
        seconds = (times - times[0]) / 1e9
        steps = np.abs(np.diff(late))
        row["jump"] = float(steps.max()) if len(steps) and steps.max() > 0.5 else 0.0
        if len(seconds) >= 8 and seconds[-1] >= 0.5 and not row["jump"]:
            slope, error = fit_slope(seconds, late)
            row["rate"], row["error"] = -slope * 1e6, 2 * error * 1e6
            late = late - slope * seconds
        row["jitter"] = float(np.ptp(late)) if len(late) > 1 and not row["jump"] else None
        row["grid"] = self._grid(s, stamps, whole, part, rate) if row["timescale"] == "PTP" else None
        return row

    def _blame_clocks(self):
        """Files with a clock of their own whose streams are all equally far from PTP time."""
        blamed = []
        for c in self.captures if self.basis.reference is not None else ():
            delays = [row["delay"] for row in self.rows if row["stream"].file is c]
            if c.group is self.basis.syncs[0].file.group or not delays or min(map(abs, delays)) < 0.1:
                continue
            if max(delays) - min(delays) < 0.05:
                blamed.append(c)
                self.found("warn", f"The streams in {c.name} are {abs(np.median(delays)):,.3f} s from PTP time. "
                           "Most likely that is the clock of the computer that made the file. If so, choose "
                           "“By its streams’ timestamps” for it under Files.")
        return blamed

    def _grid(self, s, stamps, whole, part, rate):
        """How far video timestamps are from whole frames counted since the PTP epoch."""
        if not isinstance(s, VideoStream) or not s.fps or self.basis.reference is None:
            return None
        now = int(whole[0]) + int(part[0])
        ticks = now * rate // 10 ** 9
        full = ticks - (ticks - int(stamps[0]) + 2 ** 31) % 2 ** 32 + 2 ** 31
        fields = s.fps * (2 if s.interlaced else 1)
        count = full * fields / rate
        off = float((count - round(count)) / fields)
        return off * 1e9

    def _summarise_streams(self):
        blamed = self._blame_clocks()
        for row in self.rows:
            name = row["name"] = self.name(row["stream"])
            s = row["stream"]
            sure = self.basis.reference is not None and s.file.group is self.basis.syncs[0].file.group
            source = ("the capture clock" if self.basis.reference is None else
                      "PTP" if sure else "PTP, as far as the files' clocks agree")
            level, text = "ok", ""
            if s.file in blamed:
                row["level"], row["verdict"] = "info", "cannot be told: this file's clock is off"
                continue
            if row["jump"]:
                level, text = "warn", f"its timestamps jump by {row['jump']:.3f} s"
            elif row["timescale"] == "UTC":
                level, text = "warn", (f"its timestamps follow UTC, not PTP time: they are "
                                       f"{self.basis.utc_offset or TAI_MINUS_UTC} s off")
            elif not row["aligned"]:
                level = "warn" if sure else "info"
                text = f"its timestamps do not match {source}: they are {abs(row['delay']):,.3f} s apart"
            elif sure and row["delay"] < -1e-4:
                level = "warn"
                text = f"packets are sent {duration(-row['delay'] * 1e9)} before their own timestamp"
            if row["rate"] is not None and abs(row["rate"]) > row["error"] + (1 if sure else 100):
                drift = f"its clock runs {abs(row['rate']):.1f} ppm {'fast' if row['rate'] > 0 else 'slow'}"
                level, text = "warn", f"{text}, and {drift}" if text else drift
            row["level"] = level
            row["verdict"] = text or f"follows {source}"
            if level != "ok":
                self.found(level, f"{name}: {text}.")
        good = [r for r in self.rows if r["level"] == "ok"]
        if good and self.basis.reference is not None:
            self.found("ok", f"{len(good)} of {len(self.rows)} media streams follow PTP.")
        elif good:
            self.found("ok", f"{len(good)} of {len(self.rows)} media streams fit the capture clock, as far as "
                       "can be told without PTP.")

    # Everything that went wrong, in order of time
    def _list_problems(self):
        out, numbers = [], {m.time: m for m in reversed(self.messages)}
        for time, text in self.events:
            out.append(Problem(time, "clock", text, None, numbers.get(time)))
        rows = {id(row["stream"]): row for row in self.rows}
        usual = {id(row["stream"]): row["usual"] for row in self.whole.rows} if self.whole else {}
        for s in self.media:
            out += stream_losses(s) + stream_pauses(s) + late_packets(s, rows[id(s)], usual.get(id(s.like)))
        return sorted(out, key=lambda p: p.time)

    # Text for the interface
    def brief(self):
        warnings = sum(level == "warn" for level, _ in self.findings)
        mark = f"\n⚠ {warnings} thing{'s' * (warnings > 1)} to check" if warnings else ""
        if not self.messages:
            return f"Timing\nNo PTP in this {'timeframe' if self.whole else 'capture'}" + mark
        domains = sorted({m.domain for m in self.messages})
        clocks = {a.grandmaster for s in self.sources.values() for _, a in s.announces}
        return (f"PTP and timing\nDomain {', '.join(map(str, domains))} · {len(clocks)} "
                f"grandmaster{'s' * (len(clocks) != 1)}" + mark)

    def grandmasters(self):
        """(source, last Announce) of every source, best first."""
        found = [(s, s.announces[-1][1]) for s in self.sources.values() if s.announces]
        return sorted(found, key=lambda x: (x[0].domain, x[1].rank()))

    def clock_lines(self, s, a):
        """Description of a clock, as (label, value)."""
        times = np.array([m.time for m, _ in s.announces], np.int64)
        syncs = np.array([m.time for m in s.syncs], np.int64)
        direct = a.grandmaster == s.port[:8]
        lines = [("Domain", str(s.domain)),
                 ("Received from", f"{s.address}, " + ("the grandmaster itself" if direct else
                  f"boundary clock {clock_name(s.port[:8])}, {a.steps} step{'s' * (a.steps != 1)} away")),
                 ("Class", a.class_text()),
                 ("Accuracy", ACCURACIES.get(a.accuracy, "unknown") + f" (code {a.accuracy:02X})"),
                 ("Priority 1 / 2", f"{a.priority1} / {a.priority2}"),
                 ("Time source", TIME_SOURCES.get(a.source, f"code {a.source:02X}")),
                 ("UTC offset", f"{a.utc_offset} s" + ("" if a.flags & 4 else ", marked as not valid")),
                 ("Timescale", "PTP (TAI)" if a.flags & 8 else "arbitrary"),
                 ("Traceable", f"time {'yes' if a.flags & 16 else 'no'}, frequency "
                               f"{'yes' if a.flags & 32 else 'no'}")]
        if len(times) > 1:
            lines.append(("Announce", f"{len(times):,}, every {duration(np.median(np.diff(times)))}"))
        if len(syncs) > 1:
            two = s.syncs[0].flags & 0x0200
            lines.append(("Sync", f"{len(syncs):,}, every {duration(np.median(np.diff(syncs)))}, "
                          f"{'two' if two else 'one'}-step"))
        return lines

    def cells(self, m):
        return (f"{(m.time - self.start) / 1e9:.6f}", PTP_KINDS[m.kind], str(m.domain), m.port_name(),
                str(m.sequence), self.content(m))

    def content(self, m):
        if m.kind == ANNOUNCE and len(m.body) >= 30:
            a = Announce(m)
            return (f"Grandmaster {clock_name(a.grandmaster)}, class {a.quality}, priority "
                    f"{a.priority1} / {a.priority2}, {a.steps} steps")
        if m.kind == SYNC and m.flags & 0x0200:
            return "two-step, time in the Follow_Up"
        if m.kind == DELAY_RESP and len(m.body) >= 20:
            return f"{self._stamp(m)}, for {clock_name(m.body[10:18])}"
        if m.kind in (12, 13):
            return ", ".join(text for text, _ in ptp_tlvs(m)) or "no contents"
        return self._stamp(m)

    @staticmethod
    def _stamp(m):
        return "no valid time" if m.stamp is None else f"{m.stamp // 10 ** 9}.{m.stamp % 10 ** 9:09d} s"

    def details(self, m):
        out = [f"{PTP_KINDS[m.kind]}, domain {m.domain}", "",
               f"From {m.port_name()} ({m.address})",
               f"Sequence {m.sequence}, PTP version 2.{m.minor}, packet {m.number:,} in the file",
               "Flags: " + (", ".join(n for f, n in PTP_FLAGS if m.flags & f) or "none"),
               f"Correction {m.correction:.3f} ns"]
        if m.interval != 127:
            out.append(f"Interval between messages {duration(2.0 ** m.interval * 1e9)}")
        if m.stamp is not None:
            name = {DELAY_RESP: "Received by the master at", FOLLOW_UP: "Sync was sent at"}.get(
                m.kind, "Time in the message")
            out.append(f"{name} {self._stamp(m)}")
            if m.stamp:
                out.append(f"  as a date: {tai_text(m.stamp)} on the clock's own timescale")
        if m.kind == ANNOUNCE and len(m.body) >= 30:
            a = Announce(m)
            out += ["", f"Grandmaster {clock_name(a.grandmaster)}, {a.steps} steps away",
                    f"Class {a.class_text()}",
                    f"Accuracy {ACCURACIES.get(a.accuracy, 'unknown')}, variance {a.variance:04X}",
                    f"Priority 1: {a.priority1}, priority 2: {a.priority2}",
                    f"Time source: {TIME_SOURCES.get(a.source, f'code {a.source:02X}')}",
                    f"UTC offset {a.utc_offset} s"]
        if m.kind == DELAY_RESP and len(m.body) >= 20:
            out.append(f"Answer to {clock_name(m.body[10:18])}, port {m.body[18] << 8 | m.body[19]}")
        for text, lines in ptp_tlvs(m):
            out += ["", text] + [f"  {line}" for line in lines]
        out += ["", "Body"]
        out += [f"{k:4}  {m.body[k:k + 16].hex(' ').upper()}" for k in range(0, len(m.body), 16)]
        return out


class Problem:
    """Something that went wrong at a moment: in a stream, or with PTP if that is None.
    `packet` is the offset of the stream's packet that shows it, or the PTP message."""
    __slots__ = ("time", "kind", "text", "stream", "packet")

    def __init__(self, time, kind, text, stream, packet):
        self.time, self.kind, self.text = int(time), kind, text
        self.stream, self.packet = stream, packet


def grouped(times, pause):
    """(first, last + 1) of each run of times closer together than `pause`."""
    if not len(times):
        return []
    edges = np.flatnonzero(np.diff(times) > pause) + 1
    return list(zip([0, *edges.tolist()], [*edges.tolist(), len(times)]))


def stream_losses(s):
    """Lost packets and damaged data, one Problem for what belongs together."""
    out = []
    if isinstance(s, AudioStream):
        times = np.array([s.time_at(int(a)) for a in s.gaps[:, 0]], np.int64)
        sizes = s.gaps[:, 1] - s.gaps[:, 0]
        for a, b in grouped(times, 1e7):
            lost = int(sizes[a:b].sum())
            packets = round(lost / s.spp)
            out.append(Problem(times[a], "loss", f"{packets:,} packet{'s' * (packets != 1)} lost, "
                               f"{duration(lost * 1e9 / s.auto_rate)} of sound", s,
                               s.packet_at(int(s.gaps[a, 0]))[0]))
        return out
    missing = np.diff(s.sequence, prepend=s.sequence[0] - 1) - 1
    if isinstance(s, VideoStream):
        for n, f in enumerate(s.frames):
            if f.lost:
                holes = f.packets[missing[f.packets] > 0]
                i = int(holes[0]) if len(holes) else f.first
                out.append(Problem(s.packet_time[i], "loss", f"{f.lost:,} packet{'s' * (f.lost != 1)} lost "
                                   f"in frame {n + 1:,}, {f.covered:.1%} of it received", s,
                                   int(s.packet_off[i])))
        return out
    if s.lost:
        for i in np.flatnonzero(missing > 0).tolist():
            n = int(missing[i])
            out.append(Problem(s.packet_time[i], "loss", f"{n:,} packet{'s' * (n != 1)} lost", s,
                               int(s.packet_off[i])))
    for p in s.entries:
        if not (p.good_sum and p.good_parity):
            out.append(Problem(s.packet_time[p.packet], "damage", f"{p.name()} with a wrong "
                               f"{'parity' if p.good_sum else 'checksum'}", s, int(s.packet_off[p.packet])))
    return out


def stream_pauses(s):
    """Where a stream begins, ends or falls silent in the middle of its file."""
    order = np.argsort(s.packet_time, kind="stable")
    times, off, out = s.packet_time[order], s.packet_off[order], []
    if s.like:                                           # the usual step is better known from all of it
        whole = s.like
    else:
        whole = s
    stamps = np.unique(whole.stamp_times[np.flatnonzero(np.diff(whole.stamps, prepend=whole.stamps[0] - 1))])
    usual = float(np.median(np.diff(stamps))) if len(stamps) > 1 else 0.0
    least = max(1e8, 3 * usual)                          # no packets for so long is no accident
    for k in np.flatnonzero(np.diff(times) > least).tolist():
        out.append(Problem(times[k], "pause", f"Nothing received for {duration(times[k + 1] - times[k])}",
                           s, int(off[k])))
    first, last = (s.file.aligned(t) for t in (s.file.first, s.file.last))
    if s.window:
        first, last = max(first, s.window[0]), min(last, s.window[1])
    if times[0] - first > least:
        out.append(Problem(times[0], "pause", "The stream begins", s, int(off[0])))
    if last - times[-1] > least:
        out.append(Problem(times[-1], "pause", "The stream ends", s, int(off[-1])))
    return out


def late_packets(s, row, usual=None):
    """Where packets passed much earlier or later than usual after their timestamp. What
    is usual is kept in the row, and can be given if only a part of a stream is looked at."""
    times, late = row["times"], row["late"]
    row["usual"] = None
    if len(late) < 8 and not usual:
        return []
    steps, out = np.diff(late), []
    for k in np.flatnonzero(np.abs(steps) > 0.5)[:1000].tolist():
        out.append(Problem(times[k + 1], "time", f"Timestamps jump by {-steps[k]:+.3f} s", s,
                           int(row["off"][k + 1])))
    if out:
        return out
    if usual is None:
        start, slope = int(times[0]), (row["rate"] or 0.0) / 1e6
        rest = late + slope * (times - start) / 1e9
        middle = float(np.median(rest))
        usual = start, slope, middle, float(np.median(np.abs(rest - middle)))
    start, slope, middle, spread = row["usual"] = usual
    rest = late + slope * (times - start) / 1e9 - middle
    odd = np.flatnonzero(np.abs(rest) > max(1e-3, 12 * spread))
    for a, b in grouped(times[odd], 5e7):
        worst = odd[a:b][np.abs(rest[odd[a:b]]).argmax()]
        size = float(rest[worst])
        out.append(Problem(times[worst], "time", f"Packets up to {duration(abs(size) * 1e9)} "
                           f"{'later' if size > 0 else 'earlier'} than usual", s, int(row["off"][worst])))
    return out


def fit_slope(x, y):
    """Slope of the best line, and its standard error."""
    x = x - x.mean()
    slope = float((x * (y - y.mean())).sum() / (x * x).sum())
    rest = y - y.mean() - slope * x
    return slope, float(np.sqrt((rest * rest).sum() / max(1, len(x) - 2) / (x * x).sum()))


def ptp_tlvs(m):
    """[(name, lines)] of the extra fields after a message."""
    start = {ANNOUNCE: 30, 12: 10, 13: 14, DELAY_RESP: 20, 3: 20, 10: 20}.get(m.kind, 10)
    out, at, body = [], start, m.body
    while at + 4 <= len(body):
        kind, size = struct.unpack_from(">HH", body, at)
        data = body[at + 4:at + 4 + size]
        at += 4 + size
        if kind == 3 and data[:6] == b"\x68\x97\xe8\x00\x00\x01" and len(data) >= 42:
            rate, per, locked, address, local, jump = struct.unpack_from(">IIBBii", data, 6)
            lock = {0: "not in use", 1: "free run", 2: "cold locking", 3: "warm locking", 4: "locked"}
            out.append(("SMPTE ST 2059-2 synchronisation metadata", [
                f"Default frame rate {rate}/{per}", f"Master: {lock.get(locked, f'state {locked}')}",
                f"Time address flags {address:02X}", f"Local time is {local:+} s from PTP time",
                f"Next jump {jump:+} s"]))
        elif kind == 1 and len(data) >= 2:
            out.append((f"Management, ID {data[0] << 8 | data[1]:04X}", [data[2:].hex(" ").upper() or "empty"]))
        elif kind == 8:
            out.append(("Path trace", [clock_name(data[k:k + 8]) for k in range(0, len(data) - 7, 8)]))
        else:
            name = {3: "Organisation extension", 4: "Request unicast", 5: "Grant unicast",
                    6: "Cancel unicast", 7: "Acknowledge unicast cancel"}.get(kind, f"Extra field {kind:04X}")
            out.append((name, [data.hex(" ").upper() or "empty"]))
    return out


# ───────────────────────── capture files, on a common time line ─────────────────────────

class Capture:
    """One capture file. Its times can be moved, to fit those of other files."""

    def __init__(self, path, progress):
        self.path, self.name = os.path.abspath(path), os.path.basename(path)
        if path.lower().endswith(".gz"):
            with gzip.open(path, "rb") as f:
                buf = f.read()
        else:
            if os.path.getsize(path) == 0:
                raise CaptureError("The file is empty.")
            with open(path, "rb") as f:
                buf = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        self.buf, self.sections, self.starts = buf, [], array("Q")
        self.group = self                                # files in one group have matched clocks
        self.flows, self.notes, records = scan(buf, progress, self.sections, self.starts)
        self.first, self.last = self.notes["first"], self.notes["last"]
        self.messages, self.old_version = [], 0
        for time, number, off, size, address in records:
            m = read_ptp(bytes(buf[off:off + size]))
            if isinstance(m, PtpMessage):
                m.time = m.raw_time = time
                m.number, m.address, m.offset, m.file = number, address, off, self
                self.messages.append(m)
            elif m == 1:
                self.old_version += 1
        self.clock = Timing([self], [])                  # compared with PTP, in its own times
        self.mode, self.by_hand = "auto", 0              # how to place it, and by how much
        self.knots = None                                # (own times, what to add there)
        self.trusted, self.how, self.built, self.streams = False, "", False, []

    # Own time → common time
    def shift(self, times):
        if self.knots is None:
            return np.zeros(np.shape(times), np.int64)
        x, y = self.knots
        return np.round(np.interp(np.asarray(times, np.int64) - x[0], x - x[0], y - y[0])).astype(np.int64) + y[0]

    def aligned(self, times):
        moved = np.asarray(times, np.int64) + self.shift(times)
        return moved if np.ndim(times) else int(moved)

    def own(self, times):
        """The reverse of aligned()."""
        times = np.asarray(times, np.int64)
        guess = times
        for _ in range(3):
            guess = times - self.shift(guess)
        return guess if np.ndim(times) else int(guess)

    def place(self, knots, how, trusted=False, group=None):
        """Set the times to use. Everything made from the old ones is void."""
        self.group = group or self
        if knots is not None and not knots[1].any():
            knots = None
        same = (knots is None and self.knots is None) or (
            knots is not None and self.knots is not None
            and all(np.array_equal(a, b) for a, b in zip(knots, self.knots)))
        self.how, self.trusted = how, trusted
        if not same:
            self.knots, self.built = knots, False
            for m, t in zip(self.messages, self.aligned(np.array([m.raw_time for m in self.messages],
                                                                 np.int64)).tolist()):
                m.time = t

    def build(self):
        """Make the streams, unless they are there already."""
        if self.built:
            return
        raw = np.frombuffer(self.buf, np.uint8)
        streams, self.rejected, self.without = [], Counter(), 0
        for key, flow in self.flows.items():
            if not flow.off:
                self.without += 1
                continue
            if self.knots is not None:
                moved = Flow()
                moved.__dict__.update(flow.__dict__)
                moved.time = self.aligned(np.array(flow.time, np.int64))
                moved.cut_time = self.aligned(np.array(flow.cut_time, np.int64))
                flow = moved
            # Ancillary data comes first: its checksums prove it, and by its headers alone it
            # could pass for video. The audio test gives the most telling reason to refuse.
            reason = None
            for kind in (AncStream, AudioStream, VideoStream):
                try:
                    streams.append(kind(raw, key, flow))
                    streams[-1].capture, streams[-1].file = self.buf, self
                    streams[-1].key, streams[-1].window = key, None
                    break
                except ValueError as error:
                    reason = str(error) if kind is AudioStream else reason
            else:
                self.rejected[reason] += 1
        streams.sort(key=lambda s: (ipaddress.ip_address(s.dst).packed, s.dport, s.src))
        if av:                                           # what can be decoded follows its stream
            streams = [entry for s in streams for entry in
                       [s] + [DolbyE(s, n) for n, pair in enumerate(s.pairs) if pair["kind"] == DOLBY_E]]
        self.streams, self.built = streams, True

    def details(self):
        out = [f"{self.notes['packets']:,} packets read"]
        out += [f"{n} RTP flow{'s' * (n > 1)} ignored: {why}" for why, n in self.rejected.items()]
        if self.without:
            out.append(f"{self.without} RTP flow(s) have no complete packets. The capture was made "
                       "with a short snap length (tcpdump: use -s 0).")
        if self.notes["fragments"]:
            out.append(f"{self.notes['fragments']} fragmented IP packets skipped")
        if self.notes["unsupported link"]:
            out.append(f"{self.notes['unsupported link']} packets with an unsupported link type")
        return out

    def part(self, low, high):
        """The streams, made only from the packets captured from `low` until before `high`."""
        out, raw = [], np.frombuffer(self.buf, np.uint8)
        for whole in self.streams:
            if whole.decoded_pair is not None:           # follows the stream it is in
                if out and out[-1].like is whole.source or out and getattr(out[-1], "source", None) in out \
                        and out[-1].source.like is whole.source:
                    out.append(DolbyE(out[-1].source, whole.decoded_pair))
                    out[-1].like = whole
                continue
            flow, some = self.flows[whole.key], Flow()
            times = self.aligned(np.array(flow.time, np.int64))
            inside = (times >= low) & (times < high)
            if not inside.any():
                continue
            for name in ("off", "plen", "seq", "ts", "marker"):
                setattr(some, name, np.array(getattr(flow, name))[inside])
            some.time = times[inside]
            cut = self.aligned(np.array(flow.cut_time, np.int64))
            some.cut_off = np.array(flow.cut_off)[(cut >= low) & (cut < high)]
            some.cut_time = cut[(cut >= low) & (cut < high)]
            try:
                s = type(whole)(raw, whole.key, some, whole)
            except ValueError:                           # none of them is usable
                continue
            s.capture, s.file, s.key, s.window = self.buf, self, whole.key, (low, high)
            out.append(s)
        return out

    def media(self):
        return [s for s in self.streams if s.decoded_pair is None]

    def packet(self, offset):
        """(number, own time, link type, start of the packet, captured length, start of its
        record) of the packet that this offset is in."""
        k = max(0, bisect.bisect_right(self.starts, offset) - 1)
        for n, (time, link, pos, size, start, end) in enumerate(
                iter_packets(self.buf, self.sections, self.starts[k])):
            if end > offset:
                return k * INDEX_STEP + n + 1, time, link, pos, size, start
        raise CaptureError("There is no such packet.")


def shared_packets(a, b):
    """Times in b of the packets that a holds as well, and the times they have in a."""
    ours, theirs = [], []
    known = {(m.kind, m.domain, m.port, m.sequence, m.body): m.raw_time
             for m in a.messages if m.stamp}             # with a time in it, so unmistakable
    for m in b.messages:
        time = known.get((m.kind, m.domain, m.port, m.sequence, m.body)) if m.stamp else None
        if time is not None:
            ours.append(m.raw_time)
            theirs.append(time)
    found = [(np.array(ours, np.int64), np.array(theirs, np.int64))]
    for key, flow in b.flows.items():
        other = a.flows.get(key)
        if other is None or not len(flow.off) or not len(other.off):
            continue
        names = [np.array(f.ts, np.int64) << 16 | np.array(f.seq, np.int64) for f in (flow, other)]
        _, i, j = np.intersect1d(*names, return_indices=True)
        found.append((np.array(flow.time, np.int64)[i], np.array(other.time, np.int64)[j]))
    ours, theirs = (np.concatenate(part) for part in zip(*found))
    order = np.argsort(ours, kind="stable")
    return ours[order], theirs[order]


def match(a, b):
    """How to place b next to a, which has its place: (knots, text) or None."""
    ours, theirs = shared_packets(a, b)
    if len(ours) >= 3:
        moves = a.aligned(theirs) - ours
        low, high = np.percentile(moves - moves[0], (10, 90))
        if high - low < 5e7:                             # otherwise something repeats itself
            bins = np.array_split(np.arange(len(ours)), min(200, -(-len(ours) // 25)))
            x = np.array([ours[k[len(k) // 2]] for k in bins], np.int64)
            y = np.array([moves[0] + int(np.median(moves[k] - moves[0])) for k in bins], np.int64)
            if len(x) >= 4 and x[-1] - x[0] > 1e9:       # on to the ends of the file, at the same rate
                slope, _ = fit_slope((x - x[0]) / 1e9, (y - y[0]) / 1e9)
                ends = [int(y[k]) + round(slope * int(e - x[k])) for k, e in ((0, b.first), (-1, b.last))]
                x = np.concatenate(([b.first], x, [b.last]))
                y = np.concatenate((ends[:1], y, ends[1:]))
            how = f"Matched to {a.name} by {len(ours):,} packets that both files hold"
            return settle(x, y, 20_000, how)
    if a.clock.reference is not None and b.clock.reference is not None \
            and a.clock.reference.domain == b.clock.reference.domain:
        x = np.linspace(0, b.last - b.first, 200 if b.last - b.first > 1e9 else 2).astype(np.int64) + b.first
        ptp = x - b.clock.lead_at(x)
        theirs = ptp + a.clock.lead_at(ptp + a.clock.base)
        apart = max(0, b.first - int(theirs[-1]), int(theirs[0]) - a.last, a.first - int(theirs[-1]))
        return settle(x, a.aligned(theirs) - x, 20_000 + apart // 10 ** 6, f"Matched to {a.name} by PTP")
    return None


def settle(x, y, tolerance, how):
    if np.abs(y).max() <= tolerance:
        return None, f"{how}: the clocks agree"
    middle = int(y[len(y) // 2])
    return (x, y), f"{how}: moved by {duration(middle, True)}"


def stream_lead(c):
    """Own time of a capture less the time its streams' RTP timestamps stand for, or None."""
    leads = []
    for s in c.media():
        first = np.flatnonzero(np.diff(s.stamps, prepend=s.stamps[0] - 1))[:1000]    # of each timestamp
        own, rate, wrap = c.own(s.stamp_times[first]), int(s.auto_rate), 2 ** 32
        ticks = own // 10 ** 9 % wrap * rate + own % 10 ** 9 * rate // 10 ** 9 - s.stamps[first]
        leads.append(float(np.median((ticks + wrap // 2) % wrap - wrap // 2)) / rate * 1e9)
    return int(np.median(leads)) if leads else None


def align(captures):
    """Give every file its place on a common time line, which is the clock of the first."""
    placed, waiting = [], []
    for c in captures:
        if c is captures[0] and c.mode == "auto":
            c.place(None, "The other files are placed on this file's clock" if len(captures) > 1 else "")
        elif c.mode == "hand":
            c.place((np.array([c.first], np.int64), np.array([c.by_hand], np.int64)),
                    f"Moved by {duration(c.by_hand, True)}, as you set")
        elif c.mode == "clock":
            c.place(None, "Its own capture times, as you chose")
        else:
            waiting.append(c)
            continue
        placed.append(c)
    last = [c for c in waiting if c.mode == "streams"]
    waiting = [c for c in waiting if c.mode != "streams"]
    while waiting:
        for c in waiting:
            other, found = next(((a, m) for a in placed if (m := match(a, c))), (None, None))
            if found:
                c.place(*found, group=other.group)
                break
        else:
            c = waiting[0]
            c.place(None, "Its own capture times: there is nothing to match it by", trusted=True)
        placed.append(c)
        waiting.remove(c)
    for c in last:
        lead, target = stream_lead(c), None
        for a in placed:
            if a.clock.reference is not None:            # senders usually need about 1 ms
                middle = (a.first + a.last) // 2
                target = int(a.clock.lead_at(middle)) + int(a.shift(middle)) + 10 ** 6
                break
            if target is None and stream_lead(a) is not None:
                target = stream_lead(a) + int(a.shift(a.first))
        if lead is None or target is None:
            c.place(None, "Its own capture times: no streams to place it by", trusted=True)
        else:
            c.place((np.array([c.first], np.int64), np.array([target - lead], np.int64)),
                    f"Placed by its streams' timestamps, to a few ms: moved by {duration(target - lead, True)}")
        placed.append(c)


class Focus:
    """A Session of which only the packets captured in one timeframe count."""

    def __init__(self, whole, window):
        self.whole, self.window, self.captures = whole, window, whole.captures
        self.streams = [s for c in self.captures for s in c.part(*window)]
        self.timing = Timing(self.captures, self.streams, window, whole.timing)
        self.details = [f"Only a timeframe of {duration(window[1] - window[0])} is considered"
                        if not any(map(math.isinf, window)) else "Only a part of the time is considered"]
        if not self.streams and not self.timing.messages:
            raise CaptureError("There are no audio, video, ancillary data or PTP packets in that timeframe.")


class Session:
    """The captures that are open, put together."""
    window = None

    def __init__(self, captures):
        for c in captures:                               # placing by timestamps needs the streams
            if c.mode == "streams":
                c.build()
        align(captures)
        self.captures, self.streams, self.details = captures, [], []
        for c in captures:
            c.build()
            self.streams += c.streams
            self.details += [f"{c.name}: {text}" for text in c.details()] if len(captures) > 1 else c.details()
        self.whole = self                                # see Focus
        found = self.streams or any(c.messages or c.old_version for c in captures)
        self.timing = Timing(captures, self.streams) if found else None


def open_captures(paths, progress, already=()):
    """(Session, messages about files that could not be read)"""
    captures, failed = list(already), []
    for n, path in enumerate(paths):
        if any(os.path.exists(c.path) and os.path.samefile(c.path, path) for c in captures
               if os.path.exists(path)):
            failed.append(f"{os.path.basename(path)} is open already.")
            continue
        try:
            captures.append(Capture(path, lambda part, n=n: progress((n + part) / len(paths))))
        except (CaptureError, OSError, EOFError, zlib.error) as error:
            if len(paths) == 1 and not already:
                raise
            failed.append(f"{os.path.basename(path)}: {error}")
    if not captures:
        raise CaptureError("\n".join(failed))
    return Session(captures), failed


def load_capture(path, progress):
    """Returns (streams, messages explaining what was left out)."""
    return read_capture(path, progress)[:2]


def read_capture(path, progress):
    """Returns (streams, messages explaining what was left out, Timing or None)."""
    session, _ = open_captures([path], progress)
    return session.streams, session.details, session.timing


# ───────────────────────── a single packet, field by field ─────────────────────────

ETHERTYPES = {0x0800: "IPv4", 0x86DD: "IPv6", 0x88F7: "PTP", 0x8100: "VLAN", 0x88A8: "VLAN", 0x9100: "VLAN"}
DSCP = {0: "default", 8: "CS1", 16: "CS2", 24: "CS3", 32: "CS4", 40: "CS5", 46: "EF", 48: "CS6",
        56: "CS7", **{8 * c + 2 * d: f"AF{c}{d}" for c in range(1, 5) for d in range(1, 4)}}


def ones_sum(data):
    """The checksum of IP and UDP over these bytes; 0 if they include a correct one."""
    if len(data) % 2:
        data = data + b"\0"
    total = sum(struct.unpack(f">{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total ^ 0xFFFF


class Packet:
    """A packet of a capture, taken apart: `sections` is [(title, start, length,
    [(name, value, start, length)])], with places counted from the start of the packet."""

    def __init__(self, session, capture, offset):
        self.session, self.file = session, capture
        self.number, self.raw_time, self.link, self.pos, size, record = capture.packet(offset)
        self.time = capture.aligned(self.raw_time)
        self.data = bytes(capture.buf[self.pos:self.pos + size])
        self.stream = self.index = self.message = None   # whose packet it is, and which one
        self.offset = offset
        self.messages = capture.messages
        if session.window:
            low, high = session.window
            self.messages = [m for m in capture.messages if low <= m.time < high]
        for s in session.streams:
            if s.file is not capture or s.decoded_pair is not None:
                continue
            k = int(np.searchsorted(s.packet_off, self.pos))
            if k < len(s.packet_off) and s.packet_off[k] < self.pos + size:
                self.stream, self.index, self.offset = s, k, int(s.packet_off[k])
                break
        else:
            k = bisect.bisect_left(self.messages, self.number, key=lambda m: m.number)
            if k < len(self.messages) and self.messages[k].number == self.number:
                self.message, self.index = self.messages[k], k
        self.sections = []
        self._context()
        try:
            self._link()
        except (struct.error, IndexError, ValueError):
            self.sections.append(("The rest is cut off or damaged", 0, 0, []))

    def step(self, count):
        """Offset of a neighbour in the same stream, or among the file's PTP messages, or None."""
        if self.index is None:
            return None
        row = self.stream.packet_off if self.stream else self.messages
        k = self.index + count
        if not 0 <= k < len(row):
            return None
        return int(row[k]) if self.stream else row[k].offset

    def title(self):
        what = (self.stream.title() if self.stream else
                PTP_KINDS[self.message.kind] if self.message else "Other traffic")
        return f"Packet {self.number:,} of {self.file.name}  ·  {what}"

    def _u(self, at, size):
        if at + size > len(self.data):
            raise IndexError
        return int.from_bytes(self.data[at:at + size], "big")

    def _add(self, title, start, length, fields):
        self.sections.append((title, start, length, fields))

    # What it means among the others
    def _context(self):
        t = self.session.timing
        start = t.start if t else self.file.aligned(self.file.first)
        moment = datetime.datetime(1970, 1, 1) + datetime.timedelta(microseconds=self.raw_time // 1000)
        out = [("On the time line", f"{(self.time - start) / 1e9:.6f} s"),
               ("Captured", f"{moment:%Y-%m-%d %H:%M:%S}.{self.raw_time % 10 ** 9:09d} UTC, by the capture "
                            "computer's clock")]
        if self.stream:
            out += self._in_stream(t)
        elif self.message:
            out += self._in_ptp(t)
        self._add("Summary", 0, 0, [(*field, 0, 0) for field in out])

    def _in_stream(self, t):
        s, k = self.stream, self.index
        out = [("Stream", f"{s.title()}, packet {k + 1:,} of {len(s.packet_off):,} in "
                f"{'the focus' if s.window else 'this file'}")]
        if k:
            out.append(("After the previous one", duration(int(s.packet_time[k] - s.packet_time[k - 1]))))
        if isinstance(s, VideoStream):
            f = s.frames[s.frame_of[k]]
            out.append(("Frame", f"{s.frame_of[k] + 1:,} of {len(s.frames):,}, {f.covered:.1%} received"
                        + (f", {f.lost:,} packets lost" if f.lost else "")))
        elif isinstance(s, AncStream):
            out.append(("Frame", f"{s.frame_of[k] + 1:,} of {s.frame_count:,}"))
        elif s.packet_pos[k] >= 0:
            out.append(("Sound", f"{s.packet_pos[k] / s.auto_rate:.6f} s from the start of the stream"))
        sequence = self._sequence(s, k)
        if sequence:
            out.append(("Sequence", sequence))
        row = next((r for r in t.rows if r["stream"] is s), None) if t else None
        if row and row["aligned"] is not None:
            n = min(len(row["times"]) - 1, max(0, int(np.searchsorted(row["times"], self.time, "right")) - 1))
            near = [j for j in range(max(0, n - 2), min(len(row["off"]), n + 3)) if row["off"][j] == self.offset]
            if near:
                late = float(row["late"][near[0]])
                base = "PTP" if t.basis.reference is not None else "the capture clock"
                text = f"{duration(abs(late) * 1e9)} {'after' if late >= 0 else 'before'} it, going by {base}"
                usual = float(np.median(row["late"]))
                if t.whole:
                    whole = next(r for r in t.whole.rows if r["stream"] is s.like)
                    usual = float(np.median(whole["late"]))
                out.append(("Passed, for its timestamp", f"{text} (usually {duration(usual * 1e9, True)})"))
        return out

    def _sequence(self, s, k):
        if isinstance(s, PacketStream):
            step = int(s.sequence[k] - s.sequence[k - 1]) if k else 1
        else:
            if not k:
                return ""
            before = struct.unpack_from(">H", s.capture, self._rtp(int(s.packet_off[k - 1])) + 2)[0]
            step = (struct.unpack_from(">H", s.capture, self._rtp(self.offset) + 2)[0] - before
                    + 2 ** 15) % 2 ** 16 - 2 ** 15
        return ("follows the previous one" if step == 1 else "a copy of the previous one" if step == 0 else
                f"{step - 1:,} packet{'s' * (step != 2)} missing before this one" if step > 1 else
                f"out of order, by {1 - step:,}")

    def _rtp(self, payload):
        """Where the RTP header before a payload starts. Streams keep only the payload's place;
        the header has 12 bytes unless it lists sources or has an extension."""
        _, _, _, pos, size, _ = self.file.packet(payload)
        data = self.file.buf
        for at in range(payload - 12, pos + 27, -4):
            if data[at] >> 6 == 2 and at + 12 + 4 * (data[at] & 15) + (
                    4 + 4 * (data[payload - 2] << 8 | data[payload - 1]) if data[at] & 16 and at + 16 == payload
                    else 0) == payload:
                return at
        return payload - 12

    def _in_ptp(self, t):
        m, out = self.message, []
        if not t:
            return out
        here = [o for o in self.file.messages if (o.kind, o.domain, o.port) == (m.kind, m.domain, m.port)]
        k = next(i for i, o in enumerate(here) if o is m)
        if k:
            step = (m.sequence - here[k - 1].sequence) % 65536
            text = "follows it" if step == 1 else "the same number" if step == 0 else f"{step - 1:,} missing between"
            out.append((f"After the previous {PTP_KINDS[m.kind]}",
                        f"{duration(m.raw_time - here[k - 1].raw_time)}, sequence {text}"))
        source = t.sources.get((m.domain, m.port))
        partner = None
        if m.kind == SYNC and m.flags & 0x0200:
            partner = ("Its Follow_Up", FOLLOW_UP, m.port)
        elif m.kind == FOLLOW_UP:
            partner = ("Its Sync", SYNC, m.port)
        if partner:
            name, kind, port = partner
            found = [o for o in self.file.messages if o.kind == kind and o.domain == m.domain and o.port == port
                     and o.sequence == m.sequence and abs(o.time - m.time) < 2e9]
            out.append((name, f"packet {found[0].number:,}, {duration(abs(found[0].time - m.time))} "
                        f"{'later' if found[0].time > m.time else 'earlier'}" if found else "not in this file"))
        if m.kind == SYNC and source and t.reference is not None:
            k = next((i for i, o in enumerate(t.syncs) if o is m), None)
            if k is not None:
                drift = t.offsets[k] - t.offsets[0]
                noise = t.raw_offsets[k] - t.offsets[k]
                out.append(("Capture clock against PTP", f"{duration(drift, True)} since the first Sync; this one "
                            f"came {duration(abs(noise))} {'later' if noise > 0 else 'earlier'} than its neighbours"))
        return out

    # Layer by layer
    def _link(self):
        u, at, kind = self._u, 0, None
        if self.link == 1:
            address = self.data[0:6].hex(":"), self.data[6:12].hex(":")
            kind = u(12, 2)
            fields = [("Destination", address[0] + (", multicast" if self.data[0] & 1 else ""), 0, 6),
                      ("Source", address[1], 6, 6)]
            at = 14
            while kind in (0x8100, 0x88A8, 0x9100):
                tag = u(at, 2)
                fields.append(("VLAN", f"{tag & 4095}, priority {tag >> 13}", at, 2))
                kind = u(at + 2, 2)
                at += 4
            fields.append(("Type", ETHERTYPES.get(kind, "unknown") + f" (0x{kind:04X})", at - 2, 2))
            self._add("Ethernet", 0, at, fields)
            if kind == 0x88F7:
                self._ptp(at)
                return
        else:
            at = {0: 4, 108: 4, 113: 16, 276: 20}.get(self.link, 0)
            if self.link not in (0, 12, 14, 101, 108, 113, 228, 229, 276):
                return
        if u(at, 1) >> 4 == 4 and kind in (None, 0x0800):
            self._ipv4(at)
        elif u(at, 1) >> 4 == 6 and kind in (None, 0x86DD):
            self._ipv6(at)

    def _ipv4(self, at):
        u, d = self._u, self.data
        size, tos, frag = (u(at, 1) & 15) * 4, u(at + 1, 1), u(at + 6, 2)
        good = ones_sum(d[at:at + size]) == 0
        flags = [n for bit, n in ((0x4000, "don't fragment"), (0x2000, "more fragments")) if frag & bit]
        self._add("IPv4", at, size, [
            ("Source", str(ipaddress.ip_address(d[at + 12:at + 16])), at + 12, 4),
            ("Destination", str(ipaddress.ip_address(d[at + 16:at + 20])), at + 16, 4),
            ("Priority (DSCP)", f"{tos >> 2}" + (f" ({DSCP[tos >> 2]})" if tos >> 2 in DSCP else ""), at + 1, 1),
            ("Time to live", str(u(at + 8, 1)), at + 8, 1),
            ("Length", f"{u(at + 2, 2):,} bytes", at + 2, 2), ("Identification", f"0x{u(at + 4, 2):04X}", at + 4, 2),
            ("Fragments", ", ".join(flags) or "no flags", at + 6, 2),
            ("Header checksum", f"0x{u(at + 10, 2):04X}, " + ("correct" if good else "⚠ wrong (usual if "
             "this was captured on the sender itself)"), at + 10, 2)])
        if u(at + 9, 1) == 17 and not frag & 0x3FFF:
            self._udp(at + size, d[at + 12:at + 20])

    def _ipv6(self, at):
        u, d = self._u, self.data
        tos = u(at, 2) >> 4 & 255
        self._add("IPv6", at, 40, [
            ("Source", str(ipaddress.ip_address(d[at + 8:at + 24])), at + 8, 16),
            ("Destination", str(ipaddress.ip_address(d[at + 24:at + 40])), at + 24, 16),
            ("Priority (DSCP)", f"{tos >> 2}" + (f" ({DSCP[tos >> 2]})" if tos >> 2 in DSCP else ""), at, 2),
            ("Hop limit", str(u(at + 7, 1)), at + 7, 1), ("Payload length", f"{u(at + 4, 2):,} bytes", at + 4, 2)])
        if u(at + 6, 1) == 17:
            self._udp(at + 40, d[at + 8:at + 40])

    def _udp(self, at, addresses):
        u = self._u
        size, check = u(at + 4, 2), u(at + 6, 2)
        if check == 0:
            text = "not used"
        elif at + size > len(self.data):
            text = f"0x{check:04X}, not checked: the packet is cut off"
        else:
            pseudo = addresses + struct.pack(">II", 17, size)
            text = f"0x{check:04X}, " + (
                "correct" if ones_sum(pseudo + self.data[at:at + size]) == 0 else
                "not filled in yet: this was captured on the sender, whose network card does that"
                if check == ones_sum(pseudo) ^ 0xFFFF else "⚠ wrong")
        self._add("UDP", at, 8, [("Source port", str(u(at, 2)), at, 2), ("Destination port", str(u(at + 2, 2)), at + 2, 2),
                                 ("Length", f"{size:,} bytes", at + 4, 2), ("Checksum", text, at + 6, 2)])
        if self.message or u(at + 2, 2) in (319, 320):
            self._ptp(at + 8)
        elif self.stream:
            self._rtp_header(at + 8)

    def _rtp_header(self, at):
        u, s = self._u, self.stream
        b0, b1, stamp = u(at, 1), u(at + 1, 1), u(at + 4, 4)
        rate, sources = int(s.auto_rate), b0 & 15
        fields = [("Version", f"{b0 >> 6}", at, 1), ("Marker", "set" if b1 >> 7 else "not set", at + 1, 1),
                  ("Payload type", str(b1 & 127), at + 1, 1), ("Sequence number", f"{u(at + 2, 2):,}", at + 2, 2),
                  ("Timestamp", f"{stamp:,}", at + 4, 4)]
        # The nearest moment this 32-bit count can stand for
        now = self.raw_time + TAI_MINUS_UTC * 10 ** 9
        late = (now * rate // 10 ** 9 - stamp + 2 ** 31) % 2 ** 32 - 2 ** 31
        moment = now - late * 10 ** 9 // rate
        if abs(late) < 2 ** 30:
            fields.append(("  as PTP time", tai_text(moment) + " (TAI)", at + 4, 4))
        fields.append(("SSRC", f"0x{u(at + 8, 4):08X}", at + 8, 4))
        size = 12 + 4 * sources
        if sources:
            fields.append(("Contributing sources", str(sources), at + 12, 4 * sources))
        if b0 & 16:
            extra = 4 + 4 * u(at + size + 2, 2)
            fields.append(("Extension", f"type 0x{u(at + size, 2):04X}, {extra - 4} bytes", at + size, extra))
            size += extra
        if b0 & 32:
            fields.append(("Padding", f"{self.data[-1]} bytes", len(self.data) - 1, 1))
        self._add("RTP", at, size, fields)
        body = at + size
        (self._video if isinstance(s, VideoStream) else self._ancillary if isinstance(s, AncStream)
         else self._audio)(body)

    def _audio(self, at):
        s = self.stream
        if s.packet_pos[self.index] < 0:
            self._add("Audio", at, len(self.data) - at, [("Not decoded", "its size differs from the others", at, 0)])
            return
        x = s._decode(np.array([self.offset]), s.sample_bytes, 0, None)
        out = [("Samples", f"{s.spp} for each of {s.channels} channels, {FORMATS[s.sample_bytes]}, "
                f"{s.spp / s.auto_rate * 1000:.4g} ms", at, s.plen)]
        for c in range(s.channels):
            place = at + c * s.sample_bytes
            text = f"peak {db(float(np.abs(x[:, c]).max()))} dBFS, first sample {x[0, c]:+.6f}"
            if s.sample_bytes == 4:
                flags = self.data[place]
                on = [n for bit, n in ((32, "block start"), (16, "first of pair"), (8, "parity"),
                                       (4, "channel status"), (2, "user"), (1, "not valid as PCM")) if flags & bit]
                text = (s.data[c] if c in s.data else text) + f"; flags {', '.join(on) or 'none'}"
            out.append((s.channel_name(c), text, place, s.sample_bytes))
        self._add("Audio", at, s.plen, out)

    def _video(self, at):
        s, i, u = self.stream, self.index, self._u
        high = u(at, 2)
        out = [("Extended sequence", f"{high:,}, so {high << 16 | u(self._rtp(self.offset) - self.pos + 2, 2):,} "
                "in full", at, 2)]
        a, b = np.searchsorted(s.packet, (i, i + 1))
        head, scale = at + 2, float(s.pixels.per_pixel)
        for n, k in enumerate(range(a, b)):
            line, first, size = int(s.line[k]), int(s.offset[k]), int(s.size[k])
            where = f" of field {s.field[k] + 1}" if s.interlaced else ""
            out.append((f"Segment {n + 1}", f"line {line}{where}, pixels {first}–{first + int(size / scale) - 1}, "
                        f"{size:,} bytes", head, 6))
            out.append(("  its pixels", s.pixels.name, int(s.at[k]) - self.pos, size))
            head += 6
        self._add("Video (ST 2110-20)", at, len(self.data) - at, out)

    def _ancillary(self, at):
        s, u = self.stream, self._u
        count, field = u(at + 4, 1), u(at + 5, 1) >> 6
        out = [("Extended sequence", f"{u(at, 2):,}", at, 2), ("Length", f"{u(at + 2, 2):,} bytes", at + 2, 2),
               ("Ancillary packets", str(count), at + 4, 1),
               ("Field", {0: "progressive", 2: "first", 3: "second"}.get(field, "not a valid value"), at + 5, 1)]
        place, mine = at + 8, [p for p in s.entries if p.packet == self.index]
        for p in mine:
            size = -(-(32 + 10 * (len(p.words) + 4)) // 32) * 4
            mark = "" if p.good_sum else "⚠ wrong checksum, "
            out.append((p.name(), f"{mark}DID {s.did_label(p)}, line {p.where()}: {s.reader.describe(p)[0]}",
                        place, size))
            place += size
        self._add("Ancillary data (ST 2110-40)", at, len(self.data) - at, out)

    def _ptp(self, at):
        u, d = self._u, self.data
        if u(at + 1, 1) & 15 != 2:
            self._add(f"PTP version {u(at + 1, 1) & 15}", at, len(d) - at, [])
            return
        kind, flags, interval = u(at, 1) & 15, u(at + 6, 2), struct.unpack_from(">b", d, at + 33)[0]
        self._add("PTP", at, 34, [
            ("Message", PTP_KINDS.get(kind, f"unknown ({kind})"), at, 1),
            ("Version", f"2.{u(at + 1, 1) >> 4}", at + 1, 1), ("Length", f"{u(at + 2, 2)} bytes", at + 2, 2),
            ("Domain", str(u(at + 4, 1)), at + 4, 1),
            ("Flags", ", ".join(n for f, n in PTP_FLAGS if flags & f) or "none", at + 6, 2),
            ("Correction", f"{struct.unpack_from('>q', d, at + 8)[0] / 65536:.3f} ns", at + 8, 8),
            ("From clock", clock_name(d[at + 20:at + 28]), at + 20, 8), ("From port", str(u(at + 28, 2)), at + 28, 2),
            ("Sequence", str(u(at + 30, 2)), at + 30, 2),
            ("Interval", "not given" if interval == 127 else duration(2.0 ** interval * 1e9), at + 33, 1)])
        m, body = self.message, at + 34
        if m is None:
            return
        out = []
        if m.stamp is not None:
            out += [("Time", Timing._stamp(m), body, 10)]
            if m.stamp:
                out.append(("  as a date", f"{tai_text(m.stamp)}, on the clock's own time scale", body, 10))
        elif kind not in (12, 13):
            out.append(("Time", "not a valid time", body, 10))
        if kind == ANNOUNCE and len(m.body) >= 30:
            a = Announce(m)
            out += [("UTC offset", f"{a.utc_offset} s", body + 10, 2), ("Priority 1", str(a.priority1), body + 13, 1),
                    ("Class", a.class_text(), body + 14, 1),
                    ("Accuracy", f"{ACCURACIES.get(a.accuracy, 'unknown')} (0x{a.accuracy:02X})", body + 15, 1),
                    ("Variance", f"0x{a.variance:04X}", body + 16, 2), ("Priority 2", str(a.priority2), body + 18, 1),
                    ("Grandmaster", clock_name(a.grandmaster), body + 19, 8),
                    ("Steps away", str(a.steps), body + 27, 2),
                    ("Time source", TIME_SOURCES.get(a.source, f"code {a.source:02X}"), body + 29, 1)]
        if kind == DELAY_RESP and len(m.body) >= 20:
            out.append(("Answer to", f"{clock_name(m.body[10:18])}, port {m.body[18] << 8 | m.body[19]}", body + 10, 10))
        for name, lines in ptp_tlvs(m):
            out.append((name, "; ".join(lines), 0, 0))
        self._add(f"{PTP_KINDS[kind]} message", body, len(m.body), out)

    def hex_lines(self):
        d = self.data
        return [f"{k:04x}  {d[k:k + 16].hex(' '):47}  " + "".join(chr(x) if 32 <= x < 127 else "." for x in d[k:k + 16])
                for k in range(0, len(d), 16)]

    def text(self):
        out = [self.title()]
        for title, _, _, fields in self.sections:
            out += ["", title] + [f"  {name}: {value}" for name, value, _, _ in fields]
        return "\n".join([*out, "", *self.hex_lines()])


# ───────────────────────── WAV export ─────────────────────────

def wav_header(channels, rate, sample_bytes, samples):
    """WAV header; RF64, the large-file form of WAV, when it would pass 4 GB."""
    frame = channels * sample_bytes
    data = frame * samples
    fmt = struct.pack("<HIIHH", channels, rate, rate * frame, frame, sample_bytes * 8)
    if channels <= 2:
        fmt = struct.pack("<H", 1) + fmt
    else:                       # WAVE_FORMAT_EXTENSIBLE, no loudspeaker positions
        fmt = (struct.pack("<H", 0xFFFE) + fmt + struct.pack("<HHI", 22, sample_bytes * 8, 0)
               + bytes.fromhex("0100000000001000800000aa00389b71"))
    fmt = b"fmt " + struct.pack("<I", len(fmt)) + fmt
    riff = 4 + len(fmt) + 8 + data + (data & 1)
    if riff < 0xFFFFFFFF:
        return (b"RIFF" + struct.pack("<I", riff) + b"WAVE" + fmt
                + b"data" + struct.pack("<I", data))
    return (b"RF64\xff\xff\xff\xffWAVEds64"
            + struct.pack("<IQQQI", 28, riff + 36, data, samples, 0)
            + fmt + b"data\xff\xff\xff\xff")


def export_wav(stream, files, progress, span=None):
    """Write each (path, channel list) in `files`, or only the samples
    span = (first, end) of them. Files only get their final name once complete,
    so cancelling never leaves or replaces anything."""
    first, end = span or (0, stream.length)
    wanted = sorted({c for _, channels in files for c in channels})
    columns = [[wanted.index(c) for c in channels] for _, channels in files]
    chunk = max(1000, 2_000_000 // len(wanted))
    handles = []
    try:
        for path, channels in files:
            handles.append(open(path + ".part", "wb"))
            handles[-1].write(wav_header(len(channels), stream.rate, stream.pcm_bytes,
                                         end - first))
        for start in range(first, end, chunk):
            progress((start - first) / (end - first))
            pcm = stream.read_pcm(start, min(end, start + chunk), wanted)
            for handle, cols in zip(handles, columns):
                handle.write((pcm if cols == list(range(len(wanted))) else pcm[:, cols]).tobytes())
        for handle, (_, channels) in zip(handles, files):
            if len(channels) * stream.pcm_bytes * (end - first) % 2:
                handle.write(b"\0")                      # chunks have an even length
            handle.close()
        for path, _ in files:
            os.replace(path + ".part", path)
    finally:
        for handle in handles:
            handle.close()
            if os.path.exists(handle.name):
                os.remove(handle.name)
    return [path for path, _ in files]


def parse_channels(text, count):
    """"1-4, 7" → [0, 1, 2, 3, 6]. Raises ValueError if it makes no sense."""
    chosen = set()
    for part in text.replace(";", ",").split(","):
        if part.strip():
            first, _, last = part.partition("-")
            first = int(first)
            last = int(last) if "-" in part else first
            if not 1 <= first <= last <= count:
                raise ValueError(part)
            chosen.update(range(first - 1, last))
    return sorted(chosen)


def format_channels(channels):
    """[0, 1, 2, 3, 6] → "1-4, 7"."""
    runs = []
    for c in channels:
        if runs and c == runs[-1][1] + 1:
            runs[-1][1] = c
        else:
            runs.append([c, c])
    return ", ".join(f"{a + 1}-{b + 1}" if b > a else f"{a + 1}" for a, b in runs)


# ───────────────────────── cutting captures ─────────────────────────

ONE_STREAM, AUDIO_STREAMS, EVERYTHING = "stream", "audio", "all"


class Cut:
    """Which packets of the capture to keep.

    The stream on display is cut by RTP timestamp: exactly the packets holding
    audio between the in and out points. Other traffic has no such position, so
    it is cut by the capture times of those packets. With no in (or out) point
    it is kept from the start (or to the end) of the capture."""

    def __init__(self, stream, streams, scope, start=None, stop=None):
        stream, streams = stream.source, {s.source: None for s in streams}
        a = 0 if start is None else start
        b = stream.length if stop is None else stop
        at = stream.packet_pos
        inside = (at >= 0) & (at + stream.spp > a) & (at < b)
        if not inside.any():
            raise CaptureError("There are no packets of this stream between the in and out points.")
        times = stream.packet_time[inside]
        self.t0 = -math.inf if start is None else int(times.min())
        self.t1 = math.inf if stop is None else int(times.max())
        if stream.window:
            self.t0 = stream.window[0] if start is None else self.t0
            self.t1 = stream.window[1] - 1 if stop is None else self.t1
        # The same in the file's own times, if it was moved to fit other files
        own = stream.file.own
        self.own0 = self.t0 if math.isinf(self.t0) else own(self.t0)
        self.own1 = self.t1 if math.isinf(self.t1) else own(self.t1)
        offsets, keep = [stream.packet_off], [inside | ((at < 0) & self.during(stream.packet_time))]
        if scope == AUDIO_STREAMS:
            for other in streams:
                if other is not stream:
                    offsets.append(other.packet_off)
                    keep.append(self.during(other.packet_time))
        offsets, keep = np.concatenate(offsets), np.concatenate(keep)
        order = np.argsort(offsets)
        self.offsets, self.keep = offsets[order], keep[order]
        self.others = scope == EVERYTHING                # keep unlisted packets, by time
        self.count = int(keep.sum())                     # of the listed ones

    def during(self, times):
        return (times >= self.t0) & (times <= self.t1)


def _copy_blocks(buf, pos, end, out, endian):
    """Copy the pcapng blocks between two packets: section and interface
    descriptions, name tables and so on. Returns the byte order now in force."""
    while pos + 12 <= end:
        header = buf[pos:pos + 4] == b"\x0a\x0d\x0d\x0a"
        if header:
            endian = "<" if buf[pos + 8:pos + 12] == b"\x4d\x3c\x2b\x1a" else ">"
        kind, length = struct.unpack_from(endian + "II", buf, pos)
        if length < 12 or pos + length > end:
            break                                        # capture was cut off mid-block
        block = bytes(buf[pos:pos + length])
        if header:                                       # section length: now unknown
            block = block[:16] + b"\xff" * 8 + block[24:]
        if kind not in (2, 3, 5, 6):                     # unreadable packets, packet statistics
            out.write(block)
        pos += length
    return endian


def cut_capture(buf, cut, path, progress):
    """Copy the chosen packet records, unchanged and in order, to a new file."""
    pcapng = buf[:4] == b"\x0a\x0d\x0d\x0a"
    offsets, keep = cut.offsets.tolist(), cut.keep.tolist()
    following, kept, done, size, endian = 0, 0, 0, len(buf), "<"
    part = path + ".part"
    try:
        with open(part, "wb") as out:
            if not pcapng:
                out.write(buf[:24])
            for n, (time, _, pos, caplen, start, end) in enumerate(iter_packets(buf)):
                if n % 20000 == 0:
                    progress(start / size)
                if pcapng and start > done:
                    endian = _copy_blocks(buf, done, start, out, endian)
                done = end
                if following < len(offsets) and offsets[following] < pos + caplen:
                    wanted = keep[following]
                    following += 1
                else:
                    wanted = cut.others and cut.own0 <= time <= cut.own1
                if wanted:
                    out.write(buf[start:end])
                    kept += 1
            if pcapng:
                _copy_blocks(buf, done, size, out, endian)
        os.replace(part, path)
    finally:
        if os.path.exists(part):
            os.remove(part)
    return kept


# ───────────────────────── playback ─────────────────────────

class Player(QObject):
    """Plays a stream on the default sound output, decoding it as it goes."""
    moved = Signal(float)        # position being heard, in samples
    stopped = Signal()
    failed = Signal(str)
    BUFFER_MS = 250

    def __init__(self, parent):
        super().__init__(parent)
        self.sink = self.stream = None
        self.channels, self.volume = None, 1.0
        self.timer = QTimer(self)
        self.timer.setTimerType(Qt.PreciseTimer)
        self.timer.setInterval(20)
        self.timer.timeout.connect(self._tick)

    @property
    def playing(self):
        return self.sink is not None

    def play(self, stream, start):
        self._close()
        if QAudioSink is None:
            self.failed.emit("Sound is unavailable: the Qt Multimedia libraries could not load.")
            return
        device = QMediaDevices.defaultAudioOutput()
        if device.isNull():
            self.failed.emit("No sound output was found.")
            return
        fmt = QAudioFormat()
        fmt.setChannelCount(2)
        fmt.setSampleFormat(QAudioFormat.Int16)
        for rate in (stream.rate, 48000, device.preferredFormat().sampleRate()):
            fmt.setSampleRate(rate)
            if device.isFormatSupported(fmt):
                break
        else:
            self.failed.emit("The sound output does not accept 16-bit stereo audio.")
            return
        self.stream, self.start = stream, float(start)
        self.step = stream.rate / rate                   # stream samples per output frame
        self.audio = math.ceil((stream.length - self.start) / self.step)
        # End on silence, so that stopping does not cut audio still inside the sound card
        self.total = self.audio + rate * 3 // 10
        self.written = 0
        self.sink = QAudioSink(device, fmt, self)
        self.sink.setBufferSize(fmt.bytesForDuration(self.BUFFER_MS * 1000))
        self.set_volume(self.volume)
        self.device = self.sink.start()
        if self.device is None or self._broken():
            self._close()
            self.failed.emit("The sound output could not be opened.")
            return
        self.timer.start()
        self._tick()

    def stop(self):
        if self.playing:
            self._close()
            self.stopped.emit()

    def _close(self):
        self.timer.stop()
        if self.sink:
            self.sink.reset()                            # drop what is still queued
            self.sink.deleteLater()
            self.sink = None

    def _broken(self):
        # Compared by name: PySide6 versions differ in which enum class they return.
        # An underrun only means the buffer ran empty; playback carries on.
        return self.sink.error().name not in ("NoError", "UnderrunError")

    def set_volume(self, fraction):
        self.volume = fraction
        if self.sink:
            self.sink.setVolume(fraction ** 3)           # roughly how loudness is heard

    def _frames(self, first, count):
        """Output frames [first, first + count) as interleaved 16-bit stereo."""
        s = self.stream
        out = np.zeros((count, 2), np.int16)
        count = min(count, self.audio - first)
        if count <= 0:
            return out
        at = self.start + np.arange(first, first + count) * self.step
        a = int(at[0])
        b = min(s.length, int(at[-1]) + 2)
        if self.channels is None:
            pcm = [c for c in range(s.channels) if c not in s.data]
            x = np.zeros((b - a, 2), np.float32)
            if pcm:
                x += s.read(a, b)[:, pcm].mean(1, keepdims=True)
        else:
            left, right = self.channels
            x = s.read(a, b, left, right + 1)[:, [0, right - left]].copy()
            x[:, [left in s.data, right in s.data]] = 0  # compressed audio is loud noise
        if self.step != 1 or self.start % 1:
            x = np.stack([np.interp(at - a, np.arange(b - a), x[:, c]) for c in (0, 1)], 1)
        out[:count] = np.clip(np.round(x[:count] * 32768), -32768, 32767)
        return out

    def _tick(self):
        sink = self.sink
        if self._broken():
            self._close()
            self.stopped.emit()
            self.failed.emit("Playback stopped: the sound output reported an error.")
            return
        drained = self.written >= self.total and sink.state().name == "IdleState"
        count = min(sink.bytesFree() // 4, self.total - self.written)
        if count > 0:
            sent = self.device.write(self._frames(self.written, count).tobytes())
            self.written += max(0, sent) // 4
        queued = max(0, sink.bufferSize() - sink.bytesFree()) // 4
        heard = self.written if drained else max(0, self.written - queued)
        self.moved.emit(min(self.start + heard * self.step, float(self.stream.length)))
        if heard >= self.total:
            self.stop()


# ───────────────────────── interface ─────────────────────────

SURFACE, LANE = QColor("#1a1a19"), QColor("#232322")
GRID, AXIS = QColor("#2c2c2a"), QColor("#4a4a47")
TEXT, MUTED = QColor("#ffffff"), QColor("#c3c2b7")
WAVE, LOSS = QColor("#3987e5"), QColor(208, 59, 59, 110)
EVENT = QColor("#fab219")           # something happened to PTP
MARK, OUTSIDE = QColor("#e8e6dc"), QColor(16, 16, 15, 190)
HEARD = QColor("#383835")           # background of the channels being played


def db(value):
    return f"{20 * math.log10(value):.1f}" if value > 0 else "-∞"


class WaveView(QAbstractScrollArea):
    clicked = Signal(int, float)             # channel (-1 on the ruler), sample
    shown = Signal(bool)                     # whether there is a stream on display
    GUTTER, RULER, GAP, RIGHT = 118, 46, 4, 28

    def __init__(self):
        super().__init__()
        self.stream, self.message = None, "Open a capture, or drop a .pcap / .pcapng file here"
        self.start = self.span = 0.0             # visible range, in samples
        self.lane_height, self.scale_mode = 0, "shared"
        self.cache_key = self.cache = self.cursor = self.drag = None
        self.picture = None                      # the lanes as last drawn
        self.playhead, self.heard = 0.0, ()
        self.mark_in = self.mark_out = None      # in samples
        self.events = []                         # when something happened to PTP, in samples
        self.viewport().setMouseTracking(True)
        self.setMinimumSize(480, 260)
        self.horizontalScrollBar().valueChanged.connect(self._scrolled)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOn)
        self._syncing = False

    def set_stream(self, stream, keep_view=False):
        self.stream, self.cache_key = stream, None
        if stream and not keep_view:
            self.playhead = 0.0
            self.verticalScrollBar().setValue(0)
            self.fit()
        self._sync()
        self.shown.emit(stream is not None)

    def redraw(self):
        """Draw the lanes again. viewport().update() alone only moves the cursors."""
        self.picture = None
        self.viewport().update()

    def set_heard(self, channels):
        self.heard = channels
        self.redraw()

    def set_marks(self, mark_in, mark_out):
        self.mark_in, self.mark_out = mark_in, mark_out
        self.viewport().update()

    def set_playhead(self, sample):
        """Move the playhead, turning the page when it runs off the right edge."""
        end = self.start + self.span
        if self.playhead <= end < sample and not self.drag:
            self.start = sample
            self._sync()
        self.playhead = sample
        self.viewport().update()

    def fit(self):
        if self.stream:
            self.start, self.span = 0.0, float(self.stream.length)
            self._sync()

    def set_lane_height(self, height):
        self.lane_height = height
        self._sync()

    def set_scale(self, scale_mode):
        self.scale_mode = scale_mode
        self.redraw()

    def plot_width(self):
        return max(50, self.viewport().width() - self.GUTTER - self.RIGHT)

    def lane(self):
        if self.lane_height:
            return self.lane_height
        room = self.viewport().height() - self.RULER
        return max(44, room // self.stream.channels)

    def _sync(self):
        """Keep the view inside the stream and the scroll bars in step with it."""
        if self.stream:
            self.span = min(max(self.span, 16.0), float(self.stream.length))
            self.start = min(max(self.start, 0.0), self.stream.length - self.span)
            self._syncing = True
            vbar, hbar = self.verticalScrollBar(), self.horizontalScrollBar()
            page = self.viewport().height() - self.RULER
            vbar.setRange(0, max(0, self.lane() * self.stream.channels - page))
            vbar.setPageStep(page)
            vbar.setSingleStep(self.lane())
            # The bar works in 1/10000ths of the stream (samples could overflow it)
            unit = self.stream.length / 10000
            page = max(1, round(self.span / unit))
            hbar.setRange(0, 10000 - page)
            hbar.setPageStep(page)
            hbar.setSingleStep(max(1, page // 10))
            hbar.setValue(round(self.start / unit))
            self._syncing = False
        self.redraw()

    def _scrolled(self, value):
        if self.stream and not self._syncing:
            self.start = min(value * self.stream.length / 10000, self.stream.length - self.span)
            self.redraw()

    def resizeEvent(self, event):
        self._sync()

    def zoom(self, factor, x=None):
        if not self.stream:
            return
        at = 0.5 if x is None else min(max((x - self.GUTTER) / self.plot_width(), 0), 1)
        anchor = self.start + at * self.span
        self.span = min(max(self.span * factor, 16.0), float(self.stream.length))
        self.start = anchor - at * self.span
        self._sync()

    def wheelEvent(self, event):
        delta = event.angleDelta()
        if not self.stream:
            return
        if event.modifiers() & Qt.ShiftModifier:         # some systems swap the axes
            bar = self.verticalScrollBar()
            bar.setValue(bar.value() - (delta.y() or delta.x()))
        elif abs(delta.x()) > abs(delta.y()):
            self.start -= delta.x() / self.plot_width() * self.span
            self._sync()
        else:
            self.zoom(0.8 ** (delta.y() / 120), event.position().x())

    def mousePressEvent(self, event):
        if event.button() == Qt.LeftButton and self.stream:
            self.drag = (event.position(), self.start, self.verticalScrollBar().value())
            self.viewport().setCursor(Qt.ClosedHandCursor)

    def mouseMoveEvent(self, event):
        self.cursor = event.position()
        if self.drag:
            origin, start, vertical = self.drag
            moved = event.position() - origin
            self.start = start - moved.x() / self.plot_width() * self.span
            self.verticalScrollBar().setValue(int(vertical - moved.y()))
            self._sync()
        self.viewport().update()

    def mouseReleaseEvent(self, event):
        if event.button() != Qt.LeftButton or not self.drag:
            return
        pressed, self.drag = self.drag[0], None
        self.viewport().unsetCursor()
        x, y = pressed.x(), pressed.y()
        if (event.position() - pressed).manhattanLength() > 4 or self.stream.low is None:
            return                                       # that was a drag, not a click
        channel = -1
        if y > self.RULER:
            channel = int(y - self.RULER + self.verticalScrollBar().value()) // self.lane()
            if channel >= self.stream.channels:
                return
        at = self.playhead                               # a click on a name keeps the position
        if x >= self.GUTTER:
            at = self.start + (x - self.GUTTER) / self.plot_width() * self.span
        self.clicked.emit(channel, min(max(at, 0.0), float(self.stream.length)))

    def mouseDoubleClickEvent(self, event):
        self.fit()

    def leaveEvent(self, event):
        self.cursor = None
        self.viewport().update()

    def scrollContentsBy(self, dx, dy):
        self.redraw()

    def x_of(self, sample):
        return self.GUTTER + (sample - self.start) / self.span * self.plot_width()

    def paintEvent(self, event):
        ratio = self.devicePixelRatioF()
        size = self.viewport().size() * ratio
        if self.picture is None or self.picture.size() != size:
            self.picture = QPixmap(size)
            self.picture.setDevicePixelRatio(ratio)
            p = QPainter(self.picture)
            p.setFont(self.font())
            self._draw_lanes(p)
            p.end()
        p = QPainter(self.viewport())
        p.drawPixmap(0, 0, self.picture)
        if self.stream and self.stream.low is not None:
            self._draw_marks(p)
            self._draw_playhead(p)
            self._draw_cursor(p)

    def _draw_lanes(self, p):
        width, height = self.viewport().width(), self.viewport().height()
        p.fillRect(0, 0, width, height, SURFACE)
        s = self.stream
        if not s or s.low is None:
            p.setPen(MUTED)
            p.drawText(self.viewport().rect().adjusted(40, 0, -40, 0),
                       Qt.AlignCenter | Qt.TextWordWrap, self.message)
            return
        w, lane = self.plot_width(), self.lane()
        top = self.RULER - self.verticalScrollBar().value()
        c0 = max(0, (self.RULER - top) // lane)
        c1 = min(s.channels, (height - top) // lane + 1)
        if c1 <= c0:
            return

        ticks = self._ticks(w)
        p.setClipRect(0, self.RULER, width, height - self.RULER)
        shared = max((float(v) for c, v in enumerate(s.peak) if c not in s.data), default=0) or 1.0
        data = self._visible(c0, c1, w)
        for c in range(c0, c1):
            y = top + c * lane
            box = QRectF(self.GUTTER, y, w, lane - self.GAP)
            mid, half = y + box.height() / 2, box.height() / 2 - 2
            p.fillRect(box, HEARD if c in self.heard else LANE)
            p.setPen(GRID)
            p.drawLines([QLineF(x, y, x, y + box.height()) for x, _ in ticks])
            peak, kind = float(s.peak[c]), s.data.get(c)
            p.setPen(TEXT)
            p.drawText(QRectF(10, mid - 20, self.GUTTER - 18, 18), Qt.AlignVCenter,
                       s.channel_name(c))
            p.setPen(MUTED)
            p.drawText(QRectF(10, mid - 2, self.GUTTER - 14, 18), Qt.AlignVCenter,
                       kind or (f"{db(peak)} dBFS" if peak else "silent"))
            if kind:                                     # not a waveform, so don't draw one
                p.drawText(box, Qt.AlignCenter, f"{kind}, not PCM audio")
                continue
            p.setPen(AXIS)
            p.drawLine(QLineF(self.GUTTER, mid, self.GUTTER + w, mid))
            limit = {"full": 1.0, "shared": shared, "each": peak or 1.0}[self.scale_mode]
            self._draw_wave(p, data, c - c0, mid, half / limit)
        self._draw_gaps(p, top + c0 * lane, min(height, top + c1 * lane), w)

        p.setClipping(False)
        p.setPen(MUTED)
        for x, label in ticks:
            p.drawText(QRectF(x - 50, 4, 100, 18), Qt.AlignCenter, label)
            p.drawLine(QLineF(x, self.RULER - 5, x, self.RULER - 1))
        p.drawText(QRectF(10, 4, self.GUTTER, 18), Qt.AlignVCenter, "Peak")

    def _visible(self, c0, c1, w):
        """What to draw for the visible lanes; kept until the view changes."""
        key = (self.stream, self.stream.sample_bytes, self.start, self.span, c0, c1, w)
        if key != self.cache_key:
            s = self.stream
            if self.span <= 2 * w:                       # zoomed in: real samples
                a = max(0, int(self.start) - 1)
                b = min(s.length, int(self.start + self.span) + 2)
                self.cache = ("line", a, s.read(a, b, c0, c1))
            else:                                        # min / max per pixel column
                edges = np.linspace(self.start, self.start + self.span, w + 1).astype(np.int64)
                low, high = s.envelope(np.minimum(edges, s.length), c0, c1)
                # Make each column touch the one before, so steep edges stay joined
                joined_low, joined_high = low.copy(), high.copy()
                joined_low[1:] = np.minimum(low[1:], high[:-1])
                joined_high[1:] = np.maximum(high[1:], low[:-1])
                self.cache = ("bars", joined_low, joined_high)
            self.cache_key = key
        return self.cache

    def _draw_wave(self, p, data, i, mid, gain):
        if data[0] == "bars":
            p.setPen(QPen(WAVE, 1))
            y0 = (mid - data[2][:, i] * gain).tolist()
            y1 = (mid - data[1][:, i] * gain).tolist()
            x = self.GUTTER + 0.5
            p.drawLines([QLineF(x + k, a, x + k, max(b, a + 1))
                         for k, (a, b) in enumerate(zip(y0, y1))])
            return
        _, first, samples = data
        p.save()
        p.setClipRect(QRectF(self.GUTTER, self.RULER, self.plot_width(),
                             self.viewport().height()), Qt.IntersectClip)
        p.setRenderHint(QPainter.Antialiasing)
        p.setPen(QPen(WAVE, 1.6))
        xs = self.x_of(first + np.arange(len(samples))).tolist()
        ys = (mid - samples[:, i] * gain).tolist()
        p.drawLines([QLineF(xs[k], ys[k], xs[k + 1], ys[k + 1]) for k in range(len(xs) - 1)])
        if self.plot_width() / self.span > 8:            # room for a dot per sample
            p.setBrush(WAVE)
            for x, y in zip(xs, ys):
                p.drawEllipse(QRectF(x - 2, y - 2, 4, 4))
        p.restore()

    def _draw_gaps(self, p, y0, y1, w):
        gaps = self.stream.gaps
        shown = gaps[(gaps[:, 1] > self.start) & (gaps[:, 0] < self.start + self.span)]
        drawn = -1.0
        for a, b in shown:
            left = max(self.x_of(a), self.GUTTER)
            right = min(max(self.x_of(b), left + 2), self.GUTTER + w)
            if right <= drawn + 1:                       # same pixels as the last one
                continue
            p.fillRect(QRectF(left, y0, right - left, y1 - y0), LOSS)
            drawn = right
            if right - left > 40:
                p.setPen(TEXT)
                p.drawText(QRectF(left, max(y0, self.RULER) + 2, right - left, 16),
                           Qt.AlignCenter, "lost")

    def _ticks(self, w):
        rate = self.stream.rate
        seconds = self.span / rate
        rough = seconds / max(2, w / 110)
        base = 10 ** math.floor(math.log10(rough))
        step = next(base * m for m in (1, 2, 5, 10) if base * m >= rough)
        unit, name = (1, "s") if step >= 0.01 else (1000, "ms")
        digits = max(0, -math.floor(math.log10(step * unit) + 1e-9))
        first = math.ceil(self.start / rate / step - 1e-9)
        last = math.floor((self.start + self.span) / rate / step + 1e-9)
        return [(self.x_of(k * step * rate), f"{k * step * unit:.{digits}f} {name}")
                for k in range(first, last + 1)]

    def _draw_marks(self, p):
        left, right = self.GUTTER, self.GUTTER + self.plot_width()
        height = self.viewport().height()
        p.setPen(QPen(EVENT, 1, Qt.DashLine))
        for at in self.events:
            x = self.x_of(at)
            if left <= x <= right:
                p.drawLine(QLineF(x, self.RULER, x, height))
        for mark, label in ((self.mark_in, "In"), (self.mark_out, "Out")):
            if mark is None:
                continue
            x = self.x_of(mark)
            edge = min(max(x, left), right)
            outside = (left, edge) if label == "In" else (edge, right)
            p.fillRect(QRectF(outside[0], self.RULER, outside[1] - outside[0], height), OUTSIDE)
            if left - 1 <= x <= right + 1:
                p.setPen(QPen(MARK, 2))
                p.drawLine(QLineF(x, 24, x, height))
                flag = QRectF(x if label == "In" else x - 30, 24, 30, 16)
                p.fillRect(flag, MARK)
                p.setPen(SURFACE)
                p.drawText(flag, Qt.AlignCenter, label)

    def _draw_playhead(self, p):
        x = self.x_of(self.playhead)
        if not self.GUTTER - 1 <= x <= self.GUTTER + self.plot_width() + 1:
            return
        p.setRenderHint(QPainter.Antialiasing)
        p.setPen(QPen(TEXT, 2))
        p.drawLine(QLineF(x, self.RULER, x, self.viewport().height()))
        p.setPen(Qt.NoPen)
        p.setBrush(TEXT)
        y = self.RULER
        p.drawPolygon(QPolygonF([QPointF(x - 6, y - 8), QPointF(x + 6, y - 8), QPointF(x, y)]))
        p.setBrush(Qt.NoBrush)
        p.setRenderHint(QPainter.Antialiasing, False)

    def _draw_cursor(self, p):
        if not self.cursor or self.drag:
            return
        w, lane, height = self.plot_width(), self.lane(), self.viewport().height()
        top = self.RULER - self.verticalScrollBar().value()
        x, y = self.cursor.x(), self.cursor.y()
        s = self.stream
        channel = int((y - top) // lane)
        if not (self.GUTTER <= x < self.GUTTER + w and y > self.RULER and channel < s.channels):
            return
        p.setPen(MUTED)
        p.drawLine(QLineF(x, self.RULER, x, height))
        # Nearest sample when zoomed in, otherwise the peak under this pixel
        at = self.start + (x - self.GUTTER) / w * self.span
        per_pixel = self.span / w
        a = round(at) if per_pixel <= 1 else int(at)
        a = min(max(0, a), s.length - 1)
        b = min(s.length, a + max(1, int(per_pixel)))
        low, high = s.envelope(np.array([a, b]), channel, channel + 1)
        value = max(abs(float(low[0, 0])), abs(float(high[0, 0])))
        missing = ((s.gaps[:, 0] < b) & (s.gaps[:, 1] > a)).any() and value == 0
        text = f"{s.channel_name(channel)}   {at / s.rate:.6f} s   " + (
            "lost" if missing else s.data.get(channel) or f"{db(value)} dBFS")
        box_w = QFontMetrics(p.font()).horizontalAdvance(text) + 16
        bx = x + 12 if x + 12 + box_w < self.viewport().width() else x - 12 - box_w
        box = QRectF(bx, max(self.RULER + 2, y - 30), box_w, 22)
        p.fillRect(box, SURFACE)
        p.setPen(AXIS)
        p.drawRect(box)
        p.setPen(TEXT)
        p.drawText(box, Qt.AlignCenter, text)


class VideoView(QWidget):
    """A frame as far as its packets had arrived, with strips to scrub through the
    frames of the capture and through the packets of the frame."""
    moved = Signal()
    MARGIN, LABEL, TOP, STRIP = 10, 76, 8, 26

    def __init__(self):
        super().__init__()
        self.setMinimumSize(480, 260)
        self.setMouseTracking(True)
        self.stream, self.position, self.frame = None, 0, 0
        self.fill, self.scale, self.offset = False, None, QPointF(0, 0)     # scale None: fit
        self.drag = self.cursor = None
        self.picture = self.cover = self.behind = None
        self.mark_in = self.mark_out = None
        self.events = []                                 # when something happened to PTP, as packets
        self.quick, self.strip = False, None
        self.settle = QTimer(self)                       # full quality once scrubbing rests
        self.settle.setSingleShot(True)
        self.settle.setInterval(150)
        self.settle.timeout.connect(self.refine)
        self.clock = QTimer(self)
        self.clock.timeout.connect(self._play_on)
        self.elapsed = QElapsedTimer()

    # What is shown
    def set_stream(self, stream, position=None):
        self.clock.stop()
        self.stream, self.scale, self.strip = stream, None, None
        if stream:
            if position is None:                         # the first frame that is most complete
                best = max(stream.frames, key=lambda f: (round(f.covered, 4), -f.first))
                position = best.last
            self.go(position, quick=False)

    def reload(self):
        """After a change of format, size or colour."""
        if self.stream:
            self.strip = None
            self.go(min(self.position, self.stream.length - 1), quick=False)

    def go(self, position, quick=True):
        s = self.stream
        self.position = min(max(int(position), 0), s.length - 1)
        self.frame = int(s.frame_of[self.position])
        self.quick = quick
        self._compose()
        if quick:
            self.settle.start()
        self.moved.emit()
        self.update()

    def refine(self):
        if self.stream and self.quick and not self.clock.isActive():
            self.quick = False
            self._compose()
            self.update()

    def go_frame(self, n, quick=True):
        n = min(max(n, 0), len(self.stream.frames) - 1)
        self.go(self.stream.frames[n].last, quick)

    def step_packets(self, count):
        if self.stream:
            self.stop()
            self.go(self.position + count)

    def step_frames(self, count):
        if self.stream:
            self.stop()
            self.go_frame(self.frame + count)

    def _compose(self):
        """Make the images: the frame, and what goes under it where it is empty."""
        s = self.stream
        pixels, arrival = s.picture(self.frame, self.quick)
        place = np.searchsorted(s.frames[self.frame].packets, self.position)
        behind = s.backdrop(self.frame) if self.fill else None
        self.behind = self._image(behind[0]) if behind else None
        here = arrival <= place
        lost = s.lost_mask(self.frame, arrival)
        self.doubled = s.interlaced and self.target().height() < s.height
        if self.doubled and not self.quick:
            # Single missing lines turn into false patterns when scaled down, so a field
            # that isn't there yet borrows the lines of the other one
            other = np.arange(len(here)) ^ 1
            other[other >= len(here)] = len(here) - 1
            borrow = ~here & here[other] & ~lost
            if borrow.any():
                wide = borrow.repeat(s.pixels.width, 1)[:, :pixels.shape[1]]
                pixels = np.where(wide[..., None], pixels[other], pixels)
                here = here | borrow
        cover = np.zeros((*arrival.shape, 4), np.uint8)          # B G R A
        cover[~here] = (62, 64, 66, 255)                         # arrives later
        cover[~here & (arrival == NEVER)] = (38, 40, 40, 255)    # not in the capture
        if behind is not None:
            cover[~here & behind[1]] = (26, 26, 26, 150)         # from another frame: dimmed
        cover[lost] = (40, 40, 170, 255 if behind is None else 150)
        if here.all():
            self.picture = self._image(pixels)
        else:                                            # transparent where it is empty
            rows = (here[::2] if self.quick else here).repeat(s.pixels.rows, 0)
            rows = rows.repeat(-(-pixels.shape[1] // rows.shape[1]), 1)
            pixels = pixels.copy()
            pixels[..., 3] = rows[:pixels.shape[0], :pixels.shape[1]] * np.uint8(255)
            self.picture = self._image(pixels, QImage.Format_ARGB32)
        self.cover = self._image(cover, QImage.Format_ARGB32)
        self.arrival = arrival

    @staticmethod
    def _image(pixels, form=QImage.Format_RGB32):
        pixels = np.ascontiguousarray(pixels)
        image = QImage(pixels.data, pixels.shape[1], pixels.shape[0], pixels.shape[1] * 4, form)
        image.keep = pixels                              # QImage only borrows the memory
        return image

    # Playing, at the stream's frame rate, leaving out frames if need be
    @property
    def playing(self):
        return self.clock.isActive()

    def toggle_play(self):
        if self.playing:
            self.stop()
            return False
        s = self.stream
        if not s or len(s.frames) < 2:
            return False
        self.play_from = 0 if self.frame >= len(s.frames) - 1 else self.frame
        self.play_rate = float(s.fps or 25)
        self.elapsed.start()
        self.clock.start(5)
        return True

    def stop(self):
        if self.playing:
            self.clock.stop()
            self.settle.start()
            self.moved.emit()

    def _play_on(self):
        n = self.play_from + int(self.elapsed.elapsed() / 1000 * self.play_rate)
        if n >= len(self.stream.frames) - 1:
            self.go_frame(len(self.stream.frames) - 1)
            self.stop()
        elif n != self.frame:
            self.go_frame(n)

    # Geometry
    def strips_top(self):
        return self.height() - 2 * self.STRIP - 3 * self.TOP

    def area(self):
        return QRectF(0, 0, self.width(), self.strips_top())

    def target(self):
        """Where the whole picture lies, in widget coordinates."""
        s, area = self.stream, self.area()
        # SD pixels are not square
        aspect = 4 / 3 if s.width == 720 else s.width / s.height
        if self.scale is None:
            h = min(area.height() - 12, (area.width() - 12) / aspect)
            box = QRectF(0, 0, h * aspect, h)
        else:
            box = QRectF(0, 0, s.height * self.scale * aspect, s.height * self.scale)
        box.moveCenter(area.center() + (self.offset if self.scale else QPointF(0, 0)))
        return box

    def zoom(self, factor, at=None):
        """factor < 1 zooms in, as in the waveform view."""
        if not self.stream:
            return
        old = self.target()
        at = at or self.area().center()
        ratio = old.height() / self.stream.height / self.devicePixelRatioF()
        new = min(max(ratio / factor, 0.02), 64) * self.devicePixelRatioF()
        grow = new * self.stream.height / old.height()
        centre = at + (old.center() - at) * grow
        self.scale, self.offset = new, centre - self.area().center()
        self.update()

    def fit(self):
        self.scale = None
        self.update()

    def actual_size(self):
        self.scale, self.offset = 1 / self.devicePixelRatioF(), QPointF(0, 0)
        self.update()

    def pixel_at(self, point):
        box, s = self.target(), self.stream
        x = int((point.x() - box.x()) / box.width() * s.width)
        y = int((point.y() - box.y()) / box.height() * s.height)
        inside = box.contains(point) and self.area().contains(point)
        return (min(x, s.width - 1), min(y, s.height - 1)) if inside else None

    def strip_box(self, which):
        top = self.strips_top() + self.TOP + which * (self.STRIP + self.TOP)
        return QRectF(self.LABEL, top, self.width() - self.LABEL - self.MARGIN, self.STRIP)

    def frames_x(self, position):
        """Place of a packet on the strip of frames, which all get the same width."""
        s, box = self.stream, self.strip_box(0)
        if position >= s.length:
            return box.right()
        n = int(s.frame_of[position])
        packets = s.frames[n].packets
        part = np.searchsorted(packets, position) / len(packets)
        return box.x() + (n + part) / len(s.frames) * box.width()

    # Mouse
    def wheelEvent(self, event):
        steps = event.angleDelta().y() / 120
        if not self.stream or not steps:
            return
        if event.position().y() < self.strips_top():
            self.zoom(0.8 ** steps, event.position())
        else:
            whole = event.position().y() < self.strip_box(1).y()
            count = -int(math.copysign(max(1, abs(round(steps))), steps))
            (self.step_frames if whole else self.step_packets)(count)

    def mousePressEvent(self, event):
        if event.button() != Qt.LeftButton or not self.stream:
            return
        y = event.position().y()
        if y < self.strips_top():
            if self.scale is None:                       # start moving from where it is
                self.scale, self.offset = self.target().height() / self.stream.height, QPointF()
            self.drag = ("picture", event.position(), QPointF(self.offset))
            self.setCursor(Qt.ClosedHandCursor)
        else:
            self.stop()
            self.drag = ("frames" if y < self.strip_box(1).y() else "packets",)
            self._scrub(event.position().x())

    def _scrub(self, x):
        s, which = self.stream, self.drag[0]
        box = self.strip_box(which == "packets")
        part = min(max((x - box.x()) / box.width(), 0), 1)
        if which == "frames":
            n = min(int(part * len(s.frames)), len(s.frames) - 1)
            self.go_frame(n)
        else:
            f = s.frames[self.frame]
            low, high = f.span
            wanted = low + part * (high + 1 - low)
            order = np.argsort(f.sequence, kind="stable")
            k = max(0, np.searchsorted(f.sequence[order], wanted, "right") - 1)
            self.go(f.packets[order[k]])

    def mouseMoveEvent(self, event):
        self.cursor = event.position()
        if self.drag and self.drag[0] == "picture":
            self.offset = self.drag[2] + event.position() - self.drag[1]
        elif self.drag:
            self._scrub(event.position().x())
        self.update()

    def mouseReleaseEvent(self, event):
        self.drag = None
        self.unsetCursor()

    def mouseDoubleClickEvent(self, event):
        if event.position().y() < self.strips_top():
            self.fit()

    def leaveEvent(self, event):
        self.cursor = None
        self.update()

    # Drawing
    def paintEvent(self, event):
        p = QPainter(self)
        p.fillRect(self.rect(), SURFACE)
        s = self.stream
        if not s or self.picture is None:
            return
        box = self.target()
        if s.interlaced and self.doubled != (box.height() < s.height):
            self._compose()                              # zoomed past 1:1, or back
        p.save()
        p.setClipRect(self.area())
        p.setRenderHint(QPainter.SmoothPixmapTransform,
                        box.height() < s.height or self.picture.height() < s.height)
        if self.behind:
            p.drawImage(box, self.behind)
        # The last pixel group of a line can reach past the picture's edge
        wide = self.cover.width() * s.pixels.width / s.width
        p.drawImage(QRectF(box.x(), box.y(), box.width() * wide, box.height()), self.cover)
        p.drawImage(box, self.picture)
        p.setRenderHint(QPainter.SmoothPixmapTransform, False)
        self._outline_packet(p, box)
        p.restore()
        self._draw_strips(p)
        self._draw_pixel(p)

    def _outline_packet(self, p, box):
        s, i = self.stream, self.position
        a, b = np.searchsorted(s.packet, (i, i + 1))
        sx, sy = box.width() / s.width, box.height() / s.height
        p.setPen(QPen(QColor("#fab219"), 1))
        for k in range(a, b):
            if s.interlaced:
                y, rows = s.line[k] * 2 + s.field[k], 1
            else:
                y, rows = s.line[k], s.pixels.rows
            width = s.size[k] / float(s.pixels.per_pixel)
            r = QRectF(box.x() + s.offset[k] * sx, box.y() + y * sy, width * sx, rows * sy)
            if r.height() < 3:                           # a line is too thin to see: frame it
                r = r.adjusted(0, -2, 0, 2)
            p.drawRect(r)

    def _draw_pixel(self, p):
        """Position and code values under the mouse."""
        if not self.cursor or self.drag:
            return
        at, s = self.pixel_at(self.cursor), self.stream
        if not at:
            return
        x, y = at
        row, group = y // s.pixels.rows, x // s.pixels.width
        place = np.searchsorted(s.frames[self.frame].packets, self.position)
        text = f"{x}, {y}   "
        if self.arrival[row, group] == NEVER:
            text += "lost" if s.lost_mask(self.frame, self.arrival)[row, group] else "not captured"
        elif self.arrival[row, group] > place:
            text += "not here yet"
        else:
            text += s.values(self.frame, x, y)
        width = QFontMetrics(p.font()).horizontalAdvance(text) + 16
        left = self.cursor.x() + 14
        if left + width > self.width():
            left = self.cursor.x() - 14 - width
        box = QRectF(left, max(2, self.cursor.y() - 30), width, 22)
        p.fillRect(box, SURFACE)
        p.setPen(AXIS)
        p.drawRect(box)
        p.setPen(TEXT)
        p.drawText(box, Qt.AlignCenter, text)

    def _draw_strips(self, p):
        s, f = self.stream, self.stream.frames[self.frame]
        p.fillRect(QRectF(0, self.strips_top(), self.width(), self.height()), SURFACE)
        p.setPen(MUTED)
        for which, label in enumerate(("Frames", "Packets")):
            box = self.strip_box(which)
            p.drawText(QRectF(10, box.y(), self.LABEL, box.height()), Qt.AlignVCenter, label)
            p.fillRect(box, LANE)

        # Frames: filled to the height of what was received, red above if packets were lost
        box, count = self.strip_box(0), len(s.frames)
        key = (self.width(), self.height(), s.width, s.height)
        if self.strip is None or self.strip[0] != key:
            columns = min(count, max(1, int(box.width())))
            edges = np.linspace(0, count, columns + 1).astype(int)
            covered = np.array([f.covered for f in s.frames])
            lost = np.array([f.lost > 0 for f in s.frames])
            self.strip = (key, np.minimum.reduceat(covered, edges[:-1]),
                          np.logical_or.reduceat(lost, edges[:-1]))
        _, covered, lost = self.strip
        step = box.width() / len(covered)
        gap = 1 if step > 4 else 0
        for k, (part, bad) in enumerate(zip(covered.tolist(), lost.tolist())):
            x, h = box.x() + k * step, box.height() * part
            if bad:
                p.fillRect(QRectF(x, box.y(), step - gap, box.height()), QColor("#d03b3b"))
            p.fillRect(QRectF(x, box.bottom() - h, step - gap, h), WAVE)
        p.setPen(QPen(TEXT, 2))
        x = box.x() + self.frame * box.width() / count
        p.drawRect(QRectF(x, box.y(), max(3, box.width() / count - gap), box.height()))

        # Packets of this frame by sequence number: here, still to come, or lost
        box, (low, high) = self.strip_box(1), f.span
        columns = min(high + 1 - low, max(1, int(box.width() * self.devicePixelRatioF())))
        step = box.width() / columns
        column = ((f.sequence - low) * columns // (high + 1 - low)).astype(int)
        now = int(np.searchsorted(f.packets, self.position))
        came = np.bincount(column[:now + 1], minlength=columns) > 0
        unique = np.unique(f.sequence) - low
        have = np.bincount((unique * columns // (high + 1 - low)).astype(int), minlength=columns)
        want = np.diff(np.ceil(np.arange(columns + 1) * (high + 1 - low) / columns))
        for mask, colour in ((~came & (have > 0), QColor("#24415f")), (came, WAVE),
                             (have < want, QColor("#d03b3b"))):
            edges = np.flatnonzero(np.diff(np.concatenate(([0], mask, [0]))))
            for a, b in zip(edges[::2].tolist(), edges[1::2].tolist()):
                p.fillRect(QRectF(box.x() + a * step, box.y(), max(1, (b - a) * step),
                                  box.height()), colour)
        x = box.x() + (f.sequence[now] - low + 0.5) / (high + 1 - low) * box.width()
        p.setPen(QPen(QColor("#fab219"), 2))
        p.drawLine(QLineF(x, box.y() - 3, x, box.bottom() + 3))

        # What happened to PTP, then the in and out points
        box = self.strip_box(0)
        p.setPen(QPen(EVENT, 1, Qt.DashLine))
        for at in self.events:
            x = self.frames_x(at)
            p.drawLine(QLineF(x, box.y() - 4, x, box.bottom() + 4))
        for mark, left in ((self.mark_in, True), (self.mark_out, False)):
            if mark is None:
                continue
            x = self.frames_x(mark)
            p.fillRect(QRectF(box.x(), box.y(), x - box.x(), box.height()) if left else
                       QRectF(x, box.y(), box.right() - x, box.height()), OUTSIDE)
            p.setPen(QPen(MARK, 2))
            p.drawLine(QLineF(x, box.y() - 3, x, box.bottom() + 3))

    def snapshot(self):
        """The picture as shown, at full size and without outline."""
        self.refine()
        s = self.stream
        image = QImage(s.width, s.height, QImage.Format_RGB32)
        p = QPainter(image)
        box = QRectF(0, 0, s.width, s.height)
        if self.behind:
            p.drawImage(box, self.behind)
        p.drawImage(QRectF(0, 0, self.cover.width() * s.pixels.width, s.height), self.cover)
        p.drawImage(box, self.picture)
        p.end()
        return image


class AncTable(QAbstractTableModel):
    HEADS = ("Time (s)", "Frame", "Line", "DID / SDID", "Type", "Words", "Content")

    def __init__(self, parent):
        super().__init__(parent)
        self.stream, self.rows, self.span, self.kept = None, [], (None, None), {}

    def show(self, stream, rows):
        self.beginResetModel()
        self.stream, self.rows, self.kept = stream, rows, {}
        self.endResetModel()

    def rowCount(self, parent=None):
        return 0 if parent and parent.isValid() else len(self.rows)

    def columnCount(self, parent=None):
        return len(self.HEADS)

    def headerData(self, section, orientation, role=Qt.DisplayRole):
        if role == Qt.DisplayRole and orientation == Qt.Horizontal:
            return self.HEADS[section]
        return None

    def data(self, index, role=Qt.DisplayRole):
        p = self.rows[index.row()]
        if role == Qt.DisplayRole:
            if index.row() not in self.kept:             # described only when scrolled to
                if len(self.kept) > 5000:
                    self.kept.clear()
                self.kept[index.row()] = self.stream.cells(p)
            return self.kept[index.row()][index.column()]
        if role == Qt.TextAlignmentRole and index.column() in (0, 5):
            return int(Qt.AlignRight | Qt.AlignVCenter)
        if role == Qt.ForegroundRole:
            start, stop = self.span
            if (start is not None and p.packet < start) or (stop is not None and p.packet >= stop):
                return QApplication.palette().brush(QPalette.Disabled, QPalette.Text)
            if not p.good_sum or not p.good_parity:
                return QColor("#d03b3b")
        return None


class AncView(QWidget):
    """A table of ancillary packets, with everything about the selected one below."""
    moved = Signal()

    def __init__(self):
        super().__init__()
        self.stream, self.position = None, 0
        self.model = AncTable(self)
        self.table = QTableView()
        self.table.setModel(self.model)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.table.setWordWrap(False)
        self.table.setShowGrid(False)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().hide()
        self.table.verticalHeader().setDefaultSectionSize(22)
        header = self.table.horizontalHeader()
        header.setStretchLastSection(True)
        header.setHighlightSections(False)
        header.setDefaultAlignment(Qt.AlignLeft | Qt.AlignVCenter)
        for column, width in enumerate((90, 96, 96, 88, 210, 56)):
            self.table.setColumnWidth(column, width)
        self.table.selectionModel().currentRowChanged.connect(self._chosen)
        self.details = QPlainTextEdit()
        self.details.setReadOnly(True)
        self.details.setFont(QFontDatabase.systemFont(QFontDatabase.FixedFont))
        self.details.setLineWrapMode(QPlainTextEdit.NoWrap)
        self.split = QSplitter(Qt.Vertical)
        self.split.addWidget(self.table)
        self.split.addWidget(self.details)
        self.split.setSizes([430, 250])
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(self.split)

    def set_stream(self, stream, position=None):
        self.stream, self.position = stream, 0
        self.details.clear()
        self.model.show(None, [])
        if stream:
            self.position = min(position or 0, stream.length - 1)

    def filter(self, wanted):
        """Show one kind of packet, "text" for those completing a text, or None for all."""
        entries = self.stream.entries
        if wanted == "text":
            entries = [p for p in entries if p.text]
        elif wanted == "bad":
            entries = [p for p in entries if not (p.good_sum and p.good_parity)]
        elif wanted is not None:
            entries = [p for p in entries if p.kind == wanted]
        position = self.position
        self.model.show(self.stream, entries)
        if entries:                                      # stay near where we were
            row = bisect.bisect_left(entries, position, key=lambda p: p.packet)
            self.go_row(min(row, len(entries) - 1))
        else:
            self.details.setPlainText("There is nothing to show.")
        self.moved.emit()

    def go_packet(self, packet):
        """The first row from this RTP packet on."""
        rows = self.model.rows
        if rows:
            self.go_row(min(bisect.bisect_left(rows, packet, key=lambda p: p.packet), len(rows) - 1))
        self.position = packet

    def go_row(self, row):
        self.table.selectRow(row)
        self.table.scrollTo(self.model.index(row, 0), QAbstractItemView.PositionAtCenter)

    def _chosen(self, index, _=None):
        if index.isValid() and self.stream:
            p = self.model.rows[index.row()]
            self.position = p.packet
            self.details.setPlainText("\n".join(self.stream.details(p)))
            self.moved.emit()

    def set_marks(self, start, stop):
        self.model.span = start, stop
        self.table.viewport().update()

    def stop(self):
        pass


def draw_series(p, box, x, y, start, span, at_x, at_y, dots=False):
    """A line through the points, or their range in every pixel column if there are many."""
    p.setPen(QPen(WAVE, 1.4))
    columns = max(1, int(box.width()))
    if len(x) > 3 * columns:
        column = np.clip((x - start) / span * columns, 0, columns - 1).astype(int)
        edges = np.flatnonzero(np.diff(column, prepend=-1))
        lows, highs = np.minimum.reduceat(y, edges), np.maximum.reduceat(y, edges)
        p.drawLines([QLineF(box.x() + c + 0.5, at_y(h), box.x() + c + 0.5, at_y(v) + 1)
                     for c, v, h in zip(column[edges].tolist(), lows.tolist(), highs.tolist())])
        return
    points = [QPointF(at_x(u), at_y(v)) for u, v in zip(x.tolist(), y.tolist())]
    p.setRenderHint(QPainter.Antialiasing)
    if not dots:
        p.drawPolyline(QPolygonF(points))
    if dots or len(points) < columns / 8:
        p.setBrush(WAVE)
        for point in points:
            p.drawEllipse(point, 2, 2)
        p.setBrush(Qt.NoBrush)
    p.setRenderHint(QPainter.Antialiasing, False)


def draw_tip(p, text, at, width):
    """A label next to the mouse."""
    wide = QFontMetrics(p.font()).horizontalAdvance(text) + 16
    left = at.x() + 12
    if left + wide > width:
        left = max(0, at.x() - 12 - wide)
    tip = QRectF(left, max(2, at.y() - 30), wide, 22)
    p.fillRect(tip, SURFACE)
    p.setPen(AXIS)
    p.drawRect(tip)
    p.setPen(TEXT)
    p.drawText(tip, Qt.AlignCenter, text)


def time_steps(low, high, count):
    """Round values between low and high, and the step from one to the next."""
    rough = (high - low) / max(1, count)
    base = 10 ** math.floor(math.log10(rough))
    step = next(base * m for m in (1, 2, 5, 10, 20) if base * m >= rough)
    return [k * step for k in range(math.ceil(low / step - 1e-9), math.floor(high / step + 1e-9) + 1)], step


class TimePlot(QWidget):
    """What the graphs have in common: zooming and moving along the time line, in seconds."""
    LEFT, RIGHT, TOP, BOTTOM = 92, 20, 14, 30

    def __init__(self):
        super().__init__()
        self.setMouseTracking(True)
        self.setFocusPolicy(Qt.StrongFocus)
        self.start, self.span, self.whole = 0.0, 1.0, (0.0, 1.0)
        self.cursor = self.drag = None
        self.marks = (None, None)                        # in and out

    def set_marks(self, start, stop):
        self.marks = start, stop
        self.update()

    def draw_marks(self, p, box):
        """Darken what is outside the in and out points."""
        found = [(self.at_x(m), label) for m, label in zip(self.marks, ("In", "Out")) if m is not None]
        for x, label in found:
            edge = min(max(x, box.left()), box.right())
            p.fillRect(QRectF(box.left(), box.y(), edge - box.left(), box.height()) if label == "In" else
                       QRectF(edge, box.y(), box.right() - edge, box.height()), OUTSIDE)
        for x, label in found:
            if box.left() - 1 <= x <= box.right() + 1:
                p.setPen(QPen(MARK, 2))
                p.drawLine(QLineF(x, box.y(), x, box.bottom()))
                # On the outer side, so that they stay readable however close the points are
                flag = QRectF(x - 30 if label == "In" else x, box.y(), 30, 16)
                p.fillRect(flag, MARK)
                p.setPen(SURFACE)
                p.drawText(flag, Qt.AlignCenter, label)

    def wide(self):
        return max(1, self.width() - self.LEFT - self.RIGHT)

    def at_x(self, v):
        return self.LEFT + (v - self.start) / self.span * self.wide()

    def set_whole(self, whole):
        if whole != self.whole:
            self.whole = whole
            self.fit()
        self.update()

    def fit(self):
        self.start, self.span = self.whole[0], max(1e-6, self.whole[1] - self.whole[0])
        self.update()

    def zoom(self, factor, x=None):
        at = 0.5 if x is None else min(max((x - self.LEFT) / self.wide(), 0), 1)
        anchor = self.start + at * self.span
        self.span = min(max(self.span * factor, 1e-5), max(1e-6, self.whole[1] - self.whole[0]))
        self._place(anchor - at * self.span)

    def _place(self, start):
        self.start = min(max(start, self.whole[0]), max(self.whole[0], self.whole[1] - self.span))
        self.update()

    def show_time(self, seconds):
        """Move there, unless it is in sight."""
        if not self.start <= seconds <= self.start + self.span:
            self._place(seconds - self.span / 2)

    def wheelEvent(self, event):
        self.zoom(0.8 ** (event.angleDelta().y() / 120), event.position().x())
        event.accept()

    def mousePressEvent(self, event):
        if event.button() == Qt.LeftButton:
            self.drag = event.position(), self.start

    def mouseMoveEvent(self, event):
        self.cursor = event.position()
        if self.drag:
            moved = event.position().x() - self.drag[0].x()
            if abs(moved) > 4 or self.start != self.drag[1]:
                self._place(self.drag[1] - moved / self.wide() * self.span)
        self.update()

    def mouseReleaseEvent(self, event):
        if event.button() != Qt.LeftButton or not self.drag:
            return
        pressed, self.drag = self.drag[0], None
        if (event.position() - pressed).manhattanLength() <= 4:              # else it was a drag
            self.pick(pressed)

    def mouseDoubleClickEvent(self, event):
        self.fit()

    def leaveEvent(self, event):
        self.cursor = None
        self.update()

    def pick(self, at):
        pass

    def draw_times(self, p, box):
        ticks, step = time_steps(self.start, self.start + self.span, box.width() / 110)
        digits = max(0, -math.floor(math.log10(step) + 1e-9))
        for v in ticks:
            p.setPen(GRID)
            p.drawLine(QLineF(self.at_x(v), box.y(), self.at_x(v), box.bottom()))
            p.setPen(MUTED)
            p.drawText(QRectF(self.at_x(v) - 50, box.bottom() + 6, 100, 18), Qt.AlignCenter, f"{v:.{digits}f} s")


class TimingPlot(TimePlot):
    """One measured quantity over the length of the capture."""
    picked = Signal(int)                     # a point was clicked: its number
    LEFT, RIGHT, TOP, BOTTOM = 92, 20, 14, 30

    def __init__(self):
        super().__init__()
        self.setMinimumHeight(160)
        self.x = self.y = np.zeros(0)
        self.events, self.dots, self.empty, self.chosen = [], False, "", None
        self.low, self.high = 0.0, 1.0                   # what the height stands for

    def show_data(self, x, y, events, whole, dots=False, empty=""):
        """x in seconds, y in nanoseconds; events are (seconds, text)."""
        self.x, self.y, self.events, self.dots, self.empty = x, y, events, dots, empty
        self.chosen = None
        self.set_whole(whole)

    def at_y(self, v):
        high = max(10, self.height() - self.TOP - self.BOTTOM)
        return self.TOP + high - (v - self.low) / (self.high - self.low) * high

    def _visible(self):
        return (max(0, int(np.searchsorted(self.x, self.start)) - 1),
                min(len(self.x), int(np.searchsorted(self.x, self.start + self.span, "right")) + 1))

    def nearest(self, at):
        """The number of the point at a place: the closest one, if any is about there,
        or else the one nearest in time."""
        a, b = self._visible()
        if a >= b:
            return None
        dx, dy = self.at_x(self.x[a:b]) - at.x(), self.at_y(self.y[a:b]) - at.y()
        near = np.abs(dx) <= 8
        return a + int((np.where(near, dx * dx + dy * dy, np.inf) if near.any() else np.abs(dx)).argmin())

    def pick(self, at):
        k = self.nearest(at)
        if k is not None:
            self.choose(k)

    def choose(self, k):
        self.chosen = k
        self.show_time(float(self.x[k]))
        self.update()
        self.picked.emit(k)

    def keyPressEvent(self, event):
        step = {Qt.Key_Left: -1, Qt.Key_Right: 1}.get(event.key())
        if step is None or not len(self.x):
            super().keyPressEvent(event)
            return
        k = self._visible()[0] if self.chosen is None else self.chosen + step
        self.choose(min(max(k, 0), len(self.x) - 1))

    def paintEvent(self, event):
        p = QPainter(self)
        p.fillRect(self.rect(), SURFACE)
        box = QRectF(self.LEFT, self.TOP, max(10, self.wide()),
                     max(10, self.height() - self.TOP - self.BOTTOM))
        p.fillRect(box, LANE)
        a, b = self._visible()
        x, y = self.x[a:b], self.y[a:b]
        if not len(x):
            p.setPen(MUTED)
            p.drawText(box, Qt.AlignCenter | Qt.TextWordWrap, self.empty if not len(self.x) else "")
            return
        low, high = float(y.min()), float(y.max())
        room = max((high - low) * 0.08, 1.0, abs(high) * 1e-9)
        self.low, self.high = low, high = low - room, high + room
        at_x, at_y = self.at_x, self.at_y
        ticks, step = time_steps(low, high, box.height() / 44)
        unit, name = next(((u, n) for u, n in ((1e9, "s"), (1e6, "ms"), (1e3, "µs"), (1, "ns"))
                           if max(abs(low), abs(high)) >= u), (1, "ns"))
        digits = max(0, -math.floor(math.log10(step / unit) + 1e-9))
        for v in ticks:
            p.setPen(AXIS if abs(v) < step / 1e6 else GRID)
            p.drawLine(QLineF(box.x(), at_y(v), box.right(), at_y(v)))
            p.setPen(MUTED)
            p.drawText(QRectF(0, at_y(v) - 9, self.LEFT - 8, 18), Qt.AlignRight | Qt.AlignVCenter,
                       f"{v / unit:.{digits}f} {name}")
        self.draw_times(p, box)
        p.save()
        p.setClipRect(box)
        draw_series(p, box, x, y, self.start, self.span, at_x, at_y, self.dots)
        for when, _ in self.events:
            p.setPen(QPen(EVENT, 1, Qt.DashLine))
            p.drawLine(QLineF(at_x(when), box.y(), at_x(when), box.bottom()))
        self.draw_marks(p, box)
        if self.chosen is not None:
            place = QPointF(at_x(self.x[self.chosen]), at_y(self.y[self.chosen]))
            p.setPen(QPen(TEXT, 1))
            p.drawLine(QLineF(place.x(), box.y(), place.x(), box.bottom()))
            p.setRenderHint(QPainter.Antialiasing)
            p.setBrush(TEXT)
            p.drawEllipse(place, 4, 4)
            p.setRenderHint(QPainter.Antialiasing, False)
        p.restore()
        if not self.cursor or self.drag or not box.contains(self.cursor):
            return
        k = self.nearest(self.cursor)
        p.setPen(QPen(TEXT, 1))
        p.setBrush(Qt.NoBrush)
        p.drawEllipse(QPointF(at_x(self.x[k]), at_y(self.y[k])), 5, 5)
        near = [t for when, t in self.events if abs(at_x(when) - self.cursor.x()) < 6]
        draw_tip(p, near[0] if near else f"{self.x[k]:.6f} s   {duration(float(self.y[k]), True)}",
                 self.cursor, self.width())


class TimeLine(TimePlot):
    """PTP and every stream above each other, with whatever went wrong."""
    picked = Signal(object, object)          # a Problem, or (file, offset, time)
    LEFT, RIGHT, TOP, BOTTOM, ROW = 250, 20, 4, 28, 46
    COLOURS = {"loss": "#d03b3b", "damage": "#d03b3b", "time": "#fab219", "pause": "#c3c2b7", "clock": "#fab219"}

    def __init__(self):
        super().__init__()
        self.timing, self.rows, self.moment = None, [], None

    def set_timing(self, t):
        """Each row: (name, stream or None for PTP, seconds, nanoseconds, start, end, problems)."""
        self.timing, self.rows, self.moment = t, [], None
        if not t:
            return
        by_stream = {}
        for problem in t.problems:
            by_stream.setdefault(id(problem.stream), []).append(problem)
        if t.basis.messages:
            first = last = -1e9                          # out of sight, if there are none in focus
            if t.messages:
                first, last = ((t.messages[k].time - t.start) / 1e9 for k in (0, -1))
            x = y = np.zeros(0)
            if t.reference is not None:
                x, y = (t.times - t.start) / 1e9, t.raw_offsets
                if len(x) >= 8:                          # without the steady drift
                    half = len(x) // 2
                    rates = (y[half:] - y[:-half]) / np.maximum(1e-9, x[half:] - x[:-half])
                    y = y - np.median(rates) * (x - x[0])
                y = y - np.median(y)
            self.rows.append(("PTP", None, x, y, first, last, by_stream.get(id(None), [])))
        for row in t.rows:
            s = row["stream"]
            first, last = ((int(v) - t.start) / 1e9 for v in (s.packet_time.min(), s.packet_time.max()))
            x, y = (row["times"] - t.start) / 1e9, row["late"] * 1e9
            if row["rate"] is not None:
                y = y + row["rate"] * 1e3 * (x - x[:1])
            order = np.argsort(x, kind="stable")
            y = y - np.median(y) if len(y) else y
            self.rows.append((t.name(s), s, x[order], y[order], first, last,
                              by_stream.get(id(s), [])))
            row["order"] = order
        self.setMinimumHeight(self.TOP + self.BOTTOM + self.ROW * len(self.rows))
        self.whole = (0.0, 0.0)
        self.set_whole(t.range())

    def set_moment(self, time):
        self.moment = time
        if time is not None and self.timing:
            self.show_time((time - self.timing.start) / 1e9)
        self.update()

    def _under(self, at):
        """(row, Problem or None) at a place."""
        k = int((at.y() - self.TOP) // self.ROW)
        if not 0 <= k < len(self.rows) or at.x() < self.LEFT - 4:
            return None, None
        row = self.rows[k]
        best = min(row[6], key=lambda q: abs(self.at_x((q.time - self.timing.start) / 1e9) - at.x()), default=None)
        if best and abs(self.at_x((best.time - self.timing.start) / 1e9) - at.x()) > 5:
            best = None
        return row, best

    def pick(self, at):
        row, problem = self._under(at)
        if row is None:
            return
        if problem:
            self.picked.emit(problem, None)
            return
        seconds, (_, stream, x, *_) = self.start + (at.x() - self.LEFT) / self.wide() * self.span, row
        if stream is None:
            if not self.timing.messages:
                return
            if len(x):
                m = self.timing.syncs[int(np.abs(x - seconds).argmin())]
            else:
                m = min(self.timing.messages, key=lambda m: abs(m.time - self.timing.start - seconds * 1e9))
            self.picked.emit(None, (m.file, m.offset, m.time))
            return
        wanted = self.timing.start + int(seconds * 1e9)
        k = int(np.abs(stream.packet_time - wanted).argmin())
        self.picked.emit(None, (stream.file, int(stream.packet_off[k]), int(stream.packet_time[k])))

    def paintEvent(self, event):
        p = QPainter(self)
        p.fillRect(self.rect(), SURFACE)
        if not self.rows:
            return
        t, right = self.timing, self.LEFT + self.wide()
        whole = QRectF(self.LEFT, self.TOP, self.wide(), self.ROW * len(self.rows))
        for n, (name, stream, x, y, first, last, problems) in enumerate(self.rows):
            top = self.TOP + n * self.ROW
            p.fillRect(QRectF(self.LEFT, top + 2, self.wide(), self.ROW - 4), LANE)
            p.setPen(TEXT)
            metrics = QFontMetrics(p.font())
            p.drawText(QRectF(10, top + 4, self.LEFT - 20, 18), Qt.AlignVCenter,
                       metrics.elidedText(name, Qt.ElideMiddle, self.LEFT - 20))
            p.setPen(MUTED)
            count = (f"{len(problems):,} event{'s' * (len(problems) != 1)}" if problems else
                     "nothing captured" if last < 0 else "nothing unusual")
            p.drawText(QRectF(10, top + 22, self.LEFT - 20, 18), Qt.AlignVCenter, count)
        self.draw_times(p, whole)
        p.setClipRect(QRectF(self.LEFT, 0, self.wide(), self.height()))
        for n, (name, stream, x, y, first, last, problems) in enumerate(self.rows):
            top = self.TOP + n * self.ROW
            a, b = max(self.LEFT, self.at_x(first)), min(right, self.at_x(last))
            bar = QRectF(a, top + self.ROW - 10, max(2.0, b - a), 5)
            if b >= self.LEFT and a <= right:
                p.fillRect(bar, QColor("#24568f"))
            i = max(0, int(np.searchsorted(x, self.start)) - 1)
            j = min(len(x), int(np.searchsorted(x, self.start + self.span, "right")) + 1)
            if j > i:                                    # early or late, against the usual
                reach = max(float(np.abs(y[i:j]).max()), 2e4 if stream else 2e3)
                middle, half = top + 19, 14
                draw_series(p, whole, x[i:j], y[i:j], self.start, self.span, self.at_x,
                            lambda v: middle - v / reach * half)
            drawn = -9.0
            for q in problems:
                at = self.at_x((q.time - t.start) / 1e9)
                if self.LEFT - 2 <= at <= right + 2 and at > drawn + 1:
                    p.fillRect(QRectF(at - 1, top + 3, 3, self.ROW - 6), QColor(self.COLOURS[q.kind]))
                    drawn = at
        for when, _ in t.events:
            at = self.at_x((when - t.start) / 1e9)
            p.setPen(QPen(EVENT, 1, Qt.DashLine))
            p.drawLine(QLineF(at, whole.y(), at, whole.bottom()))
        self.draw_marks(p, whole)
        if self.moment is not None:
            at = self.at_x((self.moment - t.start) / 1e9)
            p.setPen(QPen(TEXT, 1))
            p.drawLine(QLineF(at, whole.y(), at, whole.bottom() + 4))
        p.setClipping(False)
        if not self.cursor or self.drag or not whole.contains(self.cursor):
            return
        row, problem = self._under(self.cursor)
        if row is None:
            return
        seconds = self.start + (self.cursor.x() - self.LEFT) / self.wide() * self.span
        if problem:
            text = f"{(problem.time - t.start) / 1e9:.6f} s   {problem.text}"
        elif len(row[2]) and row[4] <= seconds <= row[5]:
            k = int(np.abs(row[2] - seconds).argmin())
            text = f"{row[2][k]:.6f} s   {duration(float(row[3][k]), True)} from usual"
        else:
            text = f"{seconds:.6f} s"
        draw_tip(p, text, self.cursor, self.width())


class ProblemTable(QAbstractTableModel):
    HEADS = ("Time (s)", "From selected", "Where", "What happened")

    def __init__(self, parent):
        super().__init__(parent)
        self.timing, self.rows, self.moment = None, [], None

    def show(self, timing):
        self.beginResetModel()
        self.timing, self.rows, self.moment = timing, timing.problems if timing else [], None
        self.endResetModel()

    def set_moment(self, time):
        self.moment = time
        if self.rows:
            self.dataChanged.emit(self.index(0, 1), self.index(len(self.rows) - 1, 1))

    def rowCount(self, parent=None):
        return 0 if parent and parent.isValid() else len(self.rows)

    def columnCount(self, parent=None):
        return len(self.HEADS)

    def headerData(self, section, orientation, role=Qt.DisplayRole):
        if role == Qt.DisplayRole and orientation == Qt.Horizontal:
            return self.HEADS[section]
        return None

    def data(self, index, role=Qt.DisplayRole):
        q, column = self.rows[index.row()], index.column()
        if role == Qt.TextAlignmentRole and column < 2:
            return int(Qt.AlignRight | Qt.AlignVCenter)
        if role != Qt.DisplayRole:
            return None
        if column == 0:
            return f"{(q.time - self.timing.start) / 1e9:.6f}"
        if column == 1:
            return "" if self.moment is None else duration(q.time - self.moment, True) if q.time != self.moment else "0"
        if column == 2:
            return self.timing.name(q.stream) if q.stream else "PTP"
        return q.text


class PtpTable(AncTable):
    HEADS = ("Time (s)", "Message", "Domain", "From", "Sequence", "Content")

    def data(self, index, role=Qt.DisplayRole):
        if role == Qt.DisplayRole:
            return super().data(index, role)
        if role == Qt.TextAlignmentRole and index.column() in (0, 4):
            return int(Qt.AlignRight | Qt.AlignVCenter)
        return None


class StreamTable(QAbstractTableModel):
    """How each media stream relates to PTP."""
    HEADS = ("Stream", "Result", "Sent after timestamp", "Clock rate", "Arrival jitter", "Longest gap",
             "Frame grid")
    HELP = ("", "", "Time between a packet's RTP timestamp and the moment it was captured (median)",
            "Speed of the stream's timestamps compared with the reference, and how sure that is",
            "How much the delay after the timestamp varies, peak to peak",
            "Longest time between two packets",
            "Distance of the video timestamps from whole frames counted since the PTP epoch")

    def __init__(self, parent):
        super().__init__(parent)
        self.rows = []

    def show(self, rows):
        self.beginResetModel()
        self.rows = rows
        self.endResetModel()

    def rowCount(self, parent=None):
        return 0 if parent and parent.isValid() else len(self.rows)

    def columnCount(self, parent=None):
        return len(self.HEADS)

    def headerData(self, section, orientation, role=Qt.DisplayRole):
        if orientation == Qt.Horizontal and role in (Qt.DisplayRole, Qt.ToolTipRole):
            return (self.HEADS if role == Qt.DisplayRole else self.HELP)[section]
        return None

    def data(self, index, role=Qt.DisplayRole):
        row = self.rows[index.row()]
        if role == Qt.ToolTipRole and index.column() == 1:
            return row["verdict"]
        if role != Qt.DisplayRole:
            return None
        mark = {"ok": "✓ ", "warn": "⚠ "}.get(row["level"], "")
        rate = "too short to tell"
        if row["rate"] is not None:
            rate = f"{row['rate']:+.2f} ppm (±{row['error']:.2f})"
        return (row["name"], mark + row["verdict"],
                duration(row["delay"] * 1e9) if row["aligned"] else "–", rate,
                duration(row["jitter"] * 1e9) if row["jitter"] is not None else "–",
                duration(row["gap"]),
                "–" if row["grid"] is None else "on it" if abs(row["grid"]) < 2e4
                else duration(row["grid"], True) + " off")[index.column()]


class TimingView(QWidget):
    """What the capture shows about time: the PTP clocks, and who follows them."""
    chosen = Signal(object, object, object)  # file, offset and time of a packet to look at
    opened = Signal(object, object)          # stream and offset of one to show in its stream

    def __init__(self):
        super().__init__()
        self.stream, self.position, self.timing = None, 0, None      # it is no stream itself
        self.moment = self.packet = None                 # the time looked at, and its (file, offset)
        self.point = lambda k: None                      # the packet behind a point of the graph
        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)
        self.overview = QTextEdit()
        self.overview.setReadOnly(True)
        self.tabs.addTab(self.overview, "Overview")

        self.line = TimeLine()
        self.line.picked.connect(self._picked)
        area = QScrollArea()
        area.setWidgetResizable(True)
        area.setFrameShape(QFrame.NoFrame)
        area.setWidget(self.line)
        self.problem_model = ProblemTable(self)
        self.problems = self._table(self.problem_model, (96, 110, 260))
        self.problems.selectionModel().currentRowChanged.connect(self._problem)
        self.problems.doubleClicked.connect(lambda index: self._open(self.problem_model.rows[index.row()]))
        split = QSplitter(Qt.Vertical)
        split.addWidget(area)
        split.addWidget(self.problems)
        split.setSizes([380, 260])
        split.setStretchFactor(0, 1)
        self.line_page = split
        self.tabs.addTab(split, "Timeline")

        self.model = StreamTable(self)
        self.table = self._table(self.model, (160, 300, 136, 140, 96, 88))
        self.table.doubleClicked.connect(self._plot_row)
        self.tabs.addTab(self.table, "Streams")

        graph = QWidget()
        layout = QVBoxLayout(graph)
        layout.setContentsMargins(0, 4, 0, 0)
        top = QHBoxLayout()
        top.addWidget(QLabel("  Show "))
        self.choice = QComboBox()
        self.choice.setSizeAdjustPolicy(QComboBox.AdjustToContents)
        self.choice.currentIndexChanged.connect(lambda _: self._plot())
        top.addWidget(self.choice)
        self.note = QLabel()
        top.addWidget(self.note, 1)
        layout.addLayout(top)
        self.plot = TimingPlot()
        self.plot.picked.connect(lambda k: self._look(*self.point(k)))
        layout.addWidget(self.plot, 1)
        self.graph_page = graph
        self.tabs.addTab(graph, "Graph")

        messages = QWidget()
        layout = QVBoxLayout(messages)
        layout.setContentsMargins(0, 4, 0, 0)
        top = QHBoxLayout()
        top.addWidget(QLabel("  Show "))
        self.kinds = QComboBox()
        self.kinds.setSizeAdjustPolicy(QComboBox.AdjustToContents)
        self.kinds.currentIndexChanged.connect(lambda _: self._filter())
        top.addWidget(self.kinds)
        top.addStretch(1)
        layout.addLayout(top)
        self.list_model = PtpTable(self)
        self.list = self._table(self.list_model, (96, 130, 60, 250, 76))
        self.list.selectionModel().currentRowChanged.connect(self._chosen)
        self.details = QPlainTextEdit()
        self.details.setReadOnly(True)
        self.details.setFont(QFontDatabase.systemFont(QFontDatabase.FixedFont))
        self.details.setLineWrapMode(QPlainTextEdit.NoWrap)
        split = QSplitter(Qt.Vertical)
        split.addWidget(self.list)
        split.addWidget(self.details)
        split.setSizes([400, 250])
        layout.addWidget(split, 1)
        self.messages_page = messages
        self.tabs.addTab(messages, "Messages")

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(self.tabs)

    def _table(self, model, widths):
        table = QTableView()
        table.setModel(model)
        table.setSelectionBehavior(QAbstractItemView.SelectRows)
        table.setSelectionMode(QAbstractItemView.SingleSelection)
        table.setWordWrap(False)
        table.setShowGrid(False)
        table.setAlternatingRowColors(True)
        table.verticalHeader().hide()
        table.verticalHeader().setDefaultSectionSize(22)
        header = table.horizontalHeader()
        header.setStretchLastSection(True)
        header.setHighlightSections(False)
        header.setDefaultAlignment(Qt.AlignLeft | Qt.AlignVCenter)
        for column, width in enumerate(widths):
            table.setColumnWidth(column, width)
        return table

    def set_timing(self, timing):
        self.timing, self.moment, self.packet = timing, None, None
        self.line.set_timing(timing)
        self.problem_model.show(timing)
        self.details.clear()
        self.model.show(timing.rows if timing else [])
        self.overview.setHtml(self._page() if timing else "")
        for box in (self.choice, self.kinds):
            box.blockSignals(True)
            box.clear()
        if timing:
            if timing.reference is not None:
                self.choice.addItem("Capture clock against PTP", "clock")
                self.choice.addItem("Sync arrival variation", "noise")
            if timing.delay_requests:
                self.choice.addItem("Network delay to the clock", "path")
            for row in timing.rows:
                if row["aligned"]:
                    self.choice.addItem(f"{timing.name(row['stream'])}: sent after timestamp", row)
            self.kinds.addItem("All messages", None)
            for kind, n in sorted(Counter(m.kind for m in timing.messages).items()):
                self.kinds.addItem(f"{PTP_KINDS[kind]}  ({n:,})", kind)
        for box in (self.choice, self.kinds):
            box.blockSignals(False)
        self.tabs.setTabVisible(self.tabs.indexOf(self.messages_page), bool(timing and timing.messages))
        self._plot()
        self._filter()
        self.tabs.setCurrentIndex(0)

    def _page(self):
        t, out = self.timing, ["<style>p { margin: 3px 0; } h3 { margin: 14px 0 4px 0; }</style>"]
        marks = {"warn": "⚠", "ok": "✓", "info": "•"}
        if t.whole:
            out.append("<p>Only packets captured in the timeframe in focus count here. Just the relation of the "
                       "capture clock to PTP, which stream timing is judged by, is still taken from the whole "
                       "capture.</p>")
        out.append("<h3>Findings</h3>")
        order = sorted(t.findings, key=lambda f: ("warn", "info", "ok").index(f[0]))
        if t.reference is not None and not any(level == "warn" for level, _ in order):
            order.insert(0, ("ok", "No problems found."))
        out += [f"<p>{marks[level]}&nbsp; {html.escape(text)}</p>" for level, text in order]
        if t.several:
            out.append("<h3>Files</h3>")
            out += [f"<p>{html.escape(c.name)}: {html.escape(c.how[:1].lower() + c.how[1:])}.</p>"
                    for c in t.captures]
        if t.clock_text:
            out.append("<h3>Capture clock</h3>")
            out += [f"<p>{html.escape(text)}</p>" for text in t.clock_text]
            now = int(t.times[0]) - t.base + int(t.path or 0)
            out.append(f"<p>PTP time at the first Sync: {tai_text(now)}</p>")
        if t.delay_requests:
            out.append(f"<p>Network delay between here and the clock: {duration(t.path)} (median of "
                       f"{len(t.delay_values):,} measurements)</p>")
        for s, a in t.grandmasters():
            rows = "".join(f"<tr><td>{html.escape(k)}&nbsp;&nbsp;&nbsp;</td><td>{html.escape(v)}</td></tr>"
                           for k, v in t.clock_lines(s, a))
            out.append(f"<h3>Grandmaster {clock_name(a.grandmaster)}</h3><table>{rows}</table>")
        if t.events:
            out.append("<h3>Events</h3>")
            out += [f"<p>{(when - t.start) / 1e9:.3f} s&nbsp;&nbsp; {html.escape(text)}</p>"
                    for when, text in sorted(t.events)]
        return "".join(out)

    def _plot(self):
        t, what = self.timing, self.choice.currentData()
        self.note.clear()
        source = []
        if not t or what is None:
            self.plot.show_data(np.zeros(0), np.zeros(0), [], (0.0, 1.0),
                                empty="There is nothing to compare: no usable PTP, and no stream that fits "
                                      "the capture clock.")
            return
        events = [((when - t.start) / 1e9, text) for when, text in t.events]
        dots = False
        if what == "clock":
            x, y, source = t.times, t.offsets - t.offsets[0], t.syncs
            self.note.setText("   Change of the capture computer's clock against PTP since the first Sync")
        elif what == "noise":
            x, y, dots, source = t.times, t.raw_offsets - t.offsets, True, t.syncs
            self.note.setText("   Each Sync, early or late compared with its neighbours")
        elif what == "path":
            x, y, dots, source = t.delay_times, t.delay_values, True, t.delay_requests
            self.note.setText("   From Delay_Req and Delay_Resp pairs")
        else:
            x, y = what["times"], what["late"] * 1e9
            self.note.setText("   Time from each RTP timestamp to the capture of its first packet")
        order = np.argsort(x, kind="stable")

        def point(k):
            i = int(order[k])
            if source:
                return source[i].file, source[i].offset, source[i].time
            return what["stream"].file, int(what["off"][i]), int(x[i])
        self.point = point
        self.plot.show_data((x[order] - t.start) / 1e9, y[order], events,
                            t.range(), dots, "There is no beginning of a frame in this timeframe.")

    def _plot_row(self, index):
        k = self.choice.findData(self.model.rows[index.row()])
        if k >= 0:
            self.choice.setCurrentIndex(k)
            self.tabs.setCurrentWidget(self.graph_page)

    def _filter(self):
        t, kind = self.timing, self.kinds.currentData()
        rows = [m for m in t.messages if kind is None or m.kind == kind] if t else []
        self.list_model.show(t, rows)
        if rows:
            self.list.selectRow(0)

    def _chosen(self, index, _=None):
        if index.isValid() and self.timing:
            m = self.list_model.rows[index.row()]
            self.details.setPlainText("\n".join(self.timing.details(m)))
            if self.tabs.currentWidget() is self.messages_page:      # not while it is being filled
                self.packet = m.file, m.offset
                self.set_moment(m.time)
                self.chosen.emit(m.file, m.offset, None)

    # Looking at a moment: a point of a graph, a problem, or a message
    def set_moment(self, time):
        self.moment = time
        self.line.set_moment(time)
        self.problem_model.set_moment(time)

    def _look(self, file, offset, time):
        self.packet = file, offset
        self.set_moment(time)
        self.chosen.emit(file, offset, time)

    def _picked(self, problem, place):
        if problem:
            row = next(k for k, q in enumerate(self.problem_model.rows) if q is problem)
            self.problems.selectRow(row)                 # which leads to _problem
            self.problems.scrollTo(self.problem_model.index(row, 0))
        else:
            self.problems.selectionModel().clear()
            self._look(*place)

    def _problem(self, index, _=None):
        if not index.isValid() or not self.timing:
            return
        q = self.problem_model.rows[index.row()]
        if q.stream:
            self._look(q.stream.file, q.packet, q.time)
        elif q.packet:
            self._look(q.packet.file, q.packet.offset, q.time)

    def _open(self, q):
        if q.stream:
            self.opened.emit(q.stream, q.packet)
        elif q.packet:
            self.show_message(q.packet)

    def show_message(self, m):
        """Select a PTP message in the list."""
        self.kinds.setCurrentIndex(0)
        m = next((o for o in self.list_model.rows if o is m or (o.kind, o.port, o.sequence, o.body)
                  == (m.kind, m.port, m.sequence, m.body)), None)       # or its copy from another file
        if m is not None:
            self.tabs.setCurrentWidget(self.messages_page)
            row = next(k for k, o in enumerate(self.list_model.rows) if o is m)
            self.list.selectRow(row)
            self.list.scrollTo(self.list_model.index(row, 0), QAbstractItemView.PositionAtCenter)

    def _graph(self):
        return self.line if self.tabs.currentWidget() is self.line_page else self.plot

    def zoom(self, factor):
        self._graph().zoom(factor)

    def fit(self):
        self._graph().fit()


class PacketPanel(QWidget):
    """One packet, field by field, with its bytes."""
    wanted = Signal(object, object)          # file and offset of another packet to show
    opened = Signal(object)                  # the Packet, to be shown where it belongs

    def __init__(self):
        super().__init__()
        self.packet = None
        self.title = QLabel("Click a point on a graph, or pick a place in a stream")
        self.title.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.back, self.on = QPushButton("◀ Previous"), QPushButton("Next ▶")
        self.back.setToolTip("The packet before this one in the same stream")
        self.on.setToolTip("The packet after this one in the same stream")
        self.back.clicked.connect(lambda: self._step(-1))
        self.on.clicked.connect(lambda: self._step(1))
        self.show_button = QPushButton("Show in stream")
        self.show_button.clicked.connect(lambda: self.packet and self.opened.emit(self.packet))
        self.copy_button = QPushButton("Copy")
        self.copy_button.setToolTip("Copy everything shown here as text")
        self.copy_button.clicked.connect(lambda: QApplication.clipboard().setText(self.packet.text()))
        top = QHBoxLayout()
        top.setContentsMargins(6, 4, 6, 0)
        top.addWidget(self.title, 1)
        for button in (self.back, self.on, self.show_button, self.copy_button):
            button.setFocusPolicy(Qt.NoFocus)
            top.addWidget(button)
        self.tree = QTreeWidget()
        self.tree.setHeaderHidden(True)
        self.tree.setColumnCount(2)
        self.tree.setColumnWidth(0, 220)
        self.tree.setUniformRowHeights(True)
        self.tree.currentItemChanged.connect(self._mark)
        self.hex = QPlainTextEdit()
        self.hex.setReadOnly(True)
        self.hex.setFont(QFontDatabase.systemFont(QFontDatabase.FixedFont))
        self.hex.setLineWrapMode(QPlainTextEdit.NoWrap)
        split = QSplitter()
        split.addWidget(self.tree)
        split.addWidget(self.hex)
        split.setSizes([620, 560])
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addLayout(top)
        layout.addWidget(split, 1)
        self.closed = {"Ethernet", "IPv4", "IPv6", "UDP"}                    # parts shown folded up
        self.tree.itemExpanded.connect(lambda item: self.closed.discard(item.text(0)))
        self.tree.itemCollapsed.connect(lambda item: self.closed.add(item.text(0)))
        self.show_packet(None)

    def show_packet(self, packet):
        self.packet = packet
        for button in (self.back, self.on, self.show_button, self.copy_button):
            button.setEnabled(packet is not None)
        chosen, top = self.tree.currentItem(), self.tree.verticalScrollBar().value()
        chosen = (chosen.parent().text(0) if chosen.parent() else None, chosen.text(0)) if chosen else None
        self.tree.blockSignals(True)
        self.tree.clear()
        self.hex.clear()
        self.hex.setExtraSelections([])
        if packet is None:
            self.title.setText("Click a point on a graph, or pick a place in a stream")
            self.tree.blockSignals(False)
            return
        self.title.setText(packet.title())
        self.back.setEnabled(packet.step(-1) is not None)
        self.on.setEnabled(packet.step(1) is not None)
        self.show_button.setEnabled(bool(packet.stream or packet.message))
        self.show_button.setText("Show in message list" if packet.message else "Show in stream")
        again = None
        for title, start, length, fields in packet.sections:
            part = QTreeWidgetItem([title])
            part.setData(0, Qt.UserRole, (start, length))
            self.tree.addTopLevelItem(part)
            part.setFirstColumnSpanned(True)
            if chosen == (None, title):
                again = part
            for name, value, start, length in fields:
                item = QTreeWidgetItem([name, value])
                item.setData(0, Qt.UserRole, (start, length))
                item.setToolTip(1, value)
                part.addChild(item)
                if chosen == (title, name):
                    again = item
            part.setExpanded(title not in self.closed)
        self.hex.setPlainText("\n".join(packet.hex_lines()))
        if again:                                        # stay on the same field
            self.tree.setCurrentItem(again)
            self._mark(again)
        self.tree.verticalScrollBar().setValue(top)
        self.tree.blockSignals(False)

    def _step(self, count):
        offset = self.packet.step(count)
        if offset is not None:
            self.wanted.emit(self.packet.file, offset)

    def _mark(self, item, _=None):
        """Highlight the bytes of a field."""
        start, length = item.data(0, Qt.UserRole) if item else (0, 0)
        end, marks = min(start + length, len(self.packet.data) if self.packet else 0), []
        while start < end:
            line, column = divmod(start, 16)
            count = min(16 - column, end - start)
            block = self.hex.document().findBlockByNumber(line)
            for at, size in ((6 + 3 * column, 3 * count - 1), (55 + column, count)):
                mark = QTextEdit.ExtraSelection()
                mark.cursor = QTextCursor(block)
                mark.cursor.setPosition(block.position() + at)
                mark.cursor.setPosition(block.position() + at + size, QTextCursor.KeepAnchor)
                mark.format.setBackground(QColor("#2f5f95"))
                mark.format.setForeground(TEXT)
                marks.append(mark)
            start += count
        self.hex.setExtraSelections(marks)
        if marks:
            view = QTextCursor(marks[0].cursor)
            view.clearSelection()
            self.hex.setTextCursor(view)


class FilesDialog(QDialog):
    """The open files, and how each is placed on the common time line."""
    MODES = (("Automatic", "auto"), ("Its own capture times", "clock"),
             ("By its streams’ timestamps", "streams"), ("By hand", "hand"))

    def __init__(self, captures, start, parent):
        super().__init__(parent)
        self.setWindowTitle("Files")
        self.resize(1060, 340)
        self.captures = list(captures)
        self.table = QTableWidget(len(captures), 6)
        self.table.setHorizontalHeaderLabels(["File", "Starts at", "Length", "Holds", "Placed", "Moved by (ms)"])
        self.table.verticalHeader().hide()
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.horizontalHeader().setHighlightSections(False)
        self.choices, self.moves = [], []
        for row, c in enumerate(captures):
            streams, messages = len(c.media()), len(c.messages)
            holds = [f"{streams} stream{'s' * (streams != 1)}"] if streams else []
            holds += [f"{messages:,} PTP messages"] if messages else []
            for column, text in enumerate((c.name, f"{(c.aligned(c.first) - start) / 1e9:.6f} s",
                                           duration(c.last - c.first), ", ".join(holds) or "nothing to show")):
                item = QTableWidgetItem(text)
                item.setToolTip(c.path if column == 0 else text)
                self.table.setItem(row, column, item)
            box, move = QComboBox(), QDoubleSpinBox()
            for text, mode in self.MODES:
                box.addItem(text, mode)
            box.setCurrentIndex(box.findData(c.mode))
            move.setRange(-1e12, 1e12)
            move.setDecimals(6)
            move.setButtonSymbols(QDoubleSpinBox.NoButtons)
            move.setValue(int(c.shift(c.first)) / 1e6)
            move.setEnabled(c.mode == "hand")
            box.currentIndexChanged.connect(lambda _, b=box, m=move: m.setEnabled(b.currentData() == "hand"))
            box.currentIndexChanged.connect(self._tell)
            self.choices.append(box)
            self.moves.append(move)
            self.table.setCellWidget(row, 4, box)
            self.table.setCellWidget(row, 5, move)
        for column, width in enumerate((250, 120, 90, 200, 210, 130)):
            self.table.setColumnWidth(column, width)
        self.table.currentCellChanged.connect(lambda *_: self._tell())
        self.note = QLabel()
        self.note.setWordWrap(True)
        self.remove = QPushButton("Close this file")
        self.remove.clicked.connect(self._remove)
        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.addButton(self.remove, QDialogButtonBox.ResetRole)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout = QVBoxLayout(self)
        layout.addWidget(self.table, 1)
        layout.addWidget(self.note)
        layout.addWidget(buttons)
        self.table.selectRow(0)
        self._tell()

    def _tell(self, *_):
        row = self.table.currentRow()
        self.remove.setEnabled(len(self.captures) > 1 and row >= 0)
        if row < 0:
            return
        c, mode = self.captures[row], self.choices[row].currentData()
        self.note.setText(f"{c.name}:  " + (c.how + "." if mode == c.mode and c.how else {
            "auto": "Matched by the packets or the PTP it shares with other files, or else by its capture times.",
            "clock": "Not moved. Right if all files were captured on one computer, or if the clocks agree.",
            "streams": "Moved so that its streams fit PTP time. This takes for granted that they follow PTP, "
                       "and is good to a few ms.",
            "hand": "Enter how far to move it; a positive number is later."}[mode]))

    def _remove(self):
        row = self.table.currentRow()
        self.table.removeRow(row)
        for part in (self.captures, self.choices, self.moves):
            del part[row]
        self._tell()

    def accept(self):
        for c, box, move in zip(self.captures, self.choices, self.moves):
            c.mode, c.by_hand = box.currentData(), round(move.value() * 1e6)
        super().accept()


class Task(QThread):
    """Runs job(progress) off the interface thread."""
    progressed = Signal(int)
    done = Signal(object)
    failed = Signal(str)

    def __init__(self, job, parent):
        super().__init__(parent)
        self.job = job

    def run(self):
        def progress(fraction):
            if self.isInterruptionRequested():
                raise Cancelled
            self.progressed.emit(int(fraction * 100))
        try:
            self.done.emit(self.job(progress))
        except Cancelled:
            pass
        except MemoryError:
            self.failed.emit("Not enough memory for this capture.")
        except Exception as error:
            self.failed.emit(str(error) or type(error).__name__)


class ExportDialog(QDialog):
    """Asks which channels to export, and into how many files."""

    def __init__(self, stream, span, parent):
        super().__init__(parent)
        self.setWindowTitle("Export WAV")
        self.marked = span                               # in and out points, or None
        self.stream, self.channels = stream, []
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("Channels to export, for example 1-4, 7"))
        self.text = QLineEdit()
        layout.addWidget(self.text)
        self.list = QListWidget()
        for c, peak in enumerate(stream.peak.tolist()):
            level = stream.data.get(c) or (f"peak {db(peak)} dBFS" if peak else "silent")
            item = QListWidgetItem(f"{stream.channel_name(c)}    {level}")
            item.setFlags(Qt.ItemIsEnabled | Qt.ItemIsUserCheckable | Qt.ItemIsSelectable)
            item.setCheckState(Qt.Unchecked)
            self.list.addItem(item)
        layout.addWidget(self.list, 1)
        row = QHBoxLayout()
        everything = list(range(stream.channels))
        active = [c for c in everything if stream.peak[c] > 0]
        for label, channels in (("All", everything), ("None", []), ("Not silent", active)):
            button = QPushButton(label)
            button.setAutoDefault(False)
            button.clicked.connect(lambda _=False, chosen=channels: self.choose(chosen))
            row.addWidget(button)
        layout.addLayout(row)
        self.single = QRadioButton("One file with all chosen channels")
        self.separate = QRadioButton("One mono file per channel")
        self.single.setChecked(True)
        layout.addWidget(self.single)
        layout.addWidget(self.separate)
        self.only_marked = QCheckBox("Only between the in and out points")
        self.only_marked.setChecked(span is not None)
        self.only_marked.setVisible(span is not None)
        self.only_marked.toggled.connect(lambda _: self._set(self.channels))
        layout.addWidget(self.only_marked)
        self.note = QLabel()
        self.note.setWordWrap(True)
        layout.addWidget(self.note)
        buttons = QDialogButtonBox(QDialogButtonBox.Cancel)
        self.go = buttons.addButton("Export…", QDialogButtonBox.AcceptRole)
        buttons.button(QDialogButtonBox.Cancel).setAutoDefault(False)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
        self.list.itemChanged.connect(lambda _: self.choose(
            [c for c in everything if self.list.item(c).checkState() == Qt.Checked]))
        self.text.textEdited.connect(self._typed)
        self.resize(380, 520)
        self.choose(everything)

    def span(self):
        return self.marked if self.only_marked.isChecked() else (0, self.stream.length)

    def choose(self, channels):
        self.text.setText(format_channels(channels))
        self._set(channels)

    def _typed(self, text):
        try:
            self._set(parse_channels(text, self.stream.channels))
        except ValueError:
            self.go.setEnabled(False)
            self.note.setText(f"Type channel numbers from 1 to {self.stream.channels}, "
                              "such as 1-4, 7.")

    def _set(self, channels):
        self.channels = channels
        chosen = set(channels)
        self.list.blockSignals(True)
        for c in range(self.list.count()):
            self.list.item(c).setCheckState(Qt.Checked if c in chosen else Qt.Unchecked)
        self.list.blockSignals(False)
        self.list.viewport().update()
        self.go.setEnabled(bool(channels))
        self.go.setDefault(True)                         # Qt drops this when it is disabled
        s = self.stream
        start, stop = self.span()
        size = len(channels) * s.pcm_bytes * (stop - start) / 1e6
        note = (f"{len(channels)} of {s.channels} channels · {s.pcm_bytes * 8}-bit · "
                f"{s.rate / 1000:g} kHz · {(stop - start) / s.rate:.2f} s · {size:,.1f} MB")
        if ((s.gaps[:, 0] < stop) & (s.gaps[:, 1] > start)).any():
            note += "\nLost packets are written as silence."
        if any(c in s.data for c in channels):
            note += "\nData such as Dolby E is written bit for bit, still encoded."
        self.note.setText(note)


class CutDialog(QDialog):
    """Asks which packets go into the new capture."""

    def __init__(self, stream, streams, span, parent):
        super().__init__(parent)
        self.setWindowTitle("Export PCAP")
        layout = QVBoxLayout(self)
        a = 0 if span[0] is None else span[0]
        b = stream.length if span[1] is None else span[1]
        if isinstance(stream, PacketStream) and span != (None, None):
            text = (f"{max(0, b - a):,} packets of this stream, "
                    f"{max(0, stream.times[b] - stream.times[a]) / 1e6:.3f} ms")
        elif span == (None, None):
            text = (f"No in or out point is set, so the whole {'focus' if stream.window else 'duration'} "
                    "is exported.")
        else:
            text = (f"From {a / stream.rate:.6f} s to {b / stream.rate:.6f} s "
                    f"({(b - a) / stream.rate:.6f} s)")
        layout.addWidget(QLabel(text))
        self.cuts, self.buttons = {}, {}
        total = len({s.source for s in streams})
        kind = "audio" if all(s.channels or s.decoded_pair is not None for s in streams) else "media"
        for scope, label in ((ONE_STREAM, f"Only this stream, {stream.source.title()}"),
                             (AUDIO_STREAMS, f"All {total} {kind} streams"),
                             (EVERYTHING, "Everything captured in that time (PTP and other traffic too)")):
            cut = self.cuts[scope] = Cut(stream, streams, scope, *span)
            if scope != EVERYTHING:
                label += f"  ·  {cut.count:,} packets"
            button = self.buttons[scope] = QRadioButton(label)
            button.setVisible(scope != AUDIO_STREAMS or total > 1)
            layout.addWidget(button)
        self.buttons[ONE_STREAM].setChecked(True)
        note = QLabel("Packets are copied unchanged from the original capture, "
                      "with their original capture times.")
        note.setWordWrap(True)
        layout.addWidget(note)
        buttons = QDialogButtonBox(QDialogButtonBox.Cancel)
        buttons.button(QDialogButtonBox.Cancel).setAutoDefault(False)
        buttons.addButton("Export…", QDialogButtonBox.AcceptRole).setDefault(True)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def cut(self):
        return next(self.cuts[k] for k, b in self.buttons.items() if b.isChecked())


class Window(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("ST 2110 viewer")
        self.resize(1280, 800)
        self.setAcceptDrops(True)
        self.task, self.streams, self.timing = None, [], None
        self.export_task, self.session = None, None
        self.moment = self.jump = None                   # the time looked at; (stream, position) to go to

        bar = QToolBar()
        bar.setMovable(False)
        self.addToolBar(bar)
        self.open_action = self._action(bar, "Open…", QKeySequence.Open, self.choose_file)
        self.add_action = self._action(bar, "Add…", "Ctrl+Shift+O", lambda: self.choose_file(add=True))
        self.add_action.setToolTip("Open more captures next to this one, on the same time line")
        self.files_action = self._action(bar, "Files…", "Ctrl+Shift+F", self.arrange_files)
        self.files_action.setToolTip("How the open files are placed on the common time line")
        self.add_action.setEnabled(False)
        self.files_action.setVisible(False)
        self.export_action = self._action(bar, "Export WAV…", "Ctrl+E", self.export)
        self.export_action.setEnabled(False)
        self.cut_action = self._action(bar, "Export PCAP…", "Ctrl+Shift+E", self.export_pcap)
        self.cut_action.setEnabled(False)
        self.png_action = self._action(bar, "Export PNG…", "Ctrl+P", self.export_png)
        separator = bar.addSeparator()
        self.video = VideoView()
        self.video.moved.connect(self.video_moved)
        before = set(bar.actions())
        self.pixels_box = self._combo(bar, "Format", [("Auto", None)], self.change_video)
        self.size_box = self._combo(
            bar, "Size", [("Auto", None)] + [(f"{w}×{h}", (w, h)) for w, h in SIZES],
            self.change_video)
        self.matrix_box = self._combo(bar, "Colour", [("Auto", None)] + [(m, m) for m in MATRICES],
                                      self.change_video)
        self.range_box = self._combo(bar, "Range", [("Narrow", False), ("Full", True)],
                                     self.change_video)
        self.empty_box = self._combo(bar, "Empty areas", [("Grey", False), ("Other frames", True)],
                                     self.change_video)
        video_actions = [a for a in bar.actions() if a not in before] + [self.png_action]
        self.clocks = TimingView()
        self.clocks.chosen.connect(self.look_at)
        self.clocks.opened.connect(self.go_to)
        self.anc = AncView()
        self.anc.moved.connect(self.anc_moved)
        before = set(bar.actions())
        self.kind_box = self._combo(bar, "Show", [("All types", None)], self.change_anc)
        self.kind_box.setSizeAdjustPolicy(QComboBox.AdjustToContents)
        anc_actions = [a for a in bar.actions() if a not in before]
        anc_actions.append(self._action(bar, "Export CSV…", "Ctrl+T", self.export_csv))
        before = set(bar.actions())
        self.format_box = self._combo(bar, "Format", [("Auto", None), ("L24", 3), ("L16", 2),
                                                      ("AM824 (-31)", 4)],
                                      self.change_format)
        self.rate_box = self._combo(
            bar, "Rate", [("Auto", None)] + [(f"{r / 1000:g} kHz", r) for r in RATES],
            self.change_rate)
        self.view = WaveView()
        self.view.clicked.connect(self.clicked)
        self.view.shown.connect(self.export_action.setEnabled)
        self.view.shown.connect(self.cut_action.setEnabled)
        self.marks = [None, None]                        # in and out, as capture times
        self.player, self.channel = Player(self), 0
        self.player.moved.connect(self.view.set_playhead)
        self.player.stopped.connect(lambda: self.play_action.setText("▶ Play"))
        self.player.failed.connect(
            lambda text: QMessageBox.warning(self, "Cannot play sound", text))
        self.scale_box = self._combo(
            bar, "Scale", [("Loudest channel", "shared"), ("Each channel", "each"),
                           ("Full scale (0 dBFS)", "full")],
            lambda: self.view.set_scale(self.scale_box.currentData()))
        self.height_box = self._combo(
            bar, "Lanes", [("Fit", 0), ("Small", 44), ("Medium", 90), ("Large", 180)],
            lambda: self.view.set_lane_height(self.height_box.currentData()))
        audio_actions = [a for a in bar.actions() if a not in before] + [self.export_action]
        bar.addSeparator()
        zooms = [self._action(bar, "Zoom in", "+", lambda: self.showing().zoom(0.5)),
                self._action(bar, "Zoom out", "-", lambda: self.showing().zoom(2)),
                self._action(bar, "Show all", "0", lambda: self.showing().fit())]
        both = list(zooms)
        self.packets = PacketPanel()
        self.packets.wanted.connect(self.step_to)
        self.packets.opened.connect(self.show_where)
        self.dock = QDockWidget("Packet", self)
        self.dock.setWidget(self.packets)
        self.dock.hide()
        self.addDockWidget(Qt.BottomDockWidgetArea, self.dock)
        self.resizeDocks([self.dock], [270], Qt.Vertical)
        self.packet_action = self.dock.toggleViewAction()
        self.packet_action.setText("Packet details")
        self.packet_action.setShortcut(QKeySequence("Ctrl+D"))
        self.packet_action.setToolTip("Show the packet at the current position, field by field")
        bar.insertAction(separator, self.packet_action)  # near the start, so it is always in sight
        self.dock.visibilityChanged.connect(lambda shown: shown and self.follow())
        self.following = QTimer(self)                    # one update for many quick moves
        self.following.setSingleShot(True)
        self.following.setInterval(30)
        self.following.timeout.connect(self.show_current_packet)
        video_actions.append(self._action(bar, "1:1", "1", self.video.actual_size))

        self.addToolBarBreak()
        sound = self.second_bar = QToolBar()
        sound.setMovable(False)
        self.addToolBar(sound)
        self.play_action = self._action(sound, "▶ Play", Qt.Key_Space, self.toggle_play)
        both.append(self.play_action)
        marking = [self._action(sound, "⏮ Start", Qt.Key_Home, self.go_to_start)]
        before = set(sound.actions())
        self._action(sound, "◀ Frame", Qt.Key_Up, lambda: self.video.step_frames(-1))
        self._action(sound, "Frame ▶", Qt.Key_Down, lambda: self.video.step_frames(1))
        self._action(sound, "◀ Packet", Qt.Key_Left, lambda: self.video.step_packets(-1))
        self._action(sound, "Packet ▶", Qt.Key_Right, lambda: self.video.step_packets(1))
        for key, count in (("Shift+Left", -100), ("Shift+Right", 100)):
            action = QAction(self)
            action.setShortcut(QKeySequence(key))
            action.triggered.connect(lambda _=False, n=count: self.video.step_packets(n))
            self.addAction(action)
            video_actions.append(action)
        video_actions += [a for a in sound.actions() if a not in before]
        before = set(sound.actions())
        self.listen_box = self._combo(
            sound, "Listen to", [("Selected channel", "one"), ("Selected pair (stereo)", "pair"),
                                 ("All channels (mixed)", "all")], self.update_heard)
        sound.addWidget(QLabel("  Volume "))
        self.volume = QSlider(Qt.Horizontal)
        self.volume.setRange(0, 100)
        self.volume.setValue(80)
        self.volume.setFixedWidth(130)
        self.volume.setFocusPolicy(Qt.NoFocus)
        self.volume.valueChanged.connect(lambda v: self.player.set_volume(v / 100))
        self.player.set_volume(0.8)
        sound.addWidget(self.volume)
        self.heard_label = QLabel()
        sound.addWidget(self.heard_label)
        audio_actions += [a for a in sound.actions() if a not in before]
        before = set(sound.actions())
        sound.addSeparator()
        self._action(sound, "Set in", "I", lambda: self.set_mark(0))
        self._action(sound, "Set out", "O", lambda: self.set_mark(1))
        self.clear_action = self._action(sound, "Clear in/out", "X", self.clear_marks)
        self.clear_action.setEnabled(False)
        self.focus_action = self._action(sound, "Focus", "F", self.focus)
        self.focus_action.setToolTip("Look only at what was captured between the in and out points, in all "
                                     "streams and files")
        self.focus_action.setEnabled(False)
        self.marks_label = QLabel()
        sound.addWidget(self.marks_label)
        points = [a for a in sound.actions() if a not in before]
        marking += points
        self.mode_actions = {self.view: audio_actions + both + marking,
                             self.video: video_actions + both + marking,
                             self.anc: anc_actions + marking, self.clocks: zooms + points}

        self.list = QListWidget()
        self.list.setWordWrap(True)
        self.list.setSpacing(2)
        self.list.currentRowChanged.connect(self.select_stream)
        self.info = QLabel()
        self.info.setContentsMargins(8, 6, 8, 6)
        self.info.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.info.setWordWrap(True)
        right = QWidget()
        layout = QVBoxLayout(right)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        self.focus_bar = QWidget()
        self.focus_bar.setAutoFillBackground(True)
        colours = self.focus_bar.palette()
        colours.setColor(QPalette.Window, QColor("#fab219"))
        colours.setColor(QPalette.WindowText, QColor("#1a1a19"))
        self.focus_bar.setPalette(colours)
        row = QHBoxLayout(self.focus_bar)
        row.setContentsMargins(8, 3, 6, 3)
        self.focus_label = QLabel()
        row.addWidget(self.focus_label, 1)
        leave = QPushButton("Leave focus")
        leave.setShortcut(QKeySequence("Shift+F"))
        leave.setToolTip("Consider the whole capture again  (Shift+F)")
        leave.setFocusPolicy(Qt.NoFocus)
        leave.clicked.connect(self.leave_focus)
        row.addWidget(leave)
        self.focus_bar.hide()
        layout.addWidget(self.focus_bar)
        layout.addWidget(self.info)
        self.views = QStackedWidget()
        self.views.addWidget(self.view)
        self.views.addWidget(self.video)
        self.views.addWidget(self.anc)
        self.views.addWidget(self.clocks)
        layout.addWidget(self.views, 1)
        split = QSplitter()
        split.addWidget(self.list)
        split.addWidget(right)
        split.setStretchFactor(1, 1)
        split.setSizes([270, 1010])
        self.setCentralWidget(split)

        self.bar = QProgressBar()
        self.bar.setMaximumWidth(220)
        self.bar.hide()
        self.where = QLabel()
        self.where.setToolTip("The position on the time line that all streams and files share")
        self.statusBar().addPermanentWidget(self.where)
        self.statusBar().addPermanentWidget(self.bar)
        self.show_view(self.view)

    HINTS = ("Click: pick channel and position   ·   Space: play / pause   ·   "
             "I / O: set in / out point here   ·   F: focus on that   ·   Wheel: zoom   ·   "
             "Drag: move   ·   Shift + wheel: scroll channels   ·   Double-click: show all")
    VIDEO_HINTS = ("← →: packet (Shift: 100)   ·   ↑ ↓: frame   ·   Space: play / pause   ·   "
                   "I / O: set in / out point here   ·   Drag the strips: scrub   ·   "
                   "Wheel: zoom, or step on a strip")

    ANC_HINTS = ("↑ ↓: packet   ·   I / O: set in / out point here   ·   "
                 "Show: choose a type, or only subtitles and captions")

    CLOCK_HINTS = ("Click a point: open its packet   ·   I / O: set in / out point there   ·   "
                   "F: focus on that   ·   Wheel: zoom   ·   Drag: move   ·   Double-click: show all, or open a row of a table")

    # Audio, video and ancillary data have their own view and controls
    def showing(self):
        return self.views.currentWidget()

    def is_video(self):
        return self.showing() is self.video

    def by_packet(self):
        """The view whose position is a packet number, or None if audio is showing."""
        return None if self.showing() is self.view else self.showing()

    def show_view(self, view):
        self.views.setCurrentWidget(view)
        wanted = self.mode_actions[view]
        for actions in self.mode_actions.values():
            for action in actions:
                action.setVisible(action in wanted)
        self.statusBar().showMessage({self.view: self.HINTS, self.video: self.VIDEO_HINTS,
                                      self.anc: self.ANC_HINTS,
                                      self.clocks: self.CLOCK_HINTS}[view])

    def anc_moved(self):
        self.refresh_text(only_current=True)
        self.follow()

    # The packet at the current position
    def follow(self):
        """The position changed: show where that is, and the packet there if wanted."""
        time = self.position()
        self.where.setText("" if time is None or not self.timing else
                           f"Time line {(time - self.timing.start) / 1e9:.6f} s  ")
        if self.dock.isVisible():
            self.following.start()

    def current_packet(self):
        """(file, offset) of the packet at the current position, or None."""
        if self.showing() is self.clocks:
            return self.clocks.packet
        s = self.showing().stream
        if not s or (s.decoded_pair is not None and s.audio is None):
            return None
        at = self.view.playhead if self.showing() is self.view else self.showing().position
        return s.file, s.packet_at(int(at))[0]

    def show_current_packet(self):
        if self.player.playing or self.video.playing:    # it would change too fast to read
            return
        found = self.current_packet()
        shown = self.packets.packet
        if not found:
            self.packets.show_packet(None)
        elif not shown or (shown.file, shown.offset) != found or shown.session is not self.session:
            self.packets.show_packet(Packet(self.session, *found))

    def look_at(self, file, offset, time):
        """A point was clicked. Opens its packet, except for a mere row of the list."""
        if time is not None and not self.dock.isVisible():
            self.dock.show()
        self.follow()

    def step_to(self, file, offset):
        """The next or previous packet: also move there in the view, if it is the stream's."""
        packet = Packet(self.session, file, offset)
        view = self.showing()
        if view is self.clocks:
            view.packet = file, offset
            view.set_moment(packet.time)
            self.packets.show_packet(packet)
            self.follow()
            return
        place = packet.stream.place_of(offset)
        if view is self.video:
            view.go(place)
        elif view is self.anc:
            view.go_packet(place)
        else:
            self.seek(float(place))
        self.packets.show_packet(packet)

    def show_where(self, packet):
        """Open the stream, or the list of PTP messages, at this packet."""
        if packet.stream:
            self.go_to(packet.stream, packet.offset)
        elif packet.message:
            self.list.setCurrentRow(len(self.streams))
            self.clocks.show_message(packet.message)

    def go_to(self, stream, offset):
        self.jump = stream, stream.place_of(offset)
        row = self.streams.index(stream)
        if row == self.list.currentRow():
            self.select_stream()
        else:
            self.list.setCurrentRow(row)

    def start_at(self, s, time):
        """Where to show a stream: where it was asked for, or else at the same time as before."""
        jump, self.jump = self.jump, None
        if jump and jump[0] is s:
            return jump[1]
        return None if time is None else s.sample_at(time)

    def change_anc(self):
        if self.anc.stream:
            self.anc.filter(self.kind_box.currentData())

    def export_csv(self):
        s = self.anc.stream
        if not s:
            return
        start, stop = self.span()
        rows = [p for p in self.anc.model.rows if (start is None or p.packet >= start)
                and (stop is None or p.packet < stop)]
        folder, name = self.capture_name()
        path, _ = QFileDialog.getSaveFileName(
            self, "Export CSV", os.path.join(folder, f"{name}_{s.dst.replace(':', '-')}_{s.dport}.csv"),
            "Tables (*.csv)")
        if not path:
            return
        if not path.lower().endswith(".csv"):
            path += ".csv"

        def job(progress):
            with open(path + ".part", "w", newline="", encoding="utf-8-sig") as f:
                out = csv.writer(f)
                out.writerow([*AncTable.HEADS, "Data"])
                for n, p in enumerate(rows):
                    if n % 2000 == 0:
                        progress(n / len(rows))
                    # A leading space keeps spreadsheets from running text as a formula
                    cells = [" " + c if c[:1] in "=+-@" else c for c in s.cells(p)]
                    out.writerow([*cells, p.data.hex(" ").upper()])
            os.replace(path + ".part", path)
            return len(rows)
        self.write("CSV", job, lambda n: f"Exported {n:,} rows to {path}")

    def video_moved(self):
        self.play_action.setText("⏸ Pause" if self.video.playing else "▶ Play")
        self.refresh_text(only_current=True)
        self.follow()

    def change_video(self):
        s = self.current()
        if not isinstance(s, VideoStream):
            return
        s.pixels = self.pixels_box.currentData() or s.auto_pixels
        s.matrix, s.full_range = self.matrix_box.currentData(), self.range_box.currentData()
        s.set_size(self.size_box.currentData())
        self.video.fill = self.empty_box.currentData()
        self.video.reload()
        self.refresh_text()

    def go_to_start(self):
        if self.is_video():
            if self.video.stream:
                self.video.stop()
                self.video.go(0)
        elif self.showing() is self.anc:
            if self.anc.model.rows:
                self.anc.go_row(0)
        else:
            self.seek(0.0)

    def position(self):
        """The position on display as a capture time, or None."""
        view = self.by_packet()
        if view is self.clocks:
            return view.moment
        if view and view.stream:
            return view.stream.time_at(view.position)
        s = self.view.stream
        return s.time_at(self.view.playhead) if s and self.view.playhead else None

    def export_png(self):
        s = self.video.stream
        if not s:
            return
        folder, name = self.capture_name()
        path, _ = QFileDialog.getSaveFileName(
            self, "Export PNG", os.path.join(folder, f"{name}_frame{self.video.frame + 1}.png"),
            "PNG pictures (*.png)")
        if path:
            if not path.lower().endswith(".png"):
                path += ".png"
            if self.video.snapshot().save(path):
                self.statusBar().showMessage(f"Exported the picture to {path}")
            else:
                QMessageBox.warning(self, "Could not export", "The PNG could not be written.")

    def _action(self, bar, text, shortcut, slot):
        action = QAction(text, self)
        action.setShortcut(QKeySequence(shortcut))
        action.triggered.connect(lambda: slot())
        bar.addAction(action)
        return action

    def _combo(self, bar, label, items, slot):
        bar.addWidget(QLabel(f"  {label} "))
        box = QComboBox()
        for text, data in items:
            box.addItem(text, data)
        box.currentIndexChanged.connect(lambda _: slot())
        bar.addWidget(box)
        return box

    # Playback
    def toggle_play(self):
        if self.is_video():
            self.video.toggle_play()
            self.video_moved()
            return
        s = self.view.stream
        if self.player.playing:
            self.player.stop()
        elif s and s.low is not None:
            at = self.view.playhead
            self.start_playing(0.0 if at >= s.length - 1 else at)

    def start_playing(self, at):
        self.view.set_playhead(at)
        self.player.play(self.view.stream, at)
        self.play_action.setText("⏸ Pause" if self.player.playing else "▶ Play")

    def seek(self, at):
        if self.player.playing and at < self.view.stream.length - 1:
            self.start_playing(at)
        else:
            self.player.stop()
            self.view.set_playhead(at)
        self.follow()

    def clicked(self, channel, at):
        if channel >= 0:
            self.channel = channel
            self.update_heard()
        if at != self.view.playhead:
            self.seek(at)

    def update_heard(self):
        s = self.current()
        if not s or not s.channels:                      # Dolby E that is not decoded yet
            self.heard_label.clear()
            self.view.set_heard(())
            return
        self.channel = c = min(self.channel, s.channels - 1)
        listen = self.listen_box.currentData()
        if listen == "all":
            self.player.channels, text = None, f"all {s.channels} channels, averaged"
            heard = range(s.channels)
        else:
            left, right = c, c
            if listen == "pair":
                left = c // 2 * 2
                right = min(left + 1, s.channels - 1)
            self.player.channels, heard = (left, right), range(left, right + 1)
            text = f"Ch {left + 1}" + (f" left, Ch {right + 1} right" if right > left else "")
        muted = [c for c in heard if c in s.data]
        if muted:
            text += f" ({s.data[muted[0]]}, muted)"
        self.heard_label.setText(f"   {text}")
        self.view.set_heard(heard)
        self.refresh_text()                              # it describes the chosen AES3 pair

    # In and out points. Kept as capture times, so they survive changing stream.
    def set_mark(self, which):
        view = self.by_packet()
        if view is self.clocks:
            if view.moment is None:
                self.statusBar().showMessage("Click a moment first, on the time line, on a graph or in a table.")
                return
            self.marks[which] = view.moment + which      # both points include this packet
            if None not in self.marks and self.marks[0] >= self.marks[1]:
                self.marks[1 - which] = None
            self.show_marks()
            self.statusBar().showMessage(self.CLOCK_HINTS)
            return
        if view:
            s = view.stream
            at = view.position + which                   # both points include this packet
        else:
            s = self.view.stream
            at = round(self.view.playhead)
        if not s or (not view and s.low is None):
            return
        if at >= s.length if which == 0 else at <= 0:
            return                                       # nothing would be left
        self.marks[which] = s.time_at(at)
        start, stop = self.span()
        if start is not None and stop is not None and start >= stop:
            self.marks[1 - which] = None                 # the older point no longer fits
        self.show_marks()

    def clear_marks(self):
        self.marks = [None, None]
        self.show_marks()

    # Looking at one timeframe only
    def focus(self):
        """Take only the packets between the in and out points into account, everywhere."""
        if not self.session or self.marks == [None, None]:
            return
        low, high = self.marks
        window = self.session.window or (-math.inf, math.inf)
        self._look_at(self.session.whole, (window[0] if low is None else low, window[1] if high is None else high))

    def leave_focus(self):
        if self.session and self.session.window:
            self._look_at(self.session.whole, None)

    def _look_at(self, whole, window):
        session = self.session

        def job(progress):
            try:
                return (Focus(whole, window) if window else whole), []
            except CaptureError as error:
                return session, [str(error)]
        self.start_reading("Focusing", job)

    def _restore(self, place):
        """After the streams were made anew, go back to the one that was on display."""
        wanted, pair, tab = place
        row = next((k for k, s in enumerate(self.streams)
                    if wanted and (s.file, s.key, s.decoded_pair) == (*wanted, pair)), len(self.streams))
        self.list.setCurrentRow(row)
        if tab is not None or wanted:
            self.clocks.tabs.setCurrentWidget(tab or self.clocks.line_page)

    def span(self):
        """The in and out points as samples of the current stream, None if unset."""
        s = self.current()
        return tuple(None if m is None or not s else s.sample_at(m) for m in self.marks)

    def show_marks(self):
        s, (start, stop) = self.current(), self.span()
        if isinstance(s, VideoStream):
            self.video.mark_in, self.video.mark_out = start, stop
            self.video.update()
        elif isinstance(s, AncStream):
            self.anc.set_marks(start, stop)
        elif s:
            self.view.set_marks(start, stop)
        some = self.marks != [None, None]
        self.clear_action.setEnabled(some)
        self.focus_action.setEnabled(some)
        if not s and self.timing:
            ends = [None if m is None else (m - self.timing.start) / 1e9 for m in self.marks]
            for plot in (self.clocks.line, self.clocks.plot):
                plot.set_marks(*ends)
            low, high = (e if m is None else m for m, e in zip(ends, self.timing.range()))
            self.marks_label.setText(f"  {low:.6f} – {high:.6f} s  ({duration((high - low) * 1e9)})" if some else "")
            return
        if not s or (start is None and stop is None):
            self.marks_label.clear()
            return
        a, b = start or 0, s.length if stop is None else stop
        if isinstance(s, PacketStream):
            self.marks_label.setText(f"  {max(0, b - a):,} packets, "
                                     f"{max(0, s.times[b] - s.times[a]) / 1e6:.3f} ms")
            return
        self.marks_label.setText(f"  {a / s.rate:.3f} – {b / s.rate:.3f} s  "
                                 f"({max(0, b - a) / s.rate:.3f} s)")

    # Background work
    def run(self, label, job, done):
        self.stop_task()
        task = self.task = Task(job, self)

        def finish(handler, value):
            if self.task is task:                        # not replaced meanwhile
                self.bar.hide()
                handler(value)
        task.progressed.connect(lambda v: self.task is task and self.bar.setValue(v))
        task.done.connect(lambda value: finish(done, value))
        task.failed.connect(lambda text: finish(self.show_error, text))
        self.bar.setFormat(f"{label} %p%")
        self.bar.setValue(0)
        self.bar.show()
        task.start()

    def stop_task(self):
        if self.task:
            task, self.task = self.task, None
            task.requestInterruption()
            task.wait()

    def show_error(self, text):
        self.view.message = text
        self.view.set_stream(None)
        QMessageBox.warning(self, "Could not read the capture", text)

    def closeEvent(self, event):
        self.player.stop()
        if self.export_task:
            self.export_task.requestInterruption()
            self.export_task.wait()
        self.stop_task()

    # Opening files
    def choose_file(self, add=False):
        paths, _ = QFileDialog.getOpenFileNames(
            self, "Add captures" if add else "Open captures", "",
            "Captures (*.pcap *.pcapng *.cap *.pcap.gz *.pcapng.gz);;All files (*)")
        if paths:
            self.open(paths, add)

    def dragEnterEvent(self, event):
        urls = event.mimeData().urls()
        if urls and all(url.isLocalFile() for url in urls):
            event.acceptProposedAction()

    def dropEvent(self, event):
        paths = [url.toLocalFile() for url in event.mimeData().urls()]
        if not self.session:
            self.open(paths)
            return
        menu = QMenu(self)
        many = "s" * (len(paths) > 1)
        menu.addAction(f"Add the file{many} to what is open", lambda: self.open(paths, add=True))
        menu.addAction(f"Open the file{many} instead", lambda: self.open(paths))
        menu.popup(self.mapToGlobal(event.position().toPoint()))

    def _again(self, session, failed=()):
        """Focus on the same timeframe as before, if there was one, in a new session."""
        window = self.session.window if self.session else None
        if window and session.captures[0] is self.session.captures[0]:       # the same time line
            try:
                return Focus(session, window), list(failed)
            except CaptureError:
                pass
        return session, list(failed)

    def arrange_files(self):
        if not self.session:
            return
        dialog = FilesDialog(self.session.captures, self.timing.start if self.timing else
                             self.session.captures[0].first, self)
        if dialog.exec() == QDialog.Accepted:
            self.start_reading("Placing", lambda progress: (self._again(Session(dialog.captures))))

    # Export
    def export(self):
        s = self.view.stream
        if not s or s.low is None:                       # still decoding
            return
        start, stop = self.span()
        marked = None
        if (start, stop) != (None, None):
            marked = (start or 0, s.length if stop is None else stop)
            if marked[0] >= marked[1]:
                QMessageBox.warning(self, "Nothing to export",
                                    "This stream has no audio between the in and out points.")
                return
        dialog = ExportDialog(s, marked, self)
        if dialog.exec() != QDialog.Accepted:
            return
        folder, name = self.capture_name()
        name = f"{name}_{s.dst.replace(':', '-')}_{s.dport}"
        if s.decoded_pair is not None:
            name += f"_DolbyE_pair{s.decoded_pair + 1}"
        name += ".wav"
        # The overwrite question is asked below, because the names can differ
        path, _ = QFileDialog.getSaveFileName(
            self, "Export WAV", os.path.join(folder, name), "WAV files (*.wav)",
            options=QFileDialog.DontConfirmOverwrite)
        if not path:
            return
        base = path[:-4] if path.lower().endswith(".wav") else path
        if dialog.separate.isChecked():
            files = [(f"{base}_ch{c + 1:02d}.wav", [c]) for c in dialog.channels]
        else:
            files = [(base + ".wav", dialog.channels)]
        if self.may_replace([p for p, _ in files]):
            self.write_wav(s, files, dialog.span())

    def capture_name(self):
        """Folder and name, without ending, of the capture that the current stream is from."""
        s = self.current()
        folder, name = os.path.split((s.file if s else self.session.captures[0]).path)
        for ending in (".gz", ".pcap", ".pcapng", ".cap"):
            if name.lower().endswith(ending):
                name = name[:-len(ending)]
        return folder, name

    def may_replace(self, paths):
        existing = [os.path.basename(p) for p in paths if os.path.exists(p)]
        if not existing:
            return True
        listed = "\n".join(existing[:8]) + ("\n…" if len(existing) > 8 else "")
        return QMessageBox.question(
            self, "Replace files?",
            f"These files already exist. Replace them?\n\n{listed}") == QMessageBox.Yes

    def write_wav(self, stream, files, span=None):
        def done(paths):
            folder = os.path.dirname(paths[0])
            what = os.path.basename(paths[0]) if len(paths) == 1 else f"{len(paths)} WAV files"
            return f"Exported {what} to {folder}"
        self.write("WAV", lambda progress: export_wav(stream, files, progress, span), done)

    def export_pcap(self):
        s = self.showing().stream
        if not s or (not self.by_packet() and s.low is None):            # still decoding
            return
        try:
            dialog = CutDialog(s, [o for o in self.streams if o.file is s.file], self.span(), self)
        except CaptureError as error:
            QMessageBox.warning(self, "Nothing to export", str(error))
            return
        if dialog.exec() != QDialog.Accepted:
            return
        ending = ".pcapng" if s.capture[:4] == b"\x0a\x0d\x0d\x0a" else ".pcap"
        folder, name = self.capture_name()
        path, _ = QFileDialog.getSaveFileName(
            self, "Export PCAP", os.path.join(folder, name + "_cut" + ending),
            f"Captures (*{ending})", options=QFileDialog.DontConfirmOverwrite)
        if not path:
            return
        if not path.lower().endswith((".pcap", ".pcapng", ".cap")):
            path += ending
        if any(os.path.exists(path) and os.path.exists(c.path) and os.path.samefile(path, c.path)
               for c in self.session.captures):
            QMessageBox.warning(self, "Choose another name",
                                "That is a capture you have open. The original is never "
                                "overwritten, so please save under another name.")
            return
        if self.may_replace([path]):
            self.write_pcap(s.capture, dialog.cut(), path)

    def write_pcap(self, capture, cut, path):
        self.write("PCAP", lambda progress: cut_capture(capture, cut, path, progress),
                   lambda kept: f"Copied {kept:,} packets to {path}")

    def write(self, kind, job, describe):
        """Run an export behind a progress box, then report it in the status bar."""
        box = QProgressDialog(f"Exporting {kind}…", "Cancel", 0, 100, self)
        box.setWindowTitle(f"Export {kind}")
        box.setWindowModality(Qt.WindowModal)            # the stream must not change meanwhile
        box.setAutoClose(False)
        box.setAutoReset(False)
        box.setMinimumDuration(300)
        task = self.export_task = Task(job, self)

        def finished():
            self.export_task = None
            box.close()
            box.deleteLater()

        task.progressed.connect(lambda v: self.export_task is task and box.setValue(v))
        task.done.connect(lambda result: self.statusBar().showMessage(describe(result)))
        task.failed.connect(lambda text: QMessageBox.warning(
            self, "Could not export", f"The {kind} file could not be written.\n\n{text}"))
        task.finished.connect(finished)
        box.canceled.connect(task.requestInterruption)
        task.start()

    def open(self, paths, add=False):
        """Open one or more captures, instead of or next to those that are open."""
        paths = [paths] if isinstance(paths, str) else list(paths)
        already = list(self.session.captures) if add and self.session else []
        if not already:
            self.clear_marks()
            self.session = None
            self.focus_bar.hide()
            self.add_action.setEnabled(False)
            self.files_action.setVisible(False)
        self.start_reading("Reading", lambda progress: self._again(*open_captures(paths, progress, already)),
                           os.path.basename(paths[0]))

    def start_reading(self, label, job, name=""):
        s = self.current()                               # to come back to
        self.place = None
        if self.session and not name:
            self.place = ((s.file, s.key) if s else None, s.decoded_pair if s else None,
                          None if s else self.clocks.tabs.currentWidget())
        self.moment = self.position() if self.session else None              # to come back to
        self.player.stop()
        self.stop_task()
        self.streams, self.timing, self.jump = [], None, None
        self.list.clear()
        self.info.clear()
        self.where.clear()
        self.packets.show_packet(None)
        self.view.message = "Reading capture…"
        self.video.set_stream(None)
        self.anc.set_stream(None)
        self.clocks.set_timing(None)
        self.show_view(self.view)
        self.view.set_stream(None)
        if name:
            self.setWindowTitle(f"{name} — ST 2110 viewer")
        self.run(label, job, self.loaded)

    def loaded(self, result):
        session, failed = result
        before, (self.session, captures) = self.session, (session, session.captures)
        if session.window:
            first, last = session.timing.range()
            text = f"Focus on {first:.6f} – {last:.6f} s of the time line ({duration((last - first) * 1e9)})"
            self.focus_label.setText(text + ". Nothing captured before or after counts.")
        if before is not session and before and (before.window or session.window):
            # The points become the focus, and come back when it ends
            self.marks = [None, None] if session.window else [None if math.isinf(t) else t for t in before.window]
        self.focus_bar.setVisible(bool(session.window))
        self.streams, self.timing = session.streams, session.timing
        several = len(captures) > 1
        self.add_action.setEnabled(True)
        self.files_action.setVisible(several)
        self.setWindowTitle((f"{len(captures)} files" if several else captures[0].name) + " — ST 2110 viewer")
        self.statusBar().setToolTip("\n".join(session.details))
        if not self.streams and not self.timing:
            self.view.message = ("No ST 2110 audio, video or ancillary data found.\n\n"
                                 + "\n".join(session.details))
            self.view.set_stream(None)
        else:
            for stream in self.streams:
                stream.rate = self.rate_box.currentData() or stream.auto_rate
                stream.set_format(self.format_box.currentData())
                self.list.addItem(QListWidgetItem())
            self.list.addItem(QListWidgetItem(self.timing.brief()          # always the last one
                                              + (f"\n{len(captures)} files on one time line" if several else "")))
            self.refresh_text()
            if self.place:
                self._restore(self.place)
            elif several:                                # the overview of everything first
                self.list.setCurrentRow(len(self.streams))
                self.clocks.tabs.setCurrentWidget(self.clocks.line_page)
            else:
                self.list.setCurrentRow(0)
        if failed:
            QMessageBox.warning(self, "Nothing there" if before is session else "Not every file was opened",
                                "\n".join(failed))

    # Stream selection and overrides
    def current(self):
        row = self.list.currentRow()
        return self.streams[row] if 0 <= row < len(self.streams) else None

    def refresh_text(self, only_current=False):
        for row, s in enumerate(() if only_current else self.streams):
            extra = f"\n⚠ {s.problems()[0]}" if s.problems() else ""
            self.list.item(row).setText(
                f"{s.title()}\n" + (s.brief() if s.decoded_pair is not None or not s.channels else
                                    f"{s.channels} ch · {FORMATS[s.sample_bytes]} · "
                                    f"{s.rate / 1000:g} kHz") + extra
                + (f"\n{s.file.name}" if len(self.session.captures) > 1 else ""))
        s = self.current()
        if not s:
            return
        lines = [f"<b>{s.title()}</b> from {s.src} &nbsp; {s.summary()} &nbsp; "
                 f"PT {s.pt} · SSRC 0x{s.ssrc:08X}"
                 + (f" · {html.escape(s.file.name)}" if len(self.session.captures) > 1 else "")]
        if s.problems():
            lines.append("⚠ " + " · ".join(s.problems()))
        if isinstance(s, AncStream):
            parts = [f"{s.names[kind]} {n:,}" for kind, n in s.kinds.most_common(6)]
            if len(s.kinds) > 6:
                parts.append("…")
            lines.append(" · ".join(parts) or "The stream is there, but it holds no ancillary packets.")
            self.info.setText("<br>".join(lines))
            return
        if isinstance(s, VideoStream):
            lines += ["⚠ " + text for text in s.assumptions()]
            if self.video.stream is s:
                lines += [s.frame_text(self.video.frame), s.packet_text(self.video.position)]
            self.info.setText("<br>".join(lines))
            return
        if not s.rate_known and not self.rate_box.currentData():
            lines.append("⚠ The sample rate could not be measured from the capture times, "
                         "so 48 kHz is assumed.")
        if s.sample_bytes == 4:
            lines.append(s.status_text(min(self.channel, s.channels - 1) // 2))
            if not av and any(p["kind"] == DOLBY_E for p in s.pairs):
                lines.append("To decode the Dolby E, install FFmpeg for Python: pip install av")
        wanted = self.format_box.currentData()
        if wanted and wanted not in s.formats and s.decoded_pair is None:
            lines.append(f"⚠ This stream's packet size does not fit {FORMATS[wanted]}; "
                         f"shown as {FORMATS[s.sample_bytes]}.")
        self.info.setText("<br>".join(lines))

    def show_timing(self):
        time = self.position()
        if self.moment is not None:                      # the files were placed anew
            time, self.moment = self.moment, None
        self.stop_task()
        self.bar.hide()
        self.video.set_stream(None)
        self.anc.set_stream(None)
        self.view.set_stream(None)
        self.show_view(self.clocks)
        if self.clocks.timing is not self.timing:
            self.clocks.set_timing(self.timing)
        if time is not None and (not self.session.window
                                 or self.session.window[0] <= time < self.session.window[1]):
            self.clocks.set_moment(time)
        self.clocks.packet = None
        self.show_marks()
        self.follow()
        t = self.timing
        self.info.setText(f"<b>PTP and timing</b> &nbsp; {len(t.messages):,} PTP messages · "
                          f"{len(t.rows)} media stream{'s' * (len(t.rows) != 1)}")

    def select_stream(self, _row=0, keep_view=False):
        self.player.stop()
        s = self.current()
        if not s:
            if self.timing and self.list.currentRow() == len(self.streams):
                self.show_timing()
            return
        time = self.position()
        if self.moment is not None:
            time, self.moment = self.moment, None
        jumped = self.jump is not None
        at = self.start_at(s, time)
        events = [s.sample_at(when) for when, _ in self.timing.events
                  if s.time_at(0) <= when <= s.time_at(s.length)] if self.timing else []
        self.video.set_stream(None)
        self.anc.set_stream(None)
        if isinstance(s, AncStream):
            self.stop_task()
            self.bar.hide()
            self.view.set_stream(None)
            self.show_view(self.anc)
            self.cut_action.setEnabled(True)
            self.kind_box.blockSignals(True)
            chosen = self.kind_box.currentData()
            self.kind_box.clear()
            self.kind_box.addItem("All types", None)
            if any(p.text for p in s.entries):
                self.kind_box.addItem("Subtitle and caption text", "text")
            if any(not (p.good_sum and p.good_parity) for p in s.entries):
                self.kind_box.addItem("Wrong checksum or parity", "bad")
            for kind, n in sorted(s.kinds.items(), key=lambda item: s.names[item[0]]):
                label = f"{kind[0]:02X}" + ("" if kind[1] is None else f"/{kind[1]:02X}")
                self.kind_box.addItem(f"{s.names[kind]}  {label}", kind)
            self.kind_box.setCurrentIndex(max(0, self.kind_box.findData(chosen)))
            self.kind_box.blockSignals(False)
            self.anc.set_stream(s, at)
            self.show_marks()
            self.change_anc()
            self.refresh_text()
            return
        if isinstance(s, VideoStream):
            self.stop_task()
            self.bar.hide()
            self.view.set_stream(None)
            self.show_view(self.video)
            self.cut_action.setEnabled(True)
            for box, value in ((self.size_box, (s.width, s.height)), (self.matrix_box, s.matrix),
                               (self.range_box, s.full_range)):
                box.blockSignals(True)
                if box is self.size_box and value == s.auto_size:
                    value = None
                box.setCurrentIndex(max(0, box.findData(value)))
                box.blockSignals(False)
            self.pixels_box.blockSignals(True)
            self.pixels_box.clear()
            self.pixels_box.addItem(f"Auto ({s.auto_pixels.name})", None)
            for pixels in s.formats:
                self.pixels_box.addItem(pixels.name, pixels)
            if s.pixels is not s.auto_pixels:
                self.pixels_box.setCurrentIndex(1 + s.formats.index(s.pixels))
            self.pixels_box.blockSignals(False)
            self.matrix_box.setItemText(0, f"Auto ({s.matrix_name()})" if not s.matrix else "Auto")
            self.video.fill = self.empty_box.currentData()
            self.video.events = events
            self.video.set_stream(s, None if at is None else min(at, s.length - 1))
            self.show_marks()
            self.refresh_text()
            return
        if self.by_packet():
            self.show_view(self.view)
        if not keep_view:
            self.channel = 0
        self.update_heard()
        self.show_marks()
        self.refresh_text()

        def show():
            self.view.events = events
            self.view.set_stream(s, keep_view)
            if at is not None and not keep_view:         # stay at the same moment
                if jumped:
                    self.view.span = min(0.2 * s.auto_rate, float(s.length))
                    self.view.start = at - self.view.span / 2
                    self.view._sync()
                self.view.set_playhead(float(at))
            self.follow()

        if s.low is not None:
            self.stop_task()
            self.bar.hide()
            show()
            return
        self.view.message = "Decoding audio…"
        if not keep_view:
            self.view.set_stream(None)

        def done(_):
            self.update_heard()                          # decoding can reveal the channels
            self.refresh_text()
            show()
        self.run("Decoding", s.build_overview, done)

    def change_format(self):
        if self.by_packet():
            return
        self.player.stop()
        self.stop_task()                                 # it may be decoding the old format
        for s in self.streams:
            s.set_format(self.format_box.currentData())
        self.select_stream(keep_view=self.view.stream is self.current())

    def change_rate(self):
        self.player.stop()
        for s in self.streams:
            s.rate = self.rate_box.currentData() or s.auto_rate
        self.refresh_text()
        self.show_marks()
        self.view.redraw()


def main():
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    window = Window()
    window.show()
    if len(sys.argv) > 1:
        window.open(sys.argv[1:])
    sys.exit(app.exec())


if __name__ == "__main__":
    main()

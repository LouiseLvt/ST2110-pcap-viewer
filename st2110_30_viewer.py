#!/usr/bin/env python3
"""ST 2110-30 waveform viewer.

Opens a pcap / pcapng capture (optionally .gz), finds the SMPTE ST 2110-30 /
AES67 PCM audio streams in it, draws the waveform of every channel, plays them and
exports them as WAV. A part of the capture can be cut out into a new capture.

    pip install numpy PySide6
    python st2110_30_viewer.py [capture.pcap]

Nothing in RTP says how many channels a stream has, its sample rate or its bit
depth (that is in the SDP), so they are worked out like this:
    samples per packet = RTP timestamp step between consecutive packets
    channels           = payload size / samples per packet / bytes per sample
    sample rate        = RTP timestamp speed against the capture clock
    L24 or L16         = L24, unless only L16 divides evenly or L16 gives a
                         clearly smoother signal
The format and rate can be overridden in the toolbar.
"""
import gzip
import ipaddress
import math
import mmap
import os
import struct
import sys
from array import array
from collections import Counter

import numpy as np
from PySide6.QtCore import QLineF, QObject, QPointF, QRectF, Qt, QThread, QTimer, Signal
from PySide6.QtGui import (
    QAction, QColor, QFontMetrics, QKeySequence, QPainter, QPen, QPixmap, QPolygonF)
from PySide6.QtWidgets import (
    QAbstractScrollArea, QApplication, QCheckBox, QComboBox, QDialog, QDialogButtonBox,
    QFileDialog, QHBoxLayout, QLabel, QLineEdit, QListWidget, QListWidgetItem,
    QMainWindow, QMessageBox, QProgressBar, QProgressDialog, QPushButton, QRadioButton, QSlider, QSplitter, QToolBar,
    QVBoxLayout, QWidget)

try:
    from PySide6.QtMultimedia import QAudioFormat, QAudioSink, QMediaDevices
except ImportError:             # e.g. a Linux system without the sound libraries
    QAudioSink = None

RATES = (44100, 48000, 96000)
BLOCK = 64              # samples per entry in the waveform overview
MAX_CHANNELS = 128
MAX_SAMPLES_PER_PACKET = 1024


class Cancelled(Exception):
    pass


class CaptureError(Exception):
    pass


# ───────────────────────── capture file → packets ─────────────────────────

def iter_packets(buf):
    """Yield (time_ns, linktype, offset, captured_length, record_start,
    record_end) for each packet. The record is the packet with its file header."""
    if len(buf) < 24:
        raise CaptureError("The file is too short to be a capture.")
    magic = bytes(buf[:4])
    if magic == b"\x0a\x0d\x0d\x0a":
        yield from _iter_pcapng(buf)
        return
    formats = {b"\xd4\xc3\xb2\xa1": ("<", 1000), b"\xa1\xb2\xc3\xd4": (">", 1000),
               b"\x4d\x3c\xb2\xa1": ("<", 1), b"\xa1\xb2\x3c\x4d": (">", 1)}
    if magic not in formats:
        raise CaptureError("This is not a pcap or pcapng file.")
    endian, scale = formats[magic]
    linktype = struct.unpack_from(endian + "I", buf, 20)[0] & 0xFFFF
    header = struct.Struct(endian + "IIII")
    pos, size = 24, len(buf)
    while pos + 16 <= size:
        sec, frac, caplen, _ = header.unpack_from(buf, pos)
        pos += 16
        if pos + caplen > size:
            return                       # capture was cut off mid-packet
        yield (sec * 1_000_000_000 + frac * scale, linktype, pos, caplen,
               pos - 16, pos + caplen)
        pos += caplen


def _iter_pcapng(buf):
    endian, interfaces = "<", []
    pos, size, last_time = 0, len(buf), 0
    while pos + 12 <= size:
        if buf[pos:pos + 4] == b"\x0a\x0d\x0d\x0a":
            endian = "<" if buf[pos + 8:pos + 12] == b"\x4d\x3c\x2b\x1a" else ">"
            interfaces = []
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
        elif kind == 1 and length >= 20:                     # interface description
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
        # Packets cut short by the capture's snap length
        self.cut_off, self.cut_time = array("Q"), array("q")


def scan(buf, progress):
    """Sort the capture's RTP packets into flows."""
    flows, notes = {}, Counter()
    u16 = struct.Struct(">H").unpack_from
    rtp = struct.Struct(">BBHII").unpack_from
    size = max(len(buf), 1)
    for count, (time, link, pos, caplen, _, _) in enumerate(iter_packets(buf)):
        if count % 20000 == 0:
            progress(pos / size)
        notes["packets"] += 1
        end = pos + caplen
        try:
            # Link layer: leave `ip` pointing at the IP header
            if link == 1:
                ip, ethertype = pos + 14, u16(buf, pos + 12)[0]
                while ethertype in (0x8100, 0x88A8, 0x9100):
                    ethertype = u16(buf, ip + 2)[0]
                    ip += 4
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
    return flows, notes


# ───────────────────────── flow → audio stream ─────────────────────────

def mode(values):
    found, counts = np.unique(values, return_counts=True)
    best = counts.argmax()
    return int(found[best]), counts[best] / len(values)


class AudioStream:
    """One PCM stream. Samples are decoded from the capture on demand."""

    def __init__(self, raw, key, flow):
        """Raises ValueError if the flow does not look like PCM audio."""
        addresses, self.sport, self.dport, self.ssrc, self.pt = key
        half = len(addresses) // 2
        self.src = str(ipaddress.ip_address(addresses[:half]))
        self.dst = str(ipaddress.ip_address(addresses[half:]))
        self.raw = raw
        if len(flow.off) < 4:
            raise ValueError("too few packets")

        plen = np.array(flow.plen)
        self.plen, share = mode(plen)
        if share < 0.9:
            raise ValueError("packet size varies")
        keep = plen == self.plen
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
        if not len(steps):
            raise ValueError("no consecutive packets")
        self.spp, share = mode(steps)
        if share < 0.5 or not 1 <= self.spp <= MAX_SAMPLES_PER_PACKET:
            raise ValueError("timestamps do not advance like audio")
        self.frame_bytes, rest = divmod(self.plen, self.spp)
        self.formats = [b for b in (3, 2) if not rest and self.frame_bytes % b == 0
                        and 1 <= self.frame_bytes // b <= MAX_CHANNELS]
        if not self.formats:
            raise ValueError("payload size does not fit L16 or L24 audio")

        regular = (dseq == 1) & (dts == self.spp)
        elapsed = dtime[regular].sum()
        self.measured_rate = regular.sum() * self.spp / elapsed if elapsed > 0 else 0
        nearest = min(RATES, key=lambda r: abs(r - self.measured_rate))
        self.rate_known = abs(nearest - self.measured_rate) < 0.04 * nearest
        self.auto_rate = nearest if self.rate_known else 48000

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
        self.pos, first = np.unique(pos, return_index=True)
        self.off = off[first]
        self.duplicates = len(pos) - len(self.pos)
        self.lost = max(0, int(seqs.max() - seqs.min()) + 1 - len(np.unique(seqs)))
        self.length = int(self.pos[-1]) + self.spp
        ends = self.pos[:-1] + self.spp
        holes = self.pos[1:] > ends
        self.gaps = np.stack([ends[holes], self.pos[1:][holes]], axis=1)

        self.auto_bytes = self._guess_format()
        self.rate = self.auto_rate
        self.set_format(None)

    def set_format(self, sample_bytes):
        wanted = sample_bytes if sample_bytes in self.formats else self.auto_bytes
        self.sample_bytes = wanted
        self.channels = self.frame_bytes // wanted
        self.low = self.high = self.peak = None

    def _payload(self, offsets, sample_bytes):
        """Packets → their bytes as (samples, channels, sample_bytes), big-endian."""
        rows = np.lib.stride_tricks.sliding_window_view(self.raw, self.plen)[offsets]
        return rows.reshape(len(offsets) * self.spp, -1, sample_bytes)

    def _decode(self, offsets, sample_bytes, c0, c1):
        """Packets → float32 array (samples, channels), full scale = ±1."""
        b = self._payload(offsets, sample_bytes)[:, c0:c1]
        value = b[..., 0].astype(np.int8).astype(np.int32)
        for i in range(1, sample_bytes):
            value = (value << 8) | b[..., i]
        return value.astype(np.float32) / float(1 << (8 * sample_bytes - 1))

    def _guess_format(self):
        """L24 read as L16 (or the reverse) puts low-order bytes where the high
        ones belong, which looks like noise; the right reading is smoother."""
        if len(self.formats) == 1:
            return self.formats[0]
        n = len(self.off)
        starts = np.linspace(0, max(0, n - 32), 12).astype(int)
        roughness = {}
        for width in self.formats:
            change = level = 0
            for start in starts:
                x = self._decode(self.off[start:start + 32], width, 0, None)
                change = change + np.abs(np.diff(x, axis=0)).sum(0)
                level = level + np.abs(x).sum(0)
            active = level > 0
            roughness[width] = (change[active] / level[active]).mean() if active.any() else 0
        return 2 if roughness[2] < 0.7 * roughness[3] else 3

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
        (samples, channels, sample_bytes)."""
        out = np.zeros((stop - start, len(channels), self.sample_bytes), np.uint8)
        offsets, at, ok = self._locate(start, stop)
        if len(offsets):
            out[at[ok]] = self._payload(offsets, self.sample_bytes)[:, channels, ::-1][ok]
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
            x = x.reshape(b1 - b0, BLOCK, -1)
            low[b0:b1], high[b0:b1] = x.min(1), x.max(1)
        self.low, self.high = low, high
        self.peak = np.maximum(high.max(0), -low.min(0))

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

    def sample_at(self, time):
        sample = round((time - self.epoch) * self.auto_rate / 1e9)
        return min(max(sample, 0), self.length)

    # Text for the interface
    def title(self):
        host = f"[{self.dst}]" if ":" in self.dst else self.dst
        return f"{host}:{self.dport}"

    def summary(self):
        ms = self.spp / self.rate * 1000
        return (f"{self.channels} ch · L{self.sample_bytes * 8} · {self.rate / 1000:g} kHz · "
                f"{ms:.3g} ms packets · {self.length / self.rate:.2f} s")

    def problems(self):
        out = []
        if self.lost:
            out.append(f"{self.lost:,} lost packets")
        for count, text in ((self.reordered, "out of order"), (self.duplicates, "duplicated"),
                            (self.restarts, "timestamp restarts"),
                            (self.odd_packets, "odd-sized packets skipped"),
                            (self.sliced, "truncated packets skipped")):
            if count:
                out.append(f"{count:,} {text}")
        return out


def load_capture(path, progress):
    """Returns (streams, message explaining what was left out)."""
    if path.lower().endswith(".gz"):
        with gzip.open(path, "rb") as f:
            buf = f.read()
    else:
        if os.path.getsize(path) == 0:
            raise CaptureError("The file is empty.")
        with open(path, "rb") as f:
            buf = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
    flows, notes = scan(buf, progress)
    raw = np.frombuffer(buf, np.uint8)
    streams, rejected, sliced = [], Counter(), 0
    for key, flow in flows.items():
        if not flow.off:
            sliced += 1
            continue
        try:
            streams.append(AudioStream(raw, key, flow))
            streams[-1].capture = buf
        except ValueError as reason:
            rejected[str(reason)] += 1
    streams.sort(key=lambda s: (ipaddress.ip_address(s.dst).packed, s.dport, s.src))
    details = [f"{n} RTP flow{'s' * (n > 1)} ignored: {why}" for why, n in rejected.items()]
    if sliced:
        details.append(f"{sliced} RTP flow(s) have no complete packets. The capture was made "
                       "with a short snap length (tcpdump: use -s 0).")
    if notes["fragments"]:
        details.append(f"{notes['fragments']} fragmented IP packets skipped")
    if notes["unsupported link"]:
        details.append(f"{notes['unsupported link']} packets with an unsupported link type")
    details.insert(0, f"{notes['packets']:,} packets read")
    return streams, details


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
            handles[-1].write(wav_header(len(channels), stream.rate, stream.sample_bytes,
                                         end - first))
        for start in range(first, end, chunk):
            progress((start - first) / (end - first))
            pcm = stream.read_pcm(start, min(end, start + chunk), wanted)
            for handle, cols in zip(handles, columns):
                handle.write((pcm if cols == list(range(len(wanted))) else pcm[:, cols]).tobytes())
        for handle, (_, channels) in zip(handles, files):
            if len(channels) * stream.sample_bytes * (end - first) % 2:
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
        a = 0 if start is None else start
        b = stream.length if stop is None else stop
        at = stream.packet_pos
        inside = (at >= 0) & (at + stream.spp > a) & (at < b)
        if not inside.any():
            raise CaptureError("There are no packets of this stream between the in and out points.")
        times = stream.packet_time[inside]
        self.t0 = -math.inf if start is None else int(times.min())
        self.t1 = math.inf if stop is None else int(times.max())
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
                    wanted = cut.others and cut.t0 <= time <= cut.t1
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
            x = s.read(a, b).mean(1, keepdims=True).repeat(2, 1)
        else:
            left, right = self.channels
            x = s.read(a, b, left, right + 1)[:, [0, right - left]]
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
        shared = float(s.peak.max()) or 1.0
        data = self._visible(c0, c1, w)
        for c in range(c0, c1):
            y = top + c * lane
            box = QRectF(self.GUTTER, y, w, lane - self.GAP)
            mid, half = y + box.height() / 2, box.height() / 2 - 2
            p.fillRect(box, HEARD if c in self.heard else LANE)
            p.setPen(GRID)
            p.drawLines([QLineF(x, y, x, y + box.height()) for x, _ in ticks])
            p.setPen(AXIS)
            p.drawLine(QLineF(self.GUTTER, mid, self.GUTTER + w, mid))
            peak = float(s.peak[c])
            limit = {"full": 1.0, "shared": shared, "each": peak or 1.0}[self.scale_mode]
            self._draw_wave(p, data, c - c0, mid, half / limit)
            p.setPen(TEXT)
            p.drawText(QRectF(10, mid - 20, self.GUTTER - 18, 18), Qt.AlignVCenter, f"Ch {c + 1}")
            p.setPen(MUTED)
            p.drawText(QRectF(10, mid - 2, self.GUTTER - 14, 18), Qt.AlignVCenter,
                       f"{db(peak)} dBFS" if peak else "silent")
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
        text = f"Ch {channel + 1}   {at / s.rate:.6f} s   " + (
            "lost" if missing else f"{db(value)} dBFS")
        box_w = QFontMetrics(p.font()).horizontalAdvance(text) + 16
        bx = x + 12 if x + 12 + box_w < self.viewport().width() else x - 12 - box_w
        box = QRectF(bx, max(self.RULER + 2, y - 30), box_w, 22)
        p.fillRect(box, SURFACE)
        p.setPen(AXIS)
        p.drawRect(box)
        p.setPen(TEXT)
        p.drawText(box, Qt.AlignCenter, text)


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
            level = f"peak {db(peak)} dBFS" if peak else "silent"
            item = QListWidgetItem(f"Ch {c + 1}    {level}")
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
        size = len(channels) * s.sample_bytes * (stop - start) / 1e6
        note = (f"{len(channels)} of {s.channels} channels · {s.sample_bytes * 8}-bit · "
                f"{s.rate / 1000:g} kHz · {(stop - start) / s.rate:.2f} s · {size:,.1f} MB")
        if ((s.gaps[:, 0] < stop) & (s.gaps[:, 1] > start)).any():
            note += "\nLost packets are written as silence."
        self.note.setText(note)


class CutDialog(QDialog):
    """Asks which packets go into the new capture."""

    def __init__(self, stream, streams, span, parent):
        super().__init__(parent)
        self.setWindowTitle("Export PCAP")
        layout = QVBoxLayout(self)
        a = 0 if span[0] is None else span[0]
        b = stream.length if span[1] is None else span[1]
        if span == (None, None):
            text = "No in or out point is set, so the whole duration is exported."
        else:
            text = (f"From {a / stream.rate:.6f} s to {b / stream.rate:.6f} s "
                    f"({(b - a) / stream.rate:.6f} s)")
        layout.addWidget(QLabel(text))
        self.cuts, self.buttons = {}, {}
        for scope, label in ((ONE_STREAM, f"Only this stream, {stream.title()}"),
                             (AUDIO_STREAMS, f"All {len(streams)} audio streams"),
                             (EVERYTHING, "Everything captured in that time (PTP, video, …)")):
            cut = self.cuts[scope] = Cut(stream, streams, scope, *span)
            if scope != EVERYTHING:
                label += f"  ·  {cut.count:,} packets"
            button = self.buttons[scope] = QRadioButton(label)
            button.setVisible(scope != AUDIO_STREAMS or len(streams) > 1)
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
        self.setWindowTitle("ST 2110-30 waveform viewer")
        self.resize(1280, 800)
        self.setAcceptDrops(True)
        self.task, self.streams = None, []
        self.export_task, self.path = None, ""

        bar = QToolBar()
        bar.setMovable(False)
        self.addToolBar(bar)
        self.open_action = self._action(bar, "Open…", QKeySequence.Open, self.choose_file)
        self.export_action = self._action(bar, "Export WAV…", "Ctrl+E", self.export)
        self.export_action.setEnabled(False)
        self.cut_action = self._action(bar, "Export PCAP…", "Ctrl+Shift+E", self.export_pcap)
        self.cut_action.setEnabled(False)
        bar.addSeparator()
        self.format_box = self._combo(bar, "Format", [("Auto", None), ("L24", 3), ("L16", 2)],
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
        bar.addSeparator()
        self._action(bar, "Zoom in", "+", lambda: self.view.zoom(0.5))
        self._action(bar, "Zoom out", "-", lambda: self.view.zoom(2))
        self._action(bar, "Show all", "0", self.view.fit)

        self.addToolBarBreak()
        sound = QToolBar()
        sound.setMovable(False)
        self.addToolBar(sound)
        self.play_action = self._action(sound, "▶ Play", Qt.Key_Space, self.toggle_play)
        self._action(sound, "⏮ Start", Qt.Key_Home, lambda: self.seek(0.0))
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
        sound.addSeparator()
        self._action(sound, "Set in", "I", lambda: self.set_mark(0))
        self._action(sound, "Set out", "O", lambda: self.set_mark(1))
        self.clear_action = self._action(sound, "Clear in/out", "X", self.clear_marks)
        self.clear_action.setEnabled(False)
        self.marks_label = QLabel()
        sound.addWidget(self.marks_label)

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
        layout.addWidget(self.info)
        layout.addWidget(self.view, 1)
        split = QSplitter()
        split.addWidget(self.list)
        split.addWidget(right)
        split.setStretchFactor(1, 1)
        split.setSizes([270, 1010])
        self.setCentralWidget(split)

        self.bar = QProgressBar()
        self.bar.setMaximumWidth(220)
        self.bar.hide()
        self.statusBar().addPermanentWidget(self.bar)
        self.statusBar().showMessage(
            "Click: pick channel and position   ·   Space: play / pause   ·   "
            "I / O: set in / out point here   ·   Wheel: zoom   ·   "
            "Drag: move   ·   Shift + wheel: scroll channels   ·   Double-click: show all")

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

    def clicked(self, channel, at):
        if channel >= 0:
            self.channel = channel
            self.update_heard()
        if at != self.view.playhead:
            self.seek(at)

    def update_heard(self):
        s = self.current()
        if not s:
            self.heard_label.clear()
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
        self.heard_label.setText(f"   {text}")
        self.view.set_heard(heard)

    # In and out points. Kept as capture times, so they survive changing stream.
    def set_mark(self, which):
        s = self.view.stream
        if not s or s.low is None:
            return
        at = round(self.view.playhead)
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

    def span(self):
        """The in and out points as samples of the current stream, None if unset."""
        s = self.current()
        return tuple(None if m is None or not s else s.sample_at(m) for m in self.marks)

    def show_marks(self):
        s, (start, stop) = self.current(), self.span()
        self.view.set_marks(start, stop)
        self.clear_action.setEnabled(self.marks != [None, None])
        if not s or (start is None and stop is None):
            self.marks_label.clear()
            return
        a, b = start or 0, s.length if stop is None else stop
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
    def choose_file(self):
        path, _ = QFileDialog.getOpenFileName(
            self, "Open capture", "",
            "Captures (*.pcap *.pcapng *.cap *.pcap.gz *.pcapng.gz);;All files (*)")
        if path:
            self.open(path)

    def dragEnterEvent(self, event):
        urls = event.mimeData().urls()
        if urls and urls[0].isLocalFile():
            event.acceptProposedAction()

    def dropEvent(self, event):
        self.open(event.mimeData().urls()[0].toLocalFile())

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
        name = f"{name}_{s.dst.replace(':', '-')}_{s.dport}.wav"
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
        """Folder and name, without ending, of the open capture."""
        folder, name = os.path.split(self.path)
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
        s = self.view.stream
        if not s or s.low is None:                       # still decoding
            return
        try:
            dialog = CutDialog(s, self.streams, self.span(), self)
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
        if (os.path.exists(path) and os.path.exists(self.path)
                and os.path.samefile(path, self.path)):
            QMessageBox.warning(self, "Choose another name",
                                "That is the capture you have open. The original is never "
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

    def open(self, path):
        self.player.stop()
        self.stop_task()
        self.path = path
        self.streams = []
        self.list.clear()
        self.clear_marks()
        self.info.clear()
        self.view.message = "Reading capture…"
        self.view.set_stream(None)
        self.setWindowTitle(f"{os.path.basename(path)} — ST 2110-30 waveform viewer")
        self.run("Reading", lambda progress: load_capture(path, progress), self.loaded)

    def loaded(self, result):
        self.streams, details = result
        self.statusBar().setToolTip("\n".join(details))
        if not self.streams:
            self.view.message = "No ST 2110-30 audio found.\n\n" + "\n".join(details)
            self.view.set_stream(None)
            return
        for stream in self.streams:
            stream.rate = self.rate_box.currentData() or stream.auto_rate
            stream.set_format(self.format_box.currentData())
            self.list.addItem(QListWidgetItem())
        self.refresh_text()
        self.list.setCurrentRow(0)

    # Stream selection and overrides
    def current(self):
        row = self.list.currentRow()
        return self.streams[row] if 0 <= row < len(self.streams) else None

    def refresh_text(self):
        for row, s in enumerate(self.streams):
            extra = f"\n⚠ {s.problems()[0]}" if s.problems() else ""
            self.list.item(row).setText(
                f"{s.title()}\n{s.channels} ch · L{s.sample_bytes * 8} · "
                f"{s.rate / 1000:g} kHz{extra}")
        s = self.current()
        if not s:
            return
        lines = [f"<b>{s.title()}</b> from {s.src} &nbsp; {s.summary()} &nbsp; "
                 f"PT {s.pt} · SSRC 0x{s.ssrc:08X}"]
        if s.problems():
            lines.append("⚠ " + " · ".join(s.problems()))
        if not s.rate_known and not self.rate_box.currentData():
            lines.append("⚠ The sample rate could not be measured from the capture times, "
                         "so 48 kHz is assumed.")
        wanted = self.format_box.currentData()
        if wanted and wanted not in s.formats:
            lines.append(f"⚠ This stream's packet size does not fit L{wanted * 8}; "
                         f"shown as L{s.sample_bytes * 8}.")
        self.info.setText("<br>".join(lines))

    def select_stream(self, _row=0, keep_view=False):
        self.player.stop()
        s = self.current()
        if not s:
            return
        if not keep_view:
            self.channel = 0
        self.update_heard()
        self.show_marks()
        self.refresh_text()
        if s.low is not None:
            self.stop_task()
            self.bar.hide()
            self.view.set_stream(s, keep_view)
            return
        self.view.message = "Decoding audio…"
        if not keep_view:
            self.view.set_stream(None)
        self.run("Decoding", s.build_overview, lambda _: self.view.set_stream(s, keep_view))

    def change_format(self):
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
        window.open(sys.argv[1])
    sys.exit(app.exec())


if __name__ == "__main__":
    main()

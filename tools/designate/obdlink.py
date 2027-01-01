#!/usr/bin/env python3
"""OBDLink EX transport for UDS-over-ISO-TP to the instrument cluster.

The OBDLink EX is an STN2120-based adapter: ELM327 AT commands plus the STN
"ST" command set. It speaks ISO 15765-4 (CAN + ISO-TP) and, with CAN
auto-formatting on (ATCAF1), handles ISO-TP framing (PCI bytes, flow control,
multi-frame reassembly) for you -- you send and receive bare UDS payloads.

This module is the plumbing only: open the port, initialise the adapter, and
send one UDS request / read one UDS response. The designation logic lives in
trackey_designate.py.

HARDWARE / BUS CAVEATS (read before wiring anything to a car):
  * The cluster's diagnostic addressing is request 0x720 / response 0x728
    (from the firmware, see project.md §8). Confirm this on *your* car.
  * The Boss is S197 (pre-central-gateway), so modules on HS-CAN are reachable
    directly at the OBD-II port (pins 6/14, 500 kbps). The OBDLink EX connects
    to HS-CAN. If the cluster turns out to sit on MS-CAN (pins 3/11, 125 kbps)
    on your car, the EX on a stock cable will NOT see it -- you need an MS-CAN
    capable adapter or a pin adapter. Verify which bus answers 0x720 first.
  * Response framing differs slightly across ELM/STN firmware revisions; the
    parser here is deliberately tolerant. If responses look wrong, log raw
    lines (debug=True) and adjust.

Requires pyserial (`pip install pyserial`).
"""
import time

try:
    import serial
except ImportError:  # pragma: no cover
    serial = None


class UdsError(Exception):
    """A UDS negative response (0x7F) or a transport failure."""

    NRC = {
        0x11: "serviceNotSupported",
        0x12: "subFunctionNotSupported",
        0x13: "incorrectMessageLengthOrInvalidFormat",
        0x21: "busyRepeatRequest",
        0x22: "conditionsNotCorrect",
        0x24: "requestSequenceError",
        0x31: "requestOutOfRange",
        0x33: "securityAccessDenied",
        0x35: "invalidKey",
        0x36: "exceedNumberOfAttempts",
        0x37: "requiredTimeDelayNotExpired",
        0x78: "responsePending",
    }


class OBDLink:
    def __init__(self, port, baud=115200, tx=0x720, rx=0x728,
                 protocol="6", debug=False, timeout=2.0):
        """protocol "6" = ISO 15765-4 CAN 11-bit/500 kbps (ATSP6)."""
        if serial is None:
            raise RuntimeError("pyserial not installed: pip install pyserial")
        self.tx, self.rx = tx, rx
        self.protocol = protocol
        self.debug = debug
        self.ser = serial.Serial(port, baud, timeout=timeout)

    # ---- low level -------------------------------------------------------
    def _write(self, s):
        if self.debug:
            print(f"  -> {s}")
        self.ser.write((s + "\r").encode())

    def _read_until_prompt(self):
        buf = bytearray()
        deadline = time.time() + 5.0
        while time.time() < deadline:
            b = self.ser.read(1)
            if not b:
                continue
            if b == b">":
                break
            buf += b
        text = buf.decode(errors="replace")
        if self.debug:
            for ln in text.splitlines():
                if ln.strip():
                    print(f"  <- {ln.strip()}")
        return text

    def at(self, cmd, expect_ok=False):
        """Send an AT/ST command; return the reply text."""
        self._write(cmd)
        reply = self._read_until_prompt()
        if expect_ok and "OK" not in reply:
            raise UdsError(f"adapter rejected '{cmd}': {reply.strip()!r}")
        return reply

    # ---- init ------------------------------------------------------------
    def init(self):
        """Reset the adapter and set up raw UDS on the cluster addresses."""
        self.at("ATZ")                       # reset
        time.sleep(0.5)
        self.at("ATE0", expect_ok=True)      # echo off
        self.at("ATL0", expect_ok=True)      # linefeeds off
        self.at("ATS0", expect_ok=True)      # spaces off (compact replies)
        self.at("ATH1", expect_ok=True)      # headers on (see response IDs)
        self.at("ATAL", expect_ok=True)      # allow long (>7 byte) messages
        self.at(f"ATSP{self.protocol}", expect_ok=True)   # protocol
        self.at("ATCAF1", expect_ok=True)    # CAN auto-format = ISO-TP handled
        self.at(f"ATSH{self.tx:03X}", expect_ok=True)     # request header
        self.at(f"ATCRA{self.rx:03X}", expect_ok=True)    # accept only responses
        self.at("ATST64")                    # per-request timeout ~400 ms
        return self

    # ---- UDS -------------------------------------------------------------
    def uds(self, req):
        """Send a UDS request (list/bytes of SID+data), return response bytes.

        Raises UdsError on a negative response. ISO-TP framing is left to the
        adapter (ATCAF1), so `req` is the bare service payload.
        """
        req = bytes(req)
        self._write(req.hex().upper())
        text = self._read_until_prompt()
        data = self._parse(text)
        if not data:
            raise UdsError(f"no/blank response to {req.hex()}: {text.strip()!r}")
        if data[0] == 0x7F:
            sid = data[1] if len(data) > 1 else 0
            nrc = data[2] if len(data) > 2 else 0
            name = UdsError.NRC.get(nrc, "?")
            raise UdsError(f"negative response to SID 0x{sid:02X}: "
                           f"NRC 0x{nrc:02X} ({name})")
        if data[0] != (req[0] + 0x40):
            raise UdsError(f"unexpected response SID 0x{data[0]:02X} "
                           f"to request SID 0x{req[0]:02X}")
        return data

    def _parse(self, text):
        """Pull the UDS payload out of the adapter's reply text.

        With ATH1 + ATCRA each response line is '<rx-id><frame bytes...>'. CAF1
        handles ISO-TP flow control on the wire, but the raw frames -- including
        the PCI byte -- are still displayed, so strip the CAN id and reassemble
        the ISO-TP single/first/consecutive frames ourselves.
        Tolerates 'NO DATA', 'CAN ERROR', '?', spaces/compact.
        """
        frames = []
        rx = f"{self.rx:03X}"
        for line in text.upper().splitlines():
            line = line.strip().replace(" ", "")
            if not line or line == "?" or any(x in line for x in
                               ("NODATA", "ERROR", "BUFFERFULL", "STOPPED",
                                "UNABLE", "SEARCHING")):
                continue
            # drop the leading CAN id (ATH1; ATCRA restricts replies to rx)
            if line.startswith(rx):
                line = line[len(rx):]
            if not line or len(line) % 2:
                continue
            try:
                frames.append(bytes.fromhex(line))
            except ValueError:
                continue
        return self._isotp_reassemble(frames)

    @staticmethod
    def _isotp_reassemble(frames):
        """Reassemble ISO-TP frames (PCI present) into the UDS payload."""
        data = bytearray()
        expected = None
        for fr in frames:
            if not fr:
                continue
            kind = fr[0] & 0xF0
            if kind == 0x00:                       # single frame
                n = fr[0] & 0x0F
                return bytes(fr[1:1 + n])
            elif kind == 0x10 and len(fr) >= 2:    # first frame
                expected = ((fr[0] & 0x0F) << 8) | fr[1]
                data += fr[2:]
            elif kind == 0x20:                     # consecutive frame
                data += fr[1:]
            elif expected is None and not data:
                # No recognisable PCI (e.g. an adapter that already stripped it
                # on a single frame): treat the frame as the payload itself.
                return bytes(fr)
        if expected is not None:
            return bytes(data[:expected])
        return bytes(data)

    def close(self):
        try:
            self.ser.close()
        except Exception:
            pass

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()

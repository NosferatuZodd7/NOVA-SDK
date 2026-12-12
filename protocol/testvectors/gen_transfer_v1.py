#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Reference implementation of orbislink-transfer/1 (docs/REGISTRATION_TRANSFER.md)
and generator of its test vectors, transfer-v1.json.

Usage:
  gen_transfer_v1.py           write transfer-v1.json next to this script
  gen_transfer_v1.py --check   regenerate every vector in memory; exit 1 unless
                               transfer-v1.json is bit-exact and the source-address
                               table in docs/REGISTRATION_TRANSFER.md 3.2 matches it

Needs the `cryptography` package. Generation is its own self-test: the success
vectors run a TV and a PC against each other and assert they derive the same
values, and every negative vector is built with an intended failure and then
replayed from its JSON form through the reference receiver, which must fail at
that frame with that error.
"""
import base64
import hashlib
import hmac
import ipaddress
import json
import pathlib
import re
import sys
import unicodedata

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

# Spec section 4.1: frame types and limits.
TV_COMMIT, PC_HELLO, TV_REVEAL, PC_SEALED, TV_RESULT, ABORT = 0x01, 0x02, 0x03, 0x04, 0x05, 0x7F
MAX_FRAME = 4096
MAGIC = b"OLTR"
VERSION = 0x01
NAME_MAX = 96
PAYLOAD_MAX = 2048  # spec 8.1: the plaintext is always exactly this long, padded with spaces
TAG_SIZE = 16
PC_SEALED_LEN = PAYLOAD_MAX + TAG_SIZE
ZERO_IV = bytes(12)
SAVED, DECLINED = 0x01, 0x02
ANNOUNCEMENT_MAX = 256
MAX_DEPTH = 4  # spec 8.2: the top-level object is depth 1

# Spec section 5.1: labels, ASCII, no terminator.
LABELS = {
    "commit": b"OLTR1 commit",
    "transcript": b"OLTR1 transcript",
    "k_pc": b"OLTR1 pc->tv",
    "k_tv": b"OLTR1 tv->pc",
    "sas": b"OLTR1 sas",
    "confirm": b"OLTR1 confirm",
}

# Spec section 4.3.
ABORT_REASONS = {
    0x00: "unspecified",
    0x01: "cancelled",
    0x02: "timeout",
    0x03: "protocol",
    0x04: "unsupported_version",
    0x05: "commitment_mismatch",
    0x06: "invalid_public_key",
    0x07: "wrong_code",
    0x08: "decryption_failed",
    0x09: "invalid_payload",
    0x0A: "storage_failed",
}
REASON_CODE = {name: code for code, name in ABORT_REASONS.items()}

P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B

# Spec section 7. Of Cn only the noncharacters are forbidden, so receivers on older Unicode versions agree.
FORBIDDEN_CATEGORIES = {"Cc", "Cf", "Cs", "Co", "Zl", "Zp"}
BLANK_VISIBLE = {"\u115f", "\u1160", "\u3164", "\uffa0", "\u2800"}  # letters/symbols that draw nothing
DIGIT_CATEGORIES = {"Nd", "No"}  # forbidden in tv_name and pc_name: they could spell a confirmation code

# Spec section 8.
TARGETS = (800, 900, 1000, 1000000, 1000100)
PS5_TARGET_MIN = 1000000
HEX32 = re.compile("[0-9a-f]{32}")
HOST_ID = re.compile("[0-9A-F]{12}")
ACCOUNT_ID = re.compile("[A-Za-z0-9+/]{11}=")
PASSCODE = re.compile("[0-9]{4}")


class Fail(Exception):
    """The receiver closes the session and sends ABORT with the reason named by `error`."""

    def __init__(self, error, why):
        super().__init__(f"{error}: {why}")
        self.error = error


class PeerAborted(Exception):
    """An ABORT arrived (error "peer_aborted") or a malformed one ("abort_malformed"): close, answer nothing."""

    def __init__(self, error, why):
        super().__init__(why)
        self.error = error


class RepeatedMember(ValueError):
    pass


def sha256(data):
    return hashlib.sha256(data).digest()


def hkdf_extract(salt, ikm):
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk, info, length):
    return HKDFExpand(hashes.SHA256(), length, info).derive(prk)


def frame(ftype, body):
    assert len(body) <= MAX_FRAME
    return bytes([ftype]) + len(body).to_bytes(2, "big") + body


def abort_frame(error):
    return frame(ABORT, bytes([REASON_CODE[error]]))


def read_frame(data, expected):
    """Spec 4.2 steps 1-5 for the bytes of one frame (the connection ends after them); returns its body."""
    if len(data) < 3:
        raise Fail("protocol", "connection closed inside a frame header")
    ftype, length = data[0], int.from_bytes(data[1:3], "big")
    if length > MAX_FRAME:
        raise Fail("protocol", "len over 4096, refused before reading the body")
    if ftype == ABORT and length != 1:
        raise PeerAborted("abort_malformed", "ABORT with len other than 1: closed without answering")
    if ftype != expected and ftype != ABORT:
        raise Fail("protocol", f"type 0x{ftype:02x} where 0x{expected:02x} is expected")
    if len(data) != 3 + length:
        raise Fail("protocol", "connection closed inside a frame body")
    if ftype == ABORT:
        raise PeerAborted("peer_aborted", f"ABORT with reason {data[3]}")
    return data[3:]


def _noncharacter(c):
    return 0xFDD0 <= ord(c) <= 0xFDEF or ord(c) & 0xFFFE == 0xFFFE


def _forbidden(c):
    return unicodedata.category(c) in FORBIDDEN_CATEGORIES or _noncharacter(c)


def _visible(c):
    # An unassigned code point (Cn, not a noncharacter) counts: it may be assigned on a newer peer.
    category = unicodedata.category(c)
    return (category[0] in "LNPS" and c not in BLANK_VISIBLE) or category == "Cn"


def name_ok(text, lo, hi, digits=True):
    """Spec 7 for a decoded name: length in UTF-8 bytes, no forbidden character, a visible character.
    digits=False for tv_name and pc_name."""
    try:
        size = len(text.encode("utf-8"))  # strict: a lone surrogate fails
    except UnicodeEncodeError:
        return False
    if not lo <= size <= hi or any(map(_forbidden, text)):
        return False
    if not digits and any(unicodedata.category(c) in DIGIT_CATEGORIES for c in text):
        return False
    return size == 0 or any(map(_visible, text))


def utf8_name_ok(raw):
    """Spec 7 for tv_name and pc_name as they travel."""
    try:
        text = raw.decode("utf-8")  # strict RFC 3629: no overlongs, surrogates or code points over U+10FFFF
    except UnicodeDecodeError:
        return False
    return name_ok(text, 1, NAME_MAX, digits=False)


def pc_payload_name(text, member):
    """Spec 8.3: how the PC turns a stored nickname or account label into console.name or account.name."""
    limit, fallback = (32, "") if member == "console.name" else (NAME_MAX, "PSN account")
    out = ""
    for c in (c for c in text if not _forbidden(c)):
        if len((out + c).encode("utf-8")) > limit:
            break  # cut at a character boundary
        out += c
    result = out if name_ok(out, 1, limit) else fallback
    assert name_ok(result, 0 if member == "console.name" else 1, limit)
    return result


def frame_name(raw):
    if not utf8_name_ok(raw):
        raise Fail("protocol", "name breaks spec 7")
    return raw.decode("utf-8")


def code_verdict(typed, expected):
    """Spec 5.6: ASCII spaces are ignored; anything else that is not an ASCII digit makes the entry malformed."""
    digits = typed.replace(" ", "")
    if len(digits) != len(expected) or not all("0" <= c <= "9" for c in digits):
        return "malformed"  # not compared, not counted
    return "match" if hmac.compare_digest(digits.encode("ascii"), expected.encode("ascii")) else "wrong"


def peer_public_key(raw):
    """Spec 5.2: a valid uncompressed P-256 point. The identity has no uncompressed encoding."""
    if len(raw) != 65 or raw[0] != 0x04:
        raise Fail("invalid_public_key", "not an uncompressed SEC1 point")
    x, y = int.from_bytes(raw[1:33], "big"), int.from_bytes(raw[33:], "big")
    if x >= P256_P or y >= P256_P:
        raise Fail("invalid_public_key", "coordinate not reduced modulo p")
    if (y * y - (x * x * x - 3 * x + P256_B)) % P256_P:
        raise Fail("invalid_public_key", "point not on the curve")
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)  # validates again


def private_key(hex_scalar):
    return ec.derive_private_key(int(hex_scalar, 16), ec.SECP256R1())


def public_bytes(key):
    return key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)


def derive(f1, f2, f3, z):
    th = sha256(LABELS["transcript"] + f1 + f2 + f3)
    prk = hkdf_extract(th, z)
    sas8 = hkdf_expand(prk, LABELS["sas"], 8)
    conf8 = hkdf_expand(prk, LABELS["confirm"], 8)
    return {
        "th": th,
        "z": z,
        "prk": prk,
        "k_pc": hkdf_expand(prk, LABELS["k_pc"], 32),
        "k_tv": hkdf_expand(prk, LABELS["k_tv"], 32),
        "sas8": sas8,
        "sas": "%06d" % (int.from_bytes(sas8, "big") % 1000000),
        "conf8": conf8,
        "conf": "%04d" % (int.from_bytes(conf8, "big") % 10000),
    }


def _unique_members(pairs):
    names = [name for name, _ in pairs]  # already unescaped: "v" and "v" are the same name
    if len(set(names)) != len(names):
        raise RepeatedMember()
    return dict(pairs)


def _no_constants(name):
    raise ValueError(f"{name} is not JSON")


def _integer(text):
    return -0.0 if text == "-0" else int(text)  # spec 8.2: -0 is not an integer


def _json_depth(text):
    depth = peak = 0
    in_string = escaped = False
    for c in text:
        if in_string:
            escaped, in_string = (False, True) if escaped else (c == "\\", c != '"')
        elif c == '"':
            in_string = True
        elif c in "[{":
            depth += 1
            peak = max(peak, depth)
        elif c in "]}":
            depth -= 1
    return peak


def _strict_values(node):
    """Spec 8.2: no null anywhere, no lone surrogate in any string or member name."""
    if node is None:
        return "null"
    if isinstance(node, str):
        try:
            node.encode("utf-8")
        except UnicodeEncodeError:
            return "lone surrogate"
        return None
    children = []
    if isinstance(node, dict):
        children = [k for k in node] + list(node.values())
    elif isinstance(node, list):
        children = node
    return next((why for why in map(_strict_values, children) if why), None)


def parse_payload(plain):
    """Spec 8.1-8.2: the TV's validation of the PC_SEALED plaintext."""

    def bad(why):
        raise Fail("invalid_payload", why)

    assert len(plain) == PAYLOAD_MAX  # PC_SEALED_LEN was checked
    text = plain.rstrip(b" ")
    if not (text.startswith(b"{") and text.endswith(b"}")):
        bad("not a JSON object followed only by padding spaces")
    try:
        text = text.decode("utf-8")
    except UnicodeDecodeError:
        bad("not UTF-8")
    if _json_depth(text) > MAX_DEPTH:
        bad("nested deeper than 4")
    try:
        doc = json.loads(text, object_pairs_hook=_unique_members, parse_constant=_no_constants, parse_int=_integer)
    except RepeatedMember:
        bad("repeated member name")
    except ValueError as e:  # JSONDecodeError is a ValueError
        bad(f"not JSON ({type(e).__name__})")
    why = _strict_values(doc)
    if why:
        bad(why)

    def get(obj, key, kind, optional=False):
        if key not in obj:
            if optional:
                return None
            bad(f"{key} missing")
        value = obj[key]
        ok = type(value) is kind if kind in (int, bool) else isinstance(value, kind)  # true is not 1
        if not ok:
            bad(f"{key} is not {kind.__name__}")
        return value

    if get(doc, "v", int) != 1:
        bad("v is not 1")
    console, account = get(doc, "console", dict), get(doc, "account", dict)

    name = get(console, "name", str)
    if not name_ok(name, 0, 32):
        bad("console.name breaks spec 7")
    host_id = get(console, "host_id", str)
    if not HOST_ID.fullmatch(host_id):
        bad("console.host_id is not 12 uppercase hex digits")
    target = get(console, "target", int)
    if target not in TARGETS:
        bad("console.target")
    ps5 = get(console, "ps5", bool)
    if ps5 != (target >= PS5_TARGET_MIN):
        bad("console.ps5 disagrees with console.target")
    regist_key, rp_key = get(console, "regist_key", str), get(console, "rp_key", str)
    if not HEX32.fullmatch(regist_key) or not HEX32.fullmatch(rp_key):
        bad("a key is not 32 lowercase hex digits")
    regist = bytes.fromhex(regist_key)
    text_part = regist.rstrip(b"\x00")
    if not text_part or 0 in text_part:
        bad("console.regist_key is empty or has bytes after its zero padding")
    rp_key_type = get(console, "rp_key_type", int)
    if not 0 <= rp_key_type <= 0xFFFFFFFF:
        bad("console.rp_key_type")

    account_name = get(account, "name", str)
    if not name_ok(account_name, 1, NAME_MAX):
        bad("account.name breaks spec 7")
    account_id = get(account, "id", str)
    if not ACCOUNT_ID.fullmatch(account_id) or base64.b64encode(base64.b64decode(account_id)).decode() != account_id:
        bad("account.id is not the canonical base64 of 8 bytes")

    hint = get(doc, "address_hint", str, optional=True)
    if hint is not None:
        try:
            if "%" in hint:
                raise ValueError("zone")
            ipaddress.ip_address(hint)  # RFC 4291 text forms; IPv4 dotted decimal without leading zeros
        except ValueError:
            bad("address_hint is not an IP literal")
    passcode = get(doc, "passcode", str, optional=True)
    if passcode is not None and not PASSCODE.fullmatch(passcode):
        bad("passcode is not 4 ASCII digits")

    return {
        "nickname": name,
        "host_id": host_id,
        "ps5": ps5,
        "target": target,
        "regist_key": regist,
        "rp_key": bytes.fromhex(rp_key),
        "rp_key_type": rp_key_type,
        "account_name": account_name,
        "account_id": account_id,
        "address_hint": hint,
        "passcode": passcode,
    }


def parse_announcement(data):
    """Spec 3.3: the announced name and port, or None when the PC ignores the datagram."""
    if len(data) > ANNOUNCEMENT_MAX:
        return None
    try:
        doc = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_members, parse_constant=_no_constants,
                         parse_int=_integer)
    except ValueError:  # UnicodeDecodeError, JSONDecodeError and RepeatedMember
        return None
    if not isinstance(doc, dict):
        return None
    oltr, name, port = doc.get("oltr"), doc.get("name"), doc.get("port")
    if type(oltr) is not int or oltr != 1 or not isinstance(name, str) or not name_ok(name, 1, NAME_MAX, digits=False):
        return None
    if type(port) is not int or not 1 <= port <= 65535:
        return None
    return {"name": name, "port": port}


IPV6_LINK_LOCAL = ipaddress.ip_network("fe80::/10")


def _ip(text):
    ip = ipaddress.ip_address(text)
    return ip.ipv4_mapped or ip if ip.version == 6 else ip  # an IPv4-mapped address is read as its IPv4 address


def _is_lan(itf):
    return itf["up"] and not itf["loopback"] and not itf["point_to_point"]


def _own(itf):
    return {ipaddress.ip_interface(a).ip for a in itf["addresses"]}


def _in_lan_prefix(ip, itf):
    """Inside a prefix of itf: an IPv4 prefix without its network and broadcast addresses, or the /64 of an IPv6
    address of itf whatever that address's own prefix length."""
    for address in map(ipaddress.ip_interface, itf["addresses"]):
        if address.version != ip.version:
            continue
        if ip.version == 4:
            net = address.network
            if ip in net and (net.prefixlen >= 31 or ip not in (net.network_address, net.broadcast_address)):
                return True
        elif ip in ipaddress.ip_interface(f"{address.ip}/64").network:
            return True
    return False


def on_link(source, local, interfaces):
    """Spec 3.2: whether the TV accepts a connection from `source` that arrived on its address `local`."""
    ip, here = _ip(source), _ip(local)
    arrival = next((itf for itf in interfaces if here in _own(itf)), None)
    if arrival is None or not _is_lan(arrival):
        return False
    if any(ip in _own(itf) for itf in interfaces):
        return False  # one of the TV's own addresses: another app on the TV
    if ip.version == 6 and ip in IPV6_LINK_LOCAL:
        return True  # its scope is the arrival interface, a LAN interface
    return _in_lan_prefix(ip, arrival)


def hint_used(hint, interfaces):
    """Spec 8.3: whether the TV uses a valid address_hint; an unused one is ignored, not rejected."""
    ip = _ip(hint)
    if any(ip in _own(itf) for itf in interfaces) or (ip.version == 6 and ip in IPV6_LINK_LOCAL):
        return False  # a link-local hint has no zone, so no interface to use it on
    return any(_is_lan(itf) and _in_lan_prefix(ip, itf) for itf in interfaces)


TV_INTERFACES = [
    {"name": "wlan0", "up": True, "loopback": False, "point_to_point": False,
     "addresses": ["192.0.2.20/24", "fe80::20/64", "2001:db8:1:2::20/64"]},
    {"name": "eth0", "up": True, "loopback": False, "point_to_point": False,
     "addresses": ["198.51.100.7/25", "2001:db8:5:600::7/56"]},
    {"name": "tun0", "up": True, "loopback": False, "point_to_point": True,
     "addresses": ["2001:db8:99::2/64", "fe80::99/64"]},
    {"name": "lo", "up": True, "loopback": True, "point_to_point": False, "addresses": ["127.0.0.1/8", "::1/128"]},
]
SOURCE_CASES = [  # (source, local, accepted, why); the spec's table in 3.2 lists the same cases
    ("192.0.2.33", "192.0.2.20", True, "inside 192.0.2.0/24 of wlan0, the arrival interface"),
    ("198.51.100.126", "198.51.100.7", True, "inside 198.51.100.0/25 of eth0"),
    ("198.51.100.128", "198.51.100.7", False, "outside 198.51.100.0/25"),
    ("198.51.100.33", "192.0.2.20", False, "inside eth0's prefix, but arrived on wlan0"),
    ("192.0.2.255", "192.0.2.20", False, "broadcast address of 192.0.2.0/24"),
    ("192.0.2.0", "192.0.2.20", False, "network address of 192.0.2.0/24"),
    ("192.0.2.20", "192.0.2.20", False, "the TV's own address"),
    ("::ffff:192.0.2.33", "::ffff:192.0.2.20", True, "IPv4-mapped: read as 192.0.2.33 to 192.0.2.20"),
    ("::ffff:198.51.100.200", "::ffff:198.51.100.7", False, "IPv4-mapped: read as 198.51.100.200, outside "
     "198.51.100.0/25"),
    ("::ffff:127.0.0.1", "::ffff:192.0.2.20", False, "IPv4-mapped: read as 127.0.0.1, outside 192.0.2.0/24"),
    ("::192.0.2.33", "2001:db8:1:2::20", False, "IPv4-compatible form: an IPv6 address outside wlan0's /64s"),
    ("64:ff9b::c000:221", "2001:db8:1:2::20", False, "NAT64 form of 192.0.2.33: outside wlan0's /64s"),
    ("fe80::1234", "fe80::20", True, "link-local, arrived on wlan0"),
    ("febf::1", "fe80::20", True, "inside fe80::/10, arrived on wlan0"),
    ("fe80::1", "fe80::99", False, "link-local, but arrived on tun0 (point-to-point)"),
    ("fec0::1", "2001:db8:1:2::20", False, "deprecated site-local: not link-local, outside wlan0's /64s"),
    ("2001:db8:1:2::abcd", "2001:db8:1:2::20", True, "inside 2001:db8:1:2::/64 of wlan0"),
    ("2001:db8:1:2::abcd", "2001:db8:99::2", False, "inside wlan0's /64, but arrived on tun0"),
    ("2001:db8:1:2::20", "2001:db8:1:2::20", False, "the TV's own address"),
    ("2001:db8:1:3::abcd", "2001:db8:1:2::20", False, "outside the /64s of wlan0"),
    ("2001:db8:5:600::99", "2001:db8:5:600::7", True, "inside 2001:db8:5:600::/64, the /64 of eth0's "
     "2001:db8:5:600::7/56"),
    ("2001:db8:5:6ff::1", "2001:db8:5:600::7", False, "inside eth0's /56 but outside the /64 of its address"),
    ("2001:db8:99::1", "2001:db8:99::2", False, "arrived on tun0 (point-to-point)"),
    ("127.0.0.1", "127.0.0.1", False, "arrived on lo (loopback)"),
    ("::1", "::1", False, "arrived on lo (loopback)"),
]


def source_addresses():
    cases = []
    for source, local, accepted, why in SOURCE_CASES:
        assert on_link(source, local, TV_INTERFACES) == accepted, (source, local)
        cases.append({"source": source, "local": local, "accept": accepted, "why": why})
    return {
        "rule": "Spec 3.2. The arrival interface is the one that owns the accepted socket's local address; it must "
                "be a LAN interface (up, not loopback, not point-to-point). IPv4-mapped addresses are read as "
                "IPv4. The source must not be one of the TV's own addresses, and must be inside an IPv4 prefix "
                "of the arrival interface (not its network or broadcast address), inside the /64 of one of its "
                "IPv6 addresses, or IPv6 link-local (fe80::/10). A rejected connection is closed unanswered and "
                "does not use up the window.",
        "tv_interfaces": TV_INTERFACES,
        "cases": cases,
    }


def check_spec_table(doc_path, cases):
    """The table in spec 3.2 must list exactly the cases of the file, with the same verdicts."""
    rows = re.findall(r"^\| `([^`]+)` \| `([^`]+)` \| (accept|reject) \|", doc_path.read_text(encoding="utf-8"), re.M)
    want = [(c["source"], c["local"], "accept" if c["accept"] else "reject") for c in cases]
    return [] if rows == want else [f"the table in {doc_path.name} 3.2 lists {rows}, the vectors {want}"]


class Tv:
    """The receiver of the registration (spec 6.1)."""

    def __init__(self, private_hex, nonce, name):
        self.key, self.nonce = private_key(private_hex), nonce
        self.pub = public_bytes(self.key)
        raw_name = name.encode("utf-8")
        assert name_ok(name, 1, NAME_MAX, digits=False)
        self.commit = sha256(LABELS["commit"] + self.pub + nonce)
        self.f1 = frame(TV_COMMIT, MAGIC + bytes([VERSION]) + self.commit + bytes([len(raw_name)]) + raw_name)
        self.f3 = frame(TV_REVEAL, self.pub + nonce)
        self.s, self.result_sealed = None, False

    def on_hello(self, f2):
        body = read_frame(f2, PC_HELLO)
        if len(body) < 99 or not 1 <= body[97] <= NAME_MAX or len(body) != 98 + body[97]:
            raise Fail("protocol", "PC_HELLO layout")
        self.pc_name = frame_name(body[98:])
        pc_pub = peer_public_key(body[:65])
        self.s = derive(self.f1, f2, self.f3, self.key.exchange(ec.ECDH(), pc_pub))
        return self.f3

    def on_sealed(self, f4):
        body = read_frame(f4, PC_SEALED)
        if len(body) != PC_SEALED_LEN:
            raise Fail("protocol", "PC_SEALED len is not 2064")
        try:
            plain = AESGCM(self.s["k_pc"]).decrypt(ZERO_IV, body, self.s["th"] + bytes([PC_SEALED]))
        except InvalidTag:
            raise Fail("decryption_failed", "PC_SEALED tag") from None
        return parse_payload(plain)

    def answer(self, typed_codes, step2):
        """Spec 6.1 steps 6-8. Step 1: the user types confirmation codes; it ends at a match, at the third wrong code,
        or (when the codes run out) with Cancelar, Back or the limit. Step 2, only after a match: step2 is the
        button picked, "Guardar" or "Cancelar". Returns (status, verdicts)."""
        verdicts = []
        for typed in typed_codes:
            verdicts.append(code_verdict(typed, self.s["conf"]))
            if verdicts[-1] == "match":
                assert step2 in ("Guardar", "Cancelar")
                return (SAVED if step2 == "Guardar" else DECLINED), verdicts
            if verdicts.count("wrong") == 3:
                break
        assert step2 is None, "step 2 is reached only after a match"
        return DECLINED, verdicts

    def result(self, status):
        assert not self.result_sealed, "exactly one terminal answer, so k_tv seals one TV_RESULT"
        self.result_sealed = True
        return frame(TV_RESULT, AESGCM(self.s["k_tv"]).encrypt(ZERO_IV, bytes([status]), self.s["th"] + bytes([TV_RESULT])))


class Pc:
    """The sender of the registration (spec 6.2)."""

    def __init__(self, private_hex, nonce, name):
        self.key, self.nonce = private_key(private_hex), nonce
        self.pub = public_bytes(self.key)
        self.name = name.encode("utf-8")
        assert name_ok(name, 1, NAME_MAX, digits=False)
        self.s, self.wrong, self.matched = None, 0, False

    def on_commit(self, f1):
        body = read_frame(f1, TV_COMMIT)
        if len(body) < 5 or body[:4] != MAGIC:
            raise Fail("protocol", "TV_COMMIT magic")
        if body[4] != VERSION:
            raise Fail("unsupported_version", f"version {body[4]}")
        if len(body) < 39 or not 1 <= body[37] <= NAME_MAX or len(body) != 38 + body[37]:
            raise Fail("protocol", "TV_COMMIT layout")
        self.tv_name = frame_name(body[38:])
        self.commit, self.f1 = body[5:37], f1
        self.f2 = frame(PC_HELLO, self.pub + self.nonce + bytes([len(self.name)]) + self.name)
        return self.f2

    def on_reveal(self, f3):
        body = read_frame(f3, TV_REVEAL)
        if len(body) != 97:
            raise Fail("protocol", "TV_REVEAL length")
        tv_pub, tv_nonce = body[:65], body[65:]
        if not hmac.compare_digest(sha256(LABELS["commit"] + tv_pub + tv_nonce), self.commit):
            raise Fail("commitment_mismatch", "TV_REVEAL does not open TV_COMMIT")
        self.s = derive(self.f1, self.f2, f3, self.key.exchange(ec.ECDH(), peer_public_key(tv_pub)))
        return self.s["sas"]

    def enter_code(self, typed):
        """Spec 5.6. Returns "match", "wrong" or "malformed" (not counted)."""
        verdict = code_verdict(typed, self.s["sas"])
        if verdict == "match":
            self.matched = True
        elif verdict == "wrong":
            self.wrong += 1
            if self.wrong >= 3:
                raise Fail("wrong_code", "third wrong entry")
        return verdict

    def confirmation_code(self):
        assert self.matched, "the PC shows conf only in a session whose SAS matched"
        return self.s["conf"]

    def sealed(self, payload, pad=True):
        assert self.matched, "PC_SEALED is sent only after the code matched"
        assert len(payload) <= PAYLOAD_MAX
        plain = payload + b" " * (PAYLOAD_MAX - len(payload)) if pad else payload
        return frame(PC_SEALED, AESGCM(self.s["k_pc"]).encrypt(ZERO_IV, plain, self.s["th"] + bytes([PC_SEALED])))

    def on_result(self, f5):
        body = read_frame(f5, TV_RESULT)
        if len(body) != 17:
            raise Fail("protocol", "TV_RESULT length")
        try:
            status = AESGCM(self.s["k_tv"]).decrypt(ZERO_IV, body, self.s["th"] + bytes([TV_RESULT]))
        except InvalidTag:
            raise Fail("decryption_failed", "TV_RESULT tag") from None
        if status[0] not in (SAVED, DECLINED):
            raise Fail("protocol", "unknown status")
        return status[0]


# ---------------------------------------------------------------- vectors

def payload_text(doc):
    # Compact, raw UTF-8, members in the order of spec 8.1 (the dicts below keep it).
    return json.dumps(doc, ensure_ascii=False, separators=(",", ":"))


def padded(payload):
    assert len(payload) <= PAYLOAD_MAX
    return payload + b" " * (PAYLOAD_MAX - len(payload))


def test_nonce(label):
    # Negative vectors each get their own session; any 32 bytes would do.
    return sha256(b"orbislink-transfer/1 test nonce " + label.encode())


V1 = {
    "tv_private_key": "11" * 32, "tv_nonce": bytes(range(0x00, 0x20)), "tv_name": "Living Room TV",
    "pc_private_key": "22" * 32, "pc_nonce": bytes(range(0x20, 0x40)), "pc_name": "Desk PC",
}
PAYLOAD_PS5 = {
    "v": 1,
    "console": {
        "name": "Test PS5", "host_id": "AABBCCDDEEFF", "ps5": True, "target": 1000100,
        "regist_key": b"a1b2c3d4".ljust(16, b"\x00").hex(), "rp_key": "00112233445566778899aabbccddeeff",
        "rp_key_type": 2,
    },
    "account": {"name": "Player One", "id": base64.b64encode((0x0102030405060708).to_bytes(8, "little")).decode()},
    "address_hint": "192.0.2.10",
}


def as_typed(s):
    return [s["sas"]], [s["conf"]], "Guardar"


def run_success(name, note, inputs, payload, typing, status):
    """typing(session values) -> (codes typed on the PC, codes typed on the TV)."""
    tv = Tv(inputs["tv_private_key"], inputs["tv_nonce"], inputs["tv_name"])
    pc = Pc(inputs["pc_private_key"], inputs["pc_nonce"], inputs["pc_name"])
    f2 = pc.on_commit(tv.f1)
    f3 = tv.on_hello(f2)
    pc.on_reveal(f3)
    assert tv.s == pc.s and pc.tv_name == inputs["tv_name"] and tv.pc_name == inputs["pc_name"]
    pc_typed, tv_typed, step2 = typing(pc.s)
    pc_verdicts = [pc.enter_code(t) for t in pc_typed]
    assert pc_verdicts[-1] == "match" and pc.confirmation_code() == tv.s["conf"]
    raw = payload_text(payload).encode("utf-8")
    f4 = pc.sealed(raw)
    accepted = tv.on_sealed(f4)
    got, tv_verdicts = tv.answer(tv_typed, step2)
    assert got == status
    f5 = tv.result(status)
    assert pc.on_result(f5) == status
    s = tv.s
    vector = {
        "name": name,
        "note": note,
        "tv_private_key": inputs["tv_private_key"],
        "tv_public_key": tv.pub.hex(),
        "tv_nonce": inputs["tv_nonce"].hex(),
        "tv_name": inputs["tv_name"],
        "pc_private_key": inputs["pc_private_key"],
        "pc_public_key": pc.pub.hex(),
        "pc_nonce": inputs["pc_nonce"].hex(),
        "pc_name": inputs["pc_name"],
        "commit": tv.commit.hex(),
        "tv_commit": tv.f1.hex(),
        "pc_hello": f2.hex(),
        "tv_reveal": f3.hex(),
        "th": s["th"].hex(),
        "z": s["z"].hex(),
        "prk": s["prk"].hex(),
        "k_pc": s["k_pc"].hex(),
        "k_tv": s["k_tv"].hex(),
        "sas8": s["sas8"].hex(),
        "sas": s["sas"],
        "conf8": s["conf8"].hex(),
        "conf": s["conf"],
        "pc_typed_codes": pc_typed,
        "pc_code_verdicts": pc_verdicts,
        "payload": raw.decode("utf-8"),
        "payload_hex": raw.hex(),
        "padding_spaces": PAYLOAD_MAX - len(raw),
        "pc_sealed_aad": (s["th"] + bytes([PC_SEALED])).hex(),
        "pc_sealed": f4.hex(),
        "tv_typed_codes": tv_typed,
        "tv_step2": step2,
        "tv_code_verdicts": tv_verdicts,
        "status": status,
        "tv_result_aad": (s["th"] + bytes([TV_RESULT])).hex(),
        "tv_result": f5.hex(),
    }
    assert replay_success(vector) == (accepted, status)
    return vector


def replay_success(v):
    """Both receivers, from the vector's JSON values only."""
    tv = Tv(v["tv_private_key"], bytes.fromhex(v["tv_nonce"]), v["tv_name"])
    pc = Pc(v["pc_private_key"], bytes.fromhex(v["pc_nonce"]), v["pc_name"])
    assert tv.f1.hex() == v["tv_commit"] and tv.f3.hex() == v["tv_reveal"]
    assert tv.pub.hex() == v["tv_public_key"] and pc.pub.hex() == v["pc_public_key"]
    assert pc.on_commit(bytes.fromhex(v["tv_commit"])).hex() == v["pc_hello"]
    tv.on_hello(bytes.fromhex(v["pc_hello"]))
    assert pc.on_reveal(bytes.fromhex(v["tv_reveal"])) == v["sas"]
    assert [pc.enter_code(t) for t in v["pc_typed_codes"]] == v["pc_code_verdicts"]
    for side in (tv, pc):
        assert {k: w.hex() if isinstance(w, bytes) else w for k, w in side.s.items()} == {k: v[k] for k in side.s}
    accepted = tv.on_sealed(bytes.fromhex(v["pc_sealed"]))
    assert tv.answer(v["tv_typed_codes"], v["tv_step2"]) == (v["status"], v["tv_code_verdicts"])
    assert pc.sealed(bytes.fromhex(v["payload_hex"])).hex() == v["pc_sealed"]
    return accepted, pc.on_result(bytes.fromhex(v["tv_result"]))


def replay_negative(v):
    """Returns (fail_at, error, detail) for a negative vector, from its JSON values only."""
    frames = [bytes.fromhex(f) for f in v["frames_in"]]
    if v["receiver"] == "tv":
        tv = Tv(v["tv_private_key"], bytes.fromhex(v["tv_nonce"]), v["tv_name"])
        steps = [tv.on_hello, tv.on_sealed]
    else:
        pc = Pc(v["pc_private_key"], bytes.fromhex(v["pc_nonce"]), v["pc_name"])
        steps = [pc.on_commit, pc.on_reveal]
    at = 0
    try:
        for at, data in enumerate(frames):
            steps[at](data)
        at = "code_entry"
        for code in v.get("typed_codes", []):
            pc.enter_code(code)
    except (Fail, PeerAborted) as e:
        return at, e.error, str(e)
    return None, None, None


def _key_in(frames, ftype):
    """The public key a frame in frames carries (valid or not), or None."""
    for f in frames:
        if len(f) >= 3 + 65 and f[0] == ftype:
            return f[3:68].hex()
    return None


def negative(name, note, receiver, inputs, frames_in, fail_at, error, **extra):
    v = {"name": name, "note": note, "receiver": receiver}
    keys = ("tv_private_key", "tv_nonce", "tv_name") if receiver == "tv" else ("pc_private_key", "pc_nonce", "pc_name")
    for k in keys:
        v[k] = inputs[k].hex() if isinstance(inputs[k], bytes) else inputs[k]
    own = public_bytes(private_key(inputs[f"{receiver}_private_key"])).hex()
    v["tv_public_key"] = own if receiver == "tv" else _key_in(frames_in, TV_REVEAL)
    v["pc_public_key"] = own if receiver == "pc" else _key_in(frames_in, PC_HELLO)
    v.update(extra)
    v["frames_in"] = [f.hex() for f in frames_in]
    v["fail_at"] = fail_at
    v["error"] = error
    v["abort_sent"] = None if error in ("peer_aborted", "abort_malformed") else abort_frame(error).hex()
    *got, detail = replay_negative(v)
    assert got == [fail_at, error], f"{name}: expected {(fail_at, error)}, got {got}"
    v["detail"] = detail  # informative: the reference receiver's reason, so a vector failing for another reason shows in the diff
    return v


def pc_negatives():
    """The PC receives frames from a TV (or from someone pretending to be one)."""
    out = []
    tv = Tv(V1["tv_private_key"], V1["tv_nonce"], V1["tv_name"])

    def commit_frame(version=VERSION, name=V1["tv_name"].encode(), commit=tv.commit):
        return frame(TV_COMMIT, MAGIC + bytes([version]) + commit + bytes([len(name)]) + name)

    out.append(negative(
        "tv-commit-wrong-version", "TV_COMMIT with version 0x02 and an otherwise version-1 layout.",
        "pc", V1, [commit_frame(version=0x02)], 0, "unsupported_version"))
    out.append(negative(
        "tv-commit-truncated-body", "TV_COMMIT whose len says 52 but the connection ends after 20 body bytes.",
        "pc", V1, [tv.f1[:23]], 0, "protocol"))
    out.append(negative(
        "tv-name-control-character", "tv_name \"Living\\u0007Room TV\" (BEL): valid UTF-8, forbidden character.",
        "pc", V1, [commit_frame(name="Living\x07Room TV".encode())], 0, "protocol"))
    out.append(negative(
        "tv-name-invalid-utf8", "tv_name holds the byte 0xc3 alone (a truncated two-byte sequence).",
        "pc", V1, [commit_frame(name=b"Living Room TV\xc3")], 0, "protocol"))
    out.append(negative(
        "tv-name-zero-width-only", "tv_name is U+200B ZERO WIDTH SPACE alone: format character, nothing visible.",
        "pc", V1, [commit_frame(name="\u200b".encode())], 0, "protocol"))
    out.append(negative(
        "tv-name-digits", "tv_name \"OrbisLinkTV 9509\": digits (Nd) are forbidden in tv_name.",
        "pc", V1, [commit_frame(name=b"OrbisLinkTV 9509")], 0, "protocol"))
    out.append(negative(
        "out-of-order-reveal-first", "The first frame is TV_REVEAL; TV_COMMIT is expected.",
        "pc", V1, [tv.f3], 0, "protocol"))
    other_nonce = bytes(range(0xE0, 0x100))
    out.append(negative(
        "commitment-mismatch",
        "TV_REVEAL carries the committed tv_pub (a valid point) with a tv_nonce that is not the committed one.",
        "pc", V1, [tv.f1, frame(TV_REVEAL, tv.pub + other_nonce)], 1, "commitment_mismatch"))

    def reveal_with(pub, why_name, note):
        commit = sha256(LABELS["commit"] + pub + V1["tv_nonce"])
        out.append(negative(
            why_name, note + " The commitment opens correctly, so only the point check fails.",
            "pc", V1, [commit_frame(commit=commit), frame(TV_REVEAL, pub + V1["tv_nonce"])], 1,
            "invalid_public_key"))

    reveal_with(bytes(65), "tv-pub-identity-encoding",
                "tv_pub is 65 zero bytes: prefix 0x00 (SEC1 uses 0x00 for the point at infinity), not 0x04.")
    reveal_with(b"\x04" + bytes(64), "tv-pub-zero-coordinates", "tv_pub is 0x04 || (0, 0), which is not on the curve.")
    y0 = pow(P256_B, (P256_P + 1) // 4, P256_P)  # (0, y0) is on P-256
    reveal_with(b"\x04" + P256_P.to_bytes(32, "big") + y0.to_bytes(32, "big"), "tv-pub-x-not-reduced",
                "tv_pub is 0x04 || p || y0 where (0, y0) is on the curve: an implementation that reduces x "
                "modulo p accepts it.")

    out.append(negative(
        "abort-received", "The TV sends ABORT (reason 0x01, cancelled) instead of TV_REVEAL: the PC closes and "
        "sends nothing.", "pc", V1, [tv.f1, abort_frame("cancelled")], 1, "peer_aborted"))
    out.append(negative(
        "abort-malformed", "The TV sends ABORT with len 2 (body 01 00) instead of TV_REVEAL: the PC closes without "
        "answering, as for a valid ABORT.", "pc", V1, [tv.f1, frame(ABORT, b"\x01\x00")], 1, "abort_malformed"))

    pc = Pc(V1["pc_private_key"], V1["pc_nonce"], V1["pc_name"])
    tv.on_hello(pc.on_commit(tv.f1))
    sas = pc.on_reveal(tv.f3)
    w = ["%06d" % ((int(sas) + d) % 1000000) for d in (1, 2, 3)]
    typed = [w[0], sas[:5], w[1], "\u0660" * 6, w[2]]
    out.append(negative(
        "wrong-code-three-times", "A valid handshake; the user types three codes that are not the SAS, with two "
        "malformed entries between them (5 digits; 6 ARABIC-INDIC DIGIT ZERO), which do not count. The PC aborts at "
        "the third wrong code.", "pc", V1, [tv.f1, tv.f3], "code_entry", "wrong_code", typed_codes=typed))
    return out


def tv_negatives(other_th):
    """The TV receives frames from a PC (or from someone pretending to be one). other_th: success vector 1's th."""
    out = []

    def session(label):
        inputs = dict(V1, pc_nonce=test_nonce(label))
        tv = Tv(inputs["tv_private_key"], inputs["tv_nonce"], inputs["tv_name"])
        pc = Pc(inputs["pc_private_key"], inputs["pc_nonce"], inputs["pc_name"])
        f2 = pc.on_commit(tv.f1)
        tv.on_hello(f2)
        assert pc.enter_code(pc.on_reveal(tv.f3)) == "match"
        return pc, f2

    out.append(negative(
        "frame-too-long", "Only a frame header: type 0x02, len 4097. The TV closes without reading a body.",
        "tv", V1, [bytes([PC_HELLO]) + (MAX_FRAME + 1).to_bytes(2, "big")], 0, "protocol"))
    out.append(negative(
        "truncated-header", "The connection ends after two bytes of a frame header (02 00).",
        "tv", V1, [bytes([PC_HELLO, 0x00])], 0, "protocol"))
    out.append(negative(
        "abort-malformed-empty", "ABORT with len 0 instead of PC_HELLO: the TV closes without answering.",
        "tv", V1, [frame(ABORT, b"")], 0, "abort_malformed"))
    out.append(negative(
        "abort-unknown-reason", "ABORT with reason 0x42, unknown: read as 0x00; the TV closes without answering.",
        "tv", V1, [frame(ABORT, b"\x42")], 0, "peer_aborted"))
    out.append(negative(
        "out-of-order-sealed-first", "The first frame is PC_SEALED (body: 2064 zero bytes); PC_HELLO is expected.",
        "tv", V1, [frame(PC_SEALED, bytes(PC_SEALED_LEN))], 0, "protocol"))

    pc = Pc(V1["pc_private_key"], V1["pc_nonce"], V1["pc_name"])
    x, y = pc.pub[1:33], int.from_bytes(pc.pub[33:], "big")
    off_curve = b"\x04" + x + ((y + 1) % P256_P).to_bytes(32, "big")
    hello = lambda pub, name=b"Desk PC": frame(PC_HELLO, pub + V1["pc_nonce"] + bytes([len(name)]) + name)  # noqa: E731
    out.append(negative(
        "pc-pub-not-on-curve", "pc_pub is the vector-1 PC key with y + 1: x and y are below p, the point is not on "
        "the curve.", "tv", V1, [hello(off_curve)], 0, "invalid_public_key"))
    out.append(negative(
        "pc-name-bidi-control", "pc_name \"Desk\\u202ePC\" (RIGHT-TO-LEFT OVERRIDE).",
        "tv", V1, [hello(pc.pub, "Desk\u202ePC".encode())], 0, "protocol"))
    out.append(negative(
        "pc-name-hangul-filler-only", "pc_name is U+3164 HANGUL FILLER alone: a letter that draws nothing.",
        "tv", V1, [hello(pc.pub, "\u3164".encode())], 0, "protocol"))

    out.append(negative(
        "pc-name-digits", "pc_name \"OrbisLink PC \u00b2\" (SUPERSCRIPT TWO, No): forbidden in pc_name.",
        "tv", V1, [hello(pc.pub, "OrbisLink PC \u00b2".encode())], 0, "protocol"))

    good = payload_text(PAYLOAD_PS5).encode()

    def flipped(label, index, note):
        pc_, f2 = session(label)
        f4 = bytearray(pc_.sealed(good))
        f4[index] ^= 0x01
        out.append(negative(label, note, "tv", V1, [f2, bytes(f4)], 1, "decryption_failed", payload=good.decode()))

    flipped("pc-sealed-tampered-ciphertext", 3, "PC_SEALED with the low bit of its first ciphertext byte flipped.")
    flipped("pc-sealed-tampered-tag", -1, "PC_SEALED with the low bit of the last tag byte flipped.")

    pc_, f2 = session("pc-sealed-wrong-aad")
    body = AESGCM(pc_.s["k_pc"]).encrypt(ZERO_IV, padded(good), other_th + bytes([PC_SEALED]))
    out.append(negative(
        "pc-sealed-wrong-aad", "PC_SEALED under this session's k_pc, but with aad = th of success vector "
        "ps5-without-passcode || 0x04.", "tv", V1, [f2, frame(PC_SEALED, body)], 1,
        "decryption_failed", payload=good.decode(), aad_used=(other_th + bytes([PC_SEALED])).hex()))

    pc_, f2 = session("pc-sealed-unpadded")
    out.append(negative(
        "pc-sealed-unpadded", "PC_SEALED of the payload without its padding spaces (len 17 + payload length, not "
        "2064). The TV rejects it on len, before decrypting.", "tv", V1, [f2, pc_.sealed(good, pad=False)], 1,
        "protocol", payload=good.decode()))

    def with_console(**changes):
        doc = json.loads(json.dumps(PAYLOAD_PS5))
        doc["console"].update(changes)
        return payload_text(doc).encode()

    bad_payloads = [
        ("payload-invalid-json", "The JSON text stops after '{\"v\":1,'.", b'{"v":1,'),
        ("payload-v-not-1", "\"v\":2.", payload_text(dict(PAYLOAD_PS5, v=2)).encode()),
        ("payload-v-true", "\"v\":true: a boolean is not the integer 1.", payload_text(dict(PAYLOAD_PS5, v=True)).encode()),
        ("payload-passcode-5-digits", "\"passcode\":\"12345\".",
         payload_text(dict(PAYLOAD_PS5, passcode="12345")).encode()),
        ("payload-passcode-number", "\"passcode\":1234, a number instead of a string.",
         payload_text(dict(PAYLOAD_PS5, passcode=1234)).encode()),
        ("payload-console-name-control-character", "console.name \"Test\\nPS5\" (LINE FEED).",
         with_console(name="Test\nPS5")),
        ("payload-account-name-lone-surrogate", "account.name is written \"Player \\ud800\": a lone surrogate "
         "escape, so the name is not valid Unicode.",
         payload_text(PAYLOAD_PS5).replace('"Player One"', '"Player \\ud800"').encode()),
        ("payload-repeated-member", "console.rp_key appears twice.",
         payload_text(PAYLOAD_PS5).replace('"rp_key_type"', '"rp_key":"ffeeddccbbaa99887766554433221100","rp_key_type"')
         .encode()),
        ("payload-missing-rp-key", "console has no rp_key.",
         payload_text(dict(PAYLOAD_PS5, console={k: w for k, w in PAYLOAD_PS5["console"].items() if k != "rp_key"}))
         .encode()),
        ("payload-host-id-lowercase", "console.host_id \"aabbccddeeff\".", with_console(host_id="aabbccddeeff")),
        ("payload-ps5-disagrees-with-target", "console.ps5 false with target 1000100.", with_console(ps5=False)),
        ("payload-target-unknown", "console.target 0 (CHIAKI_TARGET_PS4_UNKNOWN).", with_console(target=0, ps5=False)),
        ("payload-rp-key-uppercase", "console.rp_key in uppercase hex.",
         with_console(rp_key="00112233445566778899AABBCCDDEEFF")),
        ("payload-regist-key-bytes-after-padding", "console.regist_key has a non-zero byte after its zero padding.",
         with_console(regist_key=(b"a1b2c3d4\x00\x00\x00\x00\x00\x00\x00\x01").hex())),
        ("payload-account-id-not-8-bytes", "account.id \"AQIDBAUGBw==\" decodes to 7 bytes.",
         payload_text(dict(PAYLOAD_PS5, account={"name": "Player One", "id": "AQIDBAUGBw=="})).encode()),
        ("payload-address-hint-hostname", "address_hint \"console.example\" is a host name, not an IP literal.",
         payload_text(dict(PAYLOAD_PS5, address_hint="console.example")).encode()),
        ("payload-null-member", "An unknown member with the value null.", good[:-1] + b',"x":null}'),
        ("payload-trailing-newline", "A line feed between the JSON text and the padding spaces.", good + b"\n"),
    ]
    for label, note, raw in bad_payloads:
        pc_, f2 = session(label)
        out.append(negative(label, note, "tv", V1, [f2, pc_.sealed(raw)], 1,
                            "invalid_payload", payload=raw.decode("utf-8", "surrogatepass")))
    return out


def payload_cases():
    """Spec 8.1-8.2 on plaintexts alone: each text, padded with spaces to 2048 bytes, accepted or rejected."""
    base = payload_text(PAYLOAD_PS5).encode()

    def rep(old, new):
        old = old.encode() if isinstance(old, str) else old
        assert base.count(old) == 1, old
        return base.replace(old, new.encode() if isinstance(new, str) else new)

    def extra(member):
        return base[:-1] + b"," + member.encode() + b"}"

    cases = [
        ("as sent (vector ps5-without-passcode)", base, True),
        ("insignificant whitespace between tokens", base.replace(b'":', b'" : ').replace(b',"', b', "'), True),
        ("line feed before the padding", base + b"\n", False),
        ("tab before the padding", base + b"\t", False),
        ("NUL before the padding", base + b"\x00", False),
        ("garbage after the object", base + b"x", False),
        ("byte order mark", b"\xef\xbb\xbf" + base, False),
        ("leading space", b" " + base, False),
        ("top-level array", b"[" + base + b"]", False),
        ("v repeated, the second written \\u0076", rep('{"v":1,', '{"v":1,"\\u0076":1,'), False),
        ("console repeated", extra('"console":{}'), False),
        ("repeated name inside an unknown member", extra('"x":{"a":1,"a":2}'), False),
        ("v 1.0", rep('"v":1', '"v":1.0'), False),
        ("v 1e0", rep('"v":1', '"v":1e0'), False),
        ("v \"1\"", rep('"v":1', '"v":"1"'), False),
        ("rp_key_type -0", rep('"rp_key_type":2', '"rp_key_type":-0'), False),
        ("rp_key_type -1", rep('"rp_key_type":2', '"rp_key_type":-1'), False),
        ("rp_key_type 4294967295", rep('"rp_key_type":2', '"rp_key_type":4294967295'), True),
        ("rp_key_type 4294967296", rep('"rp_key_type":2', '"rp_key_type":4294967296'), False),
        ("target 1000100.0", rep('"target":1000100', '"target":1000100.0'), False),
        ("NaN in an unknown member", extra('"x":NaN'), False),
        ("-0 in an unknown member (no integer is required there)", extra('"x":-0'), True),
        ("null in an unknown member", extra('"x":null'), False),
        ("null inside an array of an unknown member", extra('"x":[1,null]'), False),
        ("address_hint null", rep('"192.0.2.10"', "null"), False),
        ("passcode null", extra('"passcode":null'), False),
        ("passcode \"0472\"", extra('"passcode":"0472"'), True),
        ("passcode in ARABIC-INDIC DIGITs", extra('"passcode":"\u0661\u0662\u0663\u0664"'), False),
        ("passcode \"04 72\"", extra('"passcode":"04 72"'), False),
        ("lone surrogate escape in an unknown member", extra('"x":"\\udc00"'), False),
        ("lone surrogate escape in a member name", extra('"\\ud800":1'), False),
        ("escaped surrogate pair in account.name (U+1F3AE)", rep('"Player One"', '"Player \\ud83c\\udfae"'), True),
        ("account.name with U+1F970 (assigned in Unicode 11)", rep('"Player One"', '"Player \U0001f970"'), True),
        ("depth 4: the top object, then an object and two arrays in an unknown member", extra('"x":{"y":[[1]]}'),
         True),
        ("depth 5", extra('"x":{"y":[[[1]]]}'), False),
        ("800 nested arrays", extra('"x":' + "[" * 800 + "]" * 800), False),
        ("console.name of 32 bytes", rep('"Test PS5"', '"' + "A" * 32 + '"'), True),
        ("console.name of 33 bytes", rep('"Test PS5"', '"' + "A" * 33 + '"'), False),
        ("console.name empty", rep('"Test PS5"', '""'), True),
        ("console.name U+200B alone", rep('"Test PS5"', '"\\u200b"'), False),
        ("account.name with an escaped U+202E", rep('"Player One"', '"Player\\u202eOne"'), False),
        ("account.name with U+00AD SOFT HYPHEN", rep('"Player One"', '"Player\u00adOne"'), False),
        ("account.name U+3164 HANGUL FILLER alone", rep('"Player One"', '"\u3164"'), False),
        ("account.name \"PS5\" and 46 x U+0301 (95 bytes)", rep('"Player One"', '"PS5' + "\u0301" * 46 + '"'), True),
        ("account.name with raw bytes ed a0 80 (CESU-8 surrogate)", rep(b'"Player One"', b'"Player \xed\xa0\x80"'), False),
        ("account.name with raw bytes c0 af (overlong '/')", rep(b'"Player One"', b'"Player \xc0\xaf"'), False),
        ("account.id CAcGBQQDAgF= (non-canonical)", rep("CAcGBQQDAgE=", "CAcGBQQDAgF="), False),
        ("account.id CAcGBQQDAgH= (non-canonical)", rep("CAcGBQQDAgE=", "CAcGBQQDAgH="), False),
        ("account.id without padding", rep("CAcGBQQDAgE=", "CAcGBQQDAgE"), False),
        ("account.id with extra padding", rep("CAcGBQQDAgE=", "CAcGBQQDAgE=="), False),
        ("account.id in the URL-safe alphabet", rep("CAcGBQQDAgE=", "CAcGBQQDAg-="), False),
    ]
    out = []
    for name, text, accept in cases:
        try:
            parse_payload(padded(text))
            got, detail = True, None
        except Fail as e:
            got, detail = False, str(e)
        assert got == accept, (name, detail)
        out.append({"name": name, "text_hex": text.hex(), "accept": accept, "detail": detail})
    return out


def address_hint_cases():
    hints = [
        "192.0.2.10", "198.51.100.200", "::ffff:192.0.2.10", "2001:DB8:1:2::1", "2001:0db8:0001:0002:0000:0000:0000:0001",
        "2001:db8:1:2::192.0.2.1", "2001:db8:0:0:0:0:2:1", "1:2:3:4:5:6:7::", "::", "fe80::1", "192.0.2.20",
        "192.0.2.255", "0.0.0.0", "255.255.255.255", "127.0.0.1", "224.0.0.251", "2001:db8:99::1",
        "::ffff:192.0.2.010", "02001:db8::1", "1::2::3", "fe80::1%wlan0", "[2001:db8::1]", "192.0.2.10:80",
        "192.0.2.010", "1.2.3", "::1:2:3:4:5:6:7:8", " 192.0.2.10", "192.0.2.10\n", "console.example", "",
    ]
    out = []
    for hint in hints:
        try:
            parse_payload(padded(payload_text(dict(PAYLOAD_PS5, address_hint=hint)).encode()))
            out.append({"address_hint": hint, "payload_accepted": True, "used": hint_used(hint, TV_INTERFACES)})
        except Fail:
            out.append({"address_hint": hint, "payload_accepted": False, "used": False})
    return out


def name_cases():
    texts = [
        "Living Room TV", "Televis\u00e3o da sala", "\u062a\u0644\u0641\u0627\u0632", "TV \U0001f4fa", "\ufffc",
        "TV" + "\u0301" * 46, "a" * 96, "a" * 97, "", " ", "\u200b", "\u3164", "\u2800", "TV\ufeff", "Living\u00adRoom",
        "TV\u2060", "TV\U000e0041", "TV\ufffe", "TV\ue000", "TV\u0378", "\u0378", "\U0001f970", "TV\ufdd0", "TV\U0001ffff",
        "TV 2", "TV \u00b2", "TV \u0662", "TV \u216b", "TV\u2028", "TV\u2029", "TV\u0085", "TV\u061c",
        "TV\u2066",
    ]
    raws = [t.encode() for t in texts] + [bytes.fromhex(h) for h in (
        "5456eda080", "5456eda0bdedb080", "5456c0af", "5456e080af", "5456f4908080", "5456c3")]
    return [{"utf8_hex": raw.hex(), "valid": utf8_name_ok(raw)} for raw in raws]


def announcement_cases():
    good = '{"oltr":1,"name":"Living Room TV","port":7721}'
    texts = [
        good.encode(),
        b'{"oltr":1,"name":"Living Room TV","port":7721,"later":[1]}',
        b'{"port":7721,"name":"Living Room TV","oltr":1}',
        b'{"oltr":2,"name":"Living Room TV","port":7721}',
        b'{"oltr":true,"name":"Living Room TV","port":7721}',
        b'{"oltr":1.0,"name":"Living Room TV","port":7721}',
        b'{"oltr":1,"name":"Living Room TV","port":0}',
        b'{"oltr":1,"name":"Living Room TV","port":65536}',
        b'{"oltr":1,"name":"Living Room TV","port":"7721"}',
        b'{"oltr":1,"name":"Living\\u0007Room TV","port":7721}',
        b'{"oltr":1,"name":"","port":7721}',
        b'{"oltr":1,"name":"Living Room TV","name":"Other TV","port":7721}',
        b'{"oltr":1,"name":"Living Room TV","port":7721,"pad":"' + b"x" * 201 + b'"}',
        b'{"oltr":1,"name":"Living Room TV","port":7721,"pad":"' + b"x" * 202 + b'"}',
        b"\xef\xbb\xbf" + good.encode(),
    ]
    assert len(texts[12]) == 256 and len(texts[13]) == 257
    return [{"hex": t.hex(), "listed": parse_announcement(t) is not None} for t in texts]


def pc_payload_name_cases():
    cases = [
        ("console.name", "Test PS5"), ("console.name", "\u200b"), ("console.name", "\u3164"),
        ("console.name", "A" * 40), ("console.name", "\u00e9" * 20), ("console.name", "A" * 31 + "\u00e9"),
        ("console.name", "PS5\u202e"), ("account.name", "Player\u202eOne"), ("account.name", "\u200b\u2060"),
        ("account.name", ""), ("account.name", " "), ("account.name", "a" * 100), ("account.name", "Jogador\tDois"),
    ]
    return [{"member": m, "stored": t, "sent": pc_payload_name(t, m)} for m, t in cases]


def code_cases():
    pairs = [("000864", t) for t in ("000864", "000 864", " 000864 ", "0 0 0 8 6 4", "000865", "864", "0008641",
                                     "00086a", "\u0660\u0660\u0660\u0668\u0666\u0664", "000-864", "000\t864",
                                     "000\u00a0864", "\uff10\uff10\uff10\uff18\uff16\uff14", "")]
    pairs += [("0042", t) for t in ("0042", "00 42", "42", "0043", "00420")]
    return [{"expected": e, "typed": t, "verdict": code_verdict(t, e)} for e, t in pairs]


def sas_edge(inputs):
    """First tv_nonce = V1.tv_nonce[:28] || uint32_be(counter), counter = 0, 1, ..., with SAS below 1000."""
    tv_key, pc = private_key(inputs["tv_private_key"]), Pc(inputs["pc_private_key"], inputs["pc_nonce"], inputs["pc_name"])
    tv_pub = public_bytes(tv_key)
    z = tv_key.exchange(ec.ECDH(), pc.key.public_key())
    name = inputs["tv_name"].encode()
    counter = 0
    while True:
        nonce = inputs["tv_nonce"][:28] + counter.to_bytes(4, "big")
        commit = sha256(LABELS["commit"] + tv_pub + nonce)
        f1 = frame(TV_COMMIT, MAGIC + bytes([VERSION]) + commit + bytes([len(name)]) + name)
        f2 = frame(PC_HELLO, pc.pub + pc.nonce + bytes([len(pc.name)]) + pc.name)
        if int(derive(f1, f2, frame(TV_REVEAL, tv_pub + nonce), z)["sas"]) < 1000:
            return counter, nonce
        counter += 1


def hkdf_self_test():
    # RFC 5869 A.1: checks the argument order of extract (salt is the HMAC key) and expand.
    prk = hkdf_extract(bytes.fromhex("000102030405060708090a0b0c"), bytes([0x0B] * 22))
    assert prk.hex() == "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
    okm = hkdf_expand(prk, bytes.fromhex("f0f1f2f3f4f5f6f7f8f9"), 42)
    assert okm.hex() == "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"


def build():
    hkdf_self_test()
    success = [run_success(
        "ps5-without-passcode",
        "The full exchange with every intermediate value. The user types the SAS on the PC with a space in the "
        "middle (ignored), and the confirmation code on the TV.",
        V1, PAYLOAD_PS5, lambda s: ([s["sas"][:3] + " " + s["sas"][3:]], [s["conf"]], "Guardar"), SAVED)]
    v1 = {k: bytes.fromhex(success[0][k]) for k in ("th", "z", "sas8", "conf8")}
    success[0]["pitfalls"] = {
        "sas_if_sas8_read_little_endian": "%06d" % (int.from_bytes(v1["sas8"], "little") % 1000000),
        "conf_if_conf8_read_little_endian": "%04d" % (int.from_bytes(v1["conf8"], "little") % 10000),
        "prk_if_salt_and_ikm_swapped": hkdf_extract(v1["z"], v1["th"]).hex(),
    }
    assert success[0]["pitfalls"]["sas_if_sas8_read_little_endian"] != success[0]["sas"]
    assert success[0]["pitfalls"]["conf_if_conf8_read_little_endian"] != success[0]["conf"]

    inputs2 = {
        "tv_private_key": "33" * 32, "tv_nonce": bytes(range(0x40, 0x60)), "tv_name": "Televis\u00e3o da sala",
        "pc_private_key": "44" * 32, "pc_nonce": bytes(range(0x60, 0x80)), "pc_name": "Desk PC",
    }
    payload2 = {
        "v": 1,
        "console": {
            "name": "Test PS4", "host_id": "112233445566", "ps5": False, "target": 1000,
            "regist_key": b"0f1e2d3c".ljust(16, b"\x00").hex(), "rp_key": "ffeeddccbbaa99887766554433221100",
            "rp_key_type": 0,
        },
        "account": {"name": "Jogador Dois \u2713",
                    "id": base64.b64encode((0x1112131415161718).to_bytes(8, "little")).decode()},
        "address_hint": "192.0.2.11",
        "passcode": "0472",
    }
    success.append(run_success(
        "ps4-with-passcode",
        "A PS4 registration with the optional passcode; non-ASCII names travel as raw UTF-8.",
        inputs2, payload2, as_typed, SAVED))

    inputs3 = {
        "tv_private_key": "55" * 32, "tv_nonce": bytes(range(0x80, 0xA0)), "tv_name": "Living Room TV",
        "pc_private_key": "66" * 32, "pc_nonce": bytes(range(0xA0, 0xC0)), "pc_name": "Desk PC",
    }
    payload3 = {
        "v": 1,
        "console": dict(PAYLOAD_PS5["console"], future_member={"x": [1, 2]}),
        "account": PAYLOAD_PS5["account"],
        "future_top_level": "ignored",
    }
    success.append(run_success(
        "unknown-members-declined",
        "Unknown members (top level and inside console, nested to depth 4) are ignored; no address_hint. The user "
        "types the confirmation code on the TV, then picks Cancelar in step 2, so TV_RESULT carries 0x02 (declined).",
        inputs3, payload3, lambda s: ([s["sas"]], [s["conf"]], "Cancelar"), DECLINED))

    inputs4 = {
        "tv_private_key": "77" * 32, "tv_nonce": bytes(range(0xC0, 0xE0)), "tv_name": "Living Room TV",
        "pc_private_key": "88" * 32, "pc_nonce": test_nonce("wrong-confirm-code-declined"), "pc_name": "Desk PC",
    }

    def fumbling(s):
        sas, conf = s["sas"], s["conf"]
        wrong_sas = "%06d" % ((int(sas) + 1) % 1000000)
        wrong = ["%04d" % ((int(conf) + d) % 10000) for d in (1, 2, 3)]
        return [wrong_sas, sas[:4] + "x" + sas[5:], sas], [wrong[0], conf[:2], wrong[1], wrong[2]], None

    success.append(run_success(
        "wrong-confirm-code-declined",
        "On the PC: one wrong SAS (counted), one malformed entry (not counted), then the SAS. On the TV: three "
        "wrong confirmation codes with a malformed 2-digit entry between them (not counted); the third wrong code "
        "declines in step 1, so step 2 is never shown and TV_RESULT carries 0x02.",
        inputs4, PAYLOAD_PS5, fumbling, DECLINED))

    counter, nonce = sas_edge(V1)
    edge = run_success(
        "sas-leading-zeros",
        "Vector-1 inputs with another tv_nonce, chosen so that the SAS has at least three leading zeros.",
        dict(V1, tv_nonce=nonce), PAYLOAD_PS5, as_typed, SAVED)
    edge["sas_search"] = {
        "rule": "tv_nonce = the first 28 bytes of vector 1's tv_nonce || uint32_be(counter) for counter = 0, 1, "
                "2, ...; the first counter whose SAS value is below 1000",
        "counter": counter,
        "sas_value": int(edge["sas"]),
        "wrong_sas_if_not_zero_padded": str(int(edge["sas"])),
    }
    assert edge["sas"].startswith("000")
    success.append(edge)

    announcement = json.dumps({"oltr": 1, "name": V1["tv_name"], "port": 7721}, ensure_ascii=False,
                              separators=(",", ":")).encode()
    assert len(announcement) <= ANNOUNCEMENT_MAX

    account_bytes = (0x0102030405060708).to_bytes(8, "little")
    return {
        "name": "orbislink-transfer/1 test vectors",
        "spec": "docs/REGISTRATION_TRANSFER.md (not part of NOVA Bridge)",
        "generator": "protocol/testvectors/gen_transfer_v1.py; --check regenerates every value and fails unless "
                     "this file is bit-exact",
        "conventions": [
            "Binary values are lowercase hex. Frames are complete: type (1 byte) || len (2 bytes, big-endian) || body.",
            "Private keys are P-256 scalars (32 bytes, big-endian). Public keys are uncompressed SEC1 points (65 bytes).",
            "The keys and nonces are fixed so the values can be reproduced. Real sessions MUST use fresh random ones.",
            "commit = SHA-256(\"OLTR1 commit\" || tv_pub || tv_nonce); th = SHA-256(\"OLTR1 transcript\" || tv_commit"
            " || pc_hello || tv_reveal); z = ECDH x-coordinate; prk = HKDF-Extract(salt = th, IKM = z); k_pc, k_tv,"
            " sas8, conf8 = HKDF-Expand(prk, label, 32 | 32 | 8 | 8); sas = big-endian uint64(sas8) mod 1000000,"
            " 6 digits; conf = big-endian uint64(conf8) mod 10000, 4 digits.",
            "PC_SEALED and TV_RESULT are AES-256-GCM with a 12-byte zero IV, aad = th || frame type; the frame body is"
            " ciphertext || 16-byte tag.",
            "payload is the JSON text the PC writes; payload_hex is its exact UTF-8 bytes. The PC_SEALED plaintext is"
            " payload_hex followed by padding_spaces bytes 0x20: always 2048 bytes, so PC_SEALED len is always 2064.",
            "pc_typed_codes / tv_typed_codes are what the user types on the PC (the SAS) and on the TV (conf), in"
            " order; the verdicts are match, wrong (counted) or malformed (not counted). tv_step2 is the button the"
            " user picks in step 2 of the TV dialog (shown only after a match), or null when step 2 is not reached.",
            "Negative vectors: the receiver (tv or pc) is built from its own private key, nonce and name, sends its own"
            " frames as the spec says, and receives frames_in in order; frames_in ends where the connection ends."
            " fail_at is the index in frames_in of the frame it rejects, or \"code_entry\" when it fails while the user"
            " types typed_codes. error names the ABORT reason it sends (abort_sent is that frame), or is peer_aborted"
            " (a valid ABORT arrived) or abort_malformed (an ABORT with len other than 1 arrived), when it closes and"
            " sends nothing. tv_public_key and pc_public_key: the receiver's own key, and the key that frames_in"
            " carries for the peer (valid or not), or null when frames_in carries none.",
            "source_addresses: with the TV's interfaces as listed, whether the TV accepts a TCP connection from each"
            " source address that arrived on the local address (spec 3.2).",
            "payloads: each text_hex, followed by spaces to 2048 bytes, as a PC_SEALED plaintext: accepted or"
            " rejected (invalid_payload) by the TV (spec 8.1, 8.2). address_hints: the vector-1 payload with that"
            " address_hint: whether the payload is accepted and, if so, whether the TV uses the hint with the"
            " source_addresses interfaces (spec 8.3).",
            "pc_payload_names: the console.name or account.name the PC sends for a stored nickname or account label"
            " (spec 8.3). names: whether each UTF-8 byte string is a valid tv_name / pc_name (spec 7). announcements: whether the PC"
            " lists each datagram (spec 3.3). codes: the verdict for each typed string against the expected code"
            " (spec 5.6).",
        ],
        "labels": {k: v.decode("ascii") for k, v in LABELS.items()},
        "abort_reasons": {"0x%02x" % code: name for code, name in ABORT_REASONS.items()},
        "announcement": {"text": announcement.decode("utf-8"), "hex": announcement.hex()},
        "account_id_example": {
            "number": "0x0102030405060708",
            "bytes_little_endian": account_bytes.hex(),
            "base64": base64.b64encode(account_bytes).decode(),
            "wrong_base64_if_big_endian": base64.b64encode(account_bytes[::-1]).decode(),
        },
        "source_addresses": source_addresses(),
        "address_hints": address_hint_cases(),
        "names": name_cases(),
        "announcements": announcement_cases(),
        "codes": code_cases(),
        "pc_payload_names": pc_payload_name_cases(),
        "payloads": payload_cases(),
        "success": success,
        "negative": pc_negatives() + tv_negatives(v1["th"]),
    }


def render():
    return (json.dumps(build(), indent=2, ensure_ascii=True) + "\n").encode("utf-8")


def main():
    path = pathlib.Path(__file__).with_name("transfer-v1.json")
    data = render()
    if sys.argv[1:] == ["--check"]:
        if path.read_bytes() != data:
            print(f"FAIL {path.name} differs from what {pathlib.Path(__file__).name} generates")
            return 1
        doc = json.loads(data)
        spec = pathlib.Path(__file__).resolve().parents[2] / "docs" / "REGISTRATION_TRANSFER.md"
        errors = check_spec_table(spec, doc["source_addresses"]["cases"])
        for e in errors:
            print("FAIL", e)
        print(f"{path.name}: {len(doc['success'])} success and {len(doc['negative'])} negative vectors, "
              f"{len(doc['source_addresses']['cases'])} source-address cases, {len(doc['payloads'])} payloads, bit-exact")
        return 1 if errors else 0
    if sys.argv[1:]:
        print(__doc__)
        return 2
    path.write_bytes(data)
    print(f"wrote {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

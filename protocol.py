"""Minimal shadNet TCP protocol client.

Used for ONE thing: creating accounts via CommandType::Create (2).  That path
is deliberately routed through the server rather than written straight to the
database so the server keeps ownership of the rules it enforces --
RegistrationSecretKey, NPID validation, the banned-domain list, and username
and email uniqueness.

Website *login* does not use this module.  ClientSession::CmdLogin has side
effects the website must not cause: it calls UpdateLoginTime, and it returns
LoginAlreadyLoggedIn when the player is currently in-game, which would make
signing in to the site fail while playing.  The site verifies passwords
locally instead (see passwords.verify_password).

Wire format (documentation/protocol.md):
    header, 15 bytes
        [0]     packet type   0=Request 1=Reply 2=Notification 3=ServerInfo
        [1:3]   command       u16 LE
        [3:7]   total size    u32 LE, header included
        [7:15]  packet id     u64 LE
    payload
        u32 LE length prefix + protobuf message
"""

import socket
import struct

HEADER_SIZE = 15
PROTOCOL_VERSION = 1

PACKET_REQUEST = 0
PACKET_SERVER_INFO = 3

CMD_LOGIN = 0
CMD_CREATE = 2

DEFAULT_AVATAR = "https://shadps4.net/shadnet/avatars/default_01.png"

# ErrorType values from src/protocol.h that the registration path can return.
ERRORS = {
    0: "NoError",
    1: "Malformed request",
    2: "Invalid request",
    3: "Invalid input: NPID must be 3-16 characters of A-Z a-z 0-9 - _, "
       "and password and email are required",
    4: "Too soon, try again shortly",
    10: "Account creation failed",
    11: "That username is already taken",
    12: "That email provider is blocked",
    13: "That email address is already registered",
    23: "Unauthorized: the registration key is wrong",
    24: "Database failure",
}


class ProtocolError(Exception):
    """Transport-level failure: server down, wrong port, version mismatch."""


class RegistrationError(Exception):
    """The server refused the registration; .code is the ErrorType."""

    def __init__(self, code: int):
        self.code = code
        super().__init__(ERRORS.get(code, "Unknown error (code %d)" % code))


def _varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def _pb_string(field: int, value: str) -> bytes:
    """Encode one protobuf wire-type-2 (length-delimited) string field."""
    if not value:
        return b""
    raw = value.encode("utf-8")
    return _varint((field << 3) | 2) + _varint(len(raw)) + raw


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ProtocolError("the server closed the connection unexpectedly")
        buf += chunk
    return buf


class ShadnetClient:
    def __init__(self, host: str, port: int, timeout: float = 10.0):
        self.host = host
        self.port = port
        self.timeout = timeout

    def _connect(self) -> socket.socket:
        try:
            sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        except OSError as exc:
            raise ProtocolError(
                "cannot reach the shadNet server at %s:%s (%s)" % (self.host, self.port, exc)
            ) from exc
        try:
            header = _recv_exact(sock, HEADER_SIZE)
            if header[0] != PACKET_SERVER_INFO:
                raise ProtocolError("expected a ServerInfo packet, got type %d" % header[0])
            total = struct.unpack_from("<I", header, 3)[0]
            payload = _recv_exact(sock, total - HEADER_SIZE) if total > HEADER_SIZE else b""
            if len(payload) >= 4:
                version = struct.unpack_from("<I", payload, 0)[0]
                if version != PROTOCOL_VERSION:
                    raise ProtocolError(
                        "protocol mismatch: server speaks v%d, this site speaks v%d"
                        % (version, PROTOCOL_VERSION)
                    )
        except Exception:
            sock.close()
            raise
        return sock

    def _request(self, command: int, body: bytes) -> int:
        """Send one request, return the ErrorType byte from the reply."""
        sock = self._connect()
        try:
            payload = struct.pack("<I", len(body)) + body
            header = struct.pack("<BHIQ", PACKET_REQUEST, command,
                                 HEADER_SIZE + len(payload), 1)
            sock.sendall(header + payload)

            header = _recv_exact(sock, HEADER_SIZE)
            total = struct.unpack_from("<I", header, 3)[0]
            reply = _recv_exact(sock, total - HEADER_SIZE) if total > HEADER_SIZE else b""
            if not reply:
                raise ProtocolError("the server sent an empty reply")
            return reply[0]
        finally:
            sock.close()

    def register(self, npid: str, password: str, email: str,
                 secret_key: str = "", avatar_url: str = "") -> None:
        """Create an account. Raises RegistrationError if the server refuses."""
        body = (
            _pb_string(1, npid)
            + _pb_string(2, password)
            + _pb_string(3, avatar_url or DEFAULT_AVATAR)
            + _pb_string(4, email)
            + _pb_string(5, secret_key or "")
        )
        code = self._request(CMD_CREATE, body)
        if code != 0:
            raise RegistrationError(code)

    def ping(self) -> bool:
        """True if the server is up and speaking our protocol version."""
        try:
            self._connect().close()
            return True
        except ProtocolError:
            return False

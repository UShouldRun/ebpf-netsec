"""Socket probes for tests/run.sh. Each probe prints one word: the verdict it saw.

  serve   <port>...                   dual-stack TCP listeners, accept and close, forever
  connect <host> <port> [src] [secs]  ok | eperm | timeout | refused | err:<errno>
  bind    <tcp|udp> <port> [4|6]      ok | eperm | err:<errno>
  sendto  <host> <port>               UDP datagram without connect(): ok | eperm | err:<errno>
  spoof   <dst> <port> <count>        raw IPv4 UDP from random 10.123.x.y sources; prints count
  frame6  <if> <dstmac> <src> <dst> <dport> <n_ext> <count>
                                      IPv6 TCP SYN behind n_ext destination-options headers,
                                      sent as raw Ethernet frames; prints count
"""

import errno
import random
import selectors
import socket
import struct
import sys


def serve(ports):
    sel = selectors.DefaultSelector()
    for port in ports:
        s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)  # one socket for v4 and v6
        s.bind(("::", port))
        s.listen(64)
        sel.register(s, selectors.EVENT_READ)
    print("ready", flush=True)
    while True:
        for key, _ in sel.select():
            conn, _ = key.fileobj.accept()
            conn.close()


def verdict(e):
    if isinstance(e, socket.timeout):
        return "timeout"
    if e.errno == errno.EPERM:
        return "eperm"  # what a cgroup hook deny looks like
    if e.errno == errno.ECONNREFUSED:
        return "refused"
    return f"err:{e.errno}"


def connect(host, port, src=None, secs=1.0):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    s = socket.socket(family, socket.SOCK_STREAM)
    s.settimeout(secs)
    try:
        if src:
            s.bind((src, 0))
        s.connect((host, port))
        return "ok"
    except OSError as e:
        return verdict(e)
    finally:
        s.close()


def bind(proto, port, fam="4"):
    family = socket.AF_INET6 if fam == "6" else socket.AF_INET
    kind = socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM
    host = "::" if fam == "6" else "0.0.0.0"
    s = socket.socket(family, kind)
    try:
        s.bind((host, port))
        return "ok"
    except OSError as e:
        return verdict(e)
    finally:
        s.close()


def sendto(host, port):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    s = socket.socket(family, socket.SOCK_DGRAM)
    try:
        s.sendto(b"x", (host, port))  # no connect(): only cgroup/sendmsg sees this
        return "ok"
    except OSError as e:
        return verdict(e)
    finally:
        s.close()


def spoof(dst, port, count):
    """Exploit 3: every packet from a new source, so each gets a fresh per-source bucket."""
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    payload = b"spoof"
    for _ in range(count):
        src = f"10.123.{random.randint(0, 255)}.{random.randint(1, 254)}"
        udp = struct.pack("!HHHH", random.randint(1024, 65535), port, 8 + len(payload), 0) + payload
        # checksum 0 and id 0: the kernel fills both for IP_HDRINCL
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, socket.IPPROTO_UDP, 0,
                         socket.inet_aton(src), socket.inet_aton(dst))
        s.sendto(ip + udp, (dst, 0))
    s.close()
    return str(count)


def frame6(ifname, dstmac, src, dst, dport, n_ext, count):
    """IPv6 TCP SYN with the TCP header pushed behind n_ext destination-options headers."""
    NH_DSTOPTS, NH_TCP = 60, 6
    srcmac = open(f"/sys/class/net/{ifname}/address").read().strip()
    mac = lambda m: bytes.fromhex(m.replace(":", ""))

    tcp = struct.pack("!HHIIBBHHH", 40000, dport, 1, 0, 5 << 4, 0x02, 1024, 0, 0)
    ext = b""
    for i in range(n_ext):  # each: next header, length 0 (= 8 bytes), PadN of 4 zero bytes
        nxt = NH_DSTOPTS if i < n_ext - 1 else NH_TCP
        ext += struct.pack("!BBBB4x", nxt, 0, 1, 4)
    first = NH_DSTOPTS if n_ext > 0 else NH_TCP
    ip6 = struct.pack("!IHBB16s16s", 6 << 28, len(ext) + len(tcp), first, 64,
                      socket.inet_pton(socket.AF_INET6, src), socket.inet_pton(socket.AF_INET6, dst))
    frame = mac(dstmac) + mac(srcmac) + struct.pack("!H", 0x86DD) + ip6 + ext + tcp

    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    s.bind((ifname, 0))
    for _ in range(count):
        s.send(frame)
    s.close()
    return str(count)


def main(argv):
    cmd, args = argv[1], argv[2:]
    if cmd == "serve":
        serve([int(p) for p in args])
    elif cmd == "connect":
        src = args[2] if len(args) > 2 and args[2] != "-" else None
        secs = float(args[3]) if len(args) > 3 else 1.0
        print(connect(args[0], int(args[1]), src, secs))
    elif cmd == "bind":
        print(bind(args[0], int(args[1]), args[2] if len(args) > 2 else "4"))
    elif cmd == "sendto":
        print(sendto(args[0], int(args[1])))
    elif cmd == "spoof":
        print(spoof(args[0], int(args[1]), int(args[2])))
    elif cmd == "frame6":
        print(frame6(args[0], args[1], args[2], args[3], int(args[4]), int(args[5]), int(args[6])))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv)

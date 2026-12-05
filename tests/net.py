"""Socket probes for tests/run.sh. Each probe prints one word: the verdict it saw.

  serve   <port>...                   dual-stack TCP listeners, accept and close, forever
  connect <host> <port> [src] [secs]  ok | eperm | timeout | refused | err:<errno>
  bind    <tcp|udp> <port> [4|6]      ok | eperm | err:<errno>
"""

import errno
import selectors
import socket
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
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv)

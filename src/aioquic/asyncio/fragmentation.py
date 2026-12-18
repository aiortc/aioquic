import asyncio
import platform
import socket
import sys


def prevent_fragmentation(transport: asyncio.BaseTransport) -> bool:
    """
    Make the transport's socket send datagrams with the Don't Fragment bit, without
    ever fragmenting them itself (RFC 9000 section 14).

    Return `False` if the system does not support it.
    """
    sock = transport.get_extra_info("socket")

    # The `socket` module only has IPV6_DONTFRAG, and only if the system headers
    # Python was built with define it, so use the options' values.
    ipv4_options: list[tuple[int, int]]
    ipv6_options: list[tuple[int, int]]
    if sys.platform == "linux":
        # IP_MTU_DISCOVER and IPV6_MTU_DISCOVER, set to ignore the path MTU cached by
        # the kernel. IPv6 also needs IPV6_DONTFRAG.
        ipv4_options = [(10, 3)]
        ipv6_options = [(23, 3), (62, 1)]
    elif sys.platform == "win32":
        # IP_DONTFRAGMENT and IPV6_DONTFRAG.
        ipv4_options = [(14, 1)]
        ipv6_options = [(14, 1)]
    elif sys.platform == "darwin" and int(platform.release().split(".")[0]) >= 24:
        # IP_DONTFRAG and IPV6_DONTFRAG. Before macOS 15, whose kernel is Darwin 24,
        # they have no effect on IPv4 datagrams sent from an IPv6 socket.
        ipv4_options = [(28, 1)]
        ipv6_options = [(62, 1)]
    else:
        return False

    try:
        if sock.family == socket.AF_INET6:
            for option, value in ipv6_options:
                sock.setsockopt(socket.IPPROTO_IPV6, option, value)

        # An IPv6 socket can also send IPv4 datagrams, unless it is restricted to
        # IPv6, but macOS only accepts the IPv4 option on IPv4 sockets.
        if sock.family == socket.AF_INET or (
            sys.platform != "darwin"
            and not sock.getsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY)
        ):
            for option, value in ipv4_options:
                sock.setsockopt(socket.IPPROTO_IP, option, value)
    except OSError:
        return False
    return True

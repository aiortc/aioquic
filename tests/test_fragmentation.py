import asyncio
import platform
import socket
import sys
from unittest import skipIf
from unittest.mock import MagicMock, call, patch

from aioquic.asyncio.fragmentation import prevent_fragmentation

from .utils import TestCase, asynctest


class FragmentationTest(TestCase):
    def check_options(
        self,
        family: socket.AddressFamily,
        expected: list[tuple[int, int, int]],
        *,
        release: str = "",
        system: str,
        v6only: bool = False,
    ) -> None:
        """
        Check which options are set on a socket of the given family.
        """
        transport = MagicMock()
        sock = transport.get_extra_info.return_value
        sock.family = family
        sock.getsockopt.return_value = int(v6only)
        with (
            patch("platform.release", return_value=release),
            patch("sys.platform", system),
        ):
            self.assertEqual(prevent_fragmentation(transport), bool(expected))
        self.assertEqual(sock.setsockopt.mock_calls, [call(*x) for x in expected])

    def test_error(self) -> None:
        transport = MagicMock()
        sock = transport.get_extra_info.return_value
        sock.family = socket.AF_INET
        sock.setsockopt.side_effect = OSError
        with patch("sys.platform", "linux"):
            self.assertFalse(prevent_fragmentation(transport))

    def test_linux(self) -> None:
        self.check_options(socket.AF_INET, [(socket.IPPROTO_IP, 10, 3)], system="linux")
        self.check_options(
            socket.AF_INET6,
            [
                (socket.IPPROTO_IPV6, 23, 3),
                (socket.IPPROTO_IPV6, 62, 1),
                (socket.IPPROTO_IP, 10, 3),
            ],
            system="linux",
        )

    def test_macos(self) -> None:
        # macOS 14 does not support sending IPv4 datagrams from an IPv6 socket
        # without fragmentation.
        self.check_options(socket.AF_INET, [], release="23.6.0", system="darwin")
        self.check_options(socket.AF_INET6, [], release="23.6.0", system="darwin")

        # macOS 15 does.
        self.check_options(
            socket.AF_INET,
            [(socket.IPPROTO_IP, 28, 1)],
            release="24.0.0",
            system="darwin",
        )
        self.check_options(
            socket.AF_INET6,
            [(socket.IPPROTO_IPV6, 62, 1)],
            release="24.0.0",
            system="darwin",
        )

    def test_unsupported_system(self) -> None:
        self.check_options(socket.AF_INET, [], system="sunos5")

    def test_windows(self) -> None:
        self.check_options(socket.AF_INET, [(socket.IPPROTO_IP, 14, 1)], system="win32")
        self.check_options(
            socket.AF_INET6,
            [(socket.IPPROTO_IPV6, 14, 1), (socket.IPPROTO_IP, 14, 1)],
            system="win32",
        )
        self.check_options(
            socket.AF_INET6,
            [(socket.IPPROTO_IPV6, 14, 1)],
            system="win32",
            v6only=True,
        )

    @skipIf(
        sys.platform == "darwin" and int(platform.release().split(".")[0]) < 24,
        "Requires macOS 15",
    )
    @asynctest
    async def test_with_real_socket(self) -> None:
        """
        Check this system accepts the options.
        """
        loop = asyncio.get_running_loop()
        for host in ("0.0.0.0", "::"):
            with self.subTest(host=host):
                transport, _ = await loop.create_datagram_endpoint(
                    asyncio.DatagramProtocol, local_addr=(host, 0)
                )
                try:
                    self.assertTrue(prevent_fragmentation(transport))
                finally:
                    transport.close()

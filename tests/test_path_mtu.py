from aioquic.quic.packet_builder import QuicSentPacket
from aioquic.quic.path_mtu import QuicPathMtuDiscovery
from aioquic.quic.rangeset import RangeSet

from .utils import TestCase, ack_eliciting_packet


class QuicPathMtuDiscoveryTest(TestCase):
    def setUp(self) -> None:
        self.sizes: list[int] = []

    def create_discovery(self, *, max_size: int = 1452) -> QuicPathMtuDiscovery:
        return QuicPathMtuDiscovery(
            max_size=max_size,
            now=0.0,
            size_handler=self.sizes.append,
        )

    def lose_packet(
        self, discovery: QuicPathMtuDiscovery, *, sent_bytes: int, sent_time: float
    ) -> None:
        """
        Report a packet as lost 0.1 seconds after it was sent.
        """
        discovery.on_packets_lost(
            now=sent_time + 0.1,
            packets=[ack_eliciting_packet(sent_bytes=sent_bytes, sent_time=sent_time)],
        )

    def send_probe(
        self, discovery: QuicPathMtuDiscovery, *, now: float, size: int
    ) -> QuicSentPacket:
        """
        Send a probe, checking it has the given size and is the only one in flight.
        """
        self.assertEqual(discovery.next_probe_size(now=now), size)
        packet = ack_eliciting_packet(sent_bytes=size, sent_time=now)
        discovery.on_probe_sent(packet=packet)
        self.assertIsNone(discovery.next_probe_size(now=now))
        return packet

    def test_black_hole_loss_events(self) -> None:
        discovery = self.create_discovery()
        discovery.on_packet_acked(packet=self.send_probe(discovery, now=0.0, size=1452))
        self.assertEqual(self.sizes, [1452])

        # Larger packets are lost three times, while smaller ones get through.
        self.lose_packet(discovery, sent_bytes=1452, sent_time=1.0)
        discovery.on_packet_acked(
            packet=ack_eliciting_packet(sent_bytes=50, sent_time=1.0)
        )
        self.lose_packet(discovery, sent_bytes=1452, sent_time=2.0)
        self.assertEqual(self.sizes, [1452])
        self.lose_packet(discovery, sent_bytes=1452, sent_time=3.0)
        self.assertEqual(self.sizes, [1452, 1200])

        # The search starts again a minute later.
        self.assertIsNone(discovery.next_probe_size(now=63.0))
        self.send_probe(discovery, now=63.1, size=1452)

    def test_black_hole_loss_events_acked_in_between(self) -> None:
        discovery = self.create_discovery()
        discovery.on_packet_acked(packet=self.send_probe(discovery, now=0.0, size=1452))

        # A larger packet gets through, so the losses have another cause.
        self.lose_packet(discovery, sent_bytes=1452, sent_time=1.0)
        self.lose_packet(discovery, sent_bytes=1452, sent_time=2.0)
        discovery.on_packet_acked(
            packet=ack_eliciting_packet(sent_bytes=1452, sent_time=2.5)
        )
        self.lose_packet(discovery, sent_bytes=1452, sent_time=3.0)
        self.lose_packet(discovery, sent_bytes=1452, sent_time=4.0)
        self.assertEqual(self.sizes, [1452])

    def test_black_hole_loss_events_same_flight(self) -> None:
        discovery = self.create_discovery()
        discovery.on_packet_acked(packet=self.send_probe(discovery, now=0.0, size=1452))

        # The packets were all sent before the first loss was detected.
        for sent_time in (1.0, 1.01, 1.02, 1.03):
            self.lose_packet(discovery, sent_bytes=1452, sent_time=sent_time)
        self.assertEqual(self.sizes, [1452])

    def test_black_hole_loss_events_small_packets(self) -> None:
        discovery = self.create_discovery()
        discovery.on_packet_acked(packet=self.send_probe(discovery, now=0.0, size=1452))

        # The loss of packets of the smallest size says nothing.
        for sent_time in (1.0, 2.0, 3.0, 4.0):
            self.lose_packet(discovery, sent_bytes=1200, sent_time=sent_time)
        self.assertEqual(self.sizes, [1452])

    def test_black_hole_pto(self) -> None:
        discovery = self.create_discovery()

        # PTOs do not matter while using the smallest size.
        discovery.on_pto(count=3, now=0.0)
        self.assertEqual(self.sizes, [])

        discovery.on_packet_acked(packet=self.send_probe(discovery, now=0.0, size=1452))
        discovery.on_pto(count=1, now=1.0)
        discovery.on_pto(count=2, now=2.0)
        self.assertEqual(self.sizes, [1452])
        discovery.on_pto(count=3, now=4.0)
        self.assertEqual(self.sizes, [1452, 1200])

        # The search starts again a minute later.
        self.assertIsNone(discovery.next_probe_size(now=63.9))
        self.send_probe(discovery, now=64.0, size=1452)

    def test_black_hole_rescheduled_packets(self) -> None:
        discovery = self.create_discovery()
        discovery.on_packet_acked(packet=self.send_probe(discovery, now=0.0, size=1452))

        # Each packet's data is retransmitted on a PTO.
        for packet_number in (10, 20, 30):
            self.assertEqual(self.sizes, [1452])
            now = float(packet_number)
            discovery.on_packet_rescheduled(
                packet=ack_eliciting_packet(
                    packet_number=packet_number, sent_bytes=1452, sent_time=now
                )
            )

            # The acknowledgment of earlier packets says nothing.
            discovery.on_ack_received(
                ack_rangeset=RangeSet([range(0, packet_number)]), now=now + 1.0
            )
            self.assertEqual(self.sizes, [1452])

            # The acknowledgment of a later packet only reveals one loss event.
            for i in range(2):
                discovery.on_ack_received(
                    ack_rangeset=RangeSet(
                        [range(packet_number + 1, packet_number + 2)]
                    ),
                    now=now + 2.0,
                )
        self.assertEqual(self.sizes, [1452, 1200])

    def test_black_hole_rescheduled_packets_acked_in_between(self) -> None:
        discovery = self.create_discovery()
        discovery.on_packet_acked(packet=self.send_probe(discovery, now=0.0, size=1452))

        # Packet 30 was received after all, so the losses have another cause.
        for packet_number in (10, 20, 30, 40, 50):
            now = float(packet_number)
            discovery.on_packet_rescheduled(
                packet=ack_eliciting_packet(
                    packet_number=packet_number, sent_bytes=1452, sent_time=now
                )
            )
            start = packet_number if packet_number == 30 else packet_number + 1
            discovery.on_ack_received(
                ack_rangeset=RangeSet([range(start, packet_number + 2)]), now=now + 1.0
            )
        self.assertEqual(self.sizes, [1452])

    def test_black_hole_rescheduled_packets_small(self) -> None:
        discovery = self.create_discovery()
        discovery.on_packet_acked(packet=self.send_probe(discovery, now=0.0, size=1452))

        # The loss of packets of the smallest size says nothing.
        for packet_number in (10, 20, 30):
            now = float(packet_number)
            discovery.on_packet_rescheduled(
                packet=ack_eliciting_packet(
                    packet_number=packet_number, sent_bytes=1200, sent_time=now
                )
            )
            discovery.on_ack_received(
                ack_rangeset=RangeSet([range(packet_number + 1, packet_number + 2)]),
                now=now + 1.0,
            )
        self.assertEqual(self.sizes, [1452])

    def test_search(self) -> None:
        discovery = self.create_discovery()

        # Three probes of each size are lost, except for the last size.
        now = 0.0
        for size in (1452, 1452, 1452, 1400, 1400, 1400, 1300, 1300):
            probe = self.send_probe(discovery, now=now, size=size)
            now += 1.0
            discovery.on_packets_lost(now=now, packets=[probe])
        self.assertEqual(self.sizes, [])

        # The third probe is acknowledged, which ends the search.
        discovery.on_packet_acked(packet=self.send_probe(discovery, now=now, size=1300))
        self.assertEqual(self.sizes, [1300])
        self.assertIsNone(discovery.next_probe_size(now=1000.0))

    def test_search_all_lost(self) -> None:
        discovery = self.create_discovery()
        for size in (1452, 1452, 1452, 1400, 1400, 1400, 1300, 1300, 1300):
            probe = self.send_probe(discovery, now=0.0, size=size)
            discovery.on_packets_lost(now=0.0, packets=[probe])
        self.assertEqual(self.sizes, [])
        self.assertIsNone(discovery.next_probe_size(now=1000.0))

    def test_search_max_size(self) -> None:
        # The maximum size is always probed first.
        for max_size, sizes in (
            (9000, [9000, 1452, 1400, 1300]),
            (1350, [1350, 1300]),
            (1300, [1300]),
            (1201, [1201]),
            (1200, []),
        ):
            with self.subTest(max_size=max_size):
                discovery = self.create_discovery(max_size=max_size)
                for size in sizes:
                    for i in range(3):
                        probe = self.send_probe(discovery, now=0.0, size=size)
                        discovery.on_packets_lost(now=0.0, packets=[probe])
                self.assertIsNone(discovery.next_probe_size(now=0.0))

from collections.abc import Callable, Iterable

from .configuration import SMALLEST_MAX_DATAGRAM_SIZE
from .packet_builder import QuicSentPacket
from .rangeset import RangeSet

# How many loss events or PTOs in a row reveal a black hole.
BLACK_HOLE_THRESHOLD = 3


class QuicPathMtuDiscovery:
    """
    Search for the largest datagrams a network path can carry (RFC 8899).

    This only decides which sizes to probe and which one to use. The connection
    sends the probes, and loss recovery reports what happens to the packets.

    The connection must start with the smallest size QUIC allows. It returns to it
    if the path stops carrying larger datagrams.

    :param max_size: The largest size to use.
    :param now: The current time.
    :param size_handler: Called with the new size whenever it changes.
    """

    def __init__(
        self,
        *,
        max_size: int,
        now: float,
        size_handler: Callable[[int], None],
    ) -> None:
        self._loss_event_time = 0.0
        self._loss_events = 0
        self._max_size = max_size
        self._probe: QuicSentPacket | None = None
        self._probe_sizes: list[int] = []
        self._probes_lost = 0
        self._rescheduled_packet: QuicSentPacket | None = None
        self._search_at = 0.0
        self._size = SMALLEST_MAX_DATAGRAM_SIZE
        self._size_handler = size_handler

        self._start_search(now=now)

    def next_probe_size(self, *, now: float) -> int | None:
        """
        Return the size of the probe to send now, or `None` if there is none.
        """
        if self._probe is None and self._probe_sizes and now >= self._search_at:
            return self._probe_sizes[0]
        return None

    def on_ack_received(self, *, ack_rangeset: RangeSet, now: float) -> None:
        """
        Handle the acknowledgment of some packets.

        Loss recovery no longer tracks a packet whose data was retransmitted on a
        PTO, so check here whether it was received or lost.
        """
        packet = self._rescheduled_packet
        if packet is None or ack_rangeset.stop <= packet.packet_number:
            return

        self._rescheduled_packet = None
        if packet.packet_number in ack_rangeset:
            self._loss_events = 0
        else:
            self._on_large_packet_lost(now=now, packet=packet)

    def on_packet_acked(self, *, packet: QuicSentPacket) -> None:
        """
        Handle the acknowledgment of a packet.
        """
        if packet is self._probe:
            # The sizes are probed in decreasing order, so this is the best one.
            self._probe = None
            self._probe_sizes = []
            self._set_size(packet.sent_bytes)
        elif packet.sent_bytes > SMALLEST_MAX_DATAGRAM_SIZE:
            self._loss_events = 0

    def on_packet_rescheduled(self, *, packet: QuicSentPacket) -> None:
        """
        Handle the retransmission of a packet's data on a PTO, before knowing
        whether the packet was lost.
        """
        if packet.sent_bytes > SMALLEST_MAX_DATAGRAM_SIZE:
            self._rescheduled_packet = packet

    def on_packets_lost(self, *, now: float, packets: Iterable[QuicSentPacket]) -> None:
        """
        Handle the loss of some packets.
        """
        for packet in packets:
            if packet is self._probe:
                self._probe = None
                self._probes_lost += 1

                # Allow three probes of each size. RFC 8899 section 5.1.2 suggests
                # three in a row of any size, but the largest sizes come first.
                if self._probes_lost == 3:
                    self._probes_lost = 0
                    self._probe_sizes.pop(0)
            elif packet.sent_bytes > SMALLEST_MAX_DATAGRAM_SIZE:
                self._on_large_packet_lost(now=now, packet=packet)

    def on_probe_sent(self, *, packet: QuicSentPacket) -> None:
        """
        Handle the sending of a probe of the size given by :meth:`next_probe_size`.
        """
        self._probe = packet

    def on_pto(self, *, count: int, now: float) -> None:
        """
        Handle the expiry of the PTO for the `count`-th time in a row.
        """
        if count >= BLACK_HOLE_THRESHOLD and self._size > SMALLEST_MAX_DATAGRAM_SIZE:
            self._on_black_hole(now=now)

    def _on_black_hole(self, *, now: float) -> None:
        """
        Return to the smallest size, as the path no longer carries larger datagrams
        (RFC 8899 section 4.3). Wait for a minute before searching again.
        """
        self._start_search(now=now + 60.0)
        self._set_size(SMALLEST_MAX_DATAGRAM_SIZE)

    def _on_large_packet_lost(self, *, now: float, packet: QuicSentPacket) -> None:
        """
        Handle the loss of a packet larger than the smallest size.

        Small packets can still get through a black hole, in which case the PTO
        count keeps being reset. So also count the times larger packets were lost,
        with none acknowledged in between.
        """
        # Packets sent before the previous loss event are part of it. Those sent at
        # the same time are not, as packets are sent after handling an ACK.
        if packet.sent_time >= self._loss_event_time:
            self._loss_events += 1
            self._loss_event_time = now
            if self._loss_events == BLACK_HOLE_THRESHOLD:
                self._on_black_hole(now=now)

    def _set_size(self, size: int) -> None:
        self._size = size
        self._size_handler(size)

    def _start_search(self, *, now: float) -> None:
        """
        Search for the largest size, starting at the given time.
        """
        # Ignore the loss of packets sent before the search.
        self._loss_event_time = now
        self._loss_events = 0

        # Below the maximum, try the size which fills a 1500 byte IPv6 packet, then
        # some which leave room for tunnels.
        self._probe_sizes = [
            size for size in (1452, 1400, 1300) if size < self._max_size
        ]
        if self._max_size > SMALLEST_MAX_DATAGRAM_SIZE:
            self._probe_sizes.insert(0, self._max_size)

        self._probes_lost = 0
        self._search_at = now

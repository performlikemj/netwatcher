"""Tests for flow aggregation and DNS extraction in the packet pipeline."""

import time

from netwatcher.analytics import DNSQueryInfo, PacketEvent
from netwatcher.flows import FlowAggregator
from netwatcher.packet_source import packet_to_event


def _event(src_ip="192.168.1.10", dst_ip="8.8.8.8", dst_port=443,
           protocol="TCP", length=100, ts=None):
    return PacketEvent(
        timestamp=ts if ts is not None else time.time(),
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=54321,
        dst_port=dst_port,
        protocol=protocol,
        length=length,
    )


class TestFlowAggregator:
    def test_aggregates_same_flow(self):
        agg = FlowAggregator()
        base = time.time()
        agg.observe(_event(length=100, ts=base))
        agg.observe(_event(length=250, ts=base + 1))
        agg.observe(_event(length=50, ts=base + 2))

        conns = agg.drain()
        assert len(conns) == 1
        conn = conns[0]
        assert conn.src_ip == "192.168.1.10"
        assert conn.dst_ip == "8.8.8.8"
        assert conn.dst_port == 443
        assert conn.protocol == "TCP"
        assert conn.bytes_sent == 400
        assert conn.packet_count == 3
        assert conn.start_time == base
        assert conn.end_time == base + 2

    def test_separate_flows_by_key(self):
        agg = FlowAggregator()
        agg.observe(_event(dst_port=443))
        agg.observe(_event(dst_port=80))
        agg.observe(_event(dst_ip="1.1.1.1", dst_port=443))

        conns = agg.drain()
        assert len(conns) == 3

    def test_drain_resets_state(self):
        agg = FlowAggregator()
        agg.observe(_event())
        assert len(agg.drain()) == 1
        # After draining, no residual flows remain.
        assert agg.drain() == []


class TestDNSExtraction:
    def test_packet_to_event_attaches_dns_query(self):
        from scapy.all import Ether, IP, UDP, DNS, DNSQR

        pkt = (
            Ether(src="aa:bb:cc:dd:ee:ff", dst="11:22:33:44:55:66")
            / IP(src="192.168.1.10", dst="192.168.1.1")
            / UDP(sport=51000, dport=53)
            / DNS(qr=0, qd=DNSQR(qname="example.com", qtype="A"))
        )

        ev = packet_to_event(pkt)
        assert ev is not None
        assert ev.dns_query is not None
        assert isinstance(ev.dns_query, DNSQueryInfo)
        assert ev.dns_query.query_name == "example.com"
        assert ev.dns_query.src_ip == "192.168.1.10"
        assert ev.dns_query.query_type == "A"

    def test_dns_response_not_attached(self):
        from scapy.all import Ether, IP, UDP, DNS, DNSQR

        pkt = (
            Ether()
            / IP(src="192.168.1.1", dst="192.168.1.10")
            / UDP(sport=53, dport=51000)
            / DNS(qr=1, qd=DNSQR(qname="example.com", qtype="A"))
        )

        ev = packet_to_event(pkt)
        assert ev is not None
        assert ev.dns_query is None

    def test_non_dns_packet_has_no_dns_query(self):
        from scapy.all import Ether, IP, TCP

        pkt = (
            Ether()
            / IP(src="192.168.1.10", dst="8.8.8.8")
            / TCP(sport=54321, dport=443)
        )

        ev = packet_to_event(pkt)
        assert ev is not None
        assert ev.dns_query is None

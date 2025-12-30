import time

from netwatcher.analytics import PacketEvent
from netwatcher.device_registry import DeviceRegistry, guess_vendor


def test_registry_tracks_ip_mac():
    reg = DeviceRegistry()
    now = time.time()
    ev = PacketEvent(timestamp=now, src_ip="192.168.1.10", dst_ip="1.1.1.1", src_port=1111, dst_port=53, protocol="UDP", length=60, src_mac="aa:bb:cc:11:22:33")
    reg.observe(ev)
    snap = reg.snapshot()
    assert snap["devices"]["192.168.1.10"]["mac"] == "AA:BB:CC:11:22:33"
    assert snap["devices"]["192.168.1.10"]["last_seen"] == now


def test_guess_vendor_known_prefix():
    assert guess_vendor("f4:0f:24:00:00:01") == "Google"
    assert guess_vendor("00:00:00:00:00:00") is None

import asyncio
import time

from netwatcher.notify import Notifier


class DummyApprise:
    def __init__(self):
        self.sent = []

    def notify(self, title, body):
        self.sent.append((title, body))


def test_notifier_sends_and_dedup(monkeypatch):
    fake_now = [1000]
    def time_fn():
        return fake_now[0]

    n = Notifier(["mailto://test@example.com"], cooldown_seconds=60, time_fn=time_fn)
    dummy = DummyApprise()
    monkeypatch.setattr(n, "_apprise", dummy)

    alerts = [
        {"type": "port_scan", "src_ip": "1.2.3.4", "unique_ports": 30, "window_seconds": 60},
        {"type": "bytes_spike", "src_ip": "5.6.7.8", "max_packet": 1500, "threshold": 500},
    ]

    asyncio.run(n.notify(alerts, devices={}))
    assert len(dummy.sent) == 1
    assert "Port scan" in dummy.sent[0][1]
    assert "Bytes spike" in dummy.sent[0][1]

    # within cooldown, should not send again
    asyncio.run(n.notify(alerts, devices={}))
    assert len(dummy.sent) == 1

    # advance time past cooldown
    fake_now[0] += 61
    asyncio.run(n.notify(alerts, devices={}))
    assert len(dummy.sent) == 2

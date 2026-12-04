"""Every built-in rule: at least one event set that must fire and one that must not."""

from __future__ import annotations

from functools import cache
from pathlib import Path

import pytest

from tests.conftest import make_event
from vigil.engine import Engine
from vigil.models import Detection, Event
from vigil.parsing import read_path
from vigil.rules import BUILTIN_DIR, Rule, load_rule_file


@cache
def builtin(rule_id: str) -> Rule:
    return load_rule_file(BUILTIN_DIR / f"{rule_id}.yml")


def fire(rule_id: str, events: list[Event]) -> list[Detection]:
    engine = Engine([builtin(rule_id)])
    for event in events:
        engine.feed(event)
    return engine.finish()


# --------------------------------------------------------------------------- password-spraying


def logon_failure(user: str, seconds: float, ip: str = "10.0.0.66") -> Event:
    return make_event(
        4625, seconds=seconds, TargetUserName=user, IpAddress=ip, LogonType=3, Status="0xc000006d"
    )


def kerberos_preauth_failure(user: str, seconds: float, ip: str = "10.0.0.66") -> Event:
    return make_event(
        4771, seconds=seconds, TargetUserName=user, IpAddress=f"::ffff:{ip}", Status="0x18"
    )


def test_spraying_fires_on_many_accounts_from_one_ip():
    events = [
        logon_failure(u, i * 10) for i, u in enumerate(["alice", "bob", "carol", "dave", "erin"])
    ]
    hits = fire("password-spraying", events)
    assert len(hits) == 1
    assert hits[0].group == {"source_ip": "10.0.0.66"}


def test_spraying_counts_kerberos_failures_too():
    events = [kerberos_preauth_failure(u, i) for i, u in enumerate(["a", "b", "c"])]
    events += [
        make_event(4768, seconds=5, TargetUserName=u, IpAddress="::ffff:10.0.0.66", Status="0x6")
        for u in "de"
    ]
    assert len(fire("password-spraying", events)) == 1


def test_spraying_ignores_successful_tgt_requests():
    events = [
        make_event(4768, seconds=i, TargetUserName=f"u{i}", IpAddress="10.0.0.66", Status="0x0")
        for i in range(10)
    ]
    assert fire("password-spraying", events) == []


def test_spraying_ignores_one_account_failing_repeatedly():
    assert fire("password-spraying", [logon_failure("alice", i) for i in range(20)]) == []


def test_spraying_ignores_slow_low_volume_failures():
    events = [
        logon_failure(u, i * 120) for i, u in enumerate(["a", "b", "c", "d", "e"])
    ]  # 8 min span
    assert fire("password-spraying", events) == []


# ----------------------------------------------------------------- brute-force-single-account


def test_brute_force_fires_on_repeated_failures_for_one_account():
    hits = fire("brute-force-single-account", [logon_failure("alice", i * 5) for i in range(10)])
    assert len(hits) == 1
    assert hits[0].group == {"source_ip": "10.0.0.66", "target_user": "alice"}


def test_brute_force_ignores_a_few_typos():
    assert (
        fire("brute-force-single-account", [logon_failure("alice", i * 5) for i in range(4)]) == []
    )


# --------------------------------------------------------------------------- kerberoasting-rc4


def tgs(
    service: str, enc: str = "0x17", user: str = "alice@CORP.LOCAL", status: str = "0x0"
) -> Event:
    return make_event(
        4769,
        TargetUserName=user,
        ServiceName=service,
        TicketEncryptionType=enc,
        Status=status,
        IpAddress="::ffff:10.0.0.66",
    )


def test_kerberoasting_fires_on_rc4_ticket_for_a_service_account():
    hits = fire("kerberoasting-rc4", [tgs("svc_sql")])
    assert len(hits) == 1
    assert "TicketEncryptionType = 0x17" in hits[0].reasons


@pytest.mark.parametrize(
    "event",
    [
        tgs("svc_sql", enc="0x12"),  # AES256: normal
        tgs("krbtgt"),
        tgs("krbtgt/CORP.LOCAL"),
        tgs("FILESRV01$"),  # computer account service
        tgs("svc_sql", user="WS01$@CORP.LOCAL"),  # requested by a computer
        tgs("svc_sql", status="0x1b"),  # request failed, no ticket issued
    ],
)
def test_kerberoasting_ignores(event):
    assert fire("kerberoasting-rc4", [event]) == []


# --------------------------------------------------------------------------- asrep-roasting


def tgt(preauth: str, user: str = "legacy_svc", status: str = "0x0") -> Event:
    return make_event(
        4768, TargetUserName=user, PreAuthType=preauth, Status=status, TicketEncryptionType="0x17"
    )


def test_asrep_fires_when_preauth_is_disabled():
    assert len(fire("asrep-roasting", [tgt("0")])) == 1


@pytest.mark.parametrize("event", [tgt("2"), tgt("0", status="0x6"), tgt("0", user="WS01$")])
def test_asrep_ignores(event):
    assert fire("asrep-roasting", [event]) == []


# --------------------------------------------------------------------------- pass-the-hash-seclogo


def logon(logon_type: int, process: str) -> Event:
    return make_event(
        4624,
        TargetUserName="alice",
        LogonType=logon_type,
        LogonProcessName=process,
        AuthenticationPackageName="Negotiate",
    )


def test_pth_fires_on_type_9_seclogo():
    assert len(fire("pass-the-hash-seclogo", [logon(9, "seclogo")])) == 1


@pytest.mark.parametrize("event", [logon(9, "Advapi  "), logon(3, "NtLmSsp "), logon(2, "User32 ")])
def test_pth_ignores(event):
    assert fire("pass-the-hash-seclogo", [event]) == []


# --------------------------------------------------------------------------- real samples


@pytest.mark.samples
@pytest.mark.parametrize(
    ("rule_id", "sample"),
    [
        ("password-spraying", "kerberos_pwd_spray_4771.evtx"),
        ("pass-the-hash-seclogo", "LM_4624_mimikatz_sekurlsa_pth_source_machine.evtx"),
    ],
)
def test_rule_fires_on_attack_sample(samples_dir: Path, rule_id: str, sample: str):
    path = next(samples_dir.rglob(sample))
    hits = fire(rule_id, list(read_path(path, keep_raw=True)))
    assert hits, f"{rule_id} did not fire on {sample}"
    assert all(e.raw is not None for d in hits for e in d.events)

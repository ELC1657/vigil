from __future__ import annotations

from datetime import UTC, datetime

import pytest

from tests.conftest import load_fixture
from vigil.parsing import NormaliseError, normalise, split_account


def test_security_logon_envelope_and_fields():
    e = normalise(load_fixture("security_4624_network"), source_file="dc.evtx")
    assert e.event_id == 4624
    assert e.channel == "Security"
    assert e.provider == "Microsoft-Windows-Security-Auditing"
    assert e.computer == "DC01.corp.local"
    assert e.record_id == 1001
    assert e.source_file == "dc.evtx"
    # 7-digit Windows fraction is truncated to microseconds, always UTC
    assert e.timestamp == datetime(2024, 3, 10, 9, 15, 2, 123456, tzinfo=UTC)


def test_security_logon_normalised_fields():
    e = normalise(load_fixture("security_4624_network"))
    assert (e.target_user, e.target_domain) == ("alice", "CORP")
    assert e.subject_user is None  # "-" means empty
    assert e.logon_type == 3
    assert e.logon_process == "NtLmSsp"  # trailing space stripped
    assert e.source_ip == "10.0.0.66"  # ::ffff: prefix removed
    assert e.workstation_name == "WS-ATTACKER"
    assert e.process is None  # ProcessName "-"
    assert e.fields["AuthenticationPackageName"] == "NTLM"
    assert e.fields["LogonType"] == "3"  # fields are always strings


def test_logon_id_prefers_target_and_lowercases():
    # SubjectLogonId is 0x0 (no session); TargetLogonId is the session this logon created
    assert normalise(load_fixture("security_4624_network")).logon_id == "0x1a2b3c"


def test_logon_id_matches_across_security_and_sysmon():
    logon = normalise(load_fixture("security_4624_network"))
    cleared = normalise(load_fixture("security_1102_cleared"))  # SubjectLogonId
    process = normalise(load_fixture("sysmon_1_process"))  # Sysmon LogonId
    assert logon.logon_id == cleared.logon_id == process.logon_id


def test_userdata_is_flattened():
    e = normalise(load_fixture("security_1102_cleared"))
    assert e.event_id == 1102
    assert (e.subject_user, e.subject_domain) == ("eviladmin", "CORP")
    assert "xmlns" not in e.fields
    assert e.timestamp.tzinfo is UTC


def test_sysmon_user_split_matches_security_naming():
    sysmon = normalise(load_fixture("sysmon_1_process"))
    security = normalise(load_fixture("security_4624_network"))
    assert (sysmon.subject_user, sysmon.subject_domain) == ("alice", "CORP")
    assert sysmon.subject_user == security.target_user


def test_sysmon_process_fields():
    e = normalise(load_fixture("sysmon_1_process"))
    assert e.process is not None and e.process.endswith("powershell.exe")
    assert e.parent_process is not None and e.parent_process.endswith("WINWORD.EXE")
    assert e.command_line == "powershell.exe -nop -w hidden -enc SQBFAFgA"
    assert e.fields["ProcessId"] == "4242"
    assert e.fields["UserID"] == "S-1-5-18"  # from System/Security


def test_event_id_with_qualifiers():
    e = normalise(load_fixture("system_7045_service"))
    assert e.event_id == 7045
    assert e.provider == "Service Control Manager"
    assert e.fields["ServiceName"] == "updsvc"
    assert e.process is None  # ImagePath is a service binary, not a running process


def test_unnamed_data_list():
    e = normalise(load_fixture("application_unnamed_data"))
    assert e.fields["Data_0"] == "sa"
    assert "CLIENT: 10.0.0.66" in e.fields["Data_2"]
    assert e.fields["Binary"] == "1848"


def test_powershell_scriptblock_and_null_values():
    e = normalise(load_fixture("powershell_4104_scriptblock"))
    assert "DownloadString" in e.fields["ScriptBlockText"]
    assert "Path" not in e.fields  # JSON null is dropped, not stored as "None"
    assert e.fields["UserID"] == "S-1-5-21-1-2-3-1105"


def test_upn_target_user_is_split():
    e = normalise(load_fixture("security_4769_upn"))
    assert (e.target_user, e.target_domain) == ("alice", "CORP.LOCAL")
    assert e.source_ip == "::1"
    assert e.fields["TicketEncryptionType"] == "0x17"


def test_record_without_channel_is_kept():
    e = normalise(load_fixture("etw_no_channel"))
    assert e.channel == ""
    assert e.event_id == 0
    assert e.computer == "LAPTOP01"


def test_raw_only_kept_on_request():
    record = load_fixture("sysmon_1_process")
    assert normalise(record).raw is None
    assert normalise(record, keep_raw=True).raw is record


def test_get_by_normalised_or_raw_name():
    e = normalise(load_fixture("security_4624_network"))
    assert e.get("target_user") == "alice"
    assert e.get("TargetUserName") == "alice"
    assert e.get("logon_type") == "3"
    assert e.get("NoSuchField") is None
    assert e.users == ("alice",)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("CORP\\alice", ("alice", "CORP")),
        ("NT AUTHORITY\\SYSTEM", ("SYSTEM", "NT AUTHORITY")),
        ("alice@corp.local", ("alice", "corp.local")),
        ("PC01$", ("PC01$", None)),
        ("-", (None, None)),
        (None, (None, None)),
    ],
)
def test_split_account(value, expected):
    assert split_account(value) == expected


@pytest.mark.parametrize(
    "record",
    [
        {},
        {"Event": {}},
        {"Event": {"System": {"EventID": 1}}},  # no TimeCreated
        {
            "Event": {
                "System": {"TimeCreated": {"#attributes": {"SystemTime": "2024-01-01T00:00:00Z"}}}
            }
        },
        {
            "Event": {
                "System": {"EventID": "abc", "TimeCreated": {"#attributes": {"SystemTime": "x"}}}
            }
        },
    ],
)
def test_unusable_records_raise(record):
    with pytest.raises(NormaliseError):
        normalise(record)


@pytest.mark.parametrize(
    ("member_name", "member_sid", "expected"),
    [
        ("CN=Bob Smith,OU=Staff,DC=corp,DC=local", "S-1-5-21-1-2-3-1110", "Bob Smith"),
        ("CN=Smith\\, Bob,OU=Staff,DC=corp", "S-1-5-21-1-2-3-1111", "Smith, Bob"),  # escaped comma
        ("-", "S-1-5-21-1-2-3-501", "Guest"),  # local groups log no name: well-known RID
        ("-", "S-1-5-20", "NETWORK SERVICE"),
        ("-", "S-1-5-21-1-2-3-1112", None),  # unknown SID: no name to give
    ],
)
def test_group_change_target_is_the_member_not_the_group(member_name, member_sid, expected):
    from tests.conftest import make_record

    record = make_record(
        4732,
        MemberName=member_name,
        MemberSid=member_sid,
        TargetUserName="Administrators",
        TargetDomainName="Builtin",
        TargetSid="S-1-5-32-544",
        SubjectUserName="admin",
    )
    e = normalise(record)
    assert e.target_user == expected
    assert e.target_domain is None
    assert "Administrators" not in e.users
    assert e.fields["TargetUserName"] == "Administrators"  # still there for rules

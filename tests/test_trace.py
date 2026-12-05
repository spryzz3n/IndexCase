from datetime import timedelta

from conftest import edge
from indexcase.synth import T0, Lab, make_lab, secs

ATTACKER_IP = "10.0.0.99"


def top(result: dict) -> dict:
    return result["patient_zero"][0]


def test_linear_chain(run):
    lab = make_lab(4)
    lab.phish("ws01", T0)
    lab.smb_hop("ws01", "ws02", T0 + secs(60))
    lab.smb_hop("ws02", "ws03", T0 + secs(120))
    lab.smb_hop("ws03", "ws04", T0 + secs(180))
    r = run(lab)

    assert r["summary"]["infected"] == 4
    for src, dst in (("ws01", "ws02"), ("ws02", "ws03"), ("ws03", "ws04")):
        e = edge(r, src, dst)
        assert e["label"] == "confirmed"
        assert e["technique"] == "T1021.002+T1569.002"
        assert e["evidence"]["core"] and e["evidence"]["support"]
    assert top(r)["host"] == "ws01"
    assert top(r)["reaches"] == ["ws01", "ws02", "ws03", "ws04"]
    assert "winword.exe" in top(r)["reason"]
    assert r["warnings"] == []


def test_fan_out_mixed_techniques(run):
    lab = make_lab(4)
    lab.phish("ws01", T0)
    lab.smb_hop("ws01", "ws02", T0 + secs(60))
    lab.wmi_hop("ws01", "ws03", T0 + secs(90))
    lab.task_hop("ws01", "ws04", T0 + secs(120))
    r = run(lab)

    assert edge(r, "ws01", "ws02")["technique"] == "T1021.002+T1569.002"
    assert edge(r, "ws01", "ws03")["technique"] == "T1047"
    assert edge(r, "ws01", "ws04")["technique"] == "T1053.005"
    assert all(e["label"] == "confirmed" for e in r["edges"])
    assert top(r)["host"] == "ws01"
    assert len(r["patient_zero"]) == 1


def test_default_logging_gives_probable_not_confirmed(run):
    """Only 7045 (no 4697, no 5145): the logon is tied by time alone."""
    lab = make_lab(2)
    lab.phish("ws01", T0)
    lab.smb_hop("ws01", "ws02", T0 + secs(60), audit_4697=False, audit_5145=False)
    r = run(lab)

    e = edge(r, "ws01", "ws02")
    assert e["terms"]["exec"] == 0.5
    assert "logon tied to execution by time only" in e["notes"]
    assert top(r)["host"] == "ws01"


def test_admin_noise_does_not_steal_the_edge(run):
    """A helpdesk admin on a clean host logs on to ws02 daily and just before the infection."""
    lab = Lab({"ws01": "10.0.0.11", "ws02": "10.0.0.12", "adm01": "10.0.0.50"})
    for host in lab.ips:
        lab.background(host)
    for d in range(1, 8):
        lab.net("adm01", "ws02", 445, T0 - timedelta(days=d))
        lab.logon("ws02", "adm01", "helpdesk2", T0 - timedelta(days=d) + secs(1))
    lab.phish("ws01", T0)
    lab.net("adm01", "ws02", 445, T0 + secs(40))
    lab.logon("ws02", "adm01", "helpdesk2", T0 + secs(41))
    lab.smb_hop("ws01", "ws02", T0 + secs(60))
    r = run(lab)

    assert edge(r, "ws01", "ws02")["label"] == "confirmed"
    assert not any(e["src"] == "adm01" for e in r["edges"])
    assert top(r)["host"] == "ws01"


def test_routine_logon_is_penalised_when_only_time_links_it(run):
    """Without 4697 the routine admin logon is the nearest one; the baseline must demote it."""
    lab = Lab({"ws02": "10.0.0.12", "adm01": "10.0.0.50"})
    for host in lab.ips:
        lab.background(host)
    for d in range(1, 8):
        lab.net("adm01", "ws02", 445, T0 - timedelta(days=d))
        lab.logon("ws02", "adm01", "helpdesk2", T0 - timedelta(days=d) + secs(1))
    lab.net("adm01", "ws02", 445, T0)
    lab.logon("ws02", "adm01", "helpdesk2", T0 + secs(1))
    # the worm arrives some other way (USB) and installs itself as a service locally
    lab.service("ws02", "LabWormSvc", r"C:\Windows\Temp\svchost32.exe", T0 + secs(30),
                audit_4697=False)  # fmt: skip
    lab.worm_run("ws02", T0 + secs(31), r"C:\Windows\System32\services.exe")
    r = run(lab)

    assert r["edges"] == []  # demoted to a candidate, not used
    weak = r["candidate_edges"][0]
    assert weak["terms"]["baseline"] == 1.0
    assert top(r)["host"] == "ws02"


def test_unmanaged_attacker_host_is_reported_as_origin(run):
    """Impacket from a box with no logs: the origin is outside coverage."""
    lab = make_lab(3)
    lab.smb_hop(ATTACKER_IP, "ws01", T0)
    lab.smb_hop("ws01", "ws02", T0 + secs(60))
    lab.smb_hop("ws01", "ws03", T0 + secs(90))
    r = run(lab)

    assert edge(r, f"ip:{ATTACKER_IP}", "ws01")["label"] == "confirmed"
    assert top(r)["host"] == f"ip:{ATTACKER_IP}"
    assert top(r)["kind"] == "unresolved_ip"
    assert top(r)["first_infected_host"] == "ws01"
    assert r["baseline"]["host"] == "ws01"  # the naive answer names the wrong machine
    assert any("outside log coverage" in w for w in r["warnings"])


def test_missing_logs_on_intermediate_host(run):
    lab = make_lab(3)
    lab.phish("ws01", T0)
    lab.smb_hop("ws01", "ws02", T0 + secs(60))
    lab.smb_hop("ws02", "ws03", T0 + secs(120))
    lab.drop_host("ws02")
    r = run(lab)

    kinds = {n["id"]: n["kind"] for n in r["nodes"]}
    assert kinds["ws02"] == "no_logs"
    assert edge(r, "ws01", "ws02")["label"] == "inferred"
    assert edge(r, "ws02", "ws03")["label"] == "confirmed"
    assert top(r)["host"] == "ws01"
    assert top(r)["reaches"] == ["ws01", "ws03"]


def test_truncated_log_on_origin_is_flagged(run):
    """ws01's log starts at the infection: it rolled over, so say so."""
    lab = Lab({"ws01": "10.0.0.11", "ws02": "10.0.0.12"})
    lab.background("ws02")
    lab.worm_run("ws01", T0, r"C:\Windows\explorer.exe")
    lab.smb_hop("ws01", "ws02", T0 + secs(60))
    r = run(lab)

    assert r["hunt"]["hosts"]["ws01"]["first_seen_at_log_start"] is True
    assert top(r)["host"] == "ws01"
    assert top(r)["terms"]["completeness"] == 0.0
    assert any("rolled over" in w for w in r["warnings"])


def test_two_entry_points_give_two_candidates(run):
    lab = make_lab(4)
    lab.phish("ws01", T0)
    lab.smb_hop("ws01", "ws02", T0 + secs(60))
    lab.phish("ws03", T0 + secs(600))
    lab.wmi_hop("ws03", "ws04", T0 + secs(660))
    r = run(lab)

    assert [c["host"] for c in r["patient_zero"]] == ["ws01", "ws03"]


def test_local_task_is_not_an_edge(run):
    """A task created from an interactive session must not be blamed on a network logon."""
    lab = make_lab(2)
    lab.phish("ws01", T0)
    lab.phish("ws02", T0 + secs(300))
    lab.net("ws01", "ws02", 445, T0 + secs(310))
    lab.logon("ws02", "ws01", "helpdesk1", T0 + secs(311))  # unrelated network logon
    local = lab.logon("ws02", None, "alice", T0 + secs(200), ltype=2)
    lab.task("ws02", "\\Updater", r"C:\Windows\Temp\svchost32.exe --spread", "alice", local,
             T0 + secs(320))  # fmt: skip
    r = run(lab)

    assert r["edges"] == []
    assert {c["host"] for c in r["patient_zero"]} == {"ws01", "ws02"}

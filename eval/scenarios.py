"""Evaluation scenarios built with the synthetic lab.

T1 and T2 are the tuning set. Everything else is held out: do not change
weights in config.py to make a held-out scenario pass.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import timedelta

from indexcase.synth import T0, Lab, secs

ATTACKER_IP = "10.0.0.99"
WORKSTATIONS = [f"ws{i:02d}" for i in range(1, 7)]


def base_lab() -> Lab:
    hosts = {"dc01": "10.0.0.5", "srv01": "10.0.0.20", "adm01": "10.0.0.50"}
    hosts.update({ws: f"10.0.0.{10 + i}" for i, ws in enumerate(WORKSTATIONS, 1)})
    lab = Lab(hosts, dc="dc01")
    for host in hosts:
        lab.background(host)
    return lab


def add_noise(lab: Lab, minutes: int = 12) -> None:
    """Routine admin and service-account logons before and during the incident."""
    targets = [*WORKSTATIONS, "srv01"]
    for day in range(1, 8):
        t = T0 - timedelta(days=day)
        for i, host in enumerate(targets):
            lab.net("adm01", host, 445, t + secs(i * 20))
            lab.logon(host, "adm01", "helpdesk2", t + secs(i * 20 + 1))
            lab.logon(host, "srv01", "svc_sccm", t + secs(i * 20 + 7))
    for minute in range(minutes):
        t = T0 + secs(minute * 60 + 30)
        for i, host in enumerate(targets):
            if host != "srv01":
                lab.net("srv01", host, 445, t + secs(i))
                lab.logon(host, "srv01", "svc_sccm", t + secs(i + 0.5))
            if minute % 3 == 0:
                lab.net("adm01", host, 445, t + secs(i + 10))
                lab.logon(host, "adm01", "helpdesk2", t + secs(i + 10.5))
    # a legitimate software push: a new service that has nothing to do with the worm
    lid = lab.logon("ws05", "srv01", "svc_sccm", T0 + secs(200))
    lab.service("ws05", "CcmSetup", r"C:\Windows\ccmsetup\ccmsetup.exe", T0 + secs(201),
                "svc_sccm", lid)  # fmt: skip


def t1_linear() -> Lab:
    lab = base_lab()
    lab.phish("ws01", T0)
    lab.smb_hop("ws01", "ws02", T0 + secs(60))
    lab.smb_hop("ws02", "ws03", T0 + secs(120))
    lab.smb_hop("ws03", "ws04", T0 + secs(180))
    return lab


def t2_fan_out() -> Lab:
    lab = base_lab()
    lab.phish("ws01", T0)
    for i, ws in enumerate(["ws02", "ws03", "ws04", "ws05"]):
        lab.smb_hop("ws01", ws, T0 + secs(60 + i * 20))
    return lab


def t3_mixed() -> Lab:
    lab = base_lab()
    lab.phish("ws01", T0)
    lab.smb_hop("ws01", "ws02", T0 + secs(60))
    lab.wmi_hop("ws02", "ws04", T0 + secs(120))
    lab.task_hop("ws02", "srv01", T0 + secs(180))
    return lab


def t4_noise() -> Lab:
    """Admin and service-account logons everywhere, and default logging on two hops."""
    lab = base_lab()
    add_noise(lab)
    lab.phish("ws02", T0)
    lab.smb_hop("ws02", "ws03", T0 + secs(60), user="helpdesk2")
    lab.smb_hop("ws03", "ws06", T0 + secs(120), audit_4697=False, audit_5145=False)
    lab.wmi_hop("ws03", "ws01", T0 + secs(240))
    lab.smb_hop("ws01", "ws04", T0 + secs(360), audit_4697=False, audit_5145=False)
    return lab


def t5_missing_intermediate() -> Lab:
    lab = base_lab()
    lab.phish("ws01", T0)
    lab.smb_hop("ws01", "ws02", T0 + secs(60))
    lab.smb_hop("ws02", "ws03", T0 + secs(120))
    lab.wmi_hop("ws03", "ws04", T0 + secs(180))
    lab.drop_host("ws02")
    return lab


def t6_clock_skew() -> Lab:
    """The origin's clock runs fast and the next host's runs slow."""
    lab = base_lab()
    lab.phish("ws01", T0)
    lab.smb_hop("ws01", "ws02", T0 + secs(60))
    lab.smb_hop("ws02", "ws03", T0 + secs(120))
    lab.task_hop("ws02", "ws04", T0 + secs(180))
    lab.skew_host("ws01", 90)
    lab.skew_host("ws02", -90)
    return lab


def t7_two_entry_points() -> Lab:
    lab = base_lab()
    lab.phish("ws01", T0)
    lab.smb_hop("ws01", "ws02", T0 + secs(60))
    lab.wmi_hop("ws01", "ws03", T0 + secs(120))
    lab.phish("ws04", T0 + secs(400))
    lab.smb_hop("ws04", "ws05", T0 + secs(460))
    return lab


def t9_unmanaged_origin() -> Lab:
    """The first push comes from a machine that is not in the domain and has no logs."""
    lab = base_lab()
    lab.smb_hop(ATTACKER_IP, "ws01", T0)
    lab.smb_hop("ws01", "ws02", T0 + secs(60))
    lab.wmi_hop("ws01", "ws03", T0 + secs(120))
    return lab


def t10_origin_not_collected() -> Lab:
    """Patient zero was reimaged before collection: its logs are gone."""
    lab = base_lab()
    lab.phish("ws01", T0)
    lab.smb_hop("ws01", "ws02", T0 + secs(60))
    lab.smb_hop("ws02", "ws03", T0 + secs(120))
    lab.wmi_hop("ws01", "ws04", T0 + secs(180))
    lab.drop_host("ws01")
    return lab


# id -> (builder, set, what it tests)
SCENARIOS: dict[str, tuple[Callable[[], Lab], str, str]] = {
    "T1": (t1_linear, "tuning", "Linear chain, SMB + service"),
    "T2": (t2_fan_out, "tuning", "Fan-out from one host"),
    "T3": (t3_mixed, "held-out", "Mixed SMB, WMI, scheduled task"),
    "T4": (t4_noise, "held-out", "Admin and service-account noise, default logging"),
    "T5": (t5_missing_intermediate, "held-out", "Logs missing on an intermediate host"),
    "T6": (t6_clock_skew, "held-out", "Clock skew of +/-90 s on two hosts"),
    "T7": (t7_two_entry_points, "held-out", "Two separate entry points"),
    "T9": (t9_unmanaged_origin, "held-out", "Origin is an unmanaged machine"),
    "T10": (t10_origin_not_collected, "held-out", "Origin host's logs not collected"),
}

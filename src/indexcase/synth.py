"""Synthetic lab: emits records shaped like parsed EVTX JSON.

Lets the whole pipeline be exercised without a Windows lab, and keeps the
ground truth of every scenario it builds. The records are simplified: they
carry the fields IndexCase reads, not every field Windows writes.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta
from itertools import count
from pathlib import Path

SECURITY = "Security"
SYSTEM = "System"
SYSMON = "Microsoft-Windows-Sysmon/Operational"

# Stand-in for the LabWorm binary: a header and its marker strings, nothing executable.
WORM_BYTES = (
    b"MZ" + bytes(62) + b"LabWorm lab simulator. Harmless marker file.\x00"
    b"Global\\LabWorm\x00\\\\.\\pipe\\labworm_\x00c2.lab.local\x00--spread\x00"
)
WORM_SHA256 = hashlib.sha256(WORM_BYTES).hexdigest().upper()
WORM_PATH = r"C:\Windows\Temp\svchost32.exe"
T0 = datetime(2026, 3, 2, 9, 0, 0, tzinfo=UTC)

SMB_SERVICE = "T1021.002+T1569.002"
WMI = "T1047"
TASK = "T1053.005"

_TIME_FMT = "%Y-%m-%dT%H:%M:%S.%fZ"


def secs(n: float) -> timedelta:
    return timedelta(seconds=n)


class Lab:
    def __init__(self, hosts: dict[str, str], domain: str = "LAB", dc: str | None = None) -> None:
        self.ips = hosts  # short name -> ip
        self.domain = domain
        self.dc = dc
        self.records: list[dict] = []
        self.infected: set[str] = set()
        self.true_edges: list[dict] = []
        self.patient_zero: list[str] = []
        self.worm_sha256 = WORM_SHA256  # set to another hash to simulate a variant
        self._rid = count(1)
        self._lid = count(0x100000)
        self._guid = count(1)

    # --- primitives ------------------------------------------------------------

    def emit(self, host: str, channel: str, event_id: int, t: datetime, data: dict) -> None:
        self.records.append(
            {
                "Event": {
                    "System": {
                        "EventID": event_id,
                        "TimeCreated": {"#attributes": {"SystemTime": t.strftime(_TIME_FMT)}},
                        "EventRecordID": next(self._rid),
                        "Channel": channel,
                        "Computer": f"{host.upper()}.lab.local",
                    },
                    "EventData": data,
                }
            }
        )

    def new_guid(self) -> str:
        return f"{{00000000-0000-0000-0000-{next(self._guid):012d}}}"

    def ip_of(self, host_or_ip: str) -> str:
        return self.ips.get(host_or_ip, host_or_ip)

    def logon(self, dst, src, user, t, ltype=3, workstation="-", lid=None) -> str:
        lid = lid or hex(next(self._lid))
        self.emit(dst, SECURITY, 4624, t, {
            "TargetUserName": user, "TargetDomainName": self.domain, "TargetLogonId": lid,
            "LogonType": ltype, "AuthenticationPackageName": "Kerberos",
            "WorkstationName": workstation, "IpAddress": self.ip_of(src) if src else "-",
        })  # fmt: skip
        return lid

    def privilege(self, host, user, lid, t) -> None:
        self.emit(host, SECURITY, 4672, t, {
            "SubjectUserName": user, "SubjectDomainName": self.domain, "SubjectLogonId": lid,
        })  # fmt: skip

    def explicit(self, src, dst, user, t) -> None:
        self.emit(src, SECURITY, 4648, t, {
            "SubjectUserName": "someone", "SubjectDomainName": self.domain,
            "SubjectLogonId": "0x3e7", "TargetUserName": user, "TargetDomainName": self.domain,
            "TargetServerName": f"{dst}.lab.local", "ProcessName": WORM_PATH, "IpAddress": "-",
        })  # fmt: skip

    def ticket(self, src, dst, user, t) -> None:
        """Service ticket request for dst, as the DC logs it."""
        if self.dc:
            self.emit(self.dc, SECURITY, 4769, t, {
                "TargetUserName": f"{user}@{self.domain}.LOCAL", "ServiceName": f"{dst.upper()}$",
                "IpAddress": f"::ffff:{self.ip_of(src)}",
            })  # fmt: skip

    def share_write(self, dst, src, user, lid, t, share=r"\\*\ADMIN$", rel="Temp\\svchost32.exe"):
        self.emit(dst, SECURITY, 5145, t, {
            "SubjectUserName": user, "SubjectDomainName": self.domain, "SubjectLogonId": lid,
            "IpAddress": self.ip_of(src), "ShareName": share, "RelativeTargetName": rel,
        })  # fmt: skip

    def service(self, host, name, image, t, user=None, lid=None, audit_4697=True) -> None:
        if audit_4697:
            self.emit(host, SECURITY, 4697, t, {
                "SubjectUserName": user, "SubjectDomainName": self.domain, "SubjectLogonId": lid,
                "ServiceName": name, "ServiceFileName": image,
            })  # fmt: skip
        self.emit(host, SYSTEM, 7045, t, {
            "ServiceName": name, "ImagePath": image, "AccountName": "LocalSystem",
        })  # fmt: skip

    def task(self, host, name, command, user, lid, t) -> None:
        xml = f"<Task><Actions><Exec><Command>{command}</Command></Exec></Actions></Task>"
        self.emit(host, SECURITY, 4698, t, {
            "SubjectUserName": user, "SubjectDomainName": self.domain, "SubjectLogonId": lid,
            "TaskName": name, "TaskContent": xml,
        })  # fmt: skip

    def proc(self, host, image, t, parent="C:\\Windows\\explorer.exe", cmdline=None,
             user="LAB\\alice", lid="0x50000", sha256="0" * 64, parent_guid=None,
             parent_cmdline=None) -> str:  # fmt: skip
        guid = self.new_guid()
        self.emit(host, SYSMON, 1, t, {
            "ProcessGuid": guid, "Image": image, "CommandLine": cmdline or image, "User": user,
            "LogonId": lid, "Hashes": f"MD5=00,SHA256={sha256}",
            "ParentProcessGuid": parent_guid or self.new_guid(), "ParentImage": parent,
            "ParentCommandLine": parent_cmdline or parent,
        })  # fmt: skip
        return guid

    def net(self, src, dst, port, t, with_name=True, image=r"C:\Windows\System32\svchost.exe"):
        self.emit(src, SYSMON, 3, t, {
            "Image": image, "User": "NT AUTHORITY\\SYSTEM", "Initiated": "true",
            "SourceIp": self.ips[src], "SourceHostname": f"{src}.lab.local",
            "DestinationIp": self.ip_of(dst),
            "DestinationHostname": f"{dst}.lab.local" if with_name and dst in self.ips else "-",
            "DestinationPort": port,
        })  # fmt: skip

    def file(self, host, path, t) -> None:
        self.emit(host, SYSMON, 11, t, {"Image": "System", "TargetFilename": path})

    # --- behaviour -------------------------------------------------------------

    def background(self, host: str, t: datetime = T0, days: int = 8) -> None:
        """Benign activity so the host's log starts well before the incident."""
        for d in range(days, 0, -1):
            when = t - timedelta(days=d)
            self.proc(host, r"C:\Windows\System32\notepad.exe", when)
            self.net(host, "8.8.8.8", 443, when + secs(1))

    def worm_run(self, host, t, parent, parent_guid=None, lid="0x3e7", parent_cmdline=None) -> str:
        self.infected.add(host)
        guid = self.proc(
            host, WORM_PATH, t, parent=parent, cmdline=f"{WORM_PATH} --spread",
            user="NT AUTHORITY\\SYSTEM", lid=lid, sha256=self.worm_sha256, parent_guid=parent_guid,
            parent_cmdline=parent_cmdline,
        )  # fmt: skip
        self.emit(host, SYSMON, 17, t + secs(0.2), {
            "Image": WORM_PATH, "PipeName": f"\\labworm_{host}",
        })  # fmt: skip
        self.emit(host, SYSMON, 13, t + secs(0.3), {
            "Image": WORM_PATH,
            "TargetObject": r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Updater",
        })  # fmt: skip
        dns = {"Image": WORM_PATH, "QueryName": "c2.lab.local"}
        self.emit(host, SYSMON, 22, t + secs(0.4), dns)
        return guid

    def phish(self, host, t) -> None:
        """Initial access: Word spawns the worm."""
        self.patient_zero.append(host)
        word = self.proc(host, r"C:\Program Files\Microsoft Office\WINWORD.EXE", t - secs(5))
        self.worm_run(host, t, r"C:\Program Files\Microsoft Office\WINWORD.EXE",
                      parent_guid=word, lid="0x50000")  # fmt: skip

    def _hop(self, a, b, port, user, t, technique) -> None:
        """Record the true edge and what the source and the DC would log."""
        if a in self.ips:
            src = a
            self.net(a, b, port, t, image=WORM_PATH)
            self.explicit(a, b, user, t)
            self.ticket(a, b, user, t + secs(0.5))
        else:
            src = f"ip:{a}"  # unmanaged machine, NTLM, nothing logged on its side
            if src not in self.patient_zero:
                self.patient_zero.append(src)
        self.true_edges.append({"src": src, "dst": b, "technique": technique})

    def smb_hop(self, a, b, t, user="helpdesk1", audit_4697=True, audit_5145=True) -> None:
        """a copies the worm to b over ADMIN$ and starts it with a service."""
        self._hop(a, b, 445, user, t, SMB_SERVICE)
        lid = self.logon(b, a, user, t + secs(1))
        self.privilege(b, user, lid, t + secs(1))
        if audit_5145:
            self.share_write(b, a, user, lid, t + secs(1.5))
        self.file(b, WORM_PATH, t + secs(1.6))
        self.service(b, "LabWormSvc", WORM_PATH, t + secs(2), user, lid, audit_4697)
        self.worm_run(b, t + secs(3), r"C:\Windows\System32\services.exe")

    def wmi_hop(self, a, b, t, user="helpdesk1") -> None:
        self._hop(a, b, 135, user, t, WMI)
        lid = self.logon(b, a, user, t + secs(1))
        self.file(b, WORM_PATH, t + secs(1.5))
        self.worm_run(b, t + secs(2), r"C:\Windows\System32\wbem\WmiPrvSE.exe", lid=lid)

    def task_hop(self, a, b, t, user="helpdesk1") -> None:
        self._hop(a, b, 445, user, t, TASK)
        lid = self.logon(b, a, user, t + secs(1))
        self.file(b, WORM_PATH, t + secs(1.5))
        self.task(b, "\\Updater", f"{WORM_PATH} --spread", user, lid, t + secs(2))
        svchost = r"C:\Windows\System32\svchost.exe"
        schedule = f"{svchost} -k netsvcs -p -s Schedule"
        self.worm_run(b, t + secs(4), svchost, parent_cmdline=schedule)

    # --- damage ----------------------------------------------------------------

    def _of(self, host: str) -> str:
        return f"{host.upper()}.lab.local"

    def drop_host(self, host: str) -> None:
        """Simulate a host whose logs were never collected."""
        fqdn = self._of(host)
        self.records = [r for r in self.records if r["Event"]["System"]["Computer"] != fqdn]

    def skew_host(self, host: str, seconds: float) -> None:
        """Shift every timestamp a host wrote, as a wrong clock would."""
        fqdn = self._of(host)
        for r in self.records:
            system = r["Event"]["System"]
            if system["Computer"] == fqdn:
                attrs = system["TimeCreated"]["#attributes"]
                t = datetime.strptime(attrs["SystemTime"], _TIME_FMT) + secs(seconds)
                attrs["SystemTime"] = t.strftime(_TIME_FMT)

    # --- output ----------------------------------------------------------------

    def ground_truth(self, scenario: str) -> dict:
        return {
            "scenario": scenario,
            "infected": sorted(self.infected),
            "edges": self.true_edges,
            "patient_zero": self.patient_zero,
        }

    def write(self, out_dir: Path) -> None:
        """One JSONL file per host and channel, in the format `evtx_dump -o jsonl` produces."""
        out_dir.mkdir(parents=True, exist_ok=True)
        by_file: dict[str, list[str]] = {}
        for r in self.records:
            system = r["Event"]["System"]
            host = system["Computer"].split(".")[0].lower()
            channel = system["Channel"].split("/")[0].split("-")[-1].lower()
            by_file.setdefault(f"{host}_{channel}.jsonl", []).append(json.dumps(r))
        for name, lines in sorted(by_file.items()):
            (out_dir / name).write_text("\n".join(lines) + "\n", encoding="utf-8")


def make_lab(n: int = 4) -> Lab:
    lab = Lab({f"ws{i:02d}": f"10.0.0.{10 + i}" for i in range(1, n + 1)})
    for host in lab.ips:
        lab.background(host)
    return lab

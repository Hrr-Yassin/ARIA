"""Plain nmap stdout (the AUTO fallback path) must yield every open port, one per table row."""
import uuid

from memory.parsers import parse_nmap_stdout
from tests.support import OfflineCase

HEADER = ("Starting Nmap 7.93 ( https://nmap.org ) at 2026-11-28 01:10 UTC\n"
          "Nmap scan report for 192.0.2.20\nHost is up (0.00030s latency).\n\n")
CONNECT_SCAN = (HEADER + "PORT    STATE SERVICE\n21/tcp  open  ftp\n22/tcp  open  ssh\n80/tcp  open  http\n"
                "139/tcp open  netbios-ssn\n445/tcp open  microsoft-ds\n\n"
                "Nmap done: 1 IP address (1 host up) scanned in 0.05 seconds\n")


def ports(stdout):
    result = parse_nmap_stdout('parser-' + uuid.uuid4().hex, stdout)
    return [(item['port'], item['service'], item['version']) for item in result.ports_added]


class NmapStdoutParser(OfflineCase):
    def test_table_without_version_column_keeps_every_row(self):
        self.assertEqual(ports(CONNECT_SCAN), [(21, 'ftp', ''), (22, 'ssh', ''), (80, 'http', ''),
                                              (139, 'netbios-ssn', ''), (445, 'microsoft-ds', '')])

    def test_version_column_and_crlf_lines(self):
        stdout = (HEADER + "PORT   STATE SERVICE VERSION\n21/tcp open  ftp     vsftpd 2.3.4\n"
                  "22/tcp open  ssh     OpenSSH 4.7p1 Debian 8ubuntu1 (protocol 2.0)\n").replace('\n', '\r\n')
        self.assertEqual(ports(stdout), [(21, 'ftp', 'vsftpd 2.3.4'),
                                         (22, 'ssh', 'OpenSSH 4.7p1 Debian 8ubuntu1 (protocol 2.0)')])

    def test_filtered_and_closed_rows_are_not_open_observations(self):
        stdout = HEADER + "PORT    STATE         SERVICE\n23/tcp  closed        telnet\n53/tcp  open|filtered domain\n80/tcp  open          http\n"
        self.assertEqual(ports(stdout), [(80, 'http', '')])

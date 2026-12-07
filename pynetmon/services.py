"""Service name lookup backed by SQLite. Seeded once from bundled TSV
(~10k IANA service entries) plus a curated trojan/worm port list."""
import os

# (port, proto, name, description) - classic trojans/worms/backdoors
MALWARE_PORTS = [
    (135, "tcp", "msrpc-blaster", "MS Blaster worm target (DCE/RPC)", "worm"),
    (139, "tcp", "netbios-ssn-risk", "NetBIOS - frequent worm target", "worm"),
    (445, "tcp", "smb-wormtarget", "SMB - WannaCry/Conficker/Sasser target", "worm"),
    (1080, "tcp", "mydoom-beagle", "MyDoom/Beagle backdoor proxy", "trojan"),
    (2745, "tcp", "beagle", "Beagle/Bagle worm backdoor", "worm"),
    (3127, "tcp", "mydoom", "MyDoom backdoor", "worm"),
    (4444, "tcp", "blaster-sasser", "Blaster/Sasser shell port", "worm"),
    (5554, "tcp", "sasser", "Sasser worm FTP server", "worm"),
    (5555, "tcp", "hpworm", "HP/Philips worm target", "worm"),
    (8866, "tcp", "beagle2", "Beagle.B backdoor", "worm"),
    (9898, "tcp", "dabber", "Dabber worm backdoor", "worm"),
    (9988, "tcp", "welchia", "Welchia worm backdoor", "worm"),
    (12345, "tcp", "netbus", "NetBus trojan", "trojan"),
    (12346, "tcp", "netbus2", "NetBus trojan v2", "trojan"),
    (17300, "tcp", "kuang2", "Kuang2 trojan", "trojan"),
    (27374, "tcp", "sub7", "SubSeven trojan", "trojan"),
    (31337, "tcp", "backorifice", "Back Orifice trojan", "trojan"),
    (31338, "udp", "backorifice-udp", "Back Orifice trojan (UDP)", "trojan"),
    (54283, "tcp", "sub7-2", "SubSeven 2.x trojan", "trojan"),
    (65000, "tcp", "devil", "Devil trojan", "trojan"),
    (20034, "tcp", "netbus-pro", "NetBus Pro trojan", "trojan"),
    (21544, "tcp", "girlfriend", "Girlfriend trojan", "trojan"),
    (22222, "tcp", "prosiak", "Prosiak trojan", "trojan"),
    (23456, "tcp", "evilftp", "Evil FTP / Ugly FTP trojan", "trojan"),
    (30100, "tcp", "netsphere", "NetSphere trojan", "trojan"),
    (31339, "tcp", "bo2k", "Back Orifice 2000", "trojan"),
    (54320, "tcp", "bo2k-udp-cmd", "Back Orifice 2000 command", "trojan"),
    (12631, "tcp", "whackjob", "WhackJob trojan", "trojan"),
    (17300, "udp", "kuang2-udp", "Kuang2 trojan", "trojan"),
    (2583, "tcp", "wincrash", "WinCrash trojan", "trojan"),
    (1092, "tcp", "rat-1092", "Remote administration trojan", "trojan"),
    (6667, "tcp", "irc-botnet", "IRC botnet C&C channel", "trojan"),
]

TSV = os.path.join(os.path.dirname(__file__), "data", "services.tsv")


def seed_services(db):
    if db.services_count() > 0:
        return
    rows = []
    if os.path.exists(TSV):
        with open(TSV, errors="ignore") as f:
            for line in f:
                parts = line.rstrip("\n").split("\t")
                if len(parts) >= 5:
                    port, proto, name, descr, cat = parts[:5]
                    rows.append((int(port), proto, name, descr, cat))
    for port, proto, name, descr, cat in MALWARE_PORTS:
        rows.append((port, proto, name, descr, cat))
    db.executemany(
        "INSERT OR IGNORE INTO services (port,proto,name,descr,category) VALUES (?,?,?,?,?)",
        rows)


class ServiceDB:
    """Small caching layer over the services table (bounded memory)."""

    def __init__(self, db, cap=512):
        self.db = db
        self.cache = {}
        self.cap = cap

    def lookup(self, port, proto="tcp"):
        """Returns (name, category) or ('', '')."""
        if not port:
            return "", ""
        proto = proto.lower()
        key = (port, proto)
        hit = self.cache.get(key)
        if hit is None:
            rows = self.db.service(port, proto)
            hit = (rows[0][0], rows[0][2]) if rows else ("", "")
            if len(self.cache) >= self.cap:
                self.cache.clear()
            self.cache[key] = hit
        return hit

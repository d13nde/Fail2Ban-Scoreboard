#!/usr/bin/env python3
"""Erzeugt die kleine GeoIP-Testdatenbank test.mmdb für die Integrationstests.

Benötigt:  pip install mmdb-writer netaddr
Aufruf:    python3 make_test_mmdb.py
"""
from pathlib import Path

from mmdb_writer import MMDBWriter
from netaddr import IPSet

w = MMDBWriter(
    ip_version=6,
    ipv4_compatible=True,
    database_type="GeoLite2-Country",
    languages=["en"],
    description={"en": "Testdatenbank fuer fail2ban_scoreboard"},
)


def country(iso, name):
    return {"country": {"iso_code": iso, "names": {"en": name}}}


w.insert_network(IPSet(["8.8.8.0/24"]), country("US", "United States"))
w.insert_network(IPSet(["1.2.3.0/24"]), country("AU", "Australia"))
w.insert_network(IPSet(["2001:db8::/32"]), country("DE", "Germany"))
# 9.9.9.0/24, 10.0.0.0/8 usw. bewusst NICHT enthalten -> "-" bzw. "Unbekannt / privat"

out = Path(__file__).with_name("test.mmdb")
w.to_db_file(str(out))
print("geschrieben:", out)

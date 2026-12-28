from __future__ import annotations

from egress.broker.geo import GeoIP


class FakeReader:
    def __init__(self, data):
        self.data = data
        self.closed = False

    def get(self, ip):
        return self.data.get(ip)

    def close(self):
        self.closed = True


def test_disabled_without_files(tmp_path):
    g = GeoIP(str(tmp_path / "nope-city.mmdb"), str(tmp_path / "nope-asn.mmdb"))
    assert g.enabled is False
    assert g.info() == {"enabled": False, "city_db": False, "asn_db": False, "source": None}
    assert g.lookup("8.8.8.8") is None
    assert g.lookup(None) is None
    assert g.lookup("not-an-ip") is None


def test_lookup_with_fake_readers():
    g = GeoIP("", "")
    g._city = FakeReader(
        {
            "8.8.8.8": {
                "country": {"iso_code": "BR", "names": {"en": "Brazil"}},
                "city": {"names": {"en": "São Paulo"}},
                "location": {"latitude": -23.5, "longitude": -46.6},
            },
            "1.1.1.1": {"registered_country": {"iso_code": "DE", "names": {"en": "Germany"}}},
        }
    )
    g._asn = FakeReader(
        {"8.8.8.8": {"autonomous_system_number": 64500, "autonomous_system_organization": "Example ISP"}}
    )
    assert g.enabled and g.info()["city_db"] and g.info()["asn_db"]
    r = g.lookup("8.8.8.8")
    assert r["country"] == "BR" and r["country_name"] == "Brazil" and r["city"] == "São Paulo"
    assert r["asn"] == "AS64500" and r["org"] == "Example ISP" and r["lat"] == -23.5
    r2 = g.lookup("1.1.1.1")
    assert r2["country"] == "DE" and r2["country_name"] == "Germany" and "asn" not in r2
    assert g.lookup("8.8.4.4") is None
    # IP privado/reservado e inválido não consultam os bancos
    assert g.lookup("10.0.0.1") is None
    assert g.lookup("127.0.0.1") is None
    assert g.lookup("banana") is None
    # cache: segunda consulta não muda o resultado
    assert g.lookup("8.8.8.8") == r

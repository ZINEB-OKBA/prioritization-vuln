import pytest
from inventaire_service.versions import make_purl, matching_range, purl_base, version_key


@pytest.mark.parametrize(
    ("eco", "avant", "apres"),
    [
        ("maven", "9.0.81", "9.0.99"),
        ("maven", "9.0.99", "9.0.121"),
        ("maven", "5.0.0-rc1", "5.0.0"),
        ("maven", "5.3.26", "5.3.26.1"),
        ("npm", "4.17.20", "4.17.21"),
        ("npm", "1.0.0-beta.2", "1.0.0"),
        ("golang", "v0.15.0", "0.17.0"),
        ("golang", "v0.0.0-20230101000000-abcdef", "0.1.0"),
        ("pypi", "4.2rc1", "4.2"),
        ("pypi", "4.2", "4.2.1"),
        ("pypi", "1.0", "1.0.post1"),
        ("pypi", "1.0.dev1", "1.0a1"),
    ],
)
def test_ordre_des_versions(eco, avant, apres):
    assert version_key(avant, eco) < version_key(apres, eco)


def test_versions_equivalentes():
    assert version_key("1.0", "npm") == version_key("1.0.0", "npm")


@pytest.mark.parametrize(
    ("eco", "nom", "attendu"),
    [
        ("pypi", "Django_Rest", "pkg:pypi/django-rest@1.0"),
        ("npm", "@angular/core", "pkg:npm/%40angular/core@1.0"),
        ("maven", "org.apache.tomcat:tomcat", "pkg:maven/org.apache.tomcat/tomcat@1.0"),
        ("golang", "golang.org/x/net", "pkg:golang/golang.org/x/net@1.0"),
    ],
)
def test_purl(eco, nom, attendu):
    assert make_purl(eco, nom, "1.0") == attendu


def test_purl_base_gere_les_scopes_npm():
    assert (
        purl_base("pkg:npm/%40angular/core@1.0?x=1")
        == purl_base("pkg:npm/%40angular/core")
        == "pkg:npm/@angular/core"
    )


def avis(*evenements, purl="pkg:pypi/django", versions=()):
    return {
        "affected": [
            {
                "package": {"purl": purl},
                "versions": list(versions),
                "ranges": [{"type": "ECOSYSTEM", "events": list(evenements)}],
            }
        ]
    }


def plage(vuln, version="4.2.0"):
    return matching_range(vuln, f"pkg:pypi/django@{version}", version, "pypi")


def test_version_corrigee_de_la_bonne_branche():
    v = avis({"introduced": "3.2"}, {"fixed": "3.2.25"}, {"introduced": "4.2"}, {"fixed": "4.2.11"})
    assert plage(v)["corrigee"] == "4.2.11"
    assert plage(v, "3.2.1")["corrigee"] == "3.2.25"


def test_hors_plage_non_verifiee():
    r = plage(avis({"introduced": "0"}, {"fixed": "4.0"}))
    assert (r["corrigee"], r["verifiee"]) == (None, False)


def test_autre_paquet_ignore():
    assert plage(avis({"introduced": "0"}, {"fixed": "9.0"}, purl="pkg:pypi/autre"))["corrigee"] is None


def test_sans_correctif_et_derniere_version_affectee():
    assert plage(avis({"introduced": "4.0"}))["verifiee"] is True
    assert plage(avis({"introduced": "0"}, {"last_affected": "4.2.0"}))["derniere_affectee"] == "4.2.0"
    assert plage(avis({"introduced": "0"}, {"last_affected": "4.1.9"}))["verifiee"] is False

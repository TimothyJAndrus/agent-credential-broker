"""Start-up checks on the database connection's TLS settings (acb/dbtls.py)."""

from pathlib import Path

import pytest
from cryptography import x509

from acb.dbtls import RDS_CA_PATH, check_database_tls

REPO = Path(__file__).resolve().parents[1]
RDS = "postgresql://acb.abc123.us-west-2.rds.amazonaws.com:5432/acb"


def always(_):
    return True


def never(_):
    return False


@pytest.mark.parametrize("mode", ["require", "prefer", "allow", "disable"])
def test_a_mode_that_does_not_check_the_certificate_warns_for_a_remote_host(mode):
    w = check_database_tls(f"{RDS}?sslmode={mode}", exists=always)
    assert w and f"sslmode={mode}" in w and "verify-full" in w


def test_no_sslmode_is_libpq_prefer_and_warns():
    assert "sslmode=prefer" in check_database_tls(RDS, exists=always)


def test_verify_ca_warns_that_the_host_name_is_not_checked():
    w = check_database_tls(f"{RDS}?sslmode=verify-ca&sslrootcert={RDS_CA_PATH}", exists=always)
    assert "not that it names" in w


def test_verify_full_with_the_bundle_is_quiet():
    assert check_database_tls(f"{RDS}?sslmode=verify-full&sslrootcert={RDS_CA_PATH}", exists=always) is None
    assert check_database_tls(f"{RDS}?sslmode=verify-full&sslrootcert=system", exists=never) is None


@pytest.mark.parametrize("mode", ["verify-ca", "verify-full"])
def test_verify_without_a_root_or_with_a_missing_one_is_refused_at_start(mode):
    with pytest.raises(ValueError, match="no sslrootcert"):
        check_database_tls(f"{RDS}?sslmode={mode}", exists=always)
    with pytest.raises(ValueError, match="does not exist"):
        check_database_tls(f"{RDS}?sslmode={mode}&sslrootcert=/nope.pem", exists=never)


@pytest.mark.parametrize(
    "url",
    [
        "postgresql://127.0.0.1:5432/acb?sslmode=disable",
        "postgresql://localhost/acb",
        "postgresql:///acb?host=/var/run/postgresql",
        "sqlite:///data/grants.db",
        "data/grants.db",
    ],
)
def test_loopback_sockets_and_sqlite_are_quiet(url):
    assert check_database_tls(url, exists=always) is None


def test_host_in_the_query_string_counts():
    assert check_database_tls("postgresql:///acb?host=db.internal&sslmode=require", exists=always)


def test_the_bundle_in_the_repo_is_the_rds_trust_store():
    pem = (REPO / "infra/certs/rds-global-bundle.pem").read_bytes()
    certs = x509.load_pem_x509_certificates(pem)
    assert len(certs) >= 20
    subjects = {c.subject.rfc4514_string() for c in certs}
    assert any("Amazon RDS us-west-2 Root CA" in s for s in subjects)
    assert all(c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca for c in certs)


def test_the_image_carries_the_bundle_where_the_template_points():
    docker = (REPO / "Dockerfile").read_text()
    assert f"COPY infra/certs/rds-global-bundle.pem {RDS_CA_PATH}" in docker
    assert f"sslrootcert={RDS_CA_PATH}" in (REPO / "infra/ecs.yaml").read_text()

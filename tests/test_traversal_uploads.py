import io

import pytest

import cms.config
from cms.storage import get_stream_json_path, get_stream_upload_path
from tests.conftest import csrf_token, post_form
from tests.test_streams_api import add_stream


@pytest.mark.parametrize(
    "bad_name", ["..", "../secret", "a/b", ".hidden", "", "a..b", "x" * 101]
)
def test_storage_rejects_unsafe_stream_names(bad_name):
    with pytest.raises(ValueError):
        get_stream_json_path(bad_name)
    with pytest.raises(ValueError):
        get_stream_upload_path(bad_name)


def test_remove_dotdot_does_not_delete_data_dir(logged_in_client):
    add_stream(logged_in_client, "events")
    response = post_form(
        logged_in_client,
        "/dashboard",
        {
            "remove_stream": "..",
            "csrf_token": csrf_token(logged_in_client, "/dashboard"),
        },
    )
    assert response.status_code == 302
    assert cms.config.DATA_DIR.exists()
    assert cms.config.SETTINGS_FILE.parent.exists()
    assert logged_in_client.get("/api/v1/events").status_code == 200


def test_edit_missing_stream_is_404(logged_in_client):
    assert logged_in_client.get("/edit/nope").status_code == 404


PNG_BYTES = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32


def upload(client, stream, filename, payload):
    return client.post(
        f"/edit/{stream}",
        data={
            "file": (io.BytesIO(payload), filename),
            "csrf_token": csrf_token(client, f"/edit/{stream}"),
        },
        headers={"Referer": f"https://localhost/edit/{stream}"},
        content_type="multipart/form-data",
    )


def test_upload_valid_png_and_serve_it(logged_in_client):
    add_stream(logged_in_client, "events")
    assert upload(logged_in_client, "events", "photo.png", PNG_BYTES).status_code == 200
    response = logged_in_client.get("/uploads/events/photo.png")
    assert response.status_code == 200
    assert response.data == PNG_BYTES


def test_upload_rejects_content_that_does_not_match_extension(logged_in_client):
    add_stream(logged_in_client, "events")
    upload(logged_in_client, "events", "fake.png", b"<html>not an image</html>")
    assert logged_in_client.get("/uploads/events/fake.png").status_code == 404


def test_upload_rejects_dangerous_extension(logged_in_client):
    add_stream(logged_in_client, "events")
    upload(logged_in_client, "events", "evil.html", b"<script>alert(1)</script>")
    assert logged_in_client.get("/uploads/events/evil.html").status_code == 400

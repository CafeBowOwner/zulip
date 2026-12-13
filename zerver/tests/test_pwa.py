import orjson
from django.contrib.staticfiles.storage import staticfiles_storage

from zerver.lib.test_classes import ZulipTestCase


class PwaTest(ZulipTestCase):
    def test_manifest(self) -> None:
        response = self.client_get("/app.webmanifest")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response["Content-Type"], "application/manifest+json")
        manifest = orjson.loads(response.content)
        self.assertEqual(manifest["start_url"], "/")
        self.assertEqual(manifest["scope"], "/")
        self.assertEqual(manifest["display"], "standalone")
        self.assertEqual(
            manifest["icons"],
            [
                {
                    "sizes": f"{size}x{size}",
                    "src": staticfiles_storage.url(f"images/landing-page/hello/icon-{size}.png"),
                    "type": "image/png",
                }
                for size in (192, 512)
            ],
        )

    def test_service_worker(self) -> None:
        response = self.client_get("/service-worker.js")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response["Content-Type"], "text/javascript")
        self.assertIn("no-store", response["Cache-Control"])
        self.assert_in_success_response(["showNotification", "notificationclick"], response)

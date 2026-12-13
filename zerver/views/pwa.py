from django.contrib.staticfiles.storage import staticfiles_storage
from django.http import HttpRequest, HttpResponse, JsonResponse
from django.shortcuts import render
from django.views.decorators.cache import never_cache


def web_app_manifest(request: HttpRequest) -> HttpResponse:
    return JsonResponse(
        {
            "id": "/",
            "name": "Zulip",
            "short_name": "Zulip",
            "start_url": "/",
            "scope": "/",
            "display": "standalone",
            "icons": [
                {
                    "src": staticfiles_storage.url(f"images/landing-page/hello/icon-{size}.png"),
                    "sizes": f"{size}x{size}",
                    "type": "image/png",
                }
                for size in (192, 512)
            ],
        },
        content_type="application/manifest+json",
    )


@never_cache
def service_worker(request: HttpRequest) -> HttpResponse:
    return render(request, "zerver/service_worker.js", content_type="text/javascript")

import pytest

from dependencyshield.sample import run_sample_scan


@pytest.fixture
def sample_result():
    return run_sample_scan()


class FakeResponse:
    def __init__(self, payload, status=200):
        self.payload, self.status_code = payload, status

    def json(self):
        return self.payload

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


class FakeSession:
    """Records requests and answers from a dict of url -> payload (or a callable)."""

    def __init__(self, routes):
        self.routes, self.calls, self.headers = routes, [], {}

    def _answer(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs.get("json")))
        route = self.routes.get((method, url))
        if route is None:
            return FakeResponse({}, 404)
        return FakeResponse(route(kwargs.get("json")) if callable(route) else route)

    def get(self, url, **kwargs):
        return self._answer("GET", url, **kwargs)

    def post(self, url, **kwargs):
        return self._answer("POST", url, **kwargs)


@pytest.fixture
def fake_session():
    return FakeSession

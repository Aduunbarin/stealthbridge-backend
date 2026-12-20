import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import verify_openapi_routes as check  # noqa: E402

SERVER = '''
pub fn router(state: AppState) -> Router {
    Router::new()
        // .route("/commented", get(nothing))
        .route("/health", get(health))
        .route(
            "/v1/items/{id}",
            get(crate::items::list)
                .put(crate::items::put)
                .layer(axum::extract::DefaultBodyLimit::max(2048)),
        )
        .route(
            crate::relay::PATH,
            axum::routing::post(crate::relay::relay).options(crate::relay::preflight),
        )
        .with_state(state)
}
'''
MODULES = {"relay": 'pub const PATH: &str =\n    "/v1/relay";\n'}
SERVED = {("get", "/health"), ("get", "/v1/items/{id}"), ("put", "/v1/items/{id}"), ("post", "/v1/relay")}
SPEC = """openapi: 3.1.0
info:
  version: 1.2.3
paths:
  /health:
    get:
      summary: x
  /v1/relay:
    post:
      summary: x
components:
  schemas: {}
"""


def routes(server=SERVER):
    return check.axum_routes(server, lambda name: MODULES.get(name, ""))


class OpenApiRouteTests(unittest.TestCase):
    def test_this_repository_passes(self):
        check.main()

    def test_removing_any_documented_route_fails(self):
        spec = (ROOT / "api/openapi.yaml").read_text()
        served = check.documented(spec) | set(check.INTERNAL)
        for route in check.documented(spec):
            with self.assertRaisesRegex(ValueError, "served but not documented"):
                check.compare(served, check.documented(spec) - {route}, check.INTERNAL)

    def test_routes_methods_and_constants_are_read(self):
        self.assertEqual(routes(), SERVED)

    def test_unreadable_routers_fail_instead_of_passing(self):
        for old, new, message in (
            ("crate::relay::PATH", "crate::relay::OTHER", "cannot resolve"),
            ("get(health)", "any(health)", "unknown method"),
            (".with_state(state)", ".merge(more())", "merge"),
            (".with_state(state)", '.route("/health", get(again))', "registered twice"),
        ):
            with self.subTest(new), self.assertRaisesRegex(ValueError, message):
                routes(SERVER.replace(old, new))
        with self.assertRaisesRegex(ValueError, "not found"):
            routes("fn other() {}\n")

    def test_every_kind_of_drift_is_named(self):
        documented = check.documented(SPEC)
        self.assertEqual(documented, {("get", "/health"), ("post", "/v1/relay")})
        internal = {("get", "/v1/items/{id}"): "x", ("put", "/v1/items/{id}"): "x"}
        check.compare(SERVED, documented, internal)
        for served, spec, allowed, message in (
            (SERVED | {("get", "/new")}, documented, internal, "served but not documented.*GET /new"),
            (SERVED, documented | {("get", "/gone")}, internal, "documented but not served: GET /gone"),
            (SERVED, documented, {**internal, ("get", "/health"): "x"}, "documented but listed as internal"),
            (SERVED, documented, {**internal, ("get", "/old"): "x"}, "internal but not served: GET /old"),
        ):
            with self.subTest(message), self.assertRaisesRegex(ValueError, message):
                check.compare(served, spec, allowed)

    def test_function_routes_come_from_their_exports(self):
        vercel = {"rewrites": [{"source": "/v1/history", "destination": "/api/history"},
                               {"source": "/(.*)", "destination": "/api/axum"}]}
        source = "export const POST = handle;\nexport const OPTIONS = handle;\nexport async function GET() {}\n"
        self.assertEqual(check.function_routes(vercel, lambda path: source),
                         {("get", "/v1/history"), ("post", "/v1/history")})
        with self.assertRaisesRegex(ValueError, "no exported methods"):
            check.function_routes(vercel, lambda path: "")

    def test_version_must_match_the_package(self):
        check.check_version(SPEC, 'version = "1.2.3"\n')
        with self.assertRaisesRegex(ValueError, "does not match"):
            check.check_version(SPEC, 'version = "1.2.4"\n')


if __name__ == "__main__":
    unittest.main()

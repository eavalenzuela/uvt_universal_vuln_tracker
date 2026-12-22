"""Tests for the OpenAPI spec endpoint and Swagger UI."""


def test_openapi_json_returns_valid_spec(client):
    resp = client.get("/api/openapi.json")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["openapi"] == "3.0.3"
    assert data["info"]["title"] == "Universal Vulnerability Tracker API"
    assert "paths" in data
    assert len(data["paths"]) > 50
    assert "components" in data
    assert "schemas" in data["components"]
    assert "BearerAuth" in data["components"]["securitySchemes"]


def test_openapi_json_contains_expected_paths(client):
    data = client.get("/api/openapi.json").get_json()
    paths = data["paths"]
    assert "/api/auth/login" in paths
    assert "/api/vulnerabilities" in paths
    assert "/api/products" in paths
    assert "/api/health" in paths


def test_openapi_json_paths_have_summaries(client):
    data = client.get("/api/openapi.json").get_json()
    login = data["paths"]["/api/auth/login"]["post"]
    assert "summary" in login
    assert login["summary"]


def test_openapi_json_has_tags(client):
    data = client.get("/api/openapi.json").get_json()
    tag_names = [t["name"] for t in data["tags"]]
    assert "Auth" in tag_names
    assert "Vulnerabilities" in tag_names
    assert "Products" in tag_names
    assert "Plugins" in tag_names


def test_swagger_ui_page_loads(client):
    resp = client.get("/api/docs/")
    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    assert "swagger" in body.lower()


def test_generated_operations_match_flask(app, client):
    """Every public API rule must generate a documented operation, including aliases."""
    import re

    document = client.get("/api/openapi.json").get_json()
    paths = document["paths"]
    expected = set()
    for rule in app.url_map.iter_rules():
        if not rule.rule.startswith("/api/") or rule.rule.startswith(("/api/docs/", "/api/openapi.json")):
            continue
        path = re.sub(r"<(?:[^:]+:)?([^>]+)>", r"{\1}", rule.rule)
        for method in rule.methods - {"OPTIONS", "HEAD"}:
            key = method.lower()
            expected.add((path, key))
            operation = paths[path][key]
            assert operation.get("summary"), (path, key)
            assert operation.get("responses"), (path, key)
            for code, response in operation["responses"].items():
                assert re.fullmatch(r"[1-5](?:[0-9]{2}|XX)|default", code), (path, code)
                assert response.get("description"), (path, key, code)
            params = operation.get("parameters", [])
            assert len({(p["name"], p["in"]) for p in params}) == len(params), (path, key)
            assert {p["name"] for p in params if p["in"] == "path"} == set(rule.arguments), path
            for param in params:
                assert param["in"] in {"path", "query", "cookie", "header"}
                assert param.get("schema") or param.get("content"), (path, param)
                if param["in"] == "path":
                    assert param.get("required") is True
                assert not set(param) - {
                    "name",
                    "in",
                    "description",
                    "required",
                    "deprecated",
                    "allowEmptyValue",
                    "style",
                    "explode",
                    "allowReserved",
                    "schema",
                    "example",
                    "examples",
                    "content",
                }, (path, param)
    assert expected == {(p, method) for p, ops in paths.items() for method in ops}

    def check_refs(value):
        if isinstance(value, list):
            for item in value:
                check_refs(item)
        elif isinstance(value, dict):
            if "$ref" in value:
                ref = value["$ref"]
                assert ref.startswith("#/")
                current = document
                for part in ref[2:].split("/"):
                    assert part in current, ref
                    current = current[part]
            for item in value.values():
                check_refs(item)

    check_refs(document)


def test_release_metadata(client):
    from pathlib import Path

    import yaml

    root = Path(__file__).resolve().parents[3]
    version = (root / "backend" / "VERSION").read_text().strip()
    chart = yaml.safe_load((root / "deploy/helm/uvt/Chart.yaml").read_text())
    assert client.get("/api/openapi.json").get_json()["info"]["version"] == version == chart["appVersion"]
    assert f"## v{version} " in (root / "docs/CHANGELOG.md").read_text()

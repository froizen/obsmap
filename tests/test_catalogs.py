from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from obsmap.actions import Action, ParamError, load_catalog
from obsmap.credentials import WinRMCredential, load_credentials
from obsmap.inventory import Inventory, load_inventory

EXAMPLES = Path(__file__).parent.parent / "examples"


# --- inventário -------------------------------------------------------------


def test_inventario_de_exemplo_carrega() -> None:
    inv = load_inventory(EXAMPLES / "inventory.yaml")
    assert inv.get("web-01") is not None
    assert inv.get("192.0.2.11") is None  # endereço não resolve: só nome
    assert inv.get("WEB-01") is None


def test_visao_publica_sem_endereco_nem_credencial() -> None:
    node = load_inventory(EXAMPLES / "inventory.yaml").get("web-01")
    assert node is not None
    view = node.public_view()
    assert "address" not in view and "credential" not in view
    assert view["kind"] == "web" and view["distro"] == "ubuntu"


def test_tipo_padrao_e_servidor() -> None:
    node = _inv([NODE]).get("a")
    assert node is not None and node.kind == "server" and node.distro is None


def test_porta_padrao_por_so() -> None:
    inv = load_inventory(EXAMPLES / "inventory.yaml")
    assert inv.get("web-01").effective_port == 22  # type: ignore[union-attr]
    assert inv.get("win-01").effective_port == 5986  # type: ignore[union-attr]


def _inv(nodes: list[dict[str, object]]) -> Inventory:
    return Inventory.model_validate({"groups": {"g": {}}, "nodes": nodes})


NODE = {"name": "a", "group": "g", "os": "linux", "address": "h", "credential": "c"}


@pytest.mark.parametrize(
    "nodes",
    [
        [NODE, NODE],  # duplicado
        [{**NODE, "group": "inexistente"}],
        [{**NODE, "name": "../x"}],
        [{**NODE, "os": "solaris"}],
        [{**NODE, "campo_extra": 1}],
        [{**NODE, "kind": "torradeira"}],
        [{**NODE, "distro": "Ubuntu 22.04"}],
    ],
)
def test_inventario_invalido(nodes: list[dict[str, object]]) -> None:
    with pytest.raises(ValidationError):
        _inv(nodes)


CLUSTER = {"name": "k8s", "namespaces": {"loja": "g"}}


def _inv_k8s(clusters: list[dict[str, object]]) -> Inventory:
    return Inventory.model_validate({"groups": {"g": {}}, "clusters": clusters})


def test_cluster_sem_nos_e_namespace_mapeado_para_grupo() -> None:
    inv = _inv_k8s([{**CLUSTER, "selector": {"cluster": "prod-1"}}])
    assert inv.nodes == []
    cluster = inv.cluster("k8s")
    assert cluster is not None and cluster.group_of("loja") == "g"
    assert cluster.group_of("kube-system") is None  # fora da allowlist
    assert inv.cluster("outro") is None


@pytest.mark.parametrize(
    "clusters",
    [
        [CLUSTER, CLUSTER],  # duplicado
        [{**CLUSTER, "namespaces": {}}],  # precisa de pelo menos um namespace
        [{**CLUSTER, "namespaces": {"loja": "inexistente"}}],
        [{**CLUSTER, "namespaces": {"Loja_X": "g"}}],  # não é nome de namespace
        [{**CLUSTER, "selector": {"1x": "a"}}],  # rótulo inválido
        [{**CLUSTER, "selector": {"cluster": 'a"} or vector(1)'}}],  # injeção de PromQL
        [{**CLUSTER, "name": "../x"}],
        [{**CLUSTER, "extra": 1}],
    ],
)
def test_cluster_invalido(clusters: list[dict[str, object]]) -> None:
    with pytest.raises(ValidationError):
        _inv_k8s(clusters)


# --- ações --------------------------------------------------------------------


def test_catalogo_de_exemplo_carrega() -> None:
    cat = load_catalog(EXAMPLES / "actions.yaml")
    assert cat.get("uptime") is not None
    assert cat.get("service-restart").needs_approval  # type: ignore[union-attr]
    assert not cat.get("uptime").needs_approval  # type: ignore[union-attr]


def _action(**kw: object) -> Action:
    base: dict[str, object] = {"id": "x", "title": "x", "os": "linux", "command": "echo"}
    base.update(kw)
    return Action.model_validate(base)


def test_render_com_quoting_linux() -> None:
    a = _action(
        command="systemctl status {svc}",
        params={"svc": {"type": "string", "pattern": "^[a-z ;]+$"}},
    )
    assert a.render({"svc": "nginx"}) == "systemctl status nginx"
    # mesmo que a regex fosse permissiva demais, o quoting impede injeção
    assert a.render({"svc": "a; rm"}) == "systemctl status 'a; rm'"


def test_render_quoting_powershell() -> None:
    a = _action(
        os="windows",
        command="Get-Service -Name {s}",
        params={"s": {"type": "string", "pattern": "^.+$"}},
    )
    assert a.render({"s": "x'; Stop-Computer; '"}) == "Get-Service -Name 'x''; Stop-Computer; '''"
    assert a.render({"s": "x" + chr(0x2019) + "y"}) == "Get-Service -Name 'x''y'"


@pytest.mark.parametrize(
    ("values", "erro"),
    [
        ({}, "obrigatório"),
        ({"n": 5, "extra": 1}, "desconhecidos"),
        ({"n": 0}, "intervalo"),
        ({"n": "abc"}, "inteiro"),
        ({"n": True}, "inteiro"),
    ],
)
def test_param_int_invalido(values: dict[str, object], erro: str) -> None:
    a = _action(command="x {n}", params={"n": {"type": "int", "min": 1, "max": 10}})
    with pytest.raises(ParamError, match=erro):
        a.render(values)


def test_param_enum_e_regex() -> None:
    a = _action(
        command="x {e} {s}",
        params={
            "e": {"type": "enum", "choices": ["a", "b"]},
            "s": {"type": "string", "pattern": "^[a-z]+$"},
        },
    )
    assert a.render({"e": "a", "s": "ok"}) == "x a ok"
    with pytest.raises(ParamError):
        a.render({"e": "c", "s": "ok"})
    with pytest.raises(ParamError):
        a.render({"e": "a", "s": "NAO"})
    with pytest.raises(ParamError):
        a.render({"e": "a", "s": "a" * 300})


@pytest.mark.parametrize(
    "kw",
    [
        {"command": "x {a}"},  # placeholder sem param
        {"command": "x", "params": {"a": {"type": "int"}}},  # param sem placeholder
        {"command": "x {a.__class__}", "params": {"a": {"type": "int"}}},
        {"command": "x {a!r}", "params": {"a": {"type": "int"}}},
        {"command": "x {a}", "params": {"a": {"type": "string"}}},  # string sem pattern
        {"command": "x {a}", "params": {"a": {"type": "enum"}}},
    ],
)
def test_acao_invalida(kw: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        _action(**kw)


def test_alto_risco_sempre_exige_aprovacao() -> None:
    assert _action(risk="high", requires_approval=False).needs_approval
    assert _action(risk="low", requires_approval=True).needs_approval


# --- credenciais --------------------------------------------------------------


def test_credenciais_ausentes_viram_vazio(tmp_path: Path) -> None:
    assert load_credentials(tmp_path / "nao-existe.yaml").credentials == {}


def test_credenciais_exemplo_e_repr_sem_segredo(tmp_path: Path) -> None:
    creds = load_credentials(EXAMPLES / "credentials.example.yaml")
    win = creds.get("windows-padrao")
    assert isinstance(win, WinRMCredential)
    assert win.verify_tls
    pw = tmp_path / "pw"
    pw.write_text("s3gr3d0\n")
    w2 = win.model_copy(update={"password_file": pw})
    assert w2.read_password() == "s3gr3d0"
    assert "s3gr3d0" not in repr(w2)


# --- atalhos (links) ---------------------------------------------------------------------


def _with_links(links: list[dict[str, object]], labels: dict[str, str] | None = None) -> Inventory:
    node = {**NODE, "labels": labels or {}}
    return Inventory.model_validate({"groups": {"g": {}, "h": {}}, "nodes": [node], "links": links})


def test_link_montado_por_no_com_valor_codificado() -> None:
    inv = _with_links(
        [
            {"name": "Grafana", "url": "https://g.exemplo/d/x?var-instance={labels.instance}"},
            {"name": "Wiki", "url": "https://w.exemplo/{group}/{name}"},
        ],
        {"instance": "a:9100&x=<y>"},
    )
    node = inv.get("a")
    assert node is not None
    assert inv.links_for(node) == [
        {
            "name": "Grafana",
            "url": "https://g.exemplo/d/x?var-instance=a%3A9100%26x%3D%3Cy%3E",
            "icon": "grafana",
        },
        {"name": "Wiki", "url": "https://w.exemplo/g/a", "icon": "link"},
    ]


def test_link_sem_label_ou_fora_do_grupo_some() -> None:
    inv = _with_links(
        [
            {"name": "Zabbix", "url": "https://z.exemplo/?h={labels.zabbix_host}"},
            {"name": "So h", "url": "https://h.exemplo/{name}", "groups": ["h"]},
        ]
    )
    node = inv.get("a")
    assert node is not None and inv.links_for(node) == []


@pytest.mark.parametrize(
    ("url", "erro"),
    [
        ("javascript:alert(1)", "https://"),
        ("data:text/html,x", "https://"),
        ("//sem-esquema/{name}", "https://"),
        ("https://x/{address}", "placeholder inválido"),
        ("https://x/{credential}", "placeholder inválido"),
        ("https://x/{name", "sem par"),
    ],
)
def test_link_invalido_recusado(url: str, erro: str) -> None:
    with pytest.raises(ValidationError, match=erro):
        _with_links([{"name": "X", "url": url}])


def test_link_com_grupo_inexistente() -> None:
    with pytest.raises(ValidationError, match="grupo 'zz'"):
        _with_links([{"name": "X", "url": "https://x/{name}", "groups": ["zz"]}])


def test_inventario_da_demo_tem_link_valido() -> None:
    inv = load_inventory(EXAMPLES.parent / "deploy/demo/inventory.yaml")
    node = inv.get("web-01")
    assert node is not None
    assert inv.links_for(node)[0]["url"].endswith("%22web-01%3A9100%22%7D&g0.tab=0")


@pytest.mark.parametrize(
    ("link", "icone"),
    [
        ({"name": "Painel", "url": "https://grafana.interno/d/x"}, "grafana"),
        ({"name": "Zabbix", "url": "https://monitor.interno/"}, "zabbix"),
        ({"name": "Métricas", "url": "https://prometheus.interno/graph"}, "prometheus"),
        ({"name": "Wiki", "url": "https://wiki.interno/{name}"}, "link"),
        # o explícito vence
        ({"name": "Grafana", "url": "https://x.interno/", "icon": "link"}, "link"),
    ],
)
def test_icone_do_atalho(link: dict[str, object], icone: str) -> None:
    node = _with_links([link]).get("a")
    assert node is not None
    assert _with_links([link]).links_for(node)[0]["icon"] == icone


def test_icone_desconhecido_recusado() -> None:
    with pytest.raises(ValidationError):
        _with_links([{"name": "X", "url": "https://x/", "icon": "javascript"}])

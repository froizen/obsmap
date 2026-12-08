"""API Kubernetes FALSA, em HTTPS, para os runbooks de cluster do tutorial (desenvolvimento).

Sobe junto com o Prometheus falso (tools/fake_sources.py) e mexe no mesmo cluster fictício:
um rollout restart troca os pods e, alguns segundos depois, o workload volta ao normal no
mapa. Responde só às chamadas que o obsmap faz (rollout restart, escalar, recriar pod).

TLS de verdade, com verificação: a cada início ela gera uma CA e um certificado para
127.0.0.1/localhost e grava a CA em tools/.fake-k8s/ca.pem (fora do git), que a credencial
de exemplo (examples/credentials.local.yaml) usa como `ca_file`. O token esperado é o de
tools/fake-k8s.token, que não vale nada fora daqui.

Precisa da biblioteca `cryptography` (já instalada com o obsmap). Não use em produção.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
import re
import ssl
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import ModuleType
from typing import Any

HERE = Path(__file__).parent
CA_FILE = HERE / ".fake-k8s" / "ca.pem"
TOKEN_FILE = HERE / "fake-k8s.token"
PORT = 9097

_WORKLOAD = re.compile(
    r"^/apis/apps/v1/namespaces/([a-z0-9-]+)/(deployments|statefulsets|daemonsets)/"
    r"([a-z0-9.-]+)(/scale)?$"
)
_POD = re.compile(r"^/api/v1/namespaces/([a-z0-9-]+)/pods/([a-z0-9.-]+)$")
_RS = re.compile(r"^/apis/apps/v1/namespaces/([a-z0-9-]+)/replicasets/([a-z0-9.-]+)$")
_KIND = {"deployments": "deployment", "statefulsets": "statefulset", "daemonsets": "daemonset"}
_OWNER = {"statefulset": "StatefulSet", "daemonset": "DaemonSet"}


def _prometheus() -> ModuleType:
    mod = sys.modules.get("fake_prometheus")
    if mod is None:
        raise RuntimeError(
            "carregue tools/fake_prometheus.py antes (tools/fake_sources.py faz isso)"
        )
    return mod


def _status(code: int, message: str) -> dict[str, Any]:
    return {
        "kind": "Status",
        "apiVersion": "v1",
        "status": "Failure",
        "message": message,
        "code": code,
    }


class Handler(BaseHTTPRequestHandler):
    def _json(self, code: int, body: Any) -> None:
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _body(self) -> dict[str, Any]:
        size = int(self.headers.get("Content-Length") or 0)
        if not size:
            return {}
        try:
            data = json.loads(self.rfile.read(min(size, 65536)))
        except ValueError:
            return {}
        return data if isinstance(data, dict) else {}

    def _authorized(self) -> bool:
        expected = TOKEN_FILE.read_text(encoding="utf-8").strip()
        if self.headers.get("Authorization") != f"Bearer {expected}":
            self._json(401, _status(401, "Unauthorized"))
            return False
        return True

    def do_GET(self) -> None:
        if not self._authorized():
            return
        prom = _prometheus()
        path = self.path.split("?", 1)[0]
        if m := _WORKLOAD.match(path):
            ns, res, name, scale = m.groups()
            replicas = prom.k8s_scale(ns, _KIND[res], name)
            if replicas is None:
                return self._json(404, _status(404, f'{res} "{name}" not found'))
            if scale:
                return self._json(200, {"kind": "Scale", "spec": {"replicas": replicas}})
            return self._json(200, {"kind": res, "metadata": {"name": name, "namespace": ns}})
        if m := _POD.match(path):
            ns, pod = m.groups()
            found = prom.k8s_find_pod(ns, pod)
            if found is None:
                return self._json(404, _status(404, f'pods "{pod}" not found'))
            owner = (
                ("ReplicaSet", found["replicaset"])
                if found["kind"] == "deployment"
                else (_OWNER[found["kind"]], found["workload"])
            )
            meta = {
                "name": pod,
                "namespace": ns,
                "uid": found["uid"],
                "ownerReferences": [{"kind": owner[0], "name": owner[1], "controller": True}],
            }
            return self._json(
                200, {"kind": "Pod", "metadata": meta, "spec": {"nodeName": found["node"]}}
            )
        if m := _RS.match(path):
            ns, rs = m.groups()
            owner = prom.k8s_replicaset_owner(ns, rs)
            if owner is None:
                return self._json(404, _status(404, f'replicasets.apps "{rs}" not found'))
            refs = [{"kind": "Deployment", "name": owner, "controller": True}]
            return self._json(
                200, {"kind": "ReplicaSet", "metadata": {"name": rs, "ownerReferences": refs}}
            )
        self._json(404, _status(404, "not found"))

    def do_PATCH(self) -> None:
        if not self._authorized():
            return
        prom = _prometheus()
        m = _WORKLOAD.match(self.path.split("?", 1)[0])
        if m is None:
            return self._json(404, _status(404, "not found"))
        ns, res, name, scale = m.groups()
        body = self._body()
        if scale:
            replicas = body.get("spec", {}).get("replicas")
            if not isinstance(replicas, int) or res == "daemonsets":
                return self._json(422, _status(422, "spec.replicas inválido"))
            if prom.k8s_scale(ns, _KIND[res], name, replicas) is None:
                return self._json(404, _status(404, f'{res} "{name}" not found'))
            return self._json(200, {"kind": "Scale", "spec": {"replicas": replicas}})
        annotations = (
            body.get("spec", {}).get("template", {}).get("metadata", {}).get("annotations")
        )
        if (
            not isinstance(annotations, dict)
            or "kubectl.kubernetes.io/restartedAt" not in annotations
        ):
            return self._json(422, _status(422, "a API falsa só aceita rollout restart"))
        if not prom.k8s_restart(ns, _KIND[res], name):
            return self._json(404, _status(404, f'{res} "{name}" not found'))
        return self._json(200, {"kind": res, "metadata": {"name": name, "namespace": ns}})

    def do_DELETE(self) -> None:
        if not self._authorized():
            return
        prom = _prometheus()
        m = _POD.match(self.path.split("?", 1)[0])
        if m is None:
            return self._json(404, _status(404, "not found"))
        ns, pod = m.groups()
        found = prom.k8s_find_pod(ns, pod)
        if found is None:
            return self._json(404, _status(404, f'pods "{pod}" not found'))
        uid = self._body().get("preconditions", {}).get("uid")
        if uid is not None and uid != found["uid"]:
            return self._json(409, _status(409, "Precondition failed: UID in precondition"))
        prom.k8s_delete_pod(ns, pod)
        return self._json(200, {"kind": "Pod", "metadata": {"name": pod, "namespace": ns}})

    def log_message(self, fmt: str, *args: Any) -> None:  # silencioso
        pass


class Server(ThreadingHTTPServer):
    allow_reuse_address = False  # porta ocupada é erro (ver fake_prometheus.Server)


def make_certs(ca_file: Path = CA_FILE) -> ssl.SSLContext:
    """CA nova e certificado de servidor para 127.0.0.1/localhost; grava só a CA."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    now = dt.datetime.now(dt.UTC)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CA falsa do obsmap (teste)")])
    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, False, False),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False
        )
        .sign(ca_key, hashes.SHA256())
    )
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")]))
        .issuer_name(ca_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=30))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False
        )
        .sign(ca_key, hashes.SHA256())
    )
    ca_file.parent.mkdir(parents=True, exist_ok=True)
    ca_file.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    # cert e chave do servidor só existem em memória (via arquivo temporário apagado logo)
    tmp = ca_file.parent / "server.tmp.pem"
    tmp.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        + cert.public_bytes(serialization.Encoding.PEM)
    )
    try:
        ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ctx.load_cert_chain(tmp)
    finally:
        tmp.unlink()
    return ctx


def serve(host: str = "127.0.0.1", port: int = PORT, ca_file: Path = CA_FILE) -> Server:
    ctx = make_certs(ca_file)
    server = Server((host, port), Handler)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    return server

"""Credenciais de acesso aos servidores, só do lado do servidor.

O arquivo aponta para *caminhos* de chave/senha (ex.: Docker/K8s secrets), não contém os
segredos em si. A senha WinRM é lida do arquivo no momento da execução e nunca é logada.
"""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, StringConstraints

User = Annotated[str, StringConstraints(min_length=1, max_length=104)]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class SSHKeyCredential(_Strict):
    type: Literal["ssh_key"]
    username: User
    key_file: Path
    certificate_file: Path | None = None  # certificado SSH de curta duração (opcional)
    passphrase_file: Path | None = None


class WinRMCredential(_Strict):
    type: Literal["winrm"]
    username: User
    password_file: Path
    transport: Literal["ntlm", "kerberos", "credssp"] = "ntlm"
    # WinRM sempre por HTTPS. Desligar a verificação de certificado é decisão explícita.
    verify_tls: bool = True
    ca_file: Path | None = None

    def read_password(self) -> str:
        return self.password_file.read_text(encoding="utf-8").rstrip("\r\n")

    def __repr__(self) -> str:  # nunca expor nada além do usuário
        return f"WinRMCredential(username={self.username!r})"


class KubernetesCredential(_Strict):
    """Acesso à API de um cluster: token de ServiceAccount (de preferência de curta duração,
    renovado no arquivo) e a CA do cluster. Sem opção de desligar a verificação TLS."""

    type: Literal["kubernetes"]
    server: Annotated[
        str, StringConstraints(pattern=r"^https://[^\s/?#@]+(/[^\s?#]*)?$", max_length=2048)
    ]
    token_file: Path
    ca_file: Path | None = None  # sem isso: CAs do sistema

    def read_token(self) -> str:
        return self.token_file.read_text(encoding="utf-8").strip()

    def __repr__(self) -> str:  # o token nunca aparece
        return f"KubernetesCredential(server={self.server!r})"


AnyCredential = SSHKeyCredential | WinRMCredential | KubernetesCredential
Credential = Annotated[AnyCredential, Field(discriminator="type")]


class Credentials(_Strict):
    credentials: dict[str, Credential] = Field(default_factory=dict)

    def get(self, name: str) -> AnyCredential | None:
        return self.credentials.get(name)


def load_credentials(path: Path) -> Credentials:
    if not path.exists():
        return Credentials()
    with path.open(encoding="utf-8") as f:
        raw = yaml.safe_load(f) or {}
    return Credentials.model_validate(raw)

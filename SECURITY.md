# Segurança

O obsmap executa comandos em servidores: uma falha aqui pode virar acesso à infraestrutura de
quem usa. Relatos de vulnerabilidade são muito bem-vindos.

## Como relatar

**Não abra issue pública.** Use o relato privado do GitHub: aba **Security** do repositório,
botão **Report a vulnerability**. Só quem mantém o projeto vê.

Ajuda muito incluir:
- versão (`obsmap --version` ou a tag da imagem) e como está instalado (Docker, systemd);
- o passo a passo para reproduzir e o impacto (o que alguém consegue fazer que não deveria);
- se possível, uma sugestão de correção.

Resposta inicial em até 7 dias. Depois da correção publicada, o relato pode ser divulgado,
com crédito a quem relatou, se a pessoa quiser.

## Versões cobertas

Correções de segurança saem na versão mais recente (`0.x` mais nova). Antes da 1.0 não há
correção retroativa: atualize para a última versão ([docs/producao.md](docs/producao.md)).

## Escopo

Dentro: o código deste repositório, a imagem publicada e as configurações de exemplo de
`deploy/` (produção e piloto).

Fora: a demo (`deploy/demo`) e as ferramentas de desenvolvimento (`tools/`), que usam chaves
e senhas de exemplo de propósito e não devem rodar em produção.

O modelo de ameaça, os 12 requisitos de segurança e as limitações conhecidas estão em
[docs/seguranca.md](docs/seguranca.md).
